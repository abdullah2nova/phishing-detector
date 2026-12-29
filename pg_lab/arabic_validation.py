"""Phase 4.2: scenario-held-out Arabic stress test; no deployment or raw export."""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from pg_lab.candidate import private_write
from pg_lab.data import Row, audit, normalize, redact, MAX_CHARS
from pg_lab.external_eval import overlap
from pg_lab.generalization import evidence_features
from pg_lab.lab import metrics, rule_flag, paired_interval
from pg_lab.review import FIELDS, assess_manifest, MAX_BYTES

FIXTURE = Path(__file__).with_name("arabic_challenge.tsv")
FIXTURE_SHA = "065769f7382258782b83019f16b8871e7f76509352d4927a1307103e5531d662"
CONTRAST = Path(__file__).with_name("arabic_contrast.tsv")
REGISTERS = ("msa", "saudi", "gulf", "mixed")
PRIVATE_FIELDS = (*FIELDS, "observed_month", "text")
MONTH = re.compile(r"20[0-9]{2}-(?:0[1-9]|1[0-2])\Z")
PARTS = ("train", "val", "test")


def cross_split_audit(rows):
    audit(rows)
    for i, part in enumerate(PARTS):
        a = [normalize(r.text) for r in rows if r.split == part]
        b = [normalize(r.text) for r in rows if r.split in PARTS[i+1:]]
        if b and overlap(a, b):
            raise ValueError("Near-template cross-split overlap")


def fixture_rows(path=FIXTURE):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA:
        raise ValueError("Fixture revision mismatch")
    rows = []
    for line in raw.decode().splitlines():
        if line.startswith("#"):
            continue
        part, scenario, register, label, text = line.split("|")
        if register not in REGISTERS or label not in ("0", "1"):
            raise ValueError("Invalid fixture")
        rows.append(Row(text, int(label), register, scenario, part))
    cross_split_audit(rows)
    return rows


def private_rows(path):
    """Accept reviewed SMS only. Attestations cannot independently prove consent."""
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("Private corpus too large")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != PRIVATE_FIELDS:
            raise ValueError("Private corpus schema mismatch")
        records = list(reader)
    assess_manifest([{k: r[k] for k in FIELDS} for r in records])
    sources, months, rows = {}, {p: [] for p in PARTS}, []
    rejected = Counter()
    for r in records:
        if set(r) != set(PRIVATE_FIELDS) or not all(isinstance(v, str) for v in r.values()):
            raise ValueError("Malformed private row")
        if not MONTH.fullmatch(r["observed_month"]):
            raise ValueError("Invalid observed month")
        if sources.setdefault(r["provenance_id"], r["split"]) != r["split"]:
            raise ValueError("Source leakage across splits")
        if r["channel"] != "sms" or r["language"] not in ("ar", "mixed"):
            rejected["out_of_scope"] += 1
            continue
        if r["label_a"] != r["label_b"] or r["label_a"] not in ("ham", "smishing"):
            rejected["not_binary_agreement"] += 1
            continue
        # Text must already be human-redacted. Automated masking is additional, not anonymization.
        if not 0 < len(r["text"]) <= MAX_CHARS:
            raise ValueError("Invalid private message length")
        text = redact(r["text"])
        register = "mixed" if r["language"] == "mixed" else {"msa":"msa","saudi":"saudi","gulf_other":"gulf"}.get(r["dialect"], "unknown")
        rows.append(Row(text, int(r["label_a"] == "smishing"), register, r["campaign_id"], r["split"]))
        months[r["split"]].append(r["observed_month"])
    cross_split_audit(rows)
    if any(not months[p] for p in PARTS) or not (max(months["train"]) < min(months["val"]) and max(months["val"]) < min(months["test"])):
        raise ValueError("Require strictly chronological disjoint splits")
    return rows, dict(rejected)


def decisions(scores, limits):
    low, high = limits
    if low is None:
        return ["review"] * len(scores)
    return ["clear" if s <= low else "flag" if s >= high else "review" for s in scores]


def triage(y, d):
    c = Counter(zip(map(int, y), d))
    n0, n1 = sum(1 for v in y if v == 0), sum(1 for v in y if v == 1)
    if not n0 or not n1:
        raise ValueError("Triage requires both classes")
    return {"n": len(y), "flagged_ham": c[0,"flag"], "cleared_smishing": c[1,"clear"],
            "flagged_smishing": c[1,"flag"], "review_ham": c[0,"review"], "review_smishing": c[1,"review"],
            "cleared_ham": c[0,"clear"], "false_flag_rate_all_ham": c[0,"flag"]/n0,
            "false_clear_rate_all_smishing": c[1,"clear"]/n1,
            "positive_flag_rate": c[1,"flag"]/n1, "review_rate": d.count("review")/len(d),
            "automatic_coverage": 1-d.count("review")/len(d)}


def choose_policy(y, scores):
    # Fixed grid; no test access. Both automatic error rates must be <=10%.
    if len(y) != len(scores) or not np.all(np.isfinite(scores)) or not all(0 <= s <= 1 for s in scores):
        raise ValueError("Invalid validation scores")
    candidates = []
    for lo in (.05,.10,.15,.20,.25,.30,.35,.40,.45):
        for hi in (.55,.60,.65,.70,.75,.80,.85,.90,.95):
            r = triage(y, decisions(scores,(lo,hi)))
            if r["false_flag_rate_all_ham"] <= .10 and r["false_clear_rate_all_smishing"] <= .10:
                candidates.append((r["automatic_coverage"], -(r["false_flag_rate_all_ham"]+r["false_clear_rate_all_smishing"]), hi-lo, lo, hi))
    return max(candidates)[-2:] if candidates else (None,None)


def contrast_rows():
    rows=[]
    for line in CONTRAST.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            continue
        part, scenario, register, label, text=line.split("|")
        rows.append(Row(text, int(label), register, scenario, part))
    return rows


def run(rows, encoder=None, contrast=None):
    cross_split_audit(rows)
    train, val, test = ([r for r in rows if r.split == p] for p in PARTS)
    y = lambda rs: np.asarray([r.label for r in rs], dtype=int)
    msg = lambda rs: [r.text for r in rs]
    feature = lambda rs: np.asarray([evidence_features(r.text) for r in rs])
    def fit():
        return LogisticRegression(C=1, random_state=42, max_iter=1000, class_weight="balanced")
    e = fit().fit(feature(train), y(train))
    char = make_pipeline(TfidfVectorizer(analyzer="char_wb",ngram_range=(3,5),min_df=1,sublinear_tf=True),fit())
    char.fit(msg(train),y(train))
    scorers = {"evidence_logistic":lambda rs:e.predict_proba(feature(rs))[:,1],
               "char_tfidf_logistic":lambda rs:char.predict_proba(msg(rs))[:,1]}
    if encoder is not None:
        head = fit().fit(encoder(msg(train)),y(train))
        scorers["local_transformer_frozen"] = lambda rs:head.predict_proba(encoder(msg(rs)))[:,1]
    val_scores = scorers["evidence_logistic"](val)
    thresholds = choose_policy(y(val), val_scores)
    out = {"splits":{p:{"n":len(rs),"negative":int(sum(y(rs)==0)),"positive":int(sum(y(rs)==1)),
                        "scenario_groups":len({r.group for r in rs})} for p,rs in zip(PARTS,(train,val,test))},
           "policy":{"thresholds_from_validation":list(thresholds),"model":"evidence_logistic",
                     "validation":triage(y(val),decisions(val_scores,thresholds))},
           "results":{}, "production_promotion_allowed":False}
    for part, rs in (("val",val),("test",test)):
        truth=y(rs); baseline=np.array([rule_flag(r.text) for r in rs])
        predictions={"rules":baseline,**{name:(score(rs)>=.5).astype(int) for name,score in scorers.items()}}
        detail={"overall":{name:metrics(truth,p) for name,p in predictions.items()},"by_register":{}}
        for reg in sorted({r.language for r in rs}):
            mask=np.array([r.language==reg for r in rs])
            detail["by_register"][reg]={name:metrics(truth[mask],p[mask]) for name,p in predictions.items()}
        detail["triage"]=triage(truth,decisions(scorers["evidence_logistic"](rs),thresholds))
        if part=="test":
            detail["paired_delta_f1_vs_rules"]={name:paired_interval(rs,truth,baseline,p) for name,p in predictions.items() if name!="rules"}
        out["results"][part]=detail
    if contrast:
        # Post-hoc diagnostic, separate from fixed test and never used by fit or policy.
        truth=y(contrast)
        pp={"rules":np.array([rule_flag(r.text) for r in contrast]),**{name:(score(contrast)>=.5).astype(int) for name,score in scorers.items()}}
        out["posthoc_contrast"]={"n":len(contrast),"purpose":"paired security-awareness hard negatives; added after initial test, diagnostic only",
                                 "overall":{name:metrics(truth,p) for name,p in pp.items()},
                                 "triage":triage(truth,decisions(scorers["evidence_logistic"](contrast),thresholds))}
    return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report",required=True,type=Path)
    p.add_argument("--private-corpus",type=Path)
    p.add_argument("--approved-private-corpus",action="store_true")
    p.add_argument("--model-dir",type=Path)
    p.add_argument("--model-sha256")
    a=p.parse_args()
    if a.private_corpus and not a.approved_private_corpus:
        p.error("Explicit human approval and privacy review required")
    if bool(a.model_dir)!=bool(a.model_sha256):
        p.error("Both model directory and pinned digest required")
    rows,rejected=private_rows(a.private_corpus) if a.private_corpus else (fixture_rows(),{})
    encoder=None
    if a.model_dir:
        from pg_lab.local_transformer import local_encoder
        encoder=local_encoder(a.model_dir,a.model_sha256)
    report={"schema":"pg-phase42-v1","cohort":"private_reviewed_attestations" if a.private_corpus else "synthetic_scenario_descriptions",
            "fixture_sha256":None if a.private_corpus else FIXTURE_SHA,
            "contrast_sha256":None if a.private_corpus else hashlib.sha256(CONTRAST.read_bytes()).hexdigest(),"excluded":rejected,
            "transformer":{"status":"evaluated_local" if encoder else "not_run","snapshot_sha256":a.model_sha256},
            "release":"HOLD","limitations":["Synthetic scenario descriptions are not real received SMS; stylized language registers not verified dialects.",
            "Small family-held-out strata; no claim of production performance or independent native corpus.",
            "Private records require operator-verified consent/rights and pre-redaction. Attestations are not proof.",
            "Triage is offline only; review is unresolved and never interpreted as a successful detection."],**run(rows,encoder, None if a.private_corpus else contrast_rows())}
    private_write(a.report,(json.dumps(report,indent=2,allow_nan=False)+"\n").encode())
    print("Phase 4.2 aggregate report written; HOLD")

if __name__=="__main__":
    main()
