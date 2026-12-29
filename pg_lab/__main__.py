"""Run a report without modifying the service, enabling AI APIs, or saving models."""
from __future__ import annotations

import argparse
import json
import hashlib
import subprocess
from pathlib import Path

from pg_lab.data import fixture, sms_corpus
from pg_lab.lab import benchmark

ROOT = Path(__file__).resolve().parent
BASELINE_REF = "bebe0ded13de5ebe004975546ab732b047e755e2"

def engine_fingerprint():
    root = ROOT.parent
    paths = sorted([p for p in (root / "app" / "engine").rglob("*")
                    if p.is_file() and p.suffix in {".py", ".dat", ".json"}]
                   + [root / "app" / "services" / "url_analyzer.py",
                      root / "app" / "utils" / "scoring.py"])
    digest = hashlib.sha256()
    for path in paths:
        digest.update(str(path.relative_to(root).as_posix()).encode() + b"\0")
        digest.update(path.read_bytes())
    return digest.hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sms-csv", type=Path, help="Local licensed SMS corpus; no download is performed")
    parser.add_argument("--output", type=Path, default=ROOT / "results" / "fixture.local.json")
    args = parser.parse_args()
    if args.sms_csv:
        rows, provenance = sms_corpus(args.sms_csv)
        dataset = "published_sms_redacted_latin"
    else:
        rows, provenance, dataset = fixture(), {"source": "Self-authored synthetic scenario descriptions"}, "synthetic_fixture"
    try:
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        sha = None
    report = benchmark(rows)
    report.update(dataset=dataset, provenance=provenance, reference_baseline_ref=BASELINE_REF, engine_sha256=engine_fingerprint(),
                  checkout_sha=sha, baseline_flag="MEDIUM/HIGH/CRITICAL",
                  note="Offline research only; no production model approval. Hybrid latency is the sum of measured component times.")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(dataset, report["split"], "selected:", report["selected_on_validation"])
    for k, v in report["results"].items():
        a = v["all"]
        print(k, "F1", round(a["f1"] or 0, 4), "FP", a["fp"], "FN", a["fn"])
    print("Wrote", args.output)

if __name__ == "__main__":
    main()
