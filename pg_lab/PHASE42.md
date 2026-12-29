# Phase 4.2 — Arabic validation and selective triage

**PARTIAL PASS (research infrastructure and synthetic evaluation). RELEASE HOLD.**
No deployment, no runtime changes, no new production model. Native consented
Arabic smishing training/holdout and pretrained Transformer execution remain
blocked. The previous experimental phase is preserved.

## 1. Data and provenance audit

A promising open-access publication: Al Saidat et al., *A hybrid deep learning
framework for Arabic smishing detection: Dataset creation, model design, and
explainability*, NLP Journal, 2026, DOI [10.1016/j.nlp.2026.100222](https://doi.org/10.1016/j.nlp.2026.100222).
The article describes 5,576 source-audited records, including training-only
synthetic augmentation. We checked the actual [linked repository](https://github.com/MohdRasol/Hybrid_Deep_Learning_Smishing):
- `OneDrive_1_10-2-2026.zip`, verified Git blob
  `088d852e140b86e0bffb742ef6abf03d7ffd38c6`, contains `spam.csv` (5,572
  ham/spam rows, 4,825/747), and `translated_sms (9).csv` (5,572 rows, labels
  0/1 in identical counts). The archives do not contain explicit source/dialect,
  consent, campaign or split columns. The other `archive.zip`, verified blob
  `57efc7aa4cab75361300083d95180068d5786b52`, contains only the same-named
  legacy `spam.csv`. We cannot verify the article's revised corpus from these
  files. **Excluded**; no spam-to-smishing relabeling.
- The reviewed Egyptian SMS threat detection repository describes ham/spam,
  not verified smishing-text labels, and does not release the full data.
  [Source](https://github.com/msaadaast/arabic-sms-threat-detection-reproducibility).
- The IMC25 Arabic positive-only and earlier Saudi-relevant ham source were
  already used in prior phases; they cannot provide a fresh paired benchmark.

### New synthetic stress-test

104 original scenario descriptions: 52 benign / 52 harmful-intent labels,
13 scenario families, 4 authored language registers (MSA, Saudi-style,
Gulf-style, Arabic-English mixed). Group-held-out 48 train / 24 validation /
32 test. These are **not collected messages, verified regional dialects,
or a real SMS corpus**; labels are authored scenario intent. The descriptions
are stylized (harmful examples frequently describe a request), so lexical
shortcut learning is likely. No real organization, recipient, URL or secret
used. Exact and hashed cosine >=.85 cross-split check; no campaign-independence
claim. Scenario family is held out by design.

Additional 16 security-awareness contrast examples were authored **after**
initial evaluation to diagnose false positives when benign warnings mention
sensitive information. They are separate, post hoc, never fitted or used for
threshold selection. Rerun reproduced identical fixed-test results.

## 2. Results

[Aggregate JSON](results/phase42_arabic.json) records confusion matrices,
per-register slices, and paired scenario-cluster bootstrap delta F1 (only
four fixed test families, intervals illustrative). Scores are not calibrated
probabilities. No model selected for production.

| Fixed synthetic test (16 positive, 16 negative) | TP | FP | Recall | F1 |
|---|---:|---:|---:|---:|
| Existing rules | 1 | 0 | 6.25% | 11.76% |
| Evidence logistic | 1 | 0 | 6.25% | 11.76% |
| Character TF-IDF logistic | 16 | 1 | 100% | 96.97% |

| Post hoc awareness contrast (8 positive, 8 negative) | TP | FP | Recall | FPR |
|---|---:|---:|---:|---:|
| Existing rules | 4 | 3 | 50% | 37.5% |
| Evidence logistic | 4 | 2 | 50% | 25% |
| Character TF-IDF logistic | 7 | 5 | 87.5% | 62.5% |

The apparent TF-IDF success on the original test collapses on benign-awareness
hard negatives; high precision on the easy test does not generalize. Avoid
marketing it as 97% real-world accuracy.

Selective evidence logistic triage: fixed probability-score grid (low
.05-.45 and high .55-.95), fit on train, select on validation ONLY to maximize
automatic coverage while both false-clear and false-flag rates are <=10%,
then lower combined errors, then wider abstention band and deterministic
tie-break. Thresholds .05/.55; validation reviews 22/24; test reviews 32/32
(0 automatic coverage). On awareness contrast 10/16 reviews, 2/8 false flags,
4/8 positives flagged, zero false clears. **Not operationally acceptable**.
Review is unresolved, not counted as successful detection. These decisions
are research-only and never change the runtime rules.

## 3. Local Transformer path

Candidate: [CAMeLBERT MSA-eighth](https://huggingface.co/CAMeL-Lab/bert-base-arabic-camelbert-msa-eighth),
Apache-2.0 model card, Arabic pretrained encoder. Also evaluate the
dialectal/mixed variants on a suitable machine. No paid inference. The
optional adapter uses a directory restricted to model/tokenizer files,
SHA-256 pinned snapshot manifest, explicit BERT classes, safetensors only,
CPU/eval inference, batch 8, token limit 128, masked mean pooling and a
logistic head trained only on train. It rejects pickle, symlinks, unknown
files and mismatched hashes; local-files-only and offline flags prevent
normal hub downloads. Run in an isolated environment with network disabled
for strong egress assurance and an operator-verified snapshot. The fixture
CI exercises integration with fake features, NOT real Transformer inference.

**Not executed here**: no torch/transformers or local checkpoint available;
external model download is not available in the current execution environment.
Do not claim a Transformer result. Use your approved snapshot with a single
model.safetensors file. Never rename a pickle checkpoint to safetensors.

## 4. Prospective reviewed native SMS intake

Use [private CSV header](arabic_private.example.csv), **outside git**.
Only consented or documented licensed research SMS that are human-redacted
before ingestion. Separately retain consent/provenance evidence in access-
controlled storage; opaque IDs in CSV are random and not phone numbers.
Two independent reviewers, four labels (ham, smishing, spam, uncertain);
only agreed ham/smishing enter experiment. Don't collect other people's
private messages without authorization. Strip names, transaction references,
contact details and live links; automated URL/email/number masking is NOT
anonymization. Never open a URL in a submitted message. Separate campaign
and provenance IDs across train/val/test; no exact/near-template overlap,
strictly ordered observed months. All control and evaluation is local.
For release, require prospective native dialect-stratified positives AND
negatives with enough samples and campaign/source/time independence,
privacy review, calibration, positive flag / false-positive bounds and
human-review capacity. No automated rollout.

## 5. Run locally

Use project dependencies and optional pg_lab dependencies. For Transformer
run only, install CPU torch and transformers in a separate Python 3.12
environment per their official installation guidance; pin the verified
versions for your actual environment. No new runtime dependencies.

```powershell
python -m pg_lab.arabic_validation --report PRIVATE/phase42.json
python -m unittest pg_lab.phase42_checks -v
# after independent local snapshot review (directory not in Git)
python -c "from pg_lab.local_transformer import snapshot_digest; print(snapshot_digest('PRIVATE/model'))"
python -m pg_lab.arabic_validation --model-dir PRIVATE/model --model-sha256 APPROVED_DIGEST --report PRIVATE/transformer.json
# only if real corpus was ethically reviewed and approved by operator
python -m pg_lab.arabic_validation --private-corpus PRIVATE/reviewed.csv --approved-private-corpus --report PRIVATE/reviewed-results.json
```

Report paths are new files and refuse overwrite. Only aggregate fixture
report is committed. Never commit real input, personal metadata, weights or
private report. Fixed fixture/checks run in isolated offline-lab CI; no
download of datasets or model weights.
