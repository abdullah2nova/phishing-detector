# Phase 3 — bounded ML shadow inference and Arabic evaluation

**Status: research candidate / shadow only.** No production decision change,
no model weights in git, no live deployment, no external model/API calls.

## Architecture and safety contract

The existing authenticated/rate-limited `POST /api/analyze` still calls the
deterministic intelligence engine (and existing configured AI provider), saves
the original result, and returns the existing response. When explicitly enabled,
a local candidate observes the same request *after* the original history write.
Only fixed-cardinality disagreement counters and duration are recorded on the
existing protected Prometheus endpoint. Neither the raw input nor model margin,
candidate flag, or candidate version is added to the response or history by this
layer. Failures, unsupported input and missing artifacts cannot change the
authoritative result. No additional inbound endpoints or runtime dependencies.

`app/ml_shadow.py` uses a short, bounded Latin-script input (1,024 characters
and max 256 characters per whitespace-delimited token); non-ASCII letters,
insufficient alphabetic content, and excessive normalized length abstain. It
masks common URLs, emails and numbers before fixed BLAKE2b hashed character 3–5
grams (16,384 bins), log-count and L2 normalization. A new linear SVM is fitted
on these exact features; this is **not** the Phase 2 TF-IDF model. The runtime
needs Python standard library only, and computes the same dot product. It
accepts only fixed-schema bounded JSON numeric arrays, finite coefficients,
the expected SHA-256, and a candidate cohort (test fixture artifacts are rejected).
Digest pinning is integrity, not signing or source trust. No pickle, joblib,
dynamic code loading, network fetch, hot reload, or filesystem writes per Request.

## Reproduce the shadow candidate locally

Python 3.12 was used for the recorded results. From the repository root, with the
existing app installed according to DEVELOPMENT.md, create an isolated lab
environment and install the existing locked application requirements and the
pinned (not hash-locked) lab requirements:

```powershell
python -m venv .venv-lab
.\.venv-lab\Scripts\python -m pip install --require-hashes --no-deps --only-binary=:all: -r requirements.lock
.\.venv-lab\Scripts\python -m pip install --no-deps --only-binary=:all: -r pg_lab/requirements.txt
.\.venv-lab\Scripts\python -m pip check
.\.venv-lab\Scripts\python -m unittest pg_lab.checks pg_lab.shadow_checks -v
```

Obtain the research CSV documented in [DATASET_CARD.md](DATASET_CARD.md) outside
the repository. The intake verifies the exact previously audited mirror Git
blob. Paths below are examples; output paths must be new:

```powershell
.\.venv-lab\Scripts\python -m pg_lab.candidate --sms C:\path\Dataset_5971.csv --artifact pg_lab\artifacts\candidate.model.json --report pg_lab\artifacts\candidate-report.json
```

The artifact is written only after the predeclared validation precision and
recall floors (both 0.85) are met; holdout metrics are descriptive, not deployment
approval. The exporter checks score equivalence and label agreement on every
retained row. Report includes source SHA, artifact SHA, versions, split counts,
metrics, excluded inputs and parity error; no individual messages or predictions.
Never upload private source data or trained weights to a public repository.
Even hashed model weights may carry membership/privacy risk; keep them local.

### Local shadow trial (not production)

Set the following in a local shell after reviewing the generated report and
artifact digest. Use an absolute path; a new application process loads the
artifact once. Do not set these in production Compose or any shared deployment
until a separate security and performance review.

```powershell
$env:ML_SHADOW_ENABLED = 'true'
$env:ML_SHADOW_MODEL_PATH = (Resolve-Path pg_lab\artifacts\candidate.model.json).Path
$env:ML_SHADOW_MODEL_SHA256 = (Get-FileHash $env:ML_SHADOW_MODEL_PATH -Algorithm SHA256).Hash.ToLower()
```

Compare the hash against the trusted report, not just the file you received.
Configure a separate local metrics bearer token following docs/OBSERVABILITY.md.
Start your app as usual. Send only test messages that you have permission to
analyze. The protected metrics expose:

- `phishguard_ml_shadow_total{outcome="agree_clear|agree_flag|ml_only|rules_only|unsupported|unavailable"}`
- `phishguard_ml_shadow_duration_seconds` histogram (all observed requests).

These counters measure agreement and coverage, not ground-truth accuracy or
drift. Track disagreement rate and unsupported/error rates via counter deltas
over traffic windows. No user identifiers, language labels, domains, raw input,
or model-dependent cardinality. The existing metrics authentication remains
unchanged. Per-request inference is synchronous, bounded but not hard real-time.
Disable/restart by setting `ML_SHADOW_ENABLED=false` and removing path/digest
from configuration; original rule path is unchanged. No model hot swapping.

## Independent Arabic SMS spam experiment

Alsantali et al., *A Naïve Bayes Classifier for Arabic SMS Spam Messages*,
[Arabic-SMS-Spam-Data](https://github.com/KhalidAlsantali/Arabic-SMS-Spam-Data)
(metadata GPL-3.0). The accompanying paper describes collection of roughly
495 SMS and a Saudi-relevant mix of phishing, ads, information and conversation.
The downloaded CSV (494 records) matches Git blob
`4fcd0d5af0b483e4a10bda7d9a44f9a808ef9ecf`; original collection and consent
are not independently verified. It labels **spam vs ham**, not phishing vs ham.
Only local offline analysis and aggregate statistics; the source is not
redistributed or used for the runtime candidate. Spam is never relabeled as phishing.

```powershell
.\.venv-lab\Scripts\python -m pg_lab.arabic_eval --csv C:\path\Arabic_Spam.csv --report pg_lab\artifacts\arabic-spam-report.json
```

After masking and deduplication, 457 records remained (448 template groups);
275 train, 91 validation, 91 held-out test (61 ham, 30 spam). Grouping uses
normalized character cosine >=0.85 and seeded stratified grouped folds. Fit
all models on train only; select on validation F1. Selected Linear SVM test
F1 90.32%, spam precision 87.50%, spam recall 93.33%, ham FPR 6.56%
(57 TN, 4 FP, 2 FN, 28 TP). Current rule engine flagged none of the masked
ham or spam samples at MEDIUM/HIGH/CRITICAL. This is not a smishing recall
estimate or a statement that the engine is ineffective on native unmasked
phishing. The small corpus and broad labels limit interpretation.
The experimental Arabic classifier is not exported or enabled.

A second candidate resource advertised in DOI [10.1016/j.nlp.2026.100222](https://doi.org/10.1016/j.nlp.2026.100222)
was inspected: the linked repository ZIPs contained an original spam CSV and
a translated SMS CSV, not the source-audited Arabic collection with original
phishing and provenance labels described in the article. They were excluded.
Do not report translated data as native Arabic smishing.

## MLOps and promotion gates

1. Immutable source checksum and deterministic group split; no raw source data in git.
2. Training and validation separated; export parity check and aggregate report.
3. Numeric artifact schema and digest enforced; default OFF; no unsafe deserialization.
4. CI uses only synthetic fixtures for lab regression and runtime/API tests;
   no private data fetch, training weights in repo, or deployment workflow.
5. Prior to even an opt-in real deployment: approved recent Arabic and Latin
   explicitly labeled smishing cohorts, channel/campaign separation, independent
   test, privacy/security review, model drift and attack robustness checks,
   operator-chosen latency/resource/error budgets and observed shadow SLO.
6. Only after separate approval may a calibrated policy change decisions.
   The experimental OR policy is not deployed; it increased false alarms on
   this research cohort without improving candidate recall.

See [candidate.json](results/candidate.json) and
[arabic_spam.json](results/arabic_spam.json) for aggregate results.
