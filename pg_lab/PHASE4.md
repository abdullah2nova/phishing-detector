# Phase 4 — independent validation and release governance

**Decision: HOLD (offline research and local synthetic fixture trials only).**
This phase intentionally does not change the live API, deterministic engine,
model weights, configuration defaults, history, authentication, or deployment.
The Latin shadow candidate from Phase 3 remains disabled by default.

## 1. Independent reported-smishing corpus, including Arabic

Agarwal, Sharad; Papasavva, Antonis; Suarez-Tangil, Guillermo; Vasek, Marie
(2025), *Fishing for Smishing: Understanding SMS Phishing Infrastructure and
Strategies by Mining Public User Reports*, ACM IMC,
[DOI 10.1145/3730567.3764431](https://doi.org/10.1145/3730567.3764431).
Authors publish the labeled dataset in
[reportsmishing/Smishing-Dataset-IMC25](https://github.com/reportsmishing/Smishing-Dataset-IMC25),
CC BY 4.0. The dataset contains reported smishing, not a verified negative
cohort. Its text field is the original reported message after authors' PII
redaction; translation is a separate field and was **not** used.

Source `dataset/final_dataset_output.csv` Git blob
`c16a7d40c19624ffa8c63ad4872fbb0c62d6faa6`, 9,462,365 bytes. All 48,735
physical lines were retrieved at the same blob, reconstructed with final LF,
and the complete Git blob SHA-1 was independently recomputed to match.
The CSV parser counted 33,869 records (22,078 labeled English, 58 labeled
Arabic), matching the repository's language counts. Labels/dialects were
not independently adjudicated.

**Frozen evaluation protocol:** before predictions, select all 58 Arabic and
every 11th English entry from the first (2,008), only original text and language.
Further mask common URLs, emails and numbers, normalize, remove duplicate
normalized messages, filter invalid length, and conservatively exclude exact
and char-hash cosine >= 0.85 overlap with the *entire* prior audited Phase 2/3
corpus (not just its training set). No training or threshold tuning on these
external positives. Per-language template group bootstrap (1,000 replicates,
seed 42) is conditional on heuristic groups; campaign independence is not
proven. Language is a source tag, not independently verified.

| Metric | English | Arabic |
| --- | ---: | ---: |
| Sampled | 2,008 | 58 |
| Retained | 1,725 | 55 |
| Template groups | 1,414 | 53 |
| Rules flagged | 256 (14.84%) | 5 (9.09%) |
| Frozen candidate flagged (all retained) | 1,130 (65.51%) | 0 (0%) |
| Frozen candidate covered | 1,723 (99.88%) | 1 (1.82%) |
| Frozen candidate abstained | 2 | 54 |

The single source-tagged Arabic item supported by the Latin gate is not proof
of Arabic support. The candidate was explicitly designed to abstain on Arabic
letters. English external all-positive flag-rate group bootstrap 95% interval:
62.53–68.69%; this is not precision, F1, binary accuracy, or future fraud recall.
The prior 95.51% recall and external 65.51% flag rate are different distributions,
with author and additional masking affecting the information available. Do not
claim the difference is exclusively due to temporal drift. Masking can
especially reduce the deterministic engine's URL-based evidence.

Prior Arabic spam/ham report used broader spam labels and is not a comparable
negative control for this positive-only source. Combining across these sources
to report phishing precision/F1 would be misleading.

Only aggregate statistics, provenance and method are committed. Neither source
dataset, row identities, message text, links, trained binary, nor sample data
are stored in git. The test uses a locally retained sampled JSONL derived from
the verified full file; the full-file CLI reproduces identical row selection.

## 2. Calibration, explanation and robustness

- `calibration.py`: fit a one-dimensional logistic mapping only on existing
  validation margins (1,033 retained); evaluate on pre-existing test (1,031).
  Compare to an unfitted sigmoid reference (not a probability claim).
  Held-out Brier: 0.04861 → 0.00797; 10-bin ECE: 0.18665 → 0.00747.
  Neither mapping nor a new decision threshold is shipped for runtime.
  The prior validation/test distribution was reused, not independent; calibration
  must be redone and assessed on representative recent labeled traffic.
- `explain.py`: exact additive decomposition of the hashed-linear margin into
  positive and negative buckets, intercept, and remainder. Reconstructs the
  score to floating-point precision. Hash collisions prevent semantic word or
  causal interpretation. It is an offline analyst diagnostic, not a new API or
  live explanation. Do not publish per-message bucket weights of actual users.
- `robustness.py`: formatting stability across 32 held-out synthetic bilingual
  fixtures and 155 external reported positives (100 English by fixed normalized
  text SHA-256 order, all 55 retained Arabic). Six paired transformations.
  Candidate unchanged on supported pairs; rule flag changes on 9 external
  pairs (7 English, 2 Arabic), and 1 synthetic pair. Arabic candidate largely
  abstains. These are not semantics-preserving guarantees or comprehensive
  adversarial tests; adversarial testing and separately measured Saudi dialects
  remain gated on better labels and an authorized threat model.

## 3. Operator-local governance

`registry.py` provides immutable digest-addressed model/report versions,
checked schema/source/validation counts, local selection pointer and rollback.
Selection is **local fixtures only** and does not enable any environment or
restart the service. The CLI assumes a trusted private operator-owned directory
and single writer (explicit lock); digest verification is not signing.
A report can be fabricated by an attacker controlling the operator path;
cryptographically signed and reviewed release evidence is still required for
production. If a writer crashes, manually review the lock before removing it.
No raw corpus or model artifact is checked in.

`monitor.py` consumes four operator-exported snapshots of the existing protected
Prometheus endpoint. It parses only the fixed shadow outcome counter, detects
decreases/resets, computes per-window coverage, disagreement and unavailability,
and raises demonstration review thresholds (1% unavailable, 90% coverage,
10 percentage-point disagreement change; minimum 100 events and 50 covered).
Use snapshots from the same instance/aggregation and monotonic window; some
resets with net increases are undetectable. No credentials, source traffic,
message text, or external network calls. Agreement is not ground-truth accuracy,
and telemetry without labels cannot establish concept drift. No actual user
traffic was gathered; thresholds are prospective, not production SLOs.

`review.py` provides a metadata-only CSV intake for two distinct human
reviewers, consent/license attestations, broad language/dialect/channel labels,
opaque random case/provenance/campaign IDs, and train/val/test group isolation.
The actual source messages and evidence of permission stay in approved storage.
The manifest accepts no raw text, names, contact details, or author/content
hashes. Disagreements, generic spam, uncertain labels are separately counted,
not silently converted to phishing. This is a local adjudication tool, not a
new authenticated analyst endpoint or automatic retraining. Human provenance,
consent, independent adjudication and campaign assignment must be verified;
metadata alone does not grant permission to train or deploy.

## 4. Reproduce in VS Code (PowerShell)

Use the same isolated lab dependencies as [Phase 3](PHASE3.md).
Download the source files from their identified public research repositories
into a private directory outside git. The model is the exact Phase 3 artifact
and its associated report. Replace the example paths, using the digest from
the verified candidate report. Do not train on the external evaluation set.

```powershell
$py = ".\.venv-lab\Scripts\python.exe"
$sha = "e30b7920fbac3e25700ef77a348fd0098f4934e9062828ddf555951fcfb58897"
$model = "C:\private\candidate.model.json"
$prior = "C:\private\Dataset_5971.csv"
$imc = "C:\private\final_dataset_output.csv"
& $py -m unittest pg_lab.checks pg_lab.shadow_checks pg_lab.phase4_checks -v
& $py -m pg_lab.external_eval --imc $imc --prior-sms $prior --model $model --model-sha256 $sha --report C:\private\external.json
& $py -m pg_lab.calibration --sms $prior --model $model --model-sha256 $sha --report C:\private\calibration.json
& $py -m pg_lab.robustness --imc $imc --prior-sms $prior --model $model --model-sha256 $sha --report C:\private\formatting.json
& $py -m pg_lab.registry --root C:\private\pg-registry register --model $model --report pg_lab\results\candidate.json --sha256 $sha
& $py -m pg_lab.registry --root C:\private\pg-registry select --sha256 $sha
& $py -m pg_lab.registry --root C:\private\pg-registry status
# Optional when a previous verified local selection exists:
& $py -m pg_lab.registry --root C:\private\pg-registry rollback
```

For an offline diagnostic, pipe a synthetic benign fixture through explain:
```powershell
"Internal meeting reminder." | & $py -m pg_lab.explain --model $model --model-sha256 $sha
```
Keep real analyst inputs and diagnostics private. Use
`review_manifest.example.csv` as a header only, save populated manifests outside
git, then:
```powershell
& $py -m pg_lab.review --manifest C:\private\review.csv --report C:\private\review-aggregate.json
& $py -m pg_lab.monitor --baseline-start C:\private\b1.prom --baseline-end C:\private\b2.prom --recent-start C:\private\r1.prom --recent-end C:\private\r2.prom
```

## 5. Release gate and deliverables

The prospective 85% reported-positive flag-rate and 90% coverage review floors
are not optimized thresholds. Current candidate fails these external review
floors and has no independent negative ground truth, verified Saudi dialect
stratification, operational latency/drift evidence or privacy review.
`release_gate.py` records a HOLD and never deploys anything.
A separate review requires a recent approved both-class corpus, channel and
campaign independence, Arabic-positive and Arabic-benign adjudication,
privacy/security review, signed release provenance, alert-cost policy,
independent calibration, load and monitored shadow trials. Any trial with
actual users requires explicit authorization and a privacy-preserving collection
plan. No production change or external user testing was made.

Aggregate files in `results/`: external_imc25.json, calibration.json,
formatting_robustness.json, release_gate.json, phase4_dashboard.html.
Regenerate the offline dashboard from these aggregates with
`python -m pg_lab.phase4_dashboard`. CI runs fixture-only tests; source datasets
and real training are never downloaded in CI.
