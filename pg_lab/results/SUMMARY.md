# Phase 2 research evidence

**Status: PASS WITH LIMITATIONS (offline research); deployment disabled.**

Reproducible run against the deterministic engine in development commit
`bebe0ded13de5ebe004975546ab732b047e755e2`. Engine files and its dependent
URL/scoring helpers were retrieved from GitHub with matching Git blob hashes.
The research runner tested those files in an isolated namespace (Python 3.12,
scikit-learn 1.8.0). The full Flask/PostgreSQL/React stack was not installed in
that environment. The lab adds no routes and does not change current decisions.

## Published SMS text cohort

5,267 retained records derived from 5,971 public research records. Grouped split:
3,159 train, 1,054 validation, 1,054 test. Test = 965 benign, 89 smishing,
985 template groups. Both the deterministic engine and ML see the same redacted
messages; actual URLs, email addresses, numbers and full production context
are not used. Script group is predominantly Latin; not a verified English
benchmark and not real Arabic evaluation.

| Method | Precision | Recall | F1 | False positive rate | FN | FP |
|---|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 76.11% | 96.63% | 85.15% | 2.80% | 3 | 27 |
| Random Forest | 97.50% | 87.64% | 92.31% | 0.21% | 11 | 2 |
| Linear SVM (validation-selected) | 93.33% | 94.38% | 93.85% | 0.62% | 5 | 6 |
| Current rules, redacted input | 69.57% | 17.98% | 28.57% | 0.73% | 73 | 7 |
| Hybrid OR | 86.60% | 94.38% | 90.32% | 1.35% | 5 | 13 |

SVM validation F1 95.60%; test F1 93.85%; accuracy 98.96%. Its test F1
difference versus rules is +65.28 percentage points, paired template-group
bootstrap 95% interval +54.25 to +86.89 points, conditional on these fitted
models and test sample. This estimates difference for the masked input
cohort, not for real traffic or unredacted rules. The selected SVM and hybrid
caught the same 84/89 positives. The union raised seven additional false
alarms. Do not promote the hybrid automatically.

## Bilingual fixture

96 synthetic descriptions, grouped by translation/scenario family. 48/16/32
train/validation/test. The validation selection was Logistic Regression.
Test F1 78.79%, rule F1 22.22%, hybrid F1 78.79%. The sample is small and
some descriptions leak the label; use it to exercise the code only.

## Verification and next gate

Thirteen local unit/integration checks passed using the GitHub engine modules. A second full run on the same SMS source matched the initial prediction digest, validation F1 and every test confusion matrix exactly (timing varies).
The aggregate JSON files include split counts, confusion matrices, label
counts, source checksum, engine checksum, prediction digest and timings.
No source messages, user records or model binaries are committed. The interactive dashboard's embedded data and selection logic were smoke-tested in a JavaScript DOM mock; no browser visual acceptance is claimed.

The optional ML requirements are version-pinned separately from the
production hash lock. An optional workflow example uses the existing runtime hash lock and separately
pinned ML dependencies. It has not been activated because the connector denied
workflow/tree access. The full application suite and any future lab workflow
run must be inspected in GitHub before merge. No live inference or API
contract change is proposed. Future work: licensed recent independent
Arabic/Latin-script corpora, stronger campaign-level/temporal split,
redacted vs unredacted baseline comparison in an approved environment,
calibration, documented shadow deployment, full runtime CI and human review.

See [dataset card](../DATASET_CARD.md) and [model card](../MODEL_CARD.md) for
attribution and interpretation. Read [the dashboard](dashboard.html) locally.
