# Phase 4.1 — Arabic NLP transfer and cross-source generalisation

**Research status: PASS WITH LIMITATIONS. Release status: HOLD.**

The runtime application, shadow feature flag, deterministic decisions, existing
model artifact, database and API contract are unchanged. These are two new
offline experiments, not automatically selected or exported models.

## Source audit and reproducibility

- **Prior**: pinned Mishra & Soni (2022) Latin ham/smishing cohort; exactly the
  Phase 3 group-aware train/validation/test split and frozen model SHA.
- **Training augmentation**: Nahapetyan et al., *On SMS Phishing Tactics and
  Infrastructure*, IEEE S&P 2024, [DOI 10.1109/SP54263.2024.00169](https://doi.org/10.1109/SP54263.2024.00169),
  [research release](https://github.com/wspr-ncsu/sms-phishing). The released
  CSV is a positive-only collection based on phishing URL evidence. Full Git
  blob `cc997c305ea6fba930fdeb314b80a35688f8869c` verified before sampling.
  The release's six-field header and seven-field records differ; all 68,029
  parsed records had seven fields, and field index 3 (message) was used; no
  destination number or timestamp used. The paper reports a slightly
  different count (67,991); the pinned release, not the paper total, is the
  denominator here. Raw release has no Arabic script characters. Script
  filtering before redaction retained 40,600 ASCII-Latin-letter records,
  with 15,466 unique masked texts. This is not proof every retained message
  is English. Deterministic FNV-1a UTF-16 ordering selected 2,400 masked
  messages before modeling. Node 24 script reproduces its pinned digest:
  `2018a6cd7c44513483796ee0b20ab3c48151e2c0d991e1e3e9112258051c23c4`.
- **Evaluation**: Phase 4's pinned IMC 2025 subset (all 58 source-labeled Arabic
  records, every 11th English record). Reused, not a fresh independent test
  after Phase 4 findings were observed. See [Phase 4](PHASE4.md).
- **Arabic negatives**: separately reported ham from the pinned Arabic SMS
  spam/ham cohort. Generic spam is never a phishing label. No real Arabic
  positives or negatives used for training; the transfer model uses only
  12 synthetic Arabic positive and 12 synthetic Arabic negative **TRAIN**
  fixtures alongside Latin data. A small translated-email sample was also
  reviewed and not used: wrong channel, tiny sample and translation bias.
- No messages, recipients, URLs, row-level predictions or weights are published.
  Data rights and collection privacy must be reviewed before any wider use;
  the research release is used for aggregate local experimentation only.
  Masking is not anonymisation; other free-form personal details may remain.

The auxiliary sample was masked again using the existing lab redactor. Of 2,400
samples, 457 normalized duplicates, 9 overlaps with the entire prior corpus,
1 overlap with the reused challenge, 1 with the Arabic source, and 1,576
within-source near-template repetitions were excluded, retaining **356 distinct
auxiliary representatives**. Exact/hashed character cosine >=0.85 screening
against references is conservative but does not prove campaign independence.
The challenge is used for overlap exclusion only; it is never fitted or used
to choose a threshold.

## Fixed experimental design

1. **Source-balanced SVM**: existing 16,384-bin hashed Latin character features;
   train prior TRAIN only (2,799 ham, 267 smishing) + 356 auxiliary positives.
   Fixed C=1, seed=42, margin >0, sample-weight masses 50% prior ham, 25%
   prior positives, 25% auxiliary positives. No artifact export.
2. **Bilingual evidence transfer**: L2 logistic regression, C=1, seed=42,
   margin >0. Bounded language-neutral numeric features from the real
   bilingual deterministic engine: risk/category scores, semantic goals,
   distinct evidence groups, protective/awareness indicators and action/claim
   counts. The engine already folds Arabic orthographic variants and preserves
   original evidence. No source ID, language feature, raw word vocabulary or
   URLs. Negative prior 45%, positive prior 22.5%, auxiliary positive 22.5%,
   and synthetic Arabic negative/positive 5% each by weight. Not a native
   Arabic-trained model; limited by existing linguistic evidence.
3. Compare with the frozen Phase 3 model and unchanged rules. Prior validation
   floor (precision and recall >=85%) is assessed separately. No threshold
   sweep, no automatic selection, and no promotion on reused challenge data.

### Reproduce (local, optional)

Install the project and `pg_lab/requirements.txt` dependencies in an isolated
environment, as in [README](README.md); use Node 24+ for the NCSU intake.
Keep copies in a private directory **outside git**, not in the repository.
Verify that the IMC derived JSONL was generated from the pinned full source
using `pg_lab.external_eval.sample_full` and its canonical SHA as in Phase 4.

```powershell
node pg_lab/sample_ncsu.mjs PRIVATE/phishing_messages.csv PRIVATE/ncsu_sample.jsonl
python -m pg_lab.generalization --prior-sms PRIVATE/latin.csv --arabic-sms PRIVATE/arabic.csv --aux-sample PRIVATE/ncsu_sample.jsonl --imc-sample PRIVATE/imc_sample.jsonl --baseline PRIVATE/PhishingGuard_ShadowCandidate.model.json --report PRIVATE/phase41_report.json
python -m unittest pg_lab.checks pg_lab.shadow_checks pg_lab.phase4_checks pg_lab.phase41_checks -v
```

The report is bound to the independently verified source/sample digests; the
original Phase 3 model is operator-supplied, not committed. CI runs synthetic
checks only (never downloads or trains on research messages). Local research
runs used Python 3.12; CI uses the project's Python 3.14 workflow.

## Measured results

See [aggregate machine-readable report](results/phase41_generalization.json).
All reported real samples use masked input.

| Prior held-out Latin binary test (n=1,031) | Precision | Recall | F1 | Ham FPR |
|---|---:|---:|---:|---:|
| Rules | 69.57% | 17.98% | 28.57% | 0.74% |
| Frozen Phase 3 | 90.43% | 95.51% | 92.90% | 0.96% |
| Source-balanced SVM | 79.46% | 100.00% | 88.56% | 2.44% |
| Bilingual evidence transfer | 67.07% | 61.80% | 64.33% | 2.87% |

Both Phase 3 and the augmented SVM meet the validation floor (precision
88.12% and 85.58%, recall 100% each). The augmented SVM's lower test precision
and F1 expose the recall/false-positive trade-off. Transfer fails the validation
floor (80.65% precision, 56.18% recall).

| Reused IMC reported positives | Rules | Frozen Phase 3 | Source-balanced SVM | Bilingual transfer |
|---|---:|---:|---:|---:|
| English (n=1,725) | 256 / 14.84% | 1,130 / 65.51% | **1,379 / 79.94%** | 965 / 55.94% |
| Arabic (n=55) | 5 / 9.09% | 0 / 0% | 0 / 0% | **26 / 47.27%** |

These are flagged / all reported positives, with abstentions counted as
unflagged. English SVM flags 249 additional positives (+14.43 percentage
points) relative to Phase 3. Arabic transfer scores 55/55 (old SVM covers
1/55), but misses 29 reported positives. Cluster bootstrap intervals are
stored in JSON; conditional on heuristic template groups, not a prospective
test.

Separate Arabic ham test cohort: rules 0/61 flagged, Latin models abstain on
61/61, bilingual transfer 3/61 flagged (4.92% negative flag rate, coverage
61/61). The synthetic Arabic test has 16 balanced examples; transfer flags
3/8 positives and 2/8 negatives. No combined Arabic precision, F1 or accuracy
from independent positive-only and ham-only corpora.

## Decision and next gate

**HOLD**. Do not replace Phase 3 or alter the trusted rule verdict. Better
reported-positive coverage is not proof of production accuracy: positive
source and URL placeholder bias are plausible, same external sample is reused,
the Arabic cohort is small, native positives for training are missing, and
false positives increased. Acquire consented, correctly labeled Saudi/Gulf
Arabic ham and phishing SMS; hold out by campaign, source and time before any
new tuning. Require fresh positive and negative estimates with uncertainty,
dialect slices, analyst review, calibrated thresholds and local shadow
monitoring before a production decision. No paid services or requests to live
phishing URLs.
