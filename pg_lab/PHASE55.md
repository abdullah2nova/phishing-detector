# Phase 5.5 — Arabic contrast validation and research closeout

**Engineering implementation complete; offline synthetic research PASS WITH
LIMITATIONS; production ML release HOLD.** The rule-based production detector,
opt-in SOC workflow, Phase 3 numeric candidate, thresholds, feature flags
and history remain unchanged. No new runtime services, dependencies,
downloads, paid inference, trained artifact export or automatic promotion.

This closes the planned Arabic ML engineering work, not the independent
native-data acceptance gate. A real Arabic/Saudi SMS benchmark is **not
available or claimed**. Phase 4.2's dataset audit, consent constraints and
local Transformer path remain in force; no pretrained Transformer checkpoint
was executed in this phase.

## 1. Fixed research design

[Fixture](arabic_phase55.tsv) SHA-256
`177a4657335faaaaae5f5044ec7c22a536fb20168d92c3a29a455641ab3fb713`.
160 original synthetic scenario descriptions, split before evaluation:

| Split | Families | Benign | Harmful-intent |
|---|---:|---:|---:|
| Training | 10 | 40 | 40 |
| Validation | 4 | 16 | 16 |
| Test | 6 | 24 | 24 |

Each family contains a contrast pair for each of four authored registers
(MSA, Saudi-style, Gulf-style, mixed Arabic/English). Hard negatives include
security-awareness warnings, ordinary requests and legitimate official-channel
actions containing sensitive vocabulary. Positive descriptions describe harmful
intent, not executable phishing messages. No real organization, recipient,
credential or destination is used. All labels describe authored intent, not
verified native language, actual SMS or independently adjudicated ground truth.

The experiment fixes the split and model design before scoring the held-out
fixture. It verifies the file digest, exact per-family pairing, group separation,
raw and Arabic-normalized exact/near-template cross-split separation and
Phase 4.2 legacy training overlap with the new held-out set. Template
similarity is a heuristic, not proof of independent campaigns or semantic
paraphrases. These are small, authored examples sharing narrative conventions;
synthetic lexical shortcuts may substantially inflate results.

Models (no test-driven reselection):
- **Rules:** unchanged risk flag at MEDIUM/HIGH/CRITICAL.
- **Phase 4.2 char:** prior char TF-IDF logistic configuration fitted exclusively
  on its originally declared training split for a comparison on the new fixture.
- **Contrast char:** fixed Arabic folding (Alef/Ya, diacritics, elongation and
  invisible formatting) + train-only character 3–5 gram TF-IDF and balanced
  logistic regression.
- **Contrast hybrid:** same char inputs plus train-only word 1–2 grams and fixed
  bilingual evidence features, balanced logistic regression. This is the
  predeclared candidate for selective screening; it is not the same as the
  Phase 3 Latin-only numeric shadow candidate. The word/evidence branch is an
  ablation, not a claim that it must outperform character-only classification.

Both new classifiers use seed 42. The hybrid's selective policy is chosen
on validation only with the existing fixed grid, maximizing coverage subject
to both error rate floors on validation. All model scores remain uncalibrated
research scores, not real-traffic probabilities. The comparison changes
training size, content and normalization, so differences cannot isolate the
effect of contrast augmentation alone.

## 2. Fixed synthetic test results

[Reproducible aggregate JSON](results/phase55_arabic.json). Results below are
from 48 authored test cases only (24 each class, six held-out families):

| Model | TP / 24 | FP / 24 | Recall | FPR | F1 |
|---|---:|---:|---:|---:|---:|
| Unchanged rules | 1 | 2 | 4.17% | 8.33% | 7.41% |
| Phase 4.2 char | 23 | 12 | 95.83% | 50.00% | 77.97% |
| Contrast char | 23 | 1 | 95.83% | 4.17% | 95.83% |
| Contrast hybrid (predeclared) | 24 | 6 | 100.00% | 25.00% | 88.89% |

Contrast char correctly classified both sides of 22/24 held-out pairs; hybrid
18/24; legacy char 12/24. Both new scorers ranked the authored harmful case
higher than its benign counterpart in 24/24 pairs. **Do not interpret these
numbers as actual Arabic SMS accuracy.** The comparison measures
discrimination of authored scenarios and can favor language patterns used
when the fixture was written. The hybrid trades higher recall for more
false alerts and is **not** automatically selected after seeing the test.
The char result motivates a new independently planned comparison, not a
production decision or threshold retuning.

Saudi-style stratum: 12 cases, six per class. The contrast char detects
5/6 harmful and flags 0/6 benign; hybrid detects 6/6 and flags 0/6 benign.
Counts are far too small and the dialect is not verified. Other registers and
paired family-cluster bootstrap F1 differences appear in the aggregate report
(small groups; descriptive, not population-level intervals).

Validation-only hybrid triage thresholds: 0.45 / 0.60.
On the 48 test cases, 19/24 harmful flagged, 0/24 harmful cleared, 5/24
harmful sent to review; 1/24 benign flagged, 13/24 benign cleared, 10/24
benign reviewed. Automatic coverage 33/48 (68.75%), review 15/48 (31.25%).
Unresolved review is not a successful detection. The 79.17% automatic
positive flag rate is below the previous 85% screening floor, and the
hybrid's binary 25% false-positive rate is unacceptable for production.

Fixed formatting diagnostic (tatweel and whitespace only): 0/48 flag flips
for each new classifier, zero maximum score change in this run. This does not
establish robustness to adversarial or semantic variations.

## 3. Reproduce and verify

Local CPU run: Python 3.12.16, NumPy 2.3.5, SciPy 1.17.0, scikit-learn 1.8.0.
Two complete runs with one BLAS/OMP thread were byte-identical. Aggregate
report records the fixture digest, exact local protocol and model fingerprints,
all confusion matrices, per-register outcomes and contrast metrics. The
fingerprint hashes local fitted arrays, lexical mappings and validation
thresholds; no weight or token export occurs. It is byte integrity, not a
signature or authenticity guarantee. Numerical rebuilds across Python/BLAS
platforms can differ; use an explicitly frozen local fingerprint for native
evaluation, rather than weakening the comparison.

```powershell
$env:OPENBLAS_NUM_THREADS="1"
$env:OMP_NUM_THREADS="1"
python -m pg_lab.arabic_phase55 --report pg_lab/results/phase55_arabic.local.json
python -m unittest pg_lab.phase55_checks -v
```

Choose a fresh report path; no overwriting. Isolated offline CI recalculates
the synthetic experiment, checks fixed reported confusion counts and runs
contract tests including native intake on fabricated records only. The
checked-in report is not a real traffic or native-data result.

## 4. Prospective independent native SMS protocol

There is deliberately **no native evaluation** in the published snapshot.
A lawful, human-redacted, representative, prospective Arabic SMS dataset
requires explicit operator approval, dual independent review and separately
held rights/provenance evidence (see [Phase 4.2](PHASE42.md)). Never collect
or export someone else's personal messages; do not open URLs in submissions.
No personal data, model weights or native reports are committed.

When authorized data exists, use the exact [private CSV header](arabic_private.example.csv)
with **test-only** rows. Declare the frozen-before month and model digest
before reviewing the holdout; require observations in subsequent months.
Record opaque case, source, campaign and distinct reviewer identifiers,
documented rights basis, dialect and channel. Uncertain, disagreeing, generic
spam and out-of-scope records are not smishing negatives. Verify dialect
with human review, not script detection alone. Input and report paths must
be outside the repository. In-memory extra automated redaction is not
anonymization. Keep the operator-controlled files in approved storage.

The runner reconstructs only the synthetic-trained model and validation-only
thresholds, checks that the fingerprint matches an earlier frozen local
report **before opening native data**, and processes the private file only
for testing. Reject duplicate normalized texts, overlap with all old/new
synthetic fixtures, and near-template components spanning declared campaign
groups. Metadata/provenance and cutoff are operator attestations; they are
not independently authenticated or proof of independence.

Per MSA/Saudi/Gulf/mixed register, require at least 100 benign and 100 smishing,
20 campaign groups, two provenance sources and three observation months
**per label** for preliminary screening. This is a declared sample minimum,
not a sample-size power calculation. Hide performance and exact per-label
denominators for small strata below 20 cases or five campaigns per label.
Fixed *point-estimate screening* floors include recall and selective positive
flag rate >=85%, binary FPR <=5%, selective false-clear/false-flag <=5% each,
and automatic coverage >=60%. Missing strata or insufficient evidence fail
closed. Even all passing floors only indicate manual review eligibility:
independent calibration, statistically justified bounds, consent, privacy,
latency and operational SLOs remain required.

After freezing your local synthetic report, use its model fingerprint
(the actual 64-character value, do not copy a placeholder) and your declared
freeze month:

```powershell
python -m pg_lab.arabic_phase55 `
  --native-holdout C:\private\approved-native-test.csv `
  --approved-native-holdout `
  --expected-model-fingerprint FROZEN_LOCAL_FINGERPRINT `
  --frozen-before-month YYYY-MM `
  --report C:\private\native-evaluation.local.json
```

Do not use this command until the human rights/privacy review and post-freeze
collection are complete. The report suppresses sparse strata, includes only
aggregate results, and remains private. The native holdout is never fitted,
calibrated upon, or used to select a model. A new research iteration needs a
new independently held-out cohort. The runner cannot deploy anything.

## 5. Final engineering disposition

| Deliverable | State |
|---|---|
| Train/validation/test protocol, fixed family contrasts, reproducibility | Complete (synthetic) |
| New Arabic character and hybrid research models, baseline/ablation | Complete (offline) |
| Published aggregate evidence, formatting and pair diagnostics | Complete |
| Independent native-data intake, fingerprint and minimum-sample screening | Implemented; synthetic contract tests only |
| Actual native/Saudi SMS validation | Not run — approved prospective corpus absent |
| Independent probability calibration, privacy and SLO authorization | Not established |
| Production integration, automatic model promotion | HOLD; not implemented or authorized |

The deterministic application stays unchanged. [Phase 5.4 assurance](PHASE54.md)
and [SOC workflow](../docs/SOC_INCIDENTS.md) remain in place. A professional
portfolio can demonstrate the research design, reproducibility, error
analysis and release governance, without claiming nonexistent real-world
performance. The next obligation is evidence collection and independent
evaluation, not an arbitrary new software phase.
