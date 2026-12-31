# Dataset card

## 1. Synthetic bilingual fixture

96 self-authored Arabic/English scenario descriptions, grouped into 24 paired
families. Twelve train, four validation and eight test families, with both
languages and classes represented. Some descriptions explicitly name fraud
or impersonation and therefore reveal their label. This is an engineering
smoke test, not a realistic measurement of phishing detection.

## 2. Published SMS corpus

Mishra, Sandhya; Soni, Devpriya (2022), *SMS Phishing Dataset for Machine Learning
and Pattern Recognition*, Mendeley Data, V1,
[10.17632/f45bkkt8pr.1](https://doi.org/10.17632/f45bkkt8pr.1). CC BY 4.0.
The authors describe collecting online message images, converting them to text
and assigning labels. The corpus is not a controlled prospective sample of
Saudi traffic. The original class counts are 4,844 ham, 489 spam and 638
smishing. The byte-identified public mirror used for this run has those same
counts. See the README for its exact identity. Original archive verification
is still pending.

Binary task: ham = 0, smishing = 1. Generic spam and unknown labels are excluded.
The importer retains Latin-script-dominant rows (not independently verified
English), strips invalid lengths and masks URLs, email addresses and digit
sequences. Automated redaction is incomplete, so the original and intermediate
texts remain local and are never included in reports.

Split protocol (fixed before model evaluation):
- Deduplicate normalized, masked texts, dropping conflicting exact groups.
- Connect rows with cosine similarity >= 0.85 on stateless hashed character
  3–5-grams before any split, including transitive chains.
- StratifiedGroupKFold, five folds, seed 42. Fold 0 is test, fold 1 validation,
  remaining folds train. Audit exact duplicate and group separation.
- Fit only on training. Choose on validation F1. Score the frozen test.
- Group threshold is heuristic and cannot guarantee independence of campaigns,
  sources, OCR artifacts, or semantic paraphrases. Labels are supplied by
  authors and not individually re-verified. No enrichment, URL visits, or
  synthetic augmentation is applied to this corpus.

Counts after filtering:
5,971 raw − 489 spam − 5 script − 210 duplicate rows = 5,267 retained
(4,822 benign, 445 smishing, 4,943 template groups). The class imbalance is
preserved. There were no exact conflicting groups in the retained cohort.

The redaction removes structural URL and number evidence useful to the original
engine. All systems receive precisely the same redacted inputs. Do not
interpret the baseline score as that engine's unredacted operational performance.

## Phase 5.5 synthetic Arabic contrast fixture (separate cohort)

[arabic_phase55.tsv](arabic_phase55.tsv) contains 160 authored scenario descriptions,
80 benign and 80 harmful-intent labels, with four authored language registers
and 20 families (10 train / 4 validation / 6 test). Each family contains one
positive/negative contrast per register. No real communications, users, domains,
or credentials are included. Labels are constructed intent, not reviewed native
SMS. Normalized duplicate and near-template checks are heuristic. The same author
constructed the training and test scenarios; lexical shortcuts and small-sample
bias remain. See [the protocol](PHASE55.md) for the separate approved native
holdout intake. No native dataset is included or claimed.
