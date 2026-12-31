# Model card | experimental text classification

Three scikit-learn pipelines share training-only character TF-IDF 3–5 gram
features (max 30,000, sublinear TF). Balanced Logistic Regression, Random
Forest (120 estimators, min leaf 2, balanced subsample) and Linear SVM use
their default decision thresholds and seed 42. Class weights account for
imbalance. No calibrator or probability claim is provided; predictions are
binary flags. Highest validation F1 selects one candidate, with declared
order breaking ties. The fixture and published SMS experiments fit independently.

The rule baseline is the existing deterministic assessment with flags at
MEDIUM/HIGH/CRITICAL. Hybrid is logical OR with the validation-selected
candidate; it cannot reduce the rule alert rate. Its reported latency is the
sum of component latencies, not an integrated endpoint measurement. A paired
group bootstrap of test-set F1 difference uses 1,000 draws and a fixed seed;
intervals concern this test cohort conditional on trained models, not uncertainty
from collection, model tuning or future traffic.

No model was enabled for live decisions. No persistent model file is distributed.
Model predictions can miss harmful content and flag benign messages. In the
published corpus, SVM was selected on validation. The union with rules added
false alarms without detecting more positives than the selected SVM. Avoid
promoting any threshold based on this test result. The next acceptance gates
are an independent recent campaign-separated corpus, a real Arabic message set
with documented lawful provenance, per-channel error analysis and a calibrated
policy on separate validation data. Production integration needs a security
review, latency budgets and complete application tests.

## Phase 5.5 experimental Arabic contrast models (separate from Phase 3)

[Model protocol and results](PHASE55.md) describe train-only character TF-IDF
and a hybrid word/character + deterministic evidence logistic classifier. The
predeclared hybrid is not automatically selected by test results. Scores are
uncalibrated. Pair/stratum metrics are on authored hypothetical scenarios, not
real dialect classification, and the hybrid has excessive synthetic binary
false positives. Neither model is exported, enabled, or approved. Native
post-freeze holdout and independent calibration are still required.
