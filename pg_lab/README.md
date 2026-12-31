# Phishing Guard | offline ML research lab

This optional lab runs on CPU and keeps the live application, authentication,
history, rules and external AI configuration unchanged. It calls the current
deterministic `app.engine.assessment.assess` directly. The comparison flags
MEDIUM, HIGH or CRITICAL. No external AI API is called, links are never visited,
and no model artifact is deserialized. Model flags are observational only.
The `shadow_flag` helper is tested but deliberately not connected to Flask.

## VS Code (Windows)

Open the repository root. Use a separate Python 3.14 environment for the lab
to match the project's runtime; Python 3.12 was used for the isolated research
run. Install the existing dependencies and optional ML dependencies. In PowerShell:

```powershell
py -3.14 -m venv .venv-lab
.\.venv-lab\Scripts\python.exe -m pip install -r requirements.txt -r pg_lab\requirements.txt
.\.venv-lab\Scripts\python.exe -m unittest pg_lab.checks -v
.\.venv-lab\Scripts\python.exe -m pg_lab --output pg_lab\results\fixture.local.json
```

The initial dependency installation needs network access. Training and evaluation
do not. On a machine with a project environment already installed, an equivalent
isolated Python environment is also fine. No paid APIs, no cloud models.

## Published SMS corpus

Source: Sandhya Mishra and Devpriya Soni (2022), *SMS Phishing Dataset for Machine
Learning and Pattern Recognition*, Mendeley Data V1, [DOI 10.17632/f45bkkt8pr.1](https://doi.org/10.17632/f45bkkt8pr.1),
CC BY 4.0. Download its archive from the data record, extract the CSV to a
private local folder and inspect its schema. The run used a byte-identified
public mirror at [nmbenton/INFO-4360-Project](https://github.com/nmbenton/INFO-4360-Project/blob/main/data/Dataset_5971.csv),
blob `30aa7accdb18d8d932f296c70f95090d46eb7c39`, SHA-256
`649844f1c62a6b27e145eaf17a65f7010c56c390e11a794ea8329993a05ba71e`.
The mirror matches the published row and label counts; byte equivalence to the
archive on Mendeley could not be independently checked.

```powershell
.\.venv-lab\Scripts\python.exe -m pg_lab --sms-csv C:\path\Dataset_5971.csv --output pg_lab\results\sms.local.json
```

Keep the source CSV outside the Git working tree. Names and other free-form
personal details may remain in input text even after automated masking. Do not
publish messages, predictions tied to individual source records, or model
weights. The runner writes aggregate metrics, counts, component versions,
engine fingerprint and a prediction digest only. Timing varies by machine.

## Results and limitations

- [Research summary](results/SUMMARY.md)
- [Dataset card](DATASET_CARD.md)
- [Model card](MODEL_CARD.md)
- [Open the local interactive report](results/dashboard.html) after checkout.
- Create a fresh offline HTML view of local results with
  `python -m pg_lab.report --fixture pg_lab/results/fixture.local.json --sms pg_lab/results/sms.local.json --output pg_lab/results/dashboard.local.html`.

The published SMS run is a Latin-script cohort (not a verified English-language
label for every record) and is restricted to message text. Arabic examples
remain synthetic and run separately. This experiment does not establish
production effectiveness, live URL detection, or a real Arabic benchmark.

The optional workflow example is in `ml-lab.workflow.example.yml`. It is not
active; review and add it under `.github/workflows/` if desired.

## Phase 3

See [PHASE3.md](PHASE3.md) for the optional bounded shadow candidate, Arabic spam evaluation, artifact verification and promotion gates.

## Phase 4

See [PHASE4.md](PHASE4.md) for independent reported-smishing evaluation, offline calibration and explanation, formatting stability, registry, review manifest, telemetry monitoring and the explicit deployment hold. Open [the aggregate dashboard](results/phase4_dashboard.html) locally.

## Phase 4.1

See [PHASE41.md](PHASE41.md) for source-balanced Latin SVM augmentation and bilingual semantic-evidence transfer, with the [aggregate comparison](results/phase41_generalization.json). The reused challenge shows improved reported-positive flag rates alongside lower precision and increased Arabic false alerts; both candidates remain offline and release is **HOLD**.

## Phase 4.2

See [PHASE42.md](PHASE42.md) for the scenario-held-out Arabic stress test,
security-awareness contrast, selective triage, private dual-review intake
and optional local BERT adapter. Native data and Transformer inference remain
blocked; release remains **HOLD**. [Aggregate report](results/phase42_arabic.json).

## Phase 5.4 — model assurance

See [PHASE54.md](PHASE54.md) for the fail-closed offline assurance CLI, pinned
historical calibration evidence, synthetic explanation-fidelity checks and
aggregate outcome-shift monitoring. [Published aggregate snapshot](results/phase54_assurance.json).
No production activation; release remains **HOLD**.

## Phase 5.5 — Arabic validation and research closeout

See [PHASE55.md](PHASE55.md) for the fixed Arabic family-held-out contrast
benchmark, character/hybrid ablation, selective triage, and prospective native
holdout protocol. [Aggregate report](results/phase55_arabic.json).
Implementation complete offline; native evidence and release remain **HOLD**.
