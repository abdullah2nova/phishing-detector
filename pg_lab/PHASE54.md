# Phase 5.4 — Model assurance and governance

**Offline assurance PASS with limitations. Deployment HOLD.** The deterministic
detector and the SOC review workflow remain the only operational decision path.
No runtime configuration, model weights, threshold, registry selection,
database, dependency, network integration or production rollout changed.

## What this adds

The operator-local `python -m pg_lab.assurance` command combines the existing
research tools into a fail-closed, reproducible assurance report:

1. Verify the numeric model artifact by its explicitly supplied SHA-256, source
   identity, immutable-format checks and existing validation shadow gate.
   Bind all four historical evidence reports by their SHA-256. Recompute
   the prior release hold and reject a mismatched or edited gate.
2. Test exact additive margin reconstruction, selected positive/negative
   hash-bucket contributions, repeatability, masked/normalized equivalent
   pairs and unsupported-input abstention. This reuses the original offline
   explanation engine; a hash bucket is not a word, causal reason, or proof
   of phishing. No per-message attribution is recorded.
3. Audit historical calibration consistency across validation and test:
   candidate confusion totals, abstentions, bin counts, positive outcomes,
   mean-to-bin association and weighted ECE arithmetic; compare Brier, log
   loss and ECE against the previous unfitted sigmoid reference. Brier and
   log loss are historical reported numbers, not recalculated from bins.
4. Optionally compare non-overlapping aggregate shadow outcome windows
   belonging to the same operator-attested model and collection identity.
   Reuse the existing coverage/disagreement checks and add Jensen-Shannon
   divergence (base 2) and descriptive 95% Wilson intervals. Insufficient
   samples are marked as such. Both windows require at least 100 observations
   and 50 covered observations before the divergence is reported.
5. Emit only a fixed aggregate JSON report. The command does **not** approve
   production; it always preserves HOLD, even if every diagnostic passes.

## Measured results

[Phase 5.4 aggregate assurance snapshot](results/phase54_assurance.json) was
generated using the existing private, pinned Phase 3 numeric candidate
(`e30b7920…`) and the existing published aggregate research reports.
Two local runs produced byte-identical reports.

| Check | Result |
| --- | --- |
| Supported synthetic cases with exact explanation checks | 12/12 |
| Unsupported synthetic cases abstaining explicitly | 6/6 |
| Equivalent masking / normalization pairs | 4/4 |
| Largest absolute margin reconstruction difference | 2.22e-16 (tolerance 1e-9) |
| Historical held-out calibration included / abstained | 1,031 / 23 |
| Historical held-out Brier (reference → fitted) | 0.04861 → 0.00797 |
| Historical held-out log loss (reference → fitted) | 0.22903 → 0.02944 |
| Historical held-out ECE (reference → fitted) | 0.18665 → 0.00747 |

The fitted transformation reused the previous validation split. These are
consistency-checked historical results, **not** an independent calibration
experiment or probability guarantee. Brier/log loss were not individually
recomputed. Model interpretation fidelity is mathematical, not semantic.

### Synthetic monitoring demo

Both demonstration windows contain 1,000 fabricated observations; no real
traffic was used. Coverage moves from 95% to 81.5%, disagreement among covered
observations from 9.47% to 37.42%, and unavailable from 1% to 2.5%. The outcome
distribution JSD is about 0.12725 bits, crossing the illustrative 0.10 threshold.
The resulting status is `review`, not a real traffic alert or evidence of
concept drift. Wilson intervals are descriptive; their independent Bernoulli
assumption is not established for requests.

## Reproduce locally (VS Code / PowerShell)

Use the same private, pinned model bytes. Do not download or reconstruct a
missing model from these aggregate results. Do not commit the model or any
real messages. The command also works on Linux with appropriate path syntax.

```powershell
python -m pg_lab.assurance `
  --model C:\private\PhishingGuard_ShadowCandidate.model.json `
  --model-sha256 e30b7920fbac3e25700ef77a348fd0098f4934e9062828ddf555951fcfb58897 `
  --candidate-report pg_lab/results/candidate.json `
  --calibration-report pg_lab/results/calibration.json `
  --external-report pg_lab/results/external_imc25.json `
  --release-gate pg_lab/results/release_gate.json `
  --demo-windows `
  --report pg_lab/results/phase54_assurance.local.json
```

Use a new output path on every intentional run: output files are created
exclusively and do not overwrite an existing report. With no monitoring flag,
monitoring is `not_measured`. Test with
`python -m unittest pg_lab.phase54_checks -v`. CI runs fixture-only checks,
the end-to-end CLI on fabricated numeric evidence, tamper/identity and privacy
regressions, and the checked-in snapshot's evidence bindings; it deliberately
does not have access to the private model bytes.

### Optional operator-attested windows

With an offline manifest, replace `--demo-windows` with
`--window-manifest C:\private\windows.json`. The required JSON structure is
`schema: "pg-shadow-windows-v1"`, `provenance: "operator_attested_aggregate"`
and exactly `baseline` and `recent` window objects. Each window must provide:

- `model_sha256`: the same pinned candidate digest as the CLI.
- `collection_sha256`: the same operator-defined digest of the collection
  configuration (fleet, counter source, policy, scope), excluding secrets.
- `start_utc` and `end_utc`: canonical UTC timestamps, positive durations with
  baseline ending no later than recent start.
- `counts`: nonnegative integer deltas for exactly `agree_clear`,
  `agree_flag`, `ml_only`, `rules_only`, `unsupported`, `unavailable`.

Obtain the deltas from the existing protected counter snapshots with
`pg_lab.monitor`; reject counter resets, changed instances, missing scrapes
or mixed-model traffic before constructing a window. The manifest is an
operator attestation, not a signed runtime measurement. Never send raw
metrics files, input text, names, or telemetry outside approved storage.
Canonical manifest digests and window identity are recorded in the report.
The tool does not establish equal source populations from an operator-entered
digest, and a matching SHA-256 does not prove evidence authenticity.

## Why the gate remains closed

Historical external **reported-positive-only** data: English flagged
1,130/1,725 (65.51%); the current Latin-only candidate covered only 1 of 55
Arabic reported positives and flagged none. These are not independent binary
ground-truth metrics, false-positive rates or deployment evidence. The earlier
independent negative ground-truth, Saudi dialect stratification, calibration,
privacy review and SLO blockers remain. Phase 4.1/4.2 Arabic experiments are
unmodified. Release requires new consented representative labeled evidence
and a separate human-authorized deployment process; this report cannot supply
those. The existing SOC flag and shadow runtime flag remain default-off.
