# Phishing Guard — final engineering handover

**Engineering closeout: complete for pre-merge review. Production deployment
and ML activation: not approved.**

This dossier freezes the evidence for the implementation in
[`3173bc9`](https://github.com/abdullah2nova/phishing-detector/commit/3173bc95b566abd27e4f76eac7ff10f56004925f),
the Phase 2–5.5 source snapshot under [PR #2](https://github.com/abdullah2nova/phishing-detector/pull/2).
The source version remains `1.0.0-rc.1`; no release tag, merge or deployment
is performed by this handover. Subsequent documentation and evidence tooling
do not change the operational detector. CI evidence belongs to the named
source commit, not an unspecified later release.

**For reviewers:** [seven-minute portfolio walk-through](PORTFOLIO_DEMO.md)
· [machine-readable evidence](closeout-evidence.json)
· [Arabic research closeout](../pg_lab/PHASE55.md)
· [release checklist](RELEASE_CHECKLIST.md).

## 1. What the product solves

Phishing Guard helps an individual decide how cautiously to treat a message
or URL, then allows an authorized security operations team to record a human
review. It evaluates local linguistic, social-engineering and URL-structure
evidence, communicates uncertainty and avoids claiming that a flagged input
is confirmed malicious or that a low-risk result is safe. The URL is never
visited by the local detector. A separate, optional AI provider is not needed
for the offline demo. Research model output is not connected to decision
making.

```mermaid
flowchart LR
    U[User / analyst / admin] --> W[React console]
    W --> F[Flask API: identity, policy, rate limits]
    F --> R[Local message and URL evidence]
    F --> S[Opt-in SOC review]
    R --> F
    F --> D[(PostgreSQL: signed identity, RLS)]
    S --> D
    D --> S
    R -.-> A[Optional configured AI provider]
    subgraph research["Offline research — no runtime decision path"]
      L[Approved research / synthetic fixtures] --> M[Train and evaluate]
      M --> G[Model assurance and release HOLD]
    end
```

Detailed trust boundaries, deployment topology and sequence diagrams:
[ARCHITECTURE.md](ARCHITECTURE.md). The offline lab does not read application
incident content; human dispositions are not automatic training labels.

## 2. Acceptance snapshot — verified 2026-12-31

| Evidence | Observed outcome | Reproducible source |
|---|---|---|
| Python / PostgreSQL | 761 passed, 1,662 subtests; migration round trip and drift check; schema head `0008_soc_backup_access` | [Backend CI job](https://github.com/abdullah2nova/phishing-detector/actions/runs/53022656420/job/164179400707) |
| React / TypeScript | 143 Vitest tests, type check, lint and production build passed | [Frontend CI job](https://github.com/abdullah2nova/phishing-detector/actions/runs/53022656420/job/164179400369) |
| Identity and SOC | Real Chromium checks: owner escalation, outsider denial, analyst claim/release/close, admin aggregate, actual CSV download, Arabic RTL mobile viewport | [Docker CI job](https://github.com/abdullah2nova/phishing-detector/actions/runs/53022656420/job/164179401039) |
| Supply-chain checks | Hash-locked Python, npm lock, pip/npm audit report no known vulnerabilities on this run; full-history secret scan passed | [CI run](https://github.com/abdullah2nova/phishing-detector/actions/runs/53022656420) |
| Resilience | Encrypted backup/restore rehearsal, disposable container startup, normal/saturation/database-partition load smoke passed | [Backend and Docker checks](https://github.com/abdullah2nova/phishing-detector/actions/runs/53022656420) |
| Offline ML | 80 fixture-only lab tests including 14 Phase 5.5 checks; synthetic CLI recomputed | [Offline ML run](https://github.com/abdullah2nova/phishing-detector/actions/runs/53022656408) |

These are CI test results, not numbers of customers or successful real-world
detections. Audit tools report known findings at the time of the run, not
proof that the project has no vulnerabilities.

### Load smoke, including adverse outcomes

All observations below are from the same disposable CI stack. p95 is
request-level wall-clock latency from the runner; not a general SLO.

| Scenario | Requests | HTTP outcomes | p95 | Interpretation |
|---|---:|---|---:|---|
| Normal mix (41 s) | 131 | 122 × 200; 9 × 201; 0 failures | 330 ms | Small synthetic mix passed. |
| Per-IP saturation (31 s) | 19,566 | 60 × 200; 5 × 201; 19,501 × 429 | 11 ms | Rate-limit protection, not 19,566 completed analyses or proof of production throughput. |
| Database partition (101 s) | 390 | 347 × 200; 13 × 201; 30 × 503 (7.69% failures) | 6,200 ms | Intentional fault; unavailable responses and high latency observed; recovery checks passed. |

No unhandled exceptions were reported in those three smoke scenarios.
These short workloads do not establish target-platform capacity, uptime,
latency or disaster-recovery time objectives. A sustained benchmark and
security review on the intended platform remain necessary.

## 3. ML research — honest disposition

The [Phase 5.5 report](../pg_lab/results/phase55_arabic.json) uses 160 authored
scenarios in 20 scenario families, separated 80/32/48 for train/validation/test.
The new character model correctly classifies 46/48 fixed synthetic test cases
(F1 95.83%); the predeclared hybrid has 24/24 true positives but 6/24 false
positives (FPR 25%). A strong score on authored descriptions is not a score on
real SMS or verified dialects. The hybrid's selective policy flags 19/24
harmful cases; another five require human review. No post-test reselection.

- [Phase 5.4 assurance](../pg_lab/PHASE54.md): pinned historical report hashes,
  algebraic explanation checks and synthetic outcome-shift monitoring; not a
  semantic explanation or an independently calibrated production probability.
- [Phase 5.5 native holdout protocol](../pg_lab/PHASE55.md): explicit operator
  approval, fingerprint freeze before data access, dual review, fixed
  prospective holdout, per-register minimum support. **Not run**: no authorized
  native representative corpus was available.
- [Historical release decision](../pg_lab/results/release_gate.json):
  `HOLD`. No model is automatically promoted by this dossier.

## 4. Verify the evidence, no paid services required

From the repository root (Python 3.11+, standard library only):

```powershell
python scripts/verify_closeout.py
python -m unittest discover -s scripts -p "test_verify_closeout.py" -v
```

Seven fixed public research artifacts are bound by SHA-256, including the
Phase 5.5 fixture. The verifier checks historical model/source identity,
assurance bindings, release HOLD, native evaluation status and recorded load
outcome totals. It never opens URLs or accesses accounts, private corpora,
weights, environment secrets, databases, or the live application.
The CI repository job also runs this check and six integrity regressions.

A hash check just detects changes against the checked-in manifest; it is not
an attestation, signature, fresh network verification of GitHub logs, or
approval to release. The historical source commit and linked CI runs are
the reviewer-accessible provenance. Run the full CI again after code changes.

## 5. Explicit acceptance statuses

| Item | Status |
|---|---|
| Application and SOC implementation | Complete for review at the source snapshot; user-visible SOC feature opt-in |
| Engineering test suite and offline lab | Historical snapshot passed; see linked runs |
| Arabic authored contrast experiment | Complete, reproducible, with limitations |
| Independent real Arabic holdout and calibration | Not run; authorized data outstanding |
| Operational platform / target capacity / privacy approval / external security assessment | Outstanding for production |
| Public release, production ML | Not approved or performed; ML HOLD |
| Reviewer and presenter handoff | [Ready](PORTFOLIO_DEMO.md) |

## 6. Handoff decision

Do not add features purely to increase the project count. First rehearse the
demo, reproduce the evidence, understand the source code and articulate its
tradeoffs. Any future application deployment must be a distinct owner-approved
release using the [release checklist](RELEASE_CHECKLIST.md). Any future ML
activation needs independent native labels, calibration and operational
review as described in [Phase 5.5](../pg_lab/PHASE55.md). No new stage is
needed to demonstrate the current engineering portfolio.
