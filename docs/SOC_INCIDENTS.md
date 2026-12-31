# Phase 5.1 — SOC incident management (opt-in)

## Goal
Bridge the detection console and a human security review. A signed-in user escalates a persisted analysis; a reviewer claims an unassigned incident, may release it, or closes it with a structured disposition. The disposition is a human review decision, **not** a new model prediction or automatic training label.

## Quick start (existing authenticated PostgreSQL deployment)
1. Back up the database and run the existing migration procedure: `flask db upgrade` (revisions `0007_soc_incidents` and `0008_soc_backup_access`).
2. Confirm the existing identity signing key and runtime/owner role separation. Set `ENABLE_SOC_INCIDENTS=true`, `STORE_ANALYSIS_HISTORY=true`, and `ENABLE_HISTORY_ENDPOINTS=true` with auth enabled. For the production-like Compose stack, set the flag in `.env.production` and recreate the API (`docker compose -f docker-compose.prod.yml --env-file .env.production up -d api`). Otherwise restart the application. The feature defaults to off; do not enable it in the local memory workspace.
3. Sign in as a user, run a scan, open History and choose **Escalate to SOC**; confirm the metadata-only escalation.
4. In a separate analyst account, open **Security Incidents → Unassigned queue**, claim the case and review the available metadata. Close only with a defensible result; otherwise choose **Inconclusive** or release the case.
5. Reopen the owner's incident to see the recorded outcome and timeline. No change is made to the original detector output.

## Workflow and permissions

```mermaid
stateDiagram-v2
    [*] --> open: owner escalates
    open --> in_review: analyst claims
    in_review --> open: assignee or admin releases
    in_review --> closed: assignee records disposition
    closed --> [*]
```

| Role | Create | Read | Triage |
|---|---|---|---|
| User | Own analysis | Own incidents | None |
| Analyst | Own analysis | Own, open queue, assigned to self | Claim, release own assignment, close own assignment |
| Admin | Own analysis | All incident metadata | Claim, release any assigned case, close own assignment |

A closed incident cannot be reopened in this phase. An admin may release a stuck assignment and claim it again but cannot close a case on another analyst's behalf. Downgrade and source purging are operator actions; cases and timelines cascade when the source analysis is purged, so timelines are append-only for the runtime role, not an independent forensic-retention system.

## API
All endpoints require the existing authenticated session; POST requests use the existing CSRF policy. IDs are UUIDs. No raw analysis content, links, account emails or arbitrary notes are returned by the SOC API.

| Method and path | Body / query | Result |
|---|---|---|
| POST /api/incidents | `{"analysis_id":"uuid"}` | 201 new; 200 existing; 404 not owned or unavailable |
| GET /api/incidents | scope=mine/queue/assigned/all, status=open/in_review/closed, limit=1..50, offset=0..100000 | Paginated list, has_more |
| GET /api/incidents/:id | — | Metadata and latest 100 ordered events, events_truncated flag |
| POST /api/incidents/:id/transition | `{"action":"claim","version":1}`, release, or close with resolution=phishing/benign/inconclusive | Updated incident; 409 invalid/stale transition; 404 invisible |

## Storage and controls
- Unique source-analysis key prevents duplicate escalation even across concurrent requests.
- Query filters plus forced RLS use existing transaction-bound signed identity; unsigned and local workspace sessions see no SOC rows.
- INSERT policy checks ownership and copies only type, risk and score from source. UPDATE grants only lifecycle columns.
- BEFORE trigger enforces allowed transitions and immutable case facts; AFTER trigger appends one versioned event atomically. Runtime cannot insert, update or delete timeline rows.
- Optimistic version check prevents double claim and stale decisions. Access to other users' original history is unchanged.
- Database constraint/DDL downgrade requires explicit destructive authorization (`ALLOW_DESTRUCTIVE_DOWNGRADE=1`) if incidents exist. Prefer leaving schema intact and turning the feature off on rollback.

## Verification
- Owner-only maintenance SELECT policies include both SOC tables in encrypted backups. The restore rehearsal seeds actual incidents and compares their rows and timeline events after restore; the runtime role cannot access these tables using an unsigned maintenance context.
- `python -m pytest tests/test_soc_domain.py tests/test_soc_incidents.py -q` with disposable PostgreSQL + restricted role configured as in CI.
- Full backend tests include migration drift and round-trip checks. Frontend CI checks TypeScript, Arabic translation coverage, lint and build.
- Production-like CI includes a real headless Chromium smoke test (`.github/scripts/soc-browser-smoke.sh`) using disposable synthetic accounts. It checks the default-off flag, opt-in escalation via History, outsider denial, analyst claim/release/reclaim/close, metadata-only detail, ordered events, admin visibility, and the owner's Arabic RTL timeline at a mobile viewport. It restores the default-off configuration before load smoke tests. Review the latest CI result before enabling the feature in a real deployment; this is not a comprehensive visual or accessibility review.

## Deliberate limitations and next steps
Initial scope avoids sharing raw evidence and arbitrary analyst notes, so analysts may need a separately authorized evidence process for a conclusive verdict. No SLA notifications, email integrations, multi-tenant teams, external SIEM/SOAR, independent retention or automatic model feedback in this phase. Historical model results are never rewritten by a human disposition. Next: consent-governed redacted evidence, structured review reports/SLA and audited analyst reassignment.

## Phase 5.2 — security operations reporting and priority queue

The same opt-in SOC feature now includes a scoped performance report. The register can filter by immutable detector risk level (`LOW`, `MEDIUM`, `HIGH`) and sort by priority or most recently updated. Priority order is active before closed, high before medium before low, score descending, then oldest escalation and stable ID. This is a deterministic triage aid, not another detection model or a human severity override.

| Method / path | Query | Meaning |
|---|---|---|
| GET /api/incidents | existing args + risk=LOW/MEDIUM/HIGH, order=priority/updated | Server-side filtering and deterministic ordering before pagination |
| GET /api/incidents/report | scope=mine/queue/assigned/all, days=7/30/90 (default 30) | Aggregate of incidents created within the rolling period as of one statement timestamp |

The report uses the current incident visibility and scope rules (owner, open queue, assigned, admin all). Both the explicit application predicate and signed-context database RLS apply. It does not widen history access. The current register status/risk/order filters do not change the report cohort. Term definitions:

- **Mean time to first claim**: first recorded claim minus escalation creation; each case contributes at most once even if reclaimed. Unclaimed cases are excluded.
- **Mean time to close**: recorded close minus escalation creation; only cases with a close event contribute. This is review closure, not proof of security remediation.
- Both means return seconds in the API/export, minutes in UI, with sample sizes. With no relevant events, the mean is null (empty CSV cell / UI dash). It is not a zero-second result.
- Total, current status, detector-risk distribution, active high-risk counts and structured review outcomes are aggregates of the same creation cohort. A queue report intentionally covers currently open cases, not historical throughput.
- **MTTD is unavailable**: the system does not observe actual attack onset. Do not claim MTTD, remediation MTTR, measured SLA compliance, or production results without the underlying evidence.

Reporting runs a read-only, parameter-bound PostgreSQL aggregate over the immutable incident/event records (no joins to message text or users); a local five-second database statement timeout bounds the query. CSV export is generated from the currently loaded report, uses a fixed versioned schema and contains only aggregate values, scope, cohort period and generation timestamp. It does not include raw evidence, account identifiers, per-incident IDs, or free-form fields. Scope changes/reloads hide the previously loaded report and disable export until the current result is available. No new API dependency, paid service, privilege, or migration is required. The report is not an external compliance filing or independently retained forensic record.

Verification: PostgreSQL role/visibility, period validation, risk sorting and event-sample tests; frontend report/CSV tests; real browser smoke checks the outsider aggregate, admin closure counts and owner CSV download and Arabic report heading. Full CI must pass before merging. The existing opt-in flag and ML promotion HOLD are unchanged.


## Phase 5.3 — Explainable investigation and human review monitoring

Incident details add a versioned, read-only `investigation` projection. Owners
receive up to eight known, scored evidence codes with fixed bilingual catalog
text, selected by absolute signed marginal contribution for stored
`intel-v1` message evidence or positive strength for stored `url-rules-v4`
URL signals. Contributions and strengths are **not additive**. Scores and
confidence describe stored deterministic rules, not a probability, causality,
or a live inference. If the stored rules score differs from the incident
score, the explanation marks its limited scope. Unrecognized or deleted
source data is explicitly unavailable. Ambiguous legacy URL signal aliases
are omitted rather than guessed.

Only the authenticated analysis owner can read this projection; a separate
owner-scoped query and existing PostgreSQL RLS enforce this. Analysts and
non-owner administrators see incident metadata and safe investigation steps,
not source signals or the source analysis ID. Raw messages, URLs, matched
terms, dynamic evidence text and user identifiers are never copied into the
projection. No changes to role policy, incident transitions, database schema,
external requests, detection decisions or shadow-model activation are needed.

The report now includes a three-by-three detector-risk/review-resolution count
matrix, conclusive review count, HIGH/benign and LOW/phishing contrast count,
and medium-risk conclusive count. These counts follow the existing current
visibility and incident-creation cohort. CSV schema `soc_report_v2` retains the
previous fields and appends the matrix and summary. Report comparisons cover
selected human-reviewed incidents, not all messages, ground truth, false
positive/negative rates, model accuracy, or shadow candidate predictions.
Inconclusive decisions remain separate. Review dispositions are persisted by
the existing audited workflow, not duplicated, and do not constitute training
consent. No online learning, automatic promotion, or candidate inference is
introduced; existing protected shadow runtime metrics are unchanged.
