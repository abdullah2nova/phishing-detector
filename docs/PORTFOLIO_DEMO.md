# Phishing Guard — portfolio and interview walk-through

**Audience:** technical recruiters, hiring engineers and judges.
[Project closeout](PROJECT_CLOSEOUT.md) · [Source review PR](https://github.com/abdullah2nova/phishing-detector/pull/2)

## 60-second pitch (English)

Phishing Guard is an explainable security application for suspicious messages
and URLs. It combines an offline detection engine, a bilingual analyst
console, and an opt-in SOC workflow with human review. The architecture uses
Flask, React/TypeScript and PostgreSQL with role-based permissions, row-level
security and transaction-bound signed identities. Alongside the application,
I can demonstrate a reproducible offline ML experiment, source-separated
validation, model assurance, and release gates. The experimental models are
deliberately not used for production decisions. My evidence is testable code,
CI runs, and a documented account of the system's limitations.

> Practice until you can explain and reproduce every claim yourself. Adapt
> first-person wording to your actual contributions; distinguish code you
> understand and maintain from work implemented with assistance.

**ملخص عربي:** منصة لتحليل المخاطر المحتملة في الرسائل والروابط، وتوضيح الأدلة
للمستخدم، وتنظيم مراجعتها بشريًا ضمن صلاحيات محددة. الجزء البحثي للذكاء
الاصطناعي منفصل عن التشغيل؛ نقيس أداء النماذج ونوضح حدودها دون ادعاء جاهزية
إنتاجية غير مثبتة.

## Prepare once, run locally

- Check out the exact review branch and keep API + console builds matched.
- Use the [local demo setup](DEMO.md#2-run-it-locally) for analyzer and guided
  synthetic samples. It does not need an external AI key.
- For the SOC story, use a disposable authenticated PostgreSQL database
  configured/migrated according to [database setup](DATABASE_SETUP.md) and
  [SOC setup](SOC_INCIDENTS.md#quick-start-existing-authenticated-postgresql-deployment).
  Enable SOC locally only; create separate authorized demo accounts (user,
  analyst, admin) using the [account procedures](ACCOUNT_OPERATIONS.md).
  Never use a production database, real credentials, actual suspicious links,
  real messages or the CI throwaway secrets.
- Before recording, run `python scripts/verify_closeout.py` and open the
  [verified CI evidence](PROJECT_CLOSEOUT.md).
  If the local UI is unavailable, show the CI browser-run evidence, not a
  simulation presented as a live test.

## Seven-minute sequence

| Time | Show | Explain |
|---|---|---|
| 0:00–0:45 | Product problem and architecture | Suspicious is not confirmed malicious; the local URL inspection never opens a destination. |
| 0:45–1:45 | Guided synthetic Arabic and legitimate samples | Show evidence and the risk level; compare a legitimate warning with a suspicious message without claiming the synthetic label guarantees a detector result. |
| 1:45–2:30 | Synthetic URL scan | Show structural indicators, uncertainty and local-only inspection. |
| 2:30–4:00 | Owner's History → Escalate to SOC; separate analyst claims, records review | Explain RBAC, independent RLS, owner-only evidence, optimistic versioning and immutable event history within the retention boundary. |
| 4:00–4:45 | Scoped SOC report, export CSV; owner timeline in Arabic | Explain aggregate-only export, authorization scope, and human disposition versus model prediction. |
| 4:45–5:45 | [Arabic ML report](../pg_lab/PHASE55.md) and [assurance](../pg_lab/PHASE54.md) | Contrast pairs, train/validation/test group separation, F1/FPR tradeoff, abstention, digest binding and HOLD. |
| 5:45–7:00 | [CI and load evidence](PROJECT_CLOSEOUT.md) | Show tests, restore, rate-limit 429s and fault 503s. State what remains required before actual deployment. |

## What a reviewer can verify

| Engineering skill | Point to the source |
|---|---|
| NLP and explainability | [engine assessment](../app/engine/assessment.py), [SOC investigation](../app/soc_investigation.py) |
| Data isolation / least privilege | [signed DB identity](IDENTITY_TRUST.md), [RLS](ROW_LEVEL_SECURITY.md), [SOC permissions](SOC_INCIDENTS.md) |
| Applied ML / evaluation | [Arabic contrast code](../pg_lab/arabic_phase55.py), [native-holdout protocol](../pg_lab/arabic_native_holdout.py), [assurance](../pg_lab/assurance.py) |
| Full-stack engineering | [architecture](ARCHITECTURE.md), [frontend](../frontend/), [API routes](../app/routes/) |
| QA / operations | [CI](../.github/workflows/ci.yml), [restore rehearsal](../scripts/backup/rehearsal.sh), [evidence verifier](../scripts/verify_closeout.py) |

## Suggested CV entry (English)

**Phishing Guard — Explainable Security & Applied ML Platform** | Personal project

- Built an explainable bilingual phishing-risk analysis platform with Flask,
  React/TypeScript and PostgreSQL, implementing role-scoped SOC incident
  triage, transaction-bound identity and database-level row isolation.
- Developed an offline reproducible Arabic contrast-classification experiment
  on 160 synthetic case descriptions across 20 family-held-out groups; audited
  false positives, abstentions, model integrity and deployment readiness.
- Verified the research and application through 761 backend, 143 frontend
  and 80 offline-lab tests at the cited source snapshot, plus real browser,
  backup/restore and fault-injection smoke checks.

Use these only when you can defend the claims and when they accurately describe
your contributions. Do not list these as commercial employment, actual
production traffic, independent real-world model performance or a certification.

## Questions to rehearse

| Question | Good explanation should cover |
|---|---|
| Why not automatically deploy the model with the highest F1? | Authored data, family separation vs actual independence, positive/negative error costs, no test-driven reselection; real native holdout and independent calibration absent. |
| What does confidence mean? | Deterministic ordinal evidence strength is not a calibrated probability; ML research scores and human dispositions are separate. |
| What prevents an analyst from seeing the original user's message? | Application authorization, signed transaction identity and RLS; SOC details are metadata-only for non-owners; owner-only fixed evidence projection. |
| What happens if the database fails? | Protected operations can fail closed with 503 and readiness changes; the fault test reported 30 failures, not zero. Restore/recovery checks passed on a disposable stack, not a production SLO. |
| Is your app ready for a real deployment? | The implementation and cited CI snapshot passed review-candidate checks, but hosting, secret management, privacy, external security review and target-platform benchmark need separate approval. The research ML gate remains HOLD. |

The most valuable final step is personal mastery: reconstruct the request
path, reproduce the demo without relying on an assistant, explain one failure
you measured and its mitigation, and answer these questions from the actual
source. No extra feature is necessary to demonstrate that competence.
