# Phishing Guard

**NOVA by Abdullah · Explainable phishing detection · Portfolio engineering MVP**

A local system for assessing suspicious messages and URLs using explainable signals, with an optional AI layer, a React analyst console, and database-backed identity and access controls.

> **Start here:** this default branch is a navigation page. The actual implementation and engineering closeout are on the review branch; they have **not** been merged into `main`. This is not a public deployment or production release.

| Review the project | Link |
| --- | --- |
| Latest documented engineering handover | [Final dossier (pinned)](https://github.com/abdullah2nova/phishing-detector/blob/ac474208e4a008776d8da1a5527d3951d62e3e26/docs/PROJECT_CLOSEOUT.md) |
| Source, local setup and implementation | [Review snapshot `ac47420`](https://github.com/abdullah2nova/phishing-detector/tree/ac474208e4a008776d8da1a5527d3951d62e3e26) |
| Demo, architecture and interview walkthrough | [Portfolio guide](https://github.com/abdullah2nova/phishing-detector/blob/ac474208e4a008776d8da1a5527d3951d62e3e26/docs/PORTFOLIO_DEMO.md) |
| Release review | [PR #2 — Phase 2–5.5 closeout](https://github.com/abdullah2nova/phishing-detector/pull/2) |
| Historical engineering CI | [Application checks](https://github.com/abdullah2nova/phishing-detector/actions/runs/53022656420) · [Offline ML lab](https://github.com/abdullah2nova/phishing-detector/actions/runs/53022656408) |

## Architecture at a glance

```mermaid
flowchart LR
  UI[React analyst console] --> API[Flask API]
  API --> Rules[Explainable rules and URL signals]
  API --> PG[(PostgreSQL)]
  API --> Approval[Opt-in human SOC review]
  Rules -. optional configured AI .-> AI[AI provider]
```

The offline ML research lab is separate from the detector's operational decisions.

## Evidence and limits

At the documented source snapshot `3173bc9`, 761 backend tests (1,662 subtests), 143 frontend tests and 80 fixture-only offline ML lab tests passed. The CI also exercised disposable Docker, load, database fault/recovery and browser paths. These are historical checks, not actual customer results or real-world accuracy.

**ML release HOLD:** representative independent Arabic phishing validation, independent calibration, operational security/SLO review and deployment approval remain open. No model is promoted. Do not interpret a low-risk result as proof that a URL or message is safe. Review the pinned [release checklist](https://github.com/abdullah2nova/phishing-detector/blob/ac474208e4a008776d8da1a5527d3951d62e3e26/docs/RELEASE_CHECKLIST.md).

## العربية

مشروع دفاعي لتقييم الرسائل والروابط المشبوهة مع تفسير أسباب الاشتباه. النسخة البرمجية والتوثيق موجودان في فرع المراجعة أعلاه؛ لم يُنشر النظام للإنتاج ولم تُعتمد نماذج البحث للاستخدام الفعلي.

---

[NOVA by Abdullah](https://github.com/abdullah2nova) · Build. Verify. Explain.
