# MVP validation report

Validation of the MVP work on `development` (Arabic detection, Gulf brands, demo dataset, Arabic interface, light theme, guided demo), run on 2026-12-13 on Windows 10 with Python 3.14 and Node.js 24. CI on Linux runs the same suites plus the checks listed under "Not run locally".

## 1. Results

| Check | Command | Result |
|---|---|---|
| Backend, no database | `python -m pytest -q -p no:cacheprovider` | 329 passed, 272 skipped (the PostgreSQL tests) |
| Backend with PostgreSQL 17 (migrations, row-level security, identity trust, accounts, rate limits) | same, with `TEST_DATABASE_URL` and `TEST_RUNTIME_DATABASE_URL` set | 599 passed, 2 skipped. The skipped tests use `flock` and Gunicorn, which run only on Linux/macOS; CI runs them |
| Frontend tests | `npm test` | 127 passed (11 files) |
| Type check | `npm run typecheck` | no errors |
| Lint | `npm run lint` | no errors |
| Production build | `npm run build` | built; 447 kB JavaScript (138 kB gzip), 29 kB CSS |
| Dependency audit | `npm audit` | 0 vulnerabilities |
| Whitespace | `git diff --check` | clean |
| Rule evaluation | `python scripts/evaluate_rules.py --baseline-ref 953d4f4` | see [ARABIC_DETECTION.md](ARABIC_DETECTION.md) |

## 2. Demo journey (scripted, against the real application)

The development configuration (memory history, no AI key) was driven through the Flask test client along the guided demo's path. Every step used the ordinary endpoints.

| Request | Status | Result |
|---|---|---|
| `GET /health` | 200 | |
| `GET /api/samples` | 200 | 20 samples, `synthetic: true` |
| Step 1, `msg-ar-gulf-otp-theft` (written as phishing) | 200 | HIGH 90, language `ar`, 5 tactic categories |
| Step 2, `msg-ar-msa-government-fine` (phishing) | 200 | HIGH 90, includes `impersonation` |
| Step 3, `msg-ar-legit-appointment` (legitimate) | 200 | LOW 0, no categories |
| Step 4, `url-gov-lookalike` (phishing) | 200 | HIGH, classification PHISHING |
| Step 5, `msg-ar-legit-otp-notice` (legitimate) | 200 | MEDIUM 40: a known false positive, which is what the step shows |
| `GET /api/history`, `GET /api/stats` | 200 | 5 records; by level HIGH 3, MEDIUM 1, LOW 1 |
| Empty message, non-JSON body | 400 | |
| `javascript:` URL, URL with embedded credentials | 400 | |
| Unknown API route | 404 | |
| `POST /api/samples` | 405 | |

Every result had `assessment.confirmed_malicious: false`. Confidence was empty: no AI layer was configured, and the rule layers report none. No sample text appeared in the captured logs.

These are the results of one run with the current rules, not a fixed expectation. The console never states them in advance.

## 3. Security controls checked

| Control | How it was verified |
|---|---|
| The demo cannot bypass authentication | `GET /api/samples` requires `analysis:create`. It is in the authorization role matrix (`tests/test_authorization.py`) |
| The demo cannot bypass rate limits | `tests/test_demo_dataset.py`: sample text through `/api/analyze` is limited like any text (`[200, 200, 429]`) |
| No message content in logs | `tests/test_demo_dataset.py` (Arabic sample text absent from JSON logs) and the scripted journey above |
| Demo data is safe | `tests/test_demo_dataset.py`: suspicious links use only `.example` or `192.0.2.0/24`; no phone numbers, emails or account numbers |
| Untrusted text is never interpreted | Unchanged: `UntrustedText`/`UrlText` render text nodes only; the Arabic interface translates only interface strings, never analysed content |
| No fabricated confidence | `tests/test_arabic_detection.py`: confidence is present only with an AI result |
| Translation completeness | `src/test/i18n.test.ts` (every interface string has an Arabic entry with the same placeholders); `tests/test_frontend_translations.py` (every URL signal text is known to the interface) |
| Demo steps match the data | `tests/test_demo_dataset.py`: every guided-demo step names a served sample of the right kind |

## 4. Not verified here

- **In a real browser.** Layout, right-to-left rendering, both themes, responsive breakpoints and the absence of console errors were tested in jsdom (component tests) only. No visual or real-browser check was run for this report. Check `/demo`, `/analyze` and `/settings` in Arabic and English, and in light and dark themes, before presenting.
- **Screen readers.** Accessible names, roles and live regions are covered by tests. The interface was not tried with an actual screen reader.
- **Not run locally:** the Docker image builds and smoke tests, gitleaks and pip-audit (not installed locally). CI runs all of them on every push to `development`.
- **Arabic interface text** has not been reviewed by a professional translator.

## 5. Known limitations

- Detection is rule-based. On the synthetic set it misses `msg-ar-gulf-otp-wrong-number` and flags 5 of 24 legitimate messages, including both one-time-code notices ([ARABIC_DETECTION.md](ARABIC_DETECTION.md)). Nothing here measures real-world accuracy.
- The administrator pages (user management, audit log, access control) are English-only.
- Server messages that are not in `frontend/src/i18n/backendText.ts` appear in English in the Arabic interface, after a translated explanation of the error status.
- Without `ANTHROPIC_API_KEY` there is no AI layer and no confidence value. The demo does not need one.
- The memory history used for a quick local demo is cleared on restart. Persistent history, accounts and per-user isolation need PostgreSQL.
