# Phishing Guard: Explainable Phishing Detection

A phishing and social-engineering detection platform: a Flask API that uses layered rule-based heuristics plus optional AI-powered semantic analysis, and a React + TypeScript analyst console (`frontend/`) for investigating messages and URLs, reviewing history, and reporting on trends.

> **Quick start (Windows, two terminals)**
> ```powershell
> # Terminal 1 — API on http://127.0.0.1:5000
> .venv\Scripts\activate
> python run.py
>
> # Terminal 2 — web console on http://localhost:5173
> cd frontend
> npm install
> npm run dev
> ```

## Problem

Phishing attacks continue to be a leading cause of data breaches and credential theft. While email filters catch the most obvious cases, sophisticated attacks rely on social engineering—urgency, fear, impersonation, and false authority—that automated filters alone cannot detect. Users need practical, understandable guidance when evaluating suspicious messages.

## Solution

PhishGuard implements a three-layer detection system:

1. **Keyword Analysis** – Detects high-risk terms (passwords, financial requests, urgency language)
2. **URL Analysis** – Scores URLs based on explainable signals (IP addresses, typosquatting, impersonation)
3. **Pattern Recognition** – Categorizes social-engineering tactics (urgency, fear, credential requests)
4. **Optional AI Layer** – Semantic analysis via Claude API for context-aware assessment (optional, gracefully disabled)

Every score includes detailed reasoning, making verdicts transparent and auditable.

## Features

- ✅ **Explainable Detection** – Every score includes specific, human-readable reasons
- ✅ **Layered Analysis** – Keyword, URL, pattern, and optional AI layers
- ✅ **Brand Protection** – Detects brand impersonation and typosquatting
- ✅ **Punycode Detection** – Identifies homograph attacks via internationalized domains
- ✅ **Typosquatting** – Edit-distance matching against known brands
- ✅ **Optional AI** – Calls Claude Haiku 4.5 when API key is configured; works perfectly without it
- ✅ **RESTful API** – JSON-based message and URL analysis endpoints
- ✅ **History Tracking** – Message analyses *and* URL scans, filterable by type, risk level, and text. Persistent in **PostgreSQL** when `DATABASE_URL` is set; in-memory otherwise (see [Database](#database-postgresql))
- ✅ **Reporting Data** – `/api/stats` provides per-type breakdowns, a daily timeline, tactic and indicator counts
- ✅ **Analyst Web Console** – Dashboard, Message Analyzer, URL Scanner, History, Threat Reports, Settings (see [Web console](#web-console))
- ✅ **Production-Ready Architecture** – Clean separation of concerns, error handling, type hints

## How It Works

### Analysis Pipeline

```
Message Input
    ↓
┌───────────────────────────┬───────────────────────────┬──────────────────────┬──────────────────────┐
│ Keyword Scoring           │ URL Analysis              │ Pattern Recognition  │ AI Analysis (Opt.)   │
├───────────────────────────┼───────────────────────────┼──────────────────────┼──────────────────────┤
│ • password                │ • IP address detection    │ • Urgency tactics    │ • Semantic reading   │
│ • verify/urgent           │ • Long URL detection      │ • Fear tactics       │ • Context awareness  │
│ • bank/payment            │ • Excessive hyphens       │ • Credential reqs    │ • Confidence score   │
│ • credential keywords     │ • Suspicious keywords     │ • Financial requests │ • Red flag summary   │
│                           │ • Punycode encoding       │ • SE indicators      │                      │
│                           │ • Brand impersonation     │                      │                      │
│                           │ • Typosquatting           │                      │                      │
└───────────────────────────┴───────────────────────────┴──────────────────────┴──────────────────────┘
                                        ↓
                              Maximum Score Across Layers
                                        ↓
                          Overall Risk Level (LOW/MEDIUM/HIGH)
                                        ↓
                        Actionable Recommendations for User
```

## Detection Signals

### URL Signals

| Signal | Score Impact | Reason |
|--------|--------------|--------|
| IP address hostname | +30 | Hosts using IPs instead of domains are highly suspicious |
| URL length > 100 chars | +15 | Long URLs can obscure the true destination |
| 3+ hyphens in domain | +15 | Excessive hyphens are a typosquatting red flag |
| Punycode (xn--) | +25 | Internationalized domains often abuse homograph attacks |
| Suspicious keywords | +10-30 | Terms like "verify", "login", "secure" in phishing URLs |
| Brand impersonation | +35 | Brand name in non-official domain (e.g., "paypal-secure.tk") |
| Typosquatting (≤2 edits) | +35 | Domain within 2 character edits of legitimate brand |

### Message Signals

| Category | Impact | Examples |
|----------|--------|----------|
| Urgency tactics | High | "immediately", "within 24 hours", "final warning" |
| Fear tactics | High | "suspended", "locked", "fraud detected", "legal action" |
| Credential requests | Very High | "password", "verify identity", "one-time code" |
| Financial requests | Very High | "wire transfer", "payment", "gift card", "account number" |
| Social engineering | High | "click here", "reply now", "keep confidential" |

## Scoring Approach

**Overall Score Calculation:**
```
overall_score = max(keyword_score, url_score, pattern_score, ai_score)
```

Taking the maximum ensures any single suspicious signal surfaces to the user.

**Risk Levels:**
- **LOW** (0-19): No significant red flags
- **MEDIUM** (20-49): Some concerning signals; verify before acting
- **HIGH** (50+): Multiple or severe signals; treat as highly suspicious

Each score is accompanied by specific reasons, not just a number.

## Project Structure

```
phishguard_api/
├── app/                          # Application package
│   ├── __init__.py               # Flask app factory, error handlers
│   ├── routes/                   # HTTP layer (request/response only)
│   │   ├── analyze_routes.py     # POST /api/analyze
│   │   ├── url_routes.py         # POST /api/url-check
│   │   ├── history_routes.py     # GET /api/history
│   │   ├── stats_routes.py       # GET /api/stats
│   │   ├── health_routes.py      # GET /health, /health/live, /health/ready
│   │   └── index_routes.py       # GET / (status page)
│   ├── services/                 # Business logic
│   │   ├── url_analyzer.py       # URL extraction from message text (+ legacy URL scorer)
│   │   ├── url_intelligence.py   # Offline URL engine: normalize → features → signals → score
│   │   ├── brand_intelligence.py # Brand-domain reference, impersonation & typosquatting
│   │   ├── phishing_analyzer.py  # Message-level analysis
│   │   ├── threat_classifier.py  # Orchestrator + AI integration
│   │   └── history_service.py    # Backend selection, in-memory store, outage-safe saving
│   ├── db/                       # PostgreSQL persistence (SQLAlchemy 2 + psycopg 3)
│   │   ├── models.py             # Tables, CHECK constraints, indexes
│   │   ├── history_repository.py # PostgresHistoryStore: SQL filtering, search, stats, purge
│   │   ├── engine.py             # Pool, timeouts, sessions, health probes, slow-query log
│   │   ├── schema.py             # Alembic helpers (expected revision)
│   │   └── cli.py                # flask db … / flask history purge
│   ├── models/                   # Data models
│   │   └── analysis_result.py    # Dataclasses for JSON responses
│   ├── security.py               # Request IDs, size/rate limits, security headers, CORS
│   └── utils/
│       ├── errors.py             # Exception hierarchy
│       ├── scoring.py            # Risk level mapping
│       └── validators.py         # Input validation
├── tests/                        # Backend test suite (pytest)
│   ├── test_url_analyzer.py
│   ├── test_phishing_analyzer.py
│   ├── test_threat_classifier.py
│   ├── test_routes.py
│   ├── test_security.py
│   ├── test_history_api.py       # Unified history, filters, stats
│   ├── test_database_config.py   # DB config, row mapping, outage behavior (no server needed)
│   ├── test_postgres_history.py  # Real-PostgreSQL integration suite (opt-in: TEST_DATABASE_URL)
│   └── conftest.py               # Keeps tests away from any configured DATABASE_URL
├── migrations/                   # Alembic environment and versioned migrations
├── docker/postgres/initdb/       # Role/database bootstrap (used by Docker and native setups)
├── docs/                         # DATABASE.md, DATABASE_SETUP.md, DATABASE_OPERATIONS.md
├── docker-compose.yml            # Optional local PostgreSQL (+ pgAdmin profile)
├── alembic.ini                   # Migration settings (no credentials)
├── frontend/                     # React + TypeScript web console (Vite)
│   └── src/
│       ├── app/                  # App root, routing, preferences & API-status providers
│       ├── pages/                # One component per route
│       ├── components/           # layout/, ui/, charts/, analysis/, history/
│       ├── services/api/         # Central API client, typed endpoints, error model
│       ├── hooks/                # Data fetching (query/mutation), debounce
│       ├── types/api.ts          # Types mirroring the Flask serializers
│       ├── utils/                # Formatting, validation, risk metadata, safe text helpers
│       ├── styles/               # Design tokens, layout, components
│       └── test/                 # Vitest + Testing Library suites and fixtures
├── config.py                     # Environment config
├── run.py                        # Development entry point
├── wsgi.py                       # Production WSGI entry point
├── requirements.txt              # Dependencies
├── .gitignore                    # VCS exclusions
└── README.md                     # This file
```

**Architecture Principles:**
- **Layered separation**: Routes only handle HTTP; services contain logic; models only shape data
- **Testability**: All analysis is pure functions (no side effects)
- **Pluggable persistence**: One history interface, two backends (memory, PostgreSQL); routes and the UI are backend-agnostic
- **AI-optional**: Gracefully degrades when API key is not set

## Installation

**Requirements:** Python 3.11+ (SQLAlchemy 2.1). PostgreSQL 14+ is optional (persistent history).

```bash
# Clone repository
git clone https://github.com/yourusername/phishguard_api.git
cd phishguard_api

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# On Windows:
.venv\Scripts\activate
# On macOS/Linux:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Run the Server

```bash
python run.py
```

Server starts at `http://localhost:5000`. `run.py` and the `flask` CLI load a local `.env` (copy `.env.example`); existing environment variables always win.

### Database (PostgreSQL)

History is kept in memory unless `DATABASE_URL` points at PostgreSQL, so nothing changes for a quick local run. For persistent history:

```bash
docker compose up -d postgres            # or any PostgreSQL 14+ (docs/DATABASE_SETUP.md)
# .env: DATABASE_URL=postgresql://phishguard_app:…@127.0.0.1:5432/phishguard
#       MIGRATION_DATABASE_URL=postgresql://phishguard_owner:…@127.0.0.1:5432/phishguard
flask --app wsgi db upgrade              # create/upgrade the schema
flask --app wsgi db status               # connectivity, schema, pool
python run.py
```

- **Analyses never fail because of storage.** If the database is down, `/api/analyze` and `/api/url-check` still return results (the save failure is logged). `/api/history` and `/api/stats` return `503 STORAGE_UNAVAILABLE`, and `/health/ready` reports the outage.
- **No automatic deletion.** Retention is explicit: `flask --app wsgi history purge --older-than-days 90 --yes`. Without `--yes` it is a dry run.
- **Production** requires `DATABASE_URL` whenever history is enabled, unless `HISTORY_BACKEND=memory` is set explicitly. TLS defaults to `sslmode=require`.

Details: [docs/DATABASE.md](docs/DATABASE.md) (architecture, schema, ER diagram, query plans) · [docs/DATABASE_SETUP.md](docs/DATABASE_SETUP.md) · [docs/DATABASE_OPERATIONS.md](docs/DATABASE_OPERATIONS.md) (migrations, backups, monitoring, recovery).

### API Endpoints

#### POST /api/analyze
Analyze a message for phishing/social-engineering risk.

**Request:**
```json
{
  "message": "URGENT: Verify your PayPal account to avoid suspension. Click here: http://paypal-secure-verify.tk/login"
}
```

**Response:**
```json
{
  "id": "abc123def456...",
  "created_at": "2025-08-26T10:22:10.629Z",
  "overall_score": 85,
  "overall_level": "HIGH",
  "keyword": {
    "score": 45,
    "matches": ["urgent", "verify", "account"]
  },
  "urls": [
    {
      "url": "http://paypal-secure-verify.tk/login",
      "hostname": "paypal-secure-verify.tk",
      "score": 70,
      "level": "HIGH",
      "reasons": [
        "May imitate the Paypal brand without using its official domain.",
        "Domain is 1 character edit(s) away from Paypal's official domain — possible typosquatting.",
        "Contains suspicious terms: verify, login."
      ]
    }
  ],
  "patterns": {
    "score": 40,
    "signals": {
      "Urgency tactics": ["urgent"],
      "Credential requests": ["verify"]
    },
    "explanation": "It pressures the reader to act quickly. It asks for information that could enable account takeover."
  },
  "ai": null,
  "recommendations": [
    "Do not click suspicious links.",
    "Verify the sender independently using a trusted channel — not by replying to the message.",
    "Never share passwords, passcodes, or one-time codes.",
    "Contact the official organization directly through its known website or app.",
    "Open the official website by typing its address yourself instead of using the message link.",
    "Pause before reacting to threats of suspension, fraud, or account closure."
  ]
}
```

The response also carries `"type": "message"`. Each entry in `urls` is a full URL finding (see below).

#### POST /api/url-check
Analyze a single URL **offline**. The server never requests, resolves, or follows the URL, so there is no SSRF surface. `javascript:`, `data:`, `file:` and other non-http(s) schemes, embedded credentials, whitespace and control characters are rejected with `400`.

**Request:**
```json
{ "url": "http://paypal-secure-login.tk/verify" }
```

**Response** (abridged real output; `features` omitted):
```json
{
  "type": "url",
  "id": "9f2c…",
  "created_at": "2026-12-10T18:07:54.177172+00:00",
  "url": "http://paypal-secure-login.tk/verify",
  "normalized_url": "http://paypal-secure-login.tk/verify",
  "hostname": "paypal-secure-login.tk",
  "score": 65,
  "level": "HIGH",
  "classification": "PHISHING",
  "confidence": "medium",
  "signals": [
    { "type": "brand_impersonation", "severity": "HIGH", "weight": 35, "confidence": "high",
      "title": "Possible brand impersonation",
      "description": "A known brand name appears in a hostname outside its configured official domains.",
      "evidence": "paypal in paypal-secure-login.tk", "source": "local_heuristic" }
  ],
  "explanation": "Multiple phishing indicators were detected: …",
  "recommendation": "Do not open the link or enter credentials. Verify the organization through a trusted channel.",
  "reasons": ["…legacy human-readable reasons…"],
  "analysis_version": "url-rules-v2"
}
```

`classification` is `PHISHING`, `SUSPICIOUS` or `UNKNOWN`. `UNKNOWN` means there is too little local evidence either way. It never means "safe". Scans are stored in history when `STORE_ANALYSIS_HISTORY` is enabled.

#### GET /api/history
Recent message analyses and URL scans, newest first. Available only when `ENABLE_HISTORY_ENDPOINTS` is true (it returns `404` otherwise, which is the production default).

| Query param | Values | Default |
|---|---|---|
| `limit` | 1–200 | 50 |
| `offset` | ≥ 0 | 0 |
| `type` | `message` or `url` | all |
| `level` | comma-separated `LOW,MEDIUM,HIGH` | all |
| `q` | literal, case-insensitive text match on message text, URL or hostname (≤ 200 chars) | none |

An invalid `type`, `level` or `q` returns `400 INVALID_INPUT`.

**Response:**
```json
{
  "count": 2,
  "total": 7,
  "offset": 0,
  "limit": 2,
  "results": [ { "type": "url", "id": "…", "...": "…" }, { "type": "message", "id": "…", "...": "…" } ]
}
```

#### GET /api/stats?days=14
Aggregates over stored history. `days` (1–90, default 14) sets the timeline window. The first three keys are the original contract and are unchanged.

```json
{
  "total_analyzed": 3,
  "by_level": { "HIGH": 2, "LOW": 1 },
  "average_score": 48.3,
  "by_type": {
    "message": { "total": 1, "by_level": { "LOW": 0, "MEDIUM": 0, "HIGH": 1 }, "average_score": 80.0 },
    "url":     { "total": 2, "by_level": { "LOW": 1, "MEDIUM": 0, "HIGH": 1 }, "average_score": 32.5 }
  },
  "timeline": {
    "days": 14, "timezone": "UTC",
    "series": [ { "date": "2026-12-10", "total": 3,
                  "by_level": { "LOW": 1, "MEDIUM": 0, "HIGH": 2 },
                  "by_type": { "message": 1, "url": 2 } } ]
  },
  "message_patterns": [ { "category": "Urgency tactics", "count": 1 } ],
  "url_signals": [ { "type": "typosquatting", "title": "Possible typosquatting", "count": 1 } ],
  "url_classifications": { "PHISHING": 1, "SUSPICIOUS": 1, "UNKNOWN": 1 },
  "urls_analyzed": 3,
  "storage": { "backend": "memory", "persistent": false, "max_items": 1000 }
}
```

With PostgreSQL the `storage` block is `{ "backend": "postgresql", "persistent": true, "max_items": null, "retention_days": null }`. There is no item cap; `retention_days` echoes `HISTORY_RETENTION_DAYS` when set.

`url_signals` and `url_classifications` count every URL finding: standalone scans plus links found inside messages. Only score-contributing (`weight > 0`) signals are counted.

#### GET /health
Minimal liveness check: `{"status": "ok"}`. It never touches the database. `/health/live` is an alias.

#### GET /health/ready
Readiness for load balancers and orchestrators:
- `200 {"status": "ready", "checks": {"database": "ok", "schema": "ok"}}` when the database is reachable and migrated.
- `200 {"status": "ready", "checks": {"database": "not_configured"}}` with in-memory history.
- `503 {"status": "not_ready", ...}` with `"database": "unavailable"`, or `"schema": "missing"` / `"outdated"`.

Responses contain no hosts, versions or error text.

## Web Console

The `frontend/` app is a React 19 + TypeScript + Vite single-page application. Every figure and chart it shows comes from the API above; it contains no mock data.

| Page | Route | Data source |
|---|---|---|
| Dashboard | `/` | `/api/stats`, `/api/history` |
| Threat Reports | `/reports` | `/api/stats?days=7…90` (plus JSON export) |
| Message Analyzer | `/analyze` | `POST /api/analyze` |
| URL Scanner | `/scan` | `POST /api/url-check`, recent scans from `/api/history?type=url` |
| Analysis History | `/history` | `/api/history` (filters are kept in the URL, so views can be shared) |
| Settings | `/settings` | Local display preferences, plus backend status from `/health` and `/api/stats` |

**How it connects.** In development the browser calls `/api/*` on the Vite origin, and Vite proxies those calls to Flask (`PHISHGUARD_API_TARGET`, default `http://127.0.0.1:5000`). No CORS configuration is needed. To serve the API from a different origin, set `VITE_API_BASE_URL` at build time and list the console's origin in the backend's `CORS_ORIGINS`. See `frontend/.env.example`.

```bash
cd frontend
npm install
npm run dev        # development server, http://localhost:5173
npm test           # Vitest component and integration tests
npm run lint       # ESLint
npm run build      # type-check + production build into dist/
npm run preview    # serve dist/ locally (same API proxy)
```

For deployment, serve `frontend/dist/` from a static host or reverse proxy that falls back to `index.html` for unknown paths (SPA routing) and routes `/api` and `/health` to the Flask WSGI app.

**Security behavior of the console**
- Never receives or stores API keys; the only `VITE_*` variable is the public API origin.
- Renders submitted messages and URLs as plain text (no `dangerouslySetInnerHTML`), never as clickable links. Offers "Copy defanged" (`hxxps://evil[.]example`) for sharing.
- Warns when text contains bidirectional-override or zero-width characters.
- Sends requests without cookies (`credentials: 'omit'`), with timeouts and an `X-Request-ID`. Error states show the request ID for log correlation.
- Validates input client-side for fast feedback only; the server remains the security boundary.
- Keeps only display preferences in `localStorage`, and validates them on load.
- Risk is never conveyed by color alone, and "Low" is never presented as "safe".

### Enable AI Analysis (Optional)

The system works fully without AI. To enable Claude semantic analysis:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
python run.py
```

When configured, the `ai` field in responses will contain Claude's analysis instead of `null`.

## Testing

Run the full test suite:

```bash
# Backend
python -m pytest -v
python -m pytest --cov=app --cov-report=html   # with coverage

# Backend + real PostgreSQL integration tests (disposable database; name must contain "test")
TEST_DATABASE_URL=postgresql://phishguard_owner:…@127.0.0.1:5432/phishguard_test python -m pytest -v

# Frontend
cd frontend
npm test
npm run lint
npm run build
```

**Test Coverage:**
- ✅ URL extraction (scheme-based and bare domains)
- ✅ URL scoring (IP addresses, length, hyphens, keywords, encoding, impersonation, typosquatting)
- ✅ Keyword detection with word boundaries
- ✅ Behavior pattern categorization
- ✅ Recommendations generation
- ✅ AI layer degradation (when key not set)
- ✅ Overall score logic (max of layers)
- ✅ HTTP routes (error handling, JSON shape, persistence)
- ✅ Request hardening (size limits, rate limiting, CORS allow-list, dangerous URL schemes)
- ✅ Unified history: URL scans recorded, filters, invalid-filter rejection, pagination, privacy flag
- ✅ Statistics: original keys preserved, per-type breakdowns, UTC timeline, indicator counts
- ✅ Edge cases (empty messages, malformed URLs, etc.)
- ✅ Database configuration: PostgreSQL-only URLs, backend selection, production safeguards, TLS settings, no credentials in errors or logs
- ✅ Database outage: analyses still succeed, history and stats return 503, readiness reports the outage (no server required)
- ✅ PostgreSQL integration (real server):
  - the full history/stats contract suite re-run against PostgreSQL
  - persistence across restarts, and byte-identical history responses
  - stats parity with the in-memory store
  - N+1 guard, literal and Unicode-aware search
  - atomic rollback, CHECK constraints and cascades
  - retention purge and CLI, slow-query logging without parameters
  - migration drift, idempotence, guarded downgrade and round trip
- ✅ Frontend: API client error and timeout handling, inert rendering of untrusted content, page flows against mocked API responses

Current: **158 backend tests**: 120 run everywhere, plus 38 PostgreSQL integration tests that are skipped unless `TEST_DATABASE_URL` is set. There are also **52 frontend tests** (`npm test`). All pass.

## Example Results

### Legitimate Email

```
Message: "Hi, your monthly invoice is ready. Log in to your Acme account at acme.com/invoices"

Score: 12 (LOW)
Level: LOW
Reason: "Verify" found in URL; no other suspicious signals.
Recommendation: No significant red flags detected.
```

### Phishing Email

```
Message: "URGENT!!!1 Your Amazon account has been COMPROMISED. CLICK HERE NOW to verify: http://192.168.1.1/login"

Score: 85 (HIGH)
Level: HIGH
Reasons:
  - Urgency language (URGENT)
  - Fear language (COMPROMISED)
  - Credential request (verify)
  - Suspicious URL (IP address, credential keywords)

Recommendations:
  - Do not click the link
  - Contact Amazon directly via official channels
  - Check account directly at amazon.com
  - Never share credentials via link in email
```

## Limitations

⚠️ **This is a heuristic screening tool, not a guarantee.**

- **Keyword-based**: Cannot understand nuance or context. Legitimate marketing emails may trigger false positives.
- **English-focused**: Keywords and patterns optimized for English; performance degrades for other languages.
- **No ML training**: Uses hand-crafted rules, not statistical models. Will miss novel attack techniques.
- **Limited TLD knowledge**: Bare domain detection recognizes ~40 common TLDs, not the complete public suffix list (use `tldextract` in production).
- **Simple domain extraction**: Last-two-labels heuristic; doesn't handle multi-part suffixes like `.co.uk`.
- **No sender verification**: Cannot verify DKIM, SPF, DMARC, or other authentication.
- **Cannot defeat all tricks**: Won't catch encoded payloads, image-based content, or sophisticated social engineering.

**Recommended Use:**
- As a first-pass screening aid
- To educate users about phishing signals
- Alongside email authentication (SPF, DKIM, DMARC)
- With user education and security awareness training
- Never as a replacement for human judgment or official verification

## Future Improvements

- [ ] **Sender Verification**: Validate SPF, DKIM, DMARC headers
- [x] **Database Integration**: PostgreSQL history via SQLAlchemy 2 + Alembic (`docs/DATABASE.md`)
- [ ] **Stats rollups / keyset pagination**: For history beyond ~100k analyses (see `docs/DATABASE_OPERATIONS.md`)
- [ ] **Caching**: Redis caching for repeated URLs
- [x] **Analyst Dashboard**: Web console for analysis, history, and reporting (`frontend/`)
- [ ] **Analyst Verdicts**: Mark analyses as confirmed phishing / false positive
- [ ] **Authentication**: Required before history can be exposed beyond localhost
- [ ] **Batch Analysis**: Analyze multiple messages in one request
- [ ] **Webhook Notifications**: Alert on HIGH-risk findings
- [ ] **Custom Brand Lists**: Allow per-organization brand domains
- [ ] **Multi-language Support**: Expand keyword lists and patterns
- [ ] **Feedback Loop**: Learn from analyst verdicts to tune weights
- [ ] **Browser Extension**: Analyze links before clicking
- [ ] **Public Suffix List**: Integrate `tldextract` for better domain handling

## Technologies Used

- **Python 3.11+** – Core language
- **Flask 3.1** – Web framework
- **Anthropic Claude API** – Optional AI analysis (Haiku 4.5)
- **PostgreSQL + SQLAlchemy 2 + Alembic + psycopg 3** – Persistent history and migrations (optional in development)
- **pytest** – Testing framework
- **stdlib only** – Core analysis (no external dependencies for URL/keyword analysis)
- **React 19 + TypeScript + Vite** – Web console (React Router for navigation; charts are hand-built SVG)
- **Vitest + Testing Library** – Frontend tests

## Security Considerations

- ✅ No API keys or secrets committed to repository (configured via environment variables)
- ✅ .gitignore excludes virtual environment, caches, and environment files
- ✅ URL parsing uses standard library `urllib.parse` with safe fallbacks
- ✅ Input validation on all route endpoints
- ✅ Comprehensive error handling with consistent JSON responses
- ✅ All SQL uses bound parameters (SQLAlchemy); search input is LIKE-escaped and matched literally
- ✅ Least-privilege database roles: the runtime role cannot UPDATE, TRUNCATE or change the schema; migrations use a separate owner role
- ✅ Database URLs, credentials, SQL and driver errors never appear in API responses; logs carry only `host:port/db` and error types, never parameters
- ✅ Analysis never dereferences submitted URLs (no DNS/HTTP/redirects), so there is no SSRF path
- ⚠️ History keeps **full message text** (in process memory, or in PostgreSQL when configured) when `STORE_ANALYSIS_HISTORY` is on (the development default). It is unauthenticated, so keep `ENABLE_HISTORY_ENDPOINTS=false` (the production default) on any shared deployment. Database backups contain the same personal data.
- ⚠️ The rate limiter is per-process and keys on the client address. Behind a reverse proxy, all clients share one address unless the proxy's address handling is configured.

## Contributing

This is a portfolio project. If you're interested in using or extending it:

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## License

MIT License – see LICENSE file

## Author

Created as a Computer Science portfolio project demonstrating:
- Clean code and architecture
- Test-driven development
- Explainability in security systems
- Production-oriented Python development


