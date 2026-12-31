# Architecture

Phishing Guard is one Flask API, one static web console and one PostgreSQL
database. There are no background workers, queues or other services. The
local request analysis runs in the API process without visiting URLs; an
optional configured AI provider may receive requests. Account email delivery
is independently configured. Offline experimental models do not decide runtime
verdicts.

Related: [PROJECT_CLOSEOUT.md](PROJECT_CLOSEOUT.md) (verified engineering handover),
[DEPLOYMENT.md](DEPLOYMENT.md) (how to run it),
[ENVIRONMENT.md](ENVIRONMENT.md) (settings), [SECURITY.md](SECURITY.md)
(threat model), [DATABASE.md](DATABASE.md) (schema),
[ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md) and
[IDENTITY_TRUST.md](IDENTITY_TRUST.md) (database-enforced isolation).

## 1. Components

```mermaid
flowchart LR
    browser([Browser])
    operator([Operator])
    subgraph edge [TLS edge: platform load balancer or reverse proxy]
        tls[HTTPS termination]
    end
    subgraph web [web container: nginx, unprivileged]
        static[Console files<br/>React build]
        proxy[/api and /health proxy<br/>rate limits, body and time limits/]
    end
    subgraph api [api container: Gunicorn + Flask, uid 10001]
        flask[Flask app<br/>auth, CSRF, limits]
        analysis[Analysis pipeline<br/>offline rules]
    end
    db[(PostgreSQL 17<br/>RLS + identity trust)]
    ai[[AI provider<br/>optional, billed]]
    migrate[migrate container<br/>one-off, owner role]

    browser -- HTTPS --> tls --> static
    tls --> proxy -- HTTP, private network --> flask
    flask --> analysis
    flask -- "TLS verify-full<br/>runtime role phishguard_app" --> db
    analysis -. "HTTPS, only if ANTHROPIC_API_KEY is set" .-> ai
    operator --> migrate -- "TLS verify-full<br/>owner role phishguard_owner" --> db
```

| Component | What it is | Holds secrets | State |
|---|---|---|---|
| **web** | nginx serving the Vite production build; proxies `/api/*` and `/health*` to the API on the same origin | none | none |
| **api** | Flask application (app factory `app.create_app`) served by Gunicorn `gthread` workers (`wsgi:app`) | `SECRET_KEY`, `DB_IDENTITY_KEY`, runtime database password, optional AI and SMTP keys | none (rate-limit counters and AI budgets live in PostgreSQL, migration 0005) |
| **PostgreSQL** | analyses, accounts, sessions, audit trail, identity keys, shared rate-limit counters, SOC incidents and events | role passwords, stored identity key | all persistent state |
| **migrate** | the API image run once per operation with the owner's credentials: migrations, identity keys, administrators | owner password | none |
| **AI provider** | optional second opinion on message text | — | external |

Same-origin is a design constraint, not a convenience: sign-in cookies are
`__Host-` prefixed, `SameSite=Lax`, and the CSRF check accepts state-changing
requests only from the API's own origin (plus `CSRF_TRUSTED_ORIGINS`).
A console on a different domain therefore reaches the API through a proxy on
its own domain; see [DEPLOYMENT.md § 2](DEPLOYMENT.md#2-topologies).

## 2. Request path

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant N as nginx (web)
    participant G as Gunicorn worker
    participant F as Flask app
    participant P as PostgreSQL

    B->>N: POST /api/analyze (cookie, Origin, X-CSRF-Token)
    N->>N: per-IP rate limit (analysis zone), 1 MiB body limit
    N->>G: proxy; X-Forwarded-For = client address (replaced, not appended)
    G->>F: WSGI call
    F->>F: ProxyFix (exactly TRUSTED_PROXY_COUNT hops), request ID, size limit
    F->>P: client-network analysis limit (phishguard_limits.take, shared)
    F->>F: endpoint policy: session required, Origin check, CSRF token
    F->>P: per-account analysis limit (USER_RATE_LIMIT, shared)
    F->>F: analysis: URL extraction (linear time), URL and message signals, scoring
    opt ANTHROPIC_API_KEY set
        F->>P: reserve one AI call: global minute, global day, per-account day (all or none)
    end
    opt the reservation succeeded
        F-->>F: provider call with truncated text, REQUEST_TIMEOUT
    end
    F->>P: BEGIN; signed identity (HMAC) set for the transaction; INSERT analysis
    P->>P: RLS policies verify the signature and the owner of each row
    P-->>F: COMMIT
    F-->>B: JSON result + security headers
```

Every response gets a request ID that appears in nginx's access log and the
API's JSON log line (`request_completed`), so one request can be followed
across both.

## 3. The API process

```text
wsgi.py ─► app.create_app()                  app/__init__.py
            ├─ config: get_config() + validate()   config.py (production refuses unsafe settings)
            ├─ JSON logging, allow-listed fields
            ├─ history store: PostgreSQL or memory app/db, app/services/history_service.py
            ├─ request security: limits, rate limiting, headers   app/security.py
            ├─ auth: sessions, CSRF, endpoint policies             app/auth/
            ├─ ProxyFix when TRUSTED_PROXY_COUNT > 0
            ├─ blueprints                                          app/routes/
            │    health, analyze, url-check, history, stats, samples,
            │    auth, account and admin (only with accounts enabled)
            ├─ error handlers: JSON errors, no stack traces to clients
            └─ CLI: flask db …, flask users …, flask auth …, flask history …
```

Analysis services (`app/services/`):

| Module | Role |
|---|---|
| `url_analyzer.py` | extracts URLs from text in linear time (capped at 100 per message); typosquatting checks |
| `url_intelligence.py` | URL structure signals: IP hosts, encodings, suspicious TLDs, lookalikes; parses, never fetches |
| `brand_intelligence.py` | brand impersonation signals |
| `phishing_analyzer.py` | message signals in English, Modern Standard Arabic, Gulf dialect and Arabizi: normalisation, seven tactic categories, language detection, recommendation codes ([ARABIC_DETECTION.md](ARABIC_DETECTION.md)) |
| `threat_classifier.py` | combines signals into a risk score and level; optional AI layer with budget and input caps |

`app/demo/` holds the synthetic demo and evaluation dataset. `GET /api/samples`
returns its demo samples as text only (same permission as analysis); a sample
is analysed only through the ordinary endpoints, so the demo has no path around
authentication, rate limits or the AI budget ([DEMO.md](DEMO.md)).

The console (`frontend/`) explains results in English or Arabic from the
stable codes in each result (categories, recommendations, evidence
assessment) and never translates analysed content; see `frontend/README.md`.

No analysis step resolves DNS, follows a redirect or fetches a URL: the
tests patch the socket layer to fail and the analysis still succeeds. Server
side request forgery therefore has no path through the analysis
([SECURITY.md](SECURITY.md)).

## 4. Data and trust boundaries

```mermaid
flowchart TB
    subgraph public [Internet: untrusted]
        client([Any client])
    end
    subgraph platform [Hosting platform private network]
        nginx[web: nginx]
        app[api: Flask]
    end
    subgraph database [Database: private, TLS only]
        rls{{RLS policies + HMAC verification}}
        tables[(analyses, users, sessions,<br/>audit_events, identity_keys)]
    end
    client -- "only HTTPS 443 at the edge" --> nginx
    nginx -- "only /api, /health" --> app
    app -- "runtime role: no DDL, no UPDATE on analyses,<br/>identity changes only through signed functions" --> rls --> tables
```

- The runtime role cannot read or write rows without a valid per-request
  signature made with `DB_IDENTITY_KEY`. A leaked runtime password alone
  does not expose other users' analyses.
- The owner role is used only by the operator container, never by the
  serving API.
- Neither the API nor the console stores secrets in the image or the
  browser bundle; `VITE_*` values are public by definition.

## 5. Images and environments

| | Development | Production-like (`docker-compose.prod.yml`) | Production |
|---|---|---|---|
| API server | `python run.py` (Werkzeug, 127.0.0.1) | Gunicorn in the API image | same image |
| Console | `npm run dev` (Vite, proxy to :5000) | nginx image | same image, behind TLS |
| Database | `docker-compose.yml` or any PostgreSQL ≥ 14 | PostgreSQL 17, TLS-only TCP, no published port | managed PostgreSQL with TLS, backups, PITR |
| `APP_ENV` | `development` | `production` | `production` |
| Secrets | `.env` (git-ignored) | `.env.production` (git-ignored) | platform secret store |

Images: `Dockerfile` (API: Python 3.14 slim, hash-locked wheels, root-owned
code, uid 10001, read-only root filesystem in compose) and
`frontend/Dockerfile` (Node build stage, nginx-unprivileged runtime). Base
images are pinned by digest; Dependabot proposes updates.

## 6. Scaling model and its limits

- **Horizontal:** the API keeps no state between requests. Rate-limit
  counters and AI budgets are shared through PostgreSQL (migration 0005), so
  every limit holds across all workers and instances. The nginx limits hold
  per nginx instance. Details and the Redis comparison are in
  [SCALABILITY.md](SCALABILITY.md).
- **Database connections:** `instances × WEB_CONCURRENCY × (DB_POOL_SIZE +
  DB_MAX_OVERFLOW)` must stay below the server's connection limit.
- **CPU:** analysis is pure Python and CPU bound; Argon2id sign-ins are CPU
  and memory bound (64 MiB each by default).
- **Failure behaviour:** if PostgreSQL is unreachable, limited endpoints
  answer 503 and AI is skipped (fail closed). A server that vanishes without
  closing connections is detected in about 10 s. A worker that exits has its
  metrics folded into per-instance archive files.
  [OBSERVABILITY.md](OBSERVABILITY.md) and
  [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md) cover operations.
- **Measured:** short load runs against the production-like stack on a CI
  runner are in [PERFORMANCE.md](PERFORMANCE.md). They describe that
  machine, not a production environment. No production capacity is claimed.

## 7. Operations components

| Component | Purpose | Where |
|---|---|---|
| `/metrics` | Prometheus exposition, summed over Gunicorn workers; bearer token (`METRICS_TOKEN`), never proxied by nginx | `app/observability.py`, [OBSERVABILITY.md](OBSERVABILITY.md) |
| Backups | `pg_dump` as the owner, encrypted to a public key, verified, restorable into a scratch database | `scripts/backup/`, [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md) |
| Load tests | Locust against the local stack with a fake AI provider and fault injection | `loadtest/`, [PERFORMANCE.md](PERFORMANCE.md) |
