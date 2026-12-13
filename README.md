<div align="center">

# Phishing Guard

**Explainable phishing and social-engineering detection for messages and URLs, with first-class Arabic support.**

[![CI](https://github.com/abdullah2nova/phishing-detector/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abdullah2nova/phishing-detector/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/release-1.0.0--rc.1-informational.svg)](CHANGELOG.md)
[![Backend coverage](https://img.shields.io/badge/backend%20coverage-92%25-brightgreen.svg)](#testing)
[![Tests](https://img.shields.io/badge/tests-601%20backend%20%C2%B7%20130%20frontend-brightgreen.svg)](#testing)
<br>
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](requirements.txt)
[![Flask](https://img.shields.io/badge/Flask-3.1-000000.svg?logo=flask&logoColor=white)](requirements.txt)
[![React](https://img.shields.io/badge/React-19-61DAFB.svg?logo=react&logoColor=black)](frontend/package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-6-3178C6.svg?logo=typescript&logoColor=white)](frontend/package.json)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1.svg?logo=postgresql&logoColor=white)](docs/DATABASE.md)

[Overview](#overview) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Quick start](#quick-start) · [API](#api-endpoints) · [Testing](#testing) · [Security](#security-considerations) · [Roadmap](#future-improvements) · [العربية](#نظرة-عامة-بالعربية)

<img src="docs/images/dashboard.png" alt="Phishing Guard security overview dashboard" width="900">

</div>

## Overview

Phishing Guard is a full-stack platform that screens messages and links for phishing and social engineering, and explains every verdict. A Flask API combines layered, offline rule-based heuristics with an optional AI second opinion; a React + TypeScript analyst console is used to investigate messages and URLs, review history and report on trends. With PostgreSQL it adds accounts, server-side sessions, three roles, per-user history enforced by row-level security, and an append-only audit log.

| | |
|---|---|
| **Explainable by design** | Every score lists the indicators, matched evidence and points that produced it. No black-box verdicts. |
| **Arabic-aware** | Detects social-engineering language in Modern Standard Arabic, Gulf dialect and Arabizi, recognises Saudi and Gulf brands, and ships a full right-to-left Arabic interface. |
| **Safe by construction** | Submitted URLs are never fetched (no DNS, HTTP or redirects), untrusted text is rendered inert, and isolation is enforced inside the database as well as the application. |
| **Production-minded** | Hash-pinned dependencies, unprivileged read-only containers, Prometheus metrics, encrypted backups with verified restores, load tests with fault injection, and CI that requires every test to run. |

## Screenshots

| Message analysis (Gulf-dialect sample) | URL scan (brand impersonation) |
|---|---|
| <img src="docs/images/message-analysis.png" alt="Message analysis result for a Gulf-dialect phishing sample, scored 90/100 with each detected tactic" width="440"> | <img src="docs/images/url-scanner.png" alt="URL scan result showing possible brand impersonation and credential terms, scored 65/100" width="440"> |

<p align="center">
  <img src="docs/images/dashboard-arabic-light.png" alt="Arabic right-to-left dashboard in the light theme" width="900"><br>
  <sub>Arabic right-to-left interface, light theme. All figures are live results from the bundled synthetic samples.</sub>
</p>

## Quick start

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

For Linux/macOS, PostgreSQL, Docker and the production-like stack, see [Installation](#installation), [Database (PostgreSQL)](#database-postgresql) and [Deployment](#deployment). A five-step guided demo is available at `/demo` in the console ([docs/DEMO.md](docs/DEMO.md)).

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

- **Explainable Detection** – Every score includes specific, human-readable reasons
- **Layered Analysis** – Keyword, URL, pattern, and optional AI layers
- **Brand Protection** – Detects brand impersonation and typosquatting
- **Punycode Detection** – Identifies homograph attacks via internationalized domains
- **Typosquatting** – Edit-distance matching against known brands
- **Optional AI** – Calls Claude Haiku 4.5 when API key is configured; works perfectly without it
- **RESTful API** – JSON-based message and URL analysis endpoints
- **History Tracking** – Message analyses *and* URL scans, filterable by type, risk level, and text. Persistent in **PostgreSQL** when `DATABASE_URL` is set; in-memory otherwise (see [Database](#database-postgresql))
- **Reporting Data** – `/api/stats` provides per-type breakdowns, a daily timeline, tactic and indicator counts
- **Accounts and Access Control** – Registration, sign-in, password reset and email confirmation. Argon2id password hashing, server-side sessions in HttpOnly cookies with CSRF protection, roles `user` / `analyst` / `admin` with deny-by-default permissions, per-user history and an append-only audit log (see [Accounts and sign-in](#accounts-and-sign-in))
- **Database-Enforced Isolation** – PostgreSQL row-level security repeats every ownership check inside the database, so a query that forgets its filter still returns only the caller's rows. The application connects as a restricted role that cannot delete history, change the schema or switch the policies off (see [docs/ROW_LEVEL_SECURITY.md](docs/ROW_LEVEL_SECURITY.md))
- **Signed Database Identity** – Every identity the database trusts carries an HMAC signature bound to one connection and one transaction, and every account change goes through narrow database functions. Someone who steals the runtime role's password, or injects SQL outside a request, cannot claim to be another user, read other sessions, or change roles (see [docs/IDENTITY_TRUST.md](docs/IDENTITY_TRUST.md))
- **Analyst Web Console** – Dashboard, Message Analyzer, URL Scanner, History, Threat Reports, Settings, plus sign-in, account and administration pages (see [Web console](#web-console))
- **Production-Ready Architecture** – Clean separation of concerns, error handling, type hints

## Architecture

```mermaid
flowchart LR
    user([Analyst browser])
    subgraph console [Web console: React 19 + TypeScript]
        ui[Dashboard · Analyzer · URL Scanner<br/>History · Reports · Admin]
    end
    subgraph api [Flask API: Gunicorn]
        guard[Auth · CSRF · rate limits<br/>access policy on every route]
        subgraph pipeline [Offline analysis pipeline]
            kw[Keyword scoring]
            url[URL intelligence<br/>brands · typosquatting · punycode]
            pat[Social-engineering patterns<br/>English · Arabic · Gulf · Arabizi]
        end
        ai[Optional AI layer]
    end
    db[(PostgreSQL 17<br/>row-level security<br/>signed identity)]
    llm[[Anthropic API<br/>only if a key is set]]

    user -- HTTPS --> ui -- "/api (same origin)" --> guard
    guard --> kw & url & pat
    guard -.-> ai -.-> llm
    guard -- "restricted runtime role" --> db
```

The overall score is the highest of the layer scores, and every layer reports the evidence behind its points. Component responsibilities, the request path, trust boundaries and scaling limits are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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

| Category | Weight | Examples (English · Arabic · Arabizi) |
|----------|--------|----------|
| Urgency tactics | 20 | "immediately", "within 24 hours" · "عاجل", "خلال 24 ساعة", "ضروري" · "3ajel" |
| Fear tactics | 20 | "suspended", "legal action" · "تم تعليق حسابك", "غرامة", "بينقفل" · "eqaf" |
| Credential requests | 20 | "password", "one-time code" · "رمز التحقق", "الرقم السري", "عطني الكود" · "el code" |
| Financial requests | 20 | "wire transfer", "gift card" · "تحويل", "رسوم", "بيانات البطاقة" · "7awel" |
| Social engineering indicators | 20 | "click", "keep confidential" · "اضغط", "حدث بياناتك", "عبر الرابط" · "edghat" |
| Prize or job lures | 20 | "you have won", "work from home" · "فزت", "جائزة", "عمل من المنزل" · "fozt" |
| Impersonation indicators | 10 | "customs", "help desk" · "منصة أبشر", "البريد السعودي", "الجمارك" |

Text is normalised before matching (diacritics, tatweel, letter variants, Arabic-Indic digits, invisible characters), and Arabic terms match with attached prefixes and suffixes. How the Arabic rules work and what they score on the synthetic evaluation set: [docs/ARABIC_DETECTION.md](docs/ARABIC_DETECTION.md).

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
phishing-detector/
├── app/                          # Application package
│   ├── __init__.py               # Flask app factory, error handlers
│   ├── routes/                   # HTTP layer (request/response only)
│   │   ├── analyze_routes.py     # POST /api/analyze
│   │   ├── url_routes.py         # POST /api/url-check
│   │   ├── history_routes.py     # GET /api/history, /api/history/<id>
│   │   ├── stats_routes.py       # GET /api/stats
│   │   ├── auth_routes.py        # /api/auth/*: register, sign in and out, reset, verify
│   │   ├── account_routes.py     # /api/account/*: profile, password, own sessions
│   │   ├── admin_routes.py       # /api/admin/*: users, audit log, settings
│   │   ├── health_routes.py      # GET /health, /health/live, /health/ready
│   │   └── index_routes.py       # GET / (status page)
│   ├── auth/                     # Identity and access (when sign-in is enabled)
│   │   ├── policy.py             # Per-route access policy and CSRF checks (deny by default)
│   │   ├── permissions.py        # Roles and the permissions each one grants
│   │   ├── access.py             # History and stats scopes; audit of cross-user reads
│   │   ├── accounts.py           # Registration, sign-in, lockout, reset, verification
│   │   ├── sessions.py           # Server-side session store and cookie handling
│   │   ├── identity_store.py     # Calls the signed account functions (migration 0004)
│   │   ├── passwords.py          # Argon2id hashing, rehash on sign-in, password policy
│   │   ├── tokens.py             # Session, link and CSRF tokens (only hashes are stored)
│   │   ├── admin.py, audit.py    # User administration guard rails; the audit trail
│   │   ├── mail.py               # Email providers: none, file (development), smtp
│   │   └── cli.py                # flask users … / flask auth cleanup
│   ├── services/                 # Business logic
│   │   ├── url_analyzer.py       # URL extraction from message text (+ legacy URL scorer)
│   │   ├── url_intelligence.py   # Offline URL engine: normalize → features → signals → score
│   │   ├── brand_intelligence.py # Brand-domain reference, impersonation & typosquatting
│   │   ├── phishing_analyzer.py  # Message-level analysis
│   │   ├── threat_classifier.py  # Orchestrator + AI integration
│   │   └── history_service.py    # Backend selection, in-memory store, outage-safe saving
│   ├── db/                       # PostgreSQL persistence (SQLAlchemy 2 + psycopg 3)
│   │   ├── models.py             # Tables, CHECK constraints, indexes
│   │   ├── account_models.py     # Users, sessions, one-time tokens, audit events, settings
│   │   ├── history_repository.py # PostgresHistoryStore: SQL filtering, search, stats, purge
│   │   ├── engine.py             # Pool, timeouts, sessions, identity context hook, health and RLS probes
│   │   ├── context.py            # Row-level security identity: validated, transaction-scoped settings
│   │   ├── assertions.py         # HMAC identity assertions and capabilities, bound to a transaction
│   │   ├── identity_keys.py      # Install, list and retire identity keys (schema owner)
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
│   ├── test_auth_unit.py         # Identity units: passwords, tokens, permission matrix, route policies
│   ├── test_auth_api.py          # Sign-in, sessions, CSRF, reset, verification (PostgreSQL)
│   ├── test_authorization.py     # RBAC matrix, escalation attempts, admin guard rails (PostgreSQL)
│   ├── test_data_isolation.py    # Per-user history and stats, IDOR, legacy records (PostgreSQL)
│   ├── test_identity_migration.py # Migration 0002: data kept, grants, guarded downgrade (PostgreSQL)
│   ├── test_ownership_contract.py # History store ownership contract, architecture rules, BOLA by role
│   ├── test_concurrency.py       # Multi-threaded races: reset links, lockout, admin guard rails (PostgreSQL)
│   ├── test_database_context.py  # RLS identity rules, access modes, architecture rules (no server needed)
│   ├── test_row_level_security.py # RLS attacks as the real runtime role: SQL, roles, pooling, escalation (PostgreSQL)
│   ├── test_rls_migration.py     # Migration 0003: rows kept, policies, grants, reversible (PostgreSQL)
│   ├── test_identity_trust.py    # Forged and replayed identities, account functions, keys, as the runtime role (PostgreSQL)
│   ├── test_identity_trust_migration.py # Migration 0004: data kept, hardening, guarded downgrade (PostgreSQL)
│   ├── pg_support.py             # Shared PostgreSQL test helpers
│   └── conftest.py               # Keeps tests away from any configured DATABASE_URL
├── migrations/                   # Alembic environment and versioned migrations
├── docker/postgres/initdb/       # Role/database bootstrap (used by Docker and native setups)
├── docs/                         # Database, authentication, authorization, security and operations guides
├── docker-compose.yml            # Optional local PostgreSQL (+ pgAdmin profile)
├── alembic.ini                   # Migration settings (no credentials)
├── frontend/                     # React + TypeScript web console (Vite)
│   └── src/
│       ├── app/                  # App root, routing and route guards; preferences, API-status and auth providers
│       ├── pages/                # One component per route (auth/, account/ and admin/ for identity pages)
│       ├── components/           # layout/, ui/, charts/, analysis/, history/, auth/, forms/, admin/
│       ├── services/api/         # Central API client, typed endpoints, error model
│       ├── hooks/                # Data fetching (query/mutation), debounce
│       ├── types/                # api.ts and auth.ts mirror the Flask serializers
│       ├── utils/                # Formatting, validation, risk metadata, safe text helpers
│       ├── styles/               # Design tokens, layout, components
│       └── test/                 # Vitest + Testing Library suites and fixtures
├── config.py                     # Environment config
├── run.py                        # Development entry point (refuses APP_ENV=production)
├── wsgi.py                       # Production WSGI entry point (gunicorn wsgi:app)
├── gunicorn.conf.py              # Production server settings
├── requirements.txt              # Runtime dependencies (pinned)
├── requirements-dev.txt          # Runtime + test tools
├── requirements*.lock            # Hash-locked install sets used by Docker and CI
├── Dockerfile                    # API image: Gunicorn, non-root, hash-locked wheels
├── frontend/Dockerfile           # Console image: Vite build served by unprivileged nginx (+ /api proxy)
├── docker-compose.yml            # Development: PostgreSQL only (+ optional pgAdmin)
├── docker-compose.prod.yml       # Production-like local stack (TLS-only PostgreSQL, API, console)
├── docker/                       # PostgreSQL bootstrap and pg_hba, local test certificates script
├── .github/                      # CI workflow, smoke test, Dependabot
├── docs/                         # Architecture, deployment, environment, database, security
├── .gitignore                    # VCS exclusions
└── README.md                     # This file
```

**Architecture Principles:**
- **Layered separation**: Routes only handle HTTP; services contain logic; models only shape data
- **Testability**: All analysis is pure functions (no side effects)
- **Pluggable persistence**: One history interface, two backends (memory, PostgreSQL); routes and the UI are backend-agnostic
- **Deny by default**: Every route declares who may call it, in one place; a route without a declaration is refused
- **AI-optional**: Gracefully degrades when API key is not set

## Installation

**Requirements:** Python 3.11+ (SQLAlchemy 2.1); CI and the Docker image use Python 3.14, for which the lock files are generated. PostgreSQL 14+ is optional (persistent history). Node.js 24 for the console.

```bash
# Clone repository
git clone https://github.com/abdullah2nova/phishing-detector.git
cd phishing-detector

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# On Windows:
.venv\Scripts\activate
# On macOS/Linux:
source .venv/bin/activate

# Install dependencies (runtime + test tools). Docker and CI install the
# hash-locked equivalent: pip install --require-hashes -r requirements-dev.lock
pip install -r requirements-dev.txt
```

## Usage

### Run the Server

```bash
python run.py
```

Server starts at `http://127.0.0.1:5000` (loopback only; set `HOST` to change it). This is Werkzeug's development server: `run.py` refuses `APP_ENV=production`. Production runs `gunicorn wsgi:app` with [gunicorn.conf.py](gunicorn.conf.py) (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)). `run.py` and the `flask` CLI load a local `.env` (copy `.env.example`); existing environment variables always win.

### Database (PostgreSQL)

History is kept in memory unless `DATABASE_URL` points at PostgreSQL, so nothing changes for a quick local run. For persistent history:

```bash
docker compose up -d postgres            # or any PostgreSQL 14+ (docs/DATABASE_SETUP.md)
# .env: DATABASE_URL=postgresql://phishguard_app:…@127.0.0.1:5432/phishguard
#       MIGRATION_DATABASE_URL=postgresql://phishguard_owner:…@127.0.0.1:5432/phishguard
flask --app wsgi db upgrade              # create/upgrade the schema
flask --app wsgi db identity-key install # once per key, as the schema owner (needs DB_IDENTITY_KEY)
flask --app wsgi db status               # connectivity, schema, row security, identity trust, pool
python run.py
```

- **Analyses never fail because of storage.** If the database is down, `/api/analyze` and `/api/url-check` still return results (the save failure is logged). `/api/history` and `/api/stats` return `503 STORAGE_UNAVAILABLE`, and `/health/ready` reports the outage.
- **No automatic deletion.** Retention is explicit: `flask --app wsgi history purge --older-than-days 90 --yes`. Without `--yes` it is a dry run. The purge deletes as the owner role (`MIGRATION_DATABASE_URL`), because the runtime role cannot delete history, and it is audited.
- **Row-level security** (migration `0003`) limits every query on stored analyses to the rows the caller may see, checked against a live session and the account's current role. `flask db status` must show `row security: enforced`.
- **Identity trust** (migration `0004`) makes the database check an HMAC signature on every identity before the policies use it, and routes every change to accounts, sessions, roles and settings through `SECURITY DEFINER` functions. The runtime role has no direct write on those tables and cannot read password hashes. It needs `DB_IDENTITY_KEY`, installed once with `flask db identity-key install`; `flask db status` must show `identity trust: enforced`. Without the key, the database refuses sign-in and workspace history (fails closed), and production refuses to start. It does not protect against someone who holds the key or the owner role: see [docs/IDENTITY_TRUST.md](docs/IDENTITY_TRUST.md).
- **Production** requires `DATABASE_URL` whenever history is enabled, unless `HISTORY_BACKEND=memory` is set explicitly. TLS defaults to `sslmode=require`; modes that allow plaintext (`disable`, `allow`, `prefer`) are refused, and `verify-full` is recommended ([docs/ENCRYPTION.md](docs/ENCRYPTION.md)).

Details: [docs/DATABASE.md](docs/DATABASE.md) (architecture, schema, ER diagram, query plans) · [docs/DATABASE_SETUP.md](docs/DATABASE_SETUP.md) · [docs/DATABASE_OPERATIONS.md](docs/DATABASE_OPERATIONS.md) (migrations, backups, monitoring, recovery) · [docs/ROW_LEVEL_SECURITY.md](docs/ROW_LEVEL_SECURITY.md) (policies, privileges, trust boundary) · [docs/IDENTITY_TRUST.md](docs/IDENTITY_TRUST.md) (signed identity, account functions, key rotation).

### Accounts and sign-in

Sign-in follows the history store unless `AUTH_ENABLED` says otherwise. Accounts live in PostgreSQL, so there is no sign-in with in-memory history.

| Setup | Sign-in | What the console shows |
|---|---|---|
| No `DATABASE_URL` (in-memory history) | off | One local workspace, as before. Keep it on localhost |
| `DATABASE_URL` set, `AUTH_ENABLED` unset or `true` | on | A sign-in page. Each user sees only their own analyses |
| `DATABASE_URL` set, `AUTH_ENABLED=false` | off | A local workspace with persistent history. Production refuses the history endpoints in this mode |

Turning it on for a database that already holds history:

```bash
flask --app wsgi db upgrade                                          # migrations 0002-0004: identity tables, row security, identity trust
flask --app wsgi db identity-key install                             # installs DB_IDENTITY_KEY (schema owner)
flask --app wsgi users create-admin --email security-lead@example.com # prompts for the password; runs as the schema owner
```

- **No default administrator** and no default password. The first one is created from the command line.
- **New accounts always get the `user` role.** Administrators promote people to `analyst` or `admin`. Close registration with `REGISTRATION_OPEN=false`, or at runtime under Settings → Access control.
- **Existing analyses stay unowned.** They are not handed to the first account that registers. Only administrators can see them.
- **Email is optional.** Without a provider, registration signs people in directly, and administrators issue password reset links with `flask --app wsgi users reset-link EMAIL`.

Details: [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) (sign-in, sessions, CSRF, email, API reference) · [docs/AUTHORIZATION.md](docs/AUTHORIZATION.md) (roles, permissions, data isolation) · [docs/SECURITY.md](docs/SECURITY.md) (threat model, controls, residual risks) · [docs/ENCRYPTION.md](docs/ENCRYPTION.md) (password hashing, TLS, at-rest and backup encryption, key management) · [docs/ACCOUNT_OPERATIONS.md](docs/ACCOUNT_OPERATIONS.md) (operator runbook).

### API Endpoints

> **With sign-in enabled**, every `/api` endpoint except `/api/auth/*` needs a session, and the user's role must grant that endpoint's permission. Otherwise the answer is `401 AUTH_REQUIRED` or `403 FORBIDDEN`. State-changing requests also need the `X-CSRF-Token` header and a same-origin `Origin` (`403 CSRF_FAILED`). The examples below show the local workspace. The identity endpoints (`/api/auth`, `/api/account`, `/api/admin`) are listed in [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) and [docs/AUTHORIZATION.md](docs/AUTHORIZATION.md).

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

The response also carries `"type": "message"`. Each entry in `urls` is a full URL finding (see below). Fields added in `message-rules-v3` (records stored by earlier versions lack them):

| Field | Meaning |
|---|---|
| `language` | `ar`, `en`, `mixed`, `arabizi` or `unknown` (script mix; see docs/ARABIC_DETECTION.md) |
| `patterns.categories` | Active categories: `code`, `name`, `weight`, matched `terms`, `explanation` |
| `recommendation_codes` | One stable code per entry of `recommendations`, for translation |
| `assessment.basis` | `indicators` or `no_indicators` |
| `assessment.confirmed_malicious` | Always `false`: every finding is an indicator, and PhishGuard has no source that confirms maliciousness |
| `assessment.statement_code` | `indicators_not_proof` or `no_indicators_not_proof_of_safety` |
| `assessment.confidence` / `confidence_source` | The AI model's confidence and `ai_model`, or both `null`: the rule layers produce no calibrated confidence |
| `analysis.version` | `message-rules-v3` |

URL findings add `confidence_basis: "deterministic_signals"`; their `confidence` counts independent rule signals and is not a model probability. `/api/url-check` responses add the same `assessment` object.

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
  "analysis_version": "url-rules-v3"
}
```

`classification` is `PHISHING`, `SUSPICIOUS` or `UNKNOWN`. `UNKNOWN` means there is too little local evidence either way. It never means "safe". Scans are stored in history when `STORE_ANALYSIS_HISTORY` is enabled.

#### GET /api/samples
The guided demo's synthetic samples (messages and URLs, each with `id`, `kind`, `label`, `scenario`, `language`, `title.en`/`title.ar` and `text`), plus the dataset's `name`, `version`, `synthetic: true` and `notice`. Needs the same permission as `POST /api/analyze`. It only returns text: analysing a sample goes through `/api/analyze` or `/api/url-check` with the usual authentication, rate limits and AI budget. The labels say what each text was written to represent; they are never presented as detection results.

#### GET /api/history
Recent message analyses and URL scans, newest first. Available only when `ENABLE_HISTORY_ENDPOINTS` is true (it returns `404` otherwise, which is the production default).

| Query param | Values | Default |
|---|---|---|
| `limit` | 1–200 | 50 |
| `offset` | ≥ 0 | 0 |
| `type` | `message` or `url` | all |
| `level` | comma-separated `LOW,MEDIUM,HIGH` | all |
| `q` | literal, case-insensitive text match on message text, URL or hostname (≤ 200 chars) | none |
| `scope` | `mine`. Administrators may also ask for `all` (every user's records) or `legacy` (records with no owner); both are audited | `mine` |

An invalid `type`, `level`, `q` or `scope` returns `400 INVALID_INPUT`. A `scope` the caller's role does not allow returns `403 FORBIDDEN`. With sign-in enabled, `mine` means the caller's own analyses.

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

#### GET /api/history/&lt;id&gt;
One record by ID, in the same shape as a `results` item. Callers get their own records; administrators may open any record, and each such read is audited. Anything else is `404 NOT_FOUND`, whether or not the ID exists, so IDs cannot be probed.

#### GET /api/stats?days=14
Aggregates over stored history. `days` (1–90, default 14) sets the timeline window. `scope` is `mine` (default) or `all`. `all` gives organization-wide counts and needs the analyst or administrator role; it carries no message content. The first three keys are the original contract and are unchanged.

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
- `200 {"status": "ready", "checks": {"database": "ok", "schema": "ok"}}` when the database is reachable and migrated. With `DB_REQUIRE_ROW_SECURITY` (on by default in production) the checks also include `"row_security": "enforced"`, and anything else makes the API not ready.
- `200 {"status": "ready", "checks": {"database": "not_configured"}}` with in-memory history.
- `503 {"status": "not_ready", ...}` with `"database": "unavailable"`, or `"schema": "missing"` / `"outdated"`.

Responses contain no hosts, versions or error text.

## Web Console

The `frontend/` app is a React 19 + TypeScript + Vite single-page application. Every figure and chart it shows comes from the API above; it contains no mock data.

| Page | Route | Data source |
|---|---|---|
| Dashboard | `/` | `/api/stats`, `/api/history` |
| Threat Reports | `/reports` | `/api/stats?days=7…90` (plus JSON export) |
| Message Analyzer | `/analyze` | `POST /api/analyze`; synthetic samples from `/api/samples` |
| URL Scanner | `/scan` | `POST /api/url-check`, recent scans from `/api/history?type=url`; synthetic samples from `/api/samples` |
| Guided demo | `/demo` | Five samples from `/api/samples`, each analysed live through `/api/analyze` or `/api/url-check` ([docs/DEMO.md](docs/DEMO.md)) |
| Analysis History | `/history` | `/api/history` (filters are kept in the URL, so views can be shared) |
| Settings | `/settings` | Local display preferences (language, theme, time zone, page size, refresh), backend status from `/health` and `/api/stats`, sign-in status; registration on/off for administrators |
| Sign in · Register | `/login`, `/register` | `/api/auth/login`, `/api/auth/register` |
| Password recovery · Email confirmation | `/forgot-password`, `/reset-password`, `/verify-email` | `/api/auth/*`. Links carry their token after `#`, which browsers never send to a server; the console removes it from the address bar |
| Profile · Password & security · Sessions | `/account`, `/account/security`, `/account/sessions` | `/api/account/*` |
| User Management | `/admin/users` | `/api/admin/users` (administrators) |
| Audit Log | `/admin/audit` | `/api/admin/audit` (administrators) |

**Languages and themes.** The console is available in English (left to right) and Arabic (right to left), chosen in Settings; the default follows the browser language. Analysis results are explained in the chosen language from the backend's stable codes; analysed text, URLs, matched terms and AI output are always shown as received. The administrator pages (user management, audit log, access control) are English-only. Dark, light and system themes are available.

The identity pages appear only when sign-in is enabled. Each navigation item and action is shown only to roles that can use it. That is a convenience: the server checks every permission again.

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
- In the local workspace, sends requests without cookies (`credentials: 'omit'`). With sign-in enabled, sends the HttpOnly session cookie to its own origin only (`credentials: 'same-origin'`) and keeps the CSRF token in memory. Session tokens and CSRF tokens never touch `localStorage`. Every request has a timeout and an `X-Request-ID`; error states show the request ID for log correlation.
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

## Deployment

Production runs two images behind an HTTPS edge: the API (`Dockerfile`,
Gunicorn as an unprivileged user) and the console (`frontend/Dockerfile`,
nginx serving the build and proxying `/api` on the same origin), with a
managed PostgreSQL. `docker-compose.prod.yml` runs the same images locally
with every production check on. Phishing Guard has not been deployed
publicly yet; see the open items before a launch.

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | components, request path, trust boundaries, scaling limits |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | topologies, first deployment, releases, the production-like stack, launch checklist |
| [docs/ENVIRONMENT.md](docs/ENVIRONMENT.md) | every setting, defaults, what production refuses |
| [docs/DATABASE_OPERATIONS.md](docs/DATABASE_OPERATIONS.md) | new database, migrations, backups, rotation, disaster recovery |
| [docs/HOSTING.md](docs/HOSTING.md) | hosting options and monthly cost estimates (USD and SAR) |
| [docs/SECURITY.md](docs/SECURITY.md) | threat model, controls, residual risks |
| [docs/SCALABILITY.md](docs/SCALABILITY.md) | shared rate limits and AI budgets, PostgreSQL vs Redis, connections, adding instances |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | load-testing method, scenarios, fault injection, measured results |
| [docs/OBSERVABILITY.md](docs/OBSERVABILITY.md) | logs, correlation IDs, Prometheus metrics, recommended alerts |
| [docs/DISASTER_RECOVERY.md](docs/DISASTER_RECOVERY.md) | encrypted backups, verified restores, RPO/RTO, the rehearsal |

**Continuous integration** ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs on every push and pull request: the backend suite against PostgreSQL 17 (no skips allowed), migration checks, `pip-audit`, the frontend tests, type check, lint, build and `npm audit`, a gitleaks scan of the full history, hadolint, both image builds, a smoke test of the production-like stack, a backup and restore rehearsal, and short load tests with fault injection against a fake AI provider. It deploys nothing and needs no repository secrets. Longer benchmarks run only by hand ([.github/workflows/benchmark.yml](.github/workflows/benchmark.yml)).

## Testing

The latest recorded validation run (suites, demo journey, security checks, what was not verified) is in [docs/MVP_VALIDATION.md](docs/MVP_VALIDATION.md).

Run the full test suite:

```bash
# Backend
python -m pytest -v
python -m pytest --cov=app --cov-report=html   # with coverage

# Backend + real PostgreSQL integration tests (disposable database; name must contain "test").
# The runtime-role URL names the same database; the row-level security tests need it.
TEST_DATABASE_URL=postgresql://phishguard_owner:…@127.0.0.1:5432/phishguard_test \
TEST_RUNTIME_DATABASE_URL=postgresql://phishguard_app:…@127.0.0.1:5432/phishguard_test \
python -m pytest -v

# Frontend
cd frontend
npm test
npm run lint
npm run build
```

**Test Coverage:**
- URL extraction (scheme-based and bare domains)
- URL scoring (IP addresses, length, hyphens, keywords, encoding, impersonation, typosquatting)
- Keyword detection with word boundaries
- Behavior pattern categorization
- Recommendations generation
- AI layer degradation (when key not set)
- Overall score logic (max of layers)
- HTTP routes (error handling, JSON shape, persistence)
- Request hardening (size limits, rate limiting, CORS allow-list, dangerous URL schemes)
- Unified history: URL scans recorded, filters, invalid-filter rejection, pagination, privacy flag
- Statistics: original keys preserved, per-type breakdowns, UTC timeline, indicator counts
- Edge cases (empty messages, malformed URLs, etc.)
- Database configuration: PostgreSQL-only URLs, backend selection, production safeguards, TLS settings, no credentials in errors or logs
- Database outage: analyses still succeed, history and stats return 503, readiness reports the outage (no server required)
- PostgreSQL integration (real server):
  - the full history/stats contract suite re-run against PostgreSQL
  - persistence across restarts, and byte-identical history responses
  - stats parity with the in-memory store
  - N+1 guard, literal and Unicode-aware search
  - atomic rollback, CHECK constraints and cascades
  - retention purge and CLI, slow-query logging without parameters
  - migration drift, idempotence, guarded downgrade and round trip
- Identity, no server needed: password policy and Argon2id rehash, token and CSRF helpers, the exact permission matrix, an access policy on every route, production configuration refusals
- Identity against real PostgreSQL:
  - registration, sign-in, lockout and enumeration resistance
  - session expiry, rotation and revocation; CSRF
  - password reset and email confirmation links
  - the role matrix, privilege-escalation attempts and administrator guard rails
  - per-user history and stats, IDOR, legacy records
  - migration 0002: existing data kept, runtime-role grants, guarded downgrade
  - the history store's ownership contract: no default owner, validated scopes, no modify or delete path
  - concurrent requests: single-use reset links, lockout counting, administrators demoting each other, role changes, session revocation, duplicate registration
- Row-level security, as the real runtime role (never the owner or a superuser):
  - identity isolation: users, analysts and administrators see exactly what their role allows; revoked, expired, forged and suspended identities see nothing
  - direct SQL attacks: unfiltered queries, forged and malformed settings, owner-only modes, `COPY`, planner statistics, UPDATE, DELETE and TRUNCATE attempts
  - role separation: analysts get counts and no content; a demotion counts at the very next statement
  - privilege escalation: granting itself rights, disabling or rewriting the policies, reaching the audit trail or the schema
  - pooling and concurrency: the identity ends with each transaction, nothing crosses between requests or threads sharing a small pool
  - migration 0003: every row and owner kept, reversible, refuses to drop unknown objects
  - mutation-checked: seven deliberate weakenings of the policies, the identity check, the grants and the context hook each made the suite fail
- Identity trust, as the real runtime role with a stolen password:
  - forged, replayed, re-bound and unsigned identities see nothing; a signature from one transaction or connection fails in the next
  - no direct write on accounts, sessions, tokens or settings; no read of password hashes; no way to create functions or grant itself rights
  - every account function refuses a missing or wrong capability, and the administrator functions keep the last-admin and self-change rules in the database
  - signatures computed by the application and by the database agree byte for byte, including NULLs and non-ASCII values
  - key management: install, rotate, retire, refuse to retire the last key; a wrong or missing key fails closed
  - migration 0004: rows and sessions kept, functions owned and pinned, the downgrade refuses while keys are installed
  - mutation-checked: ten deliberate weakenings of the signature check, the bindings, the grants, the session and status re-checks and the capability checks each made the suite fail
- Frontend: API client error and timeout handling, inert rendering of untrusted content, page flows against mocked API responses, sign-in flows and route guards, session cookie and CSRF header handling, account and administration pages

Current (measured 2026-12-13 on the release candidate): **601 backend tests** and **130 frontend tests**, all passing. 270 of the backend tests are PostgreSQL integration tests (history, accounts, authorization, data isolation, concurrency, migrations, row-level security, identity trust) that are skipped unless `TEST_DATABASE_URL` is set; the row-level security and most identity trust tests also need `TEST_RUNTIME_DATABASE_URL`. Backend line coverage is **92%** with PostgreSQL and 72% without it. CI requires the PostgreSQL tests to run.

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

> [!IMPORTANT]
> **This is a heuristic screening tool, not a guarantee.**

- **Keyword-based**: Cannot understand nuance or context. Legitimate marketing emails may trigger false positives.
- **English and Arabic lexicons only**: The message rules cover English, Modern Standard Arabic, Gulf dialect and common Arabizi spellings with hand-written lexicons. Other dialects and languages are analysed only through those terms, and Arabic morphology is approximated (attached prefixes and suffixes, ta-marbuta forms), not fully parsed.
- **No ML training**: Uses hand-crafted rules, not statistical models. Will miss novel attack techniques.
- **Limited TLD knowledge**: Bare domain detection recognizes ~40 common TLDs, not the complete public suffix list (use `tldextract` in production).
- **Simple domain extraction**: Last two labels, or three under a short reviewed list of second-level suffixes (`.com.sa`, `.gov.sa`, `.co.uk`, Gulf `com.*`/`gov.*`); not the Public Suffix List.
- **Small brand list**: Impersonation and typosquatting checks know only the brands in `app/services/brand_intelligence.py` (global brands plus Absher, Aramex, SMSA, STC, Al Rajhi Bank and Emirates NBD).
- **No sender verification**: Cannot verify DKIM, SPF, DMARC, or other authentication.
- **Measured on a small synthetic set only**: The figures in [docs/ARABIC_DETECTION.md](docs/ARABIC_DETECTION.md) come from 58 synthetic messages written for this project. They do not measure real-world accuracy or dialect coverage.
- **Interface translation**: The Arabic interface text was written by the developers and has not been reviewed by a professional translator. The administrator pages are English-only.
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
- [x] **Authentication and access control**: Accounts, sessions, roles, per-user history, audit log (`docs/AUTHENTICATION.md`)
- [ ] **Multi-factor authentication**: TOTP or WebAuthn for administrators first
- [ ] **Invitations and forced password resets**: Invite links, and a "must change password" flag for incident response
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
- **PostgreSQL + SQLAlchemy 2 + Alembic + psycopg 3** – Persistent history, accounts and migrations (optional in development)
- **argon2-cffi** – Argon2id password hashing
- **pytest 9** – Testing framework
- **stdlib only** – Core analysis (no external dependencies for URL/keyword analysis)
- **React 19 + TypeScript + Vite** – Web console (React Router for navigation; charts are hand-built SVG)
- **Vitest + Testing Library** – Frontend tests

## Security Considerations

- No API keys or secrets committed to repository (configured via environment variables)
- .gitignore excludes virtual environment, caches, and environment files
- URL parsing uses standard library `urllib.parse` with safe fallbacks
- Input validation on all route endpoints
- Comprehensive error handling with consistent JSON responses
- All SQL uses bound parameters (SQLAlchemy); search input is LIKE-escaped and matched literally
- Least-privilege database roles: migrations and account commands use a separate owner role. The runtime role cannot TRUNCATE or change the schema, cannot UPDATE analysis records, cannot write to accounts, sessions, tokens or settings except through signed database functions, cannot read password hashes, and cannot delete accounts, settings or audit events
- Passwords hashed with Argon2id. Session, reset and verification tokens are stored only as SHA-256 hashes. Sign-in errors are generic, with per-account lockout and per-IP limits. Threat model and residual risks: [docs/SECURITY.md](docs/SECURITY.md)
- Every route declares an access policy, and routes without one are refused. Cross-user reads by administrators are audited
- Security headers on every response, including a restrictive Content-Security-Policy and `Cache-Control: no-store` on the API
- Database URLs, credentials, SQL and driver errors never appear in API responses; logs carry only `host:port/db` and error types, never parameters
- Analysis never dereferences submitted URLs (no DNS/HTTP/redirects), so there is no SSRF path
- **Residual risk:** History keeps **full message text** (in process memory, or in PostgreSQL when configured) when `STORE_ANALYSIS_HISTORY` is on (the development default). With sign-in enabled, each user sees only their own analyses. Without sign-in, history is unauthenticated: production refuses `ENABLE_HISTORY_ENDPOINTS` in that mode, and on any other shared deployment it should stay `false`. Database backups contain the same personal data.
- Containers run as unprivileged users on read-only root filesystems with all capabilities dropped; images are pinned by digest and dependencies by hash. The production-like database accepts TLS connections only and the API verifies its certificate (`verify-full`)
- CI scans the full Git history for secrets and audits Python and npm dependencies on every push
- **Residual risk:** With PostgreSQL, rate limits and the AI budget are shared by every process and instance (migration 0005); without a database they are per process. IP-level limits key on the client address (IPv6 per /64): behind a reverse proxy, set `TRUSTED_PROXY_COUNT` to the number of proxies so the real client address is used. The bundled nginx adds a per-IP baseline in front of the API.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow, commit conventions and the checks a pull request must pass, and report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Release history is in [CHANGELOG.md](CHANGELOG.md).

## نظرة عامة بالعربية

<div dir="rtl">

**Phishing Guard** منصة متكاملة لكشف رسائل التصيّد الاحتيالي والروابط المشبوهة والهندسة الاجتماعية، مع شرح واضح لكل نتيجة.

**ماذا يقدّم:**

- **تحليل قابل للتفسير:** كل درجة خطورة مصحوبة بالمؤشرات والأدلة والنقاط التي أنتجتها، بدون نتائج غامضة.
- **دعم حقيقي للعربية:** يكتشف أساليب الهندسة الاجتماعية بالفصحى واللهجة الخليجية والعربيزي، ويتعرّف على العلامات التجارية السعودية والخليجية (أبشر، الراجحي، STC، أرامكس، سمسا وغيرها)، مع واجهة عربية كاملة من اليمين لليسار.
- **فحص الروابط دون زيارتها:** لا يُجري أي طلب أو استعلام DNS للرابط المفحوص، ويكشف انتحال العلامات التجارية والأخطاء الإملائية المتعمّدة في النطاقات وهجمات Punycode.
- **طبقة ذكاء اصطناعي اختيارية:** رأي ثانٍ عبر Claude عند ضبط المفتاح، والنظام يعمل بالكامل بدونه.
- **أمان على مستوى قاعدة البيانات:** حسابات وأدوار (مستخدم، محلّل، مسؤول)، وعزل بيانات كل مستخدم عبر Row-Level Security في PostgreSQL، وهوية موقّعة، وسجل تدقيق لا يُعدَّل.
- **جاهزية للإنتاج:** حاويات Docker بصلاحيات مقيّدة، ومقاييس Prometheus، ونسخ احتياطية مشفّرة مع اختبار الاستعادة، واختبارات حمل، وتكامل مستمر يشغّل أكثر من 700 اختبار.

**التقنيات:** Python و Flask للخادم، و React و TypeScript و Vite للواجهة، و PostgreSQL لقاعدة البيانات، و Pytest و Vitest للاختبارات.

**التشغيل السريع:** راجع قسم [Quick start](#quick-start) أعلاه، ثم افتح `http://localhost:5173` واختر اللغة العربية من الإعدادات، أو جرّب العرض التوضيحي الموجّه من صفحة `/demo`.

**حدود النظام:** أداة فحص أولي تعتمد على قواعد مكتوبة يدوياً، وليست ضماناً. نتائجها مؤشرات خطورة وليست تأكيداً، ولا تُغني عن التحقق من الجهة الرسمية عبر قناة موثوقة.

</div>

## License

Released under the [MIT License](LICENSE).

## Author

Built by [@abdullah2nova](https://github.com/abdullah2nova) as a Computer Science project demonstrating:
- Clean code and architecture
- Test-driven development
- Explainability in security systems
- Production-oriented Python development
