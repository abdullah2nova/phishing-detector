# Database Architecture

PhishGuard stores analysis history in **PostgreSQL** (14+, developed and tested on 17.12).
PostgreSQL is optional in development, where the in-memory store remains the
default, and required for persistent history in production.

- Setup (Docker, native, portable): [DATABASE_SETUP.md](DATABASE_SETUP.md)
- Migrations, backups, retention, monitoring, recovery: [DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md)

## 1. Architecture

```mermaid
flowchart LR
    R["Routes<br/>/api/analyze · /api/url-check<br/>/api/history · /api/stats"] --> S["history_service<br/>create_history_store · save_to_history"]
    S -->|HISTORY_BACKEND=memory| M["InMemoryHistoryStore"]
    S -->|HISTORY_BACKEND=database| P["PostgresHistoryStore<br/>(app/db/history_repository.py)"]
    P --> D["Database<br/>engine + pool + sessions<br/>(app/db/engine.py)"]
    D --> PG[("PostgreSQL")]
    A["Alembic migrations<br/>flask db ..."] -->|schema owner role| PG
    H["/health/ready"] --> D
```

| Layer | File | Responsibility |
|---|---|---|
| Domain models | `app/models/analysis_result.py` | Dataclasses returned by the analysis engine (unchanged) |
| ORM models | `app/db/models.py` | Tables, constraints, indexes. Source of truth for migrations |
| Repository | `app/db/history_repository.py` | Maps domain records to rows and back. All SQL lives here |
| Connection | `app/db/engine.py` | One engine and pool per app. Transactional sessions, health probes, slow-query log |
| Schema helpers | `app/db/schema.py` | Alembic config (no credentials) and the expected-revision check |
| CLI | `app/db/cli.py` | `flask db ...` and `flask history purge` |
| Service | `app/services/history_service.py` | Selects the backend; shields analyses from storage outages |

**Backend selection.** `HISTORY_BACKEND` (`memory` or `database`) wins when set.
Otherwise a configured `DATABASE_URL` selects PostgreSQL, and no URL selects
memory. The routes and the frontend never know which backend is active,
except through the additive `storage` block in `/api/stats`.

**Why SQLAlchemy 2.x without Flask-SQLAlchemy or Flask-Migrate.** The app
needs one engine, explicit short transactions and a handful of migration
commands. Plain SQLAlchemy plus Alembic covers all three, with two fewer
dependencies and no global `db.session`. Each repository call is a
self-contained unit of work (`Database.session()`), which is simpler to
reason about under threads and makes every transaction boundary visible. The
thin `flask db` command group gives the familiar Flask-Migrate interface.

**Contract fidelity.** History must return exactly what the client got when it
analyzed the record. The complete response is therefore stored once, in
`analyses.result` (JSONB), except for `id`, `type`, `created_at` and the
message text, which live in typed columns and are merged back on read. A test
asserts byte-for-byte equality between the original response and the history
item for both record types.

**Failure isolation.**

| Situation | Behaviour |
|---|---|
| Database down while saving an analysis | Client still gets 200 with the result; `history_store_failed` is logged |
| History or stats requested while the database is down | 503 `STORAGE_UNAVAILABLE` with a generic message |
| `/health` | Liveness: never touches the database |
| `/health/ready` | Readiness: returns 503 when the database is unreachable or the schema is not at head |

## 2. Schema

```mermaid
erDiagram
    analyses ||--o{ url_findings : "evaluates URLs"
    analyses ||--o{ detection_indicators : "evidence"
    url_findings ||--o{ detection_indicators : "URL signals"

    analyses {
        uuid id PK "public id (32-hex in the API)"
        varchar analysis_type "message or url"
        timestamptz created_at "UTC"
        text input_text "message text or submitted URL (personal data)"
        text search_extra "URL scans: normalized URL and hostname"
        smallint score "0-100"
        varchar risk_level "LOW, MEDIUM, HIGH"
        varchar classification "URL verdict: PHISHING, SUSPICIOUS, UNKNOWN"
        varchar confidence "URL scans: unknown, low, medium, high"
        text summary "rule-based explanation"
        varchar ai_status "messages: not_configured, completed, failed"
        smallint ai_score "0-100 when AI completed"
        varchar engine_version "e.g. message-rules-v2"
        int processing_time_ms "request time until saved"
        jsonb result "full immutable API response"
    }
    url_findings {
        bigint id PK
        uuid analysis_id FK
        smallint position "order within the analysis"
        text url
        text normalized_url
        text hostname
        smallint score
        varchar risk_level
        varchar classification
        varchar confidence
    }
    detection_indicators {
        bigint id PK
        uuid analysis_id FK
        bigint url_finding_id FK "url_signal rows only"
        varchar category "keyword, social_engineering, url_signal"
        varchar code "keyword, tactic name or signal type"
        text title
        varchar severity
        smallint weight "0 = informational"
        text evidence
    }
```

### Field mapping

| Requirement | Column(s) |
|---|---|
| id / type | `id` (uuid, generated by the app), `analysis_type` |
| original input | `input_text`. Covered by the privacy and retention rules in section 6 |
| score / risk level | `score`, `risk_level` |
| verdict / confidence | `classification`, `confidence` (URL scans; messages have no verdict) |
| summary | `summary` (`patterns.explanation` for messages, `explanation` for URLs) |
| indicators | `detection_indicators` rows and the full signal objects in `result` |
| red flags / recommendations | inside `result` (`ai.red_flags`, `reasons`, `recommendations`) |
| AI metadata | `ai_status`, `ai_score`; full AI finding in `result.ai` |
| created / duration | `created_at`, `processing_time_ms` |

### Integrity rules (named CHECK constraints)

Named CHECK constraints over `VARCHAR`, rather than PostgreSQL `ENUM` types,
keep values strict while staying easy to extend: a new verdict is a
one-statement constraint swap, not an `ALTER TYPE` with its transaction
caveats.

| Constraint | Rule |
|---|---|
| `ck_analyses_analysis_type_valid` | `message` or `url` |
| `ck_analyses_score_range`, `ck_analyses_ai_score_range` | 0–100 |
| `ck_analyses_risk_level_valid` | LOW, MEDIUM, HIGH |
| `ck_analyses_classification_valid`, `ck_analyses_classification_only_for_url` | a URL scan always has a verdict; a message never does |
| `ck_analyses_ai_status_valid`, `ck_analyses_ai_status_only_for_message` | messages always record AI status; URL scans never do |
| `ck_analyses_input_text_not_empty` | no empty inputs |
| `ck_analyses_result_is_object` | `jsonb_typeof(result) = 'object'` |
| `ck_analyses_processing_time_non_negative` | ≥ 0 |
| `ck_url_findings_*` | same domains for findings; `position ≥ 0` |
| `ck_detection_indicators_category_valid` | keyword, social_engineering, url_signal |
| `ck_detection_indicators_url_signal_has_finding` | URL signals, and only URL signals, reference a finding |

Uniqueness: `(analysis_id, position)` on findings; one indicator per
`(message, category, code)` and per `(finding, signal type)` through partial
unique indexes. All foreign keys use `ON DELETE CASCADE`, so deleting an
analysis removes its evidence. Rows are immutable: the runtime role has no
`UPDATE` privilege.

**NUL characters.** PostgreSQL `text` and `jsonb` cannot hold `U+0000`. The
stored copy replaces it with `U+FFFD`. The response to the original request is
unaffected, and URLs already reject control characters at validation.

## 3. Design evaluations

**JSONB for the response snapshot — adopted.** `result` stores the full
response as an opaque, immutable snapshot that is read whole and never queried
by key. JSONB validates JSON on write and supports the `jsonb_typeof` CHECK. It
also lets later analytics query fields ad hoc without a migration. Everything
the application filters, sorts or aggregates by is a typed column or a
normalized row, so no GIN index on `result` is needed (it would cost writes for
no current query). Trade-off: the payload is written once, about 1–3 KB per
analysis plus the input.

**Separate tables, evaluated one by one:**

| Candidate | Decision | Reason |
|---|---|---|
| Indicators (`detection_indicators`) | **Adopted** | Statistics count tactics and signals across all history. One indexed `GROUP BY` beats unpacking every JSON document, and the table supports future per-indicator filters |
| URL findings (`url_findings`) | **Adopted** | Message links and standalone scans feed the same URL statistics; it also opens per-domain queries |
| AI or other metadata table | **Rejected** | Exactly one AI result per message (1:1). Two typed columns plus the JSON snapshot cover it without a join |
| Threat-category lookup tables | **Deferred** | Categories come from code, and storing the code value keeps history readable. A lookup table becomes useful once categories are managed as data, for example with translations |
| `audit_events` | **Deferred** | Reads are not audited before authentication exists. Purges emit a structured `history_purged` log event. With users, add an append-only `audit_events(id, occurred_at, actor_id, action, target_id, metadata jsonb)` |

**Primary key.** A UUID generated by the app keeps today's public ids (32-hex)
unchanged and lets a record's id exist before the insert. Child tables use
compact `bigint` identity keys.

## 4. Indexes and query plans

| Index | Serves |
|---|---|
| `ix_analyses_created_at_id (created_at DESC, id DESC)` | newest-first pages, stable tie-break, timeline range |
| `ix_analyses_analysis_type_created_at` | `type=` filter pages and index-only filtered counts |
| `ix_analyses_risk_level_created_at` | `level=` filter pages and index-only filtered counts |
| `ix_analyses_input_text_trgm` (GIN, pg_trgm) | `q=` substring search on message text or URL |
| `ix_analyses_search_extra_trgm` (GIN, partial) | `q=` on normalized URL and hostname |
| `ix_detection_indicators_analysis_id` | cascading deletes |
| `ix_detection_indicators_category_code` | tactic and signal statistics |
| `uq_url_findings_analysis_id_position` | uniqueness, and the findings FK lookup |

**Query budget.** A history page is exactly two statements (count, then page),
whatever the page size. A test pins this to prevent N+1 regressions. The page
selects plain columns and never lazy-loads relationships. Stats are five
grouped queries in one `REPEATABLE READ, READ ONLY` transaction, so every
figure comes from the same snapshot.

**Search** is a literal, case-insensitive substring match. `%`, `_` and `\`
in user input are escaped, so `q=.*` or `q=%` match only those characters.
Case folding follows the database's ctype. Use a UTF-8, Unicode-aware locale
(Docker's default, or the `builtin C.UTF-8` provider) so `ПАРОЛЬ` matches
`пароль`.

**Measured plans.** These are PostgreSQL 17.12 portable, default settings, on
a Windows 10 laptop. The data is 200,000 synthetic analyses, 66,666 URL
findings and 136k indicators; the database is about 156 MB. Each run is warm
and followed `VACUUM ANALYZE`. The plans are the exact SQL the repository
emits, captured with `EXPLAIN (ANALYZE, BUFFERS)`.

| Request | Plan | Time |
|---|---|---|
| page 1, no filter | Index Scan `ix_analyses_created_at_id`, Limit 50 | 0.07 ms |
| page at offset 5,000 | same index, reads 5,050 entries | 2–4 ms |
| `type=url` count | Index Only Scan `ix_analyses_analysis_type_created_at` | 15 ms |
| `level=HIGH` count | Index Only Scan `ix_analyses_risk_level_created_at` | 21 ms |
| `q=paypal` count | BitmapOr over both trigram indexes | 6–12 ms |
| unfiltered `count(*)` (the `total`) | Parallel Index Only Scan | ~90 ms |
| full `/api/stats` | 5 grouped queries, mostly sequential aggregates | ~300 ms |

The exact `total` and the full-history aggregates grow linearly; everything
else is index-bounded. Under about 100k analyses all endpoints answer in
interactive time. Beyond that, see the next phase in DATABASE_OPERATIONS.md:
keyset pagination, capped counts and daily rollups.

## 5. Connections and transactions

- One pool per process: `DB_POOL_SIZE` 5 + `DB_MAX_OVERFLOW` 5, `DB_POOL_TIMEOUT` 10 s,
  `DB_POOL_RECYCLE` 1800 s, `pool_pre_ping`, LIFO reuse.
- `DB_CONNECT_TIMEOUT` (5 s) bounds connection attempts.
- `DB_STATEMENT_TIMEOUT_MS` (5 s) is applied server-side per connection.
- Migrations use `lock_timeout = 10 s`, so they fail fast instead of queueing
  behind traffic.
- Every write (analysis, findings, indicators) is one transaction. A failure
  rolls back everything, which is covered by a test.
- `hide_parameters=True`: driver errors never carry message text or URLs into logs.

## 6. Privacy and retention

- `input_text` holds whatever users analyzed: email bodies, possibly personal
  data. It is written only when `STORE_ANALYSIS_HISTORY=true`. Production
  defaults to `false`, and history endpoints stay off (404) unless enabled
  explicitly. They have no authentication yet, so never expose them publicly.
- No automatic deletion. `HISTORY_RETENTION_DAYS` documents the policy, and an
  operator applies it with `flask history purge`, which is a dry run unless
  `--yes` is given.
- Backups contain the same personal data: encrypt them and expire them on the
  same schedule (see operations).
- A specific record can be erased on request by id. Cascades remove its
  evidence (see operations).

## 7. Future: users and roles (design only — not implemented)

There is no authentication today; nothing below exists in the schema.

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : grants
    users ||--o{ analyses : "submitted (future analyses.user_id)"
    users ||--o{ audit_events : "acted"

    users {
        uuid id PK
        citext email UK
        text password_hash "argon2id; or external IdP subject"
        timestamptz created_at
        timestamptz disabled_at
    }
    roles {
        smallint id PK
        varchar name UK "analyst, admin"
    }
    user_roles {
        uuid user_id FK
        smallint role_id FK
    }
    audit_events {
        bigint id PK
        timestamptz occurred_at
        uuid actor_id FK
        varchar action
        uuid target_id
        jsonb metadata
    }
```

Introduce these in an additive migration:

1. Create the new tables.
2. Add `analyses.user_id uuid NULL REFERENCES users ON DELETE SET NULL`.
3. Add an index on `(user_id, created_at DESC)`.

Existing rows stay valid with `user_id = NULL`. History endpoints would then
filter by the caller's id, with admins able to see everything.
