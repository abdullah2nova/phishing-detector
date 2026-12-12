# Database Architecture

PhishGuard stores analysis history, and with sign-in enabled its accounts, in
**PostgreSQL** (14+, developed and tested on 17.12). PostgreSQL is optional in
development, where the in-memory store remains the default. Production needs
it for persistent history and for accounts.

- Setup (Docker, native, portable): [DATABASE_SETUP.md](DATABASE_SETUP.md)
- Migrations, backups, retention, monitoring, recovery: [DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md)
- How accounts, sessions and roles use the identity tables: [AUTHENTICATION.md](AUTHENTICATION.md), [AUTHORIZATION.md](AUTHORIZATION.md)
- Row-level security on stored analyses (migration `0003`): [ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md)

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
    users |o--o{ analyses : "owns (NULL = unowned)"
    analyses ||--o{ url_findings : "evaluates URLs"
    analyses ||--o{ detection_indicators : "evidence"
    url_findings ||--o{ detection_indicators : "URL signals"

    analyses {
        uuid id PK "public id (32-hex in the API)"
        varchar analysis_type "message or url"
        timestamptz created_at "UTC"
        uuid user_id FK "owner; NULL = unowned (section 7)"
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
| owner | `user_id`: the signed-in user who ran the analysis. `NULL` for analyses stored without sign-in or before migration `0002` |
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
unique indexes. The evidence foreign keys use `ON DELETE CASCADE`, so deleting
an analysis removes its evidence. `analyses.user_id` uses `RESTRICT` instead
(section 7). Rows are immutable: the runtime role has no `UPDATE` privilege on
these tables, and since migration `0003` no `DELETE` either (section 8).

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
| `audit_events` | **Adopted** (migration `0002`) | Arrived with accounts: sign-ins, account changes and administrators' cross-user reads are recorded, and the runtime role can only append (section 7). Purges still emit a structured `history_purged` log event |

**Primary key.** A UUID generated by the app keeps today's public ids (32-hex)
unchanged and lets a record's id exist before the insert. Child tables use
compact `bigint` identity keys.

## 4. Indexes and query plans

| Index | Serves |
|---|---|
| `ix_analyses_created_at_id (created_at DESC, id DESC)` | newest-first pages, stable tie-break, timeline range |
| `ix_analyses_analysis_type_created_at` | `type=` filter pages and index-only filtered counts |
| `ix_analyses_risk_level_created_at` | `level=` filter pages and index-only filtered counts |
| `ix_analyses_user_id_created_at_id (user_id, created_at DESC, id DESC)` | a user's own history pages and counts; unowned (`user_id IS NULL`) pages |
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
- `DB_TCP_USER_TIMEOUT_MS` (10 s) plus TCP keepalives (probe after 10 s idle,
  every 5 s, 3 probes) end a connection to a server that has vanished without
  closing it (host crash, network partition). The server-side statement
  timeout cannot fire in that case. Linux only; libpq ignores it elsewhere.
- Migrations use `lock_timeout = 10 s`, so they fail fast instead of queueing
  behind traffic.
- Every write (analysis, findings, indicators) is one transaction. A failure
  rolls back everything, which is covered by a test.
- `hide_parameters=True`: driver errors never carry message text or URLs into logs.
- Every transaction starts with one statement that sets the caller's identity
  for row-level security (`set_config(..., true)`, so it ends with the
  transaction). A pooled connection never carries one request's identity into
  the next (section 8).

## 6. Privacy and retention

- `input_text` holds whatever users analyzed: email bodies, possibly personal
  data. It is written only when `STORE_ANALYSIS_HISTORY=true`. Production
  defaults to `false`, and history endpoints stay off (404) unless enabled
  explicitly. Production also refuses to enable them without sign-in. With
  sign-in, each user reads only their own analyses, and administrators' wider
  reads are audited (AUTHORIZATION.md).
- Accounts add personal data of their own: email addresses, display names,
  the IP address and browser of each session, and the IP address of each
  audit event. Passwords
  are stored only as Argon2id hashes; session and link tokens only as SHA-256
  hashes.
- No automatic deletion. `HISTORY_RETENTION_DAYS` documents the policy, and an
  operator applies it with `flask history purge`, which is a dry run unless
  `--yes` is given. It deletes as the owner role and is audited.
- Backups contain the same personal data: encrypt them and expire them on the
  same schedule (see operations).
- A specific record can be erased on request by id. Cascades remove its
  evidence (see operations).

## 7. Users, roles and ownership

Migration `0002_identity_access` adds five tables and one column. It changes
no existing row.

```mermaid
erDiagram
    users |o--o{ analyses : "owns (NULL = unowned)"
    users ||--o{ user_sessions : "signed in as"
    users ||--o{ account_tokens : "reset and verification links"
    users |o--o{ audit_events : "actor and target"
    users |o--o{ system_settings : "last changed by"

    users {
        uuid id PK
        varchar email UK "trimmed, lower-case"
        varchar display_name "optional"
        text password_hash "argon2id only"
        varchar role "user, analyst, admin"
        varchar status "active, suspended"
        timestamptz email_verified_at
        int failed_login_count
        timestamptz locked_until
        timestamptz password_changed_at
        timestamptz created_at
        timestamptz updated_at
        timestamptz last_login_at
    }
    user_sessions {
        uuid id PK
        uuid user_id FK
        bytea token_hash UK "SHA-256 of the cookie value"
        timestamptz created_at
        timestamptz last_seen_at "idle expiry"
        timestamptz expires_at "absolute expiry"
        timestamptz revoked_at
        varchar revoked_reason
        inet ip_address
        varchar user_agent
    }
    account_tokens {
        uuid id PK
        uuid user_id FK
        varchar purpose "password_reset, email_verification"
        bytea token_hash UK "SHA-256 of the link token"
        timestamptz created_at
        timestamptz expires_at
        timestamptz consumed_at "single use"
    }
    audit_events {
        bigint id PK
        timestamptz occurred_at
        uuid actor_user_id FK
        varchar action "area.verb, e.g. user.role_changed"
        uuid target_user_id FK
        varchar request_id
        inet ip_address
        jsonb details "never passwords, tokens or content"
    }
    system_settings {
        varchar key PK "allow-listed: registration_open"
        jsonb value
        timestamptz updated_at
        uuid updated_by FK
    }
```

**Foreign keys.** Each one deletes the way it does on purpose:

| Foreign key | On delete | Why |
|---|---|---|
| `analyses.user_id` | `RESTRICT` | Deleting an account must never quietly take its history with it, or quietly turn it into unowned records. Accounts are suspended; erasure is a deliberate procedure ([ACCOUNT_OPERATIONS.md](ACCOUNT_OPERATIONS.md), section 8) |
| `user_sessions.user_id`, `account_tokens.user_id` | `CASCADE` | Credentials mean nothing without the account |
| `audit_events.actor_user_id`, `audit_events.target_user_id` | `SET NULL` | The trail outlives the account |
| `system_settings.updated_by` | `SET NULL` | The setting outlives whoever changed it |

**Integrity rules** (named CHECKs, same convention as section 2):

| Constraint | Rule |
|---|---|
| `ck_users_email_lowercase`, `ck_users_email_shape` | stored normalized; 3–254 characters with `@` after the first character |
| `ck_users_password_hash_argon2id` | `password_hash LIKE '$argon2id$%'`, so a plaintext password cannot be stored |
| `ck_users_role_valid`, `ck_users_status_valid` | the three roles; `active` or `suspended`. The column default is `user`, the least privileged role, so even a raw `INSERT` cannot mint an administrator |
| `ck_users_display_name_length`, `ck_users_failed_login_count_non_negative` | 1–80 characters; ≥ 0 |
| `ck_user_sessions_token_hash_length`, `ck_account_tokens_token_hash_length` | exactly 32 bytes, a SHA-256 digest |
| `ck_user_sessions_expires_after_creation`, `ck_account_tokens_expires_after_creation` | expiry after creation |
| `ck_user_sessions_revocation_complete`, `ck_user_sessions_revoked_reason_valid` | revocation time and reason are set together, from a fixed list |
| `ck_account_tokens_purpose_valid` | `password_reset` or `email_verification` |
| `ck_audit_events_action_format`, `ck_audit_events_details_is_object` | `area.verb` action names; details are a JSON object |
| `ck_system_settings_key_format` | lower-case keys |

Unique: `uq_users_email`, `uq_user_sessions_token_hash`,
`uq_account_tokens_token_hash`.

**Indexes:**

| Index | Serves |
|---|---|
| `ix_analyses_user_id_created_at_id` | own-history pages and counts (section 4) |
| `ix_users_role_status` | role and status filters; the last-administrator check |
| `ix_user_sessions_user_id_created_at` | a user's session list; revoke-all |
| `ix_account_tokens_user_id_purpose` | retiring a user's outstanding links of one kind |
| `ix_user_sessions_expires_at`, `ix_account_tokens_expires_at` | `flask auth cleanup` |
| `ix_audit_events_occurred_at_id` | audit log pages, newest first |
| `ix_audit_events_target_user_id_occurred_at`, `ix_audit_events_actor_user_id_occurred_at` | one account's trail |

**Existing and unowned rows.** Analyses stored before `0002`, or with sign-in
disabled, keep `user_id = NULL`. They are not assigned to anyone, and only
administrators can read them (`scope=legacy`, audited). Statistics count them
only in organization-wide totals.

**Privileges.** The migration grants the runtime role exactly what the
application needs, column by column where it updates rows. It has no
`DELETE` on `users`, `audit_events` or `system_settings`, so the audit trail
is append-only for the application. Details:
[DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md), section 6.

**Departures from the earlier design sketch**, and why:

- **Role is a column with a CHECK**, not `roles` and `user_roles` tables. Every
  user has exactly one of three fixed roles, and the permissions each role
  grants live in code (`app/auth/permissions.py`), where they are reviewed and
  tested. Two more tables would add a join to every request for no current
  use. Adding a role is a constraint swap (AUTHORIZATION.md, section 7).
- **`email` is `varchar` normalized by the application**, with a lower-case
  CHECK, rather than `citext`. No extension is needed, and the plain unique
  constraint is still case-insensitive in effect.
- **`analyses.user_id` is `RESTRICT`**, not `SET NULL`, for the reason in the
  foreign-key table above.
- **Sessions and one-time links are stored server-side, as hashes**, which
  the sketch did not cover. A database copy cannot be replayed as cookies or
  links.

## 8. Row-level security

Migration `0003_row_level_security` makes PostgreSQL repeat the ownership
rules on `analyses`, `url_findings` and `detection_indicators`, so a query
that forgets its `user_id` filter still returns only the rows its caller may
see. The full design, policy list, trust boundary and tests are in
[ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md). In short:

| Object | Purpose |
|---|---|
| `ENABLE` + `FORCE ROW LEVEL SECURITY` on the three history tables | Policies apply to every role but superusers and `BYPASSRLS` roles, the table owner included |
| Settings `phishguard.user_id`, `phishguard.session_id`, `phishguard.access` | The caller's identity and the access mode it asks for, set per transaction by `app/db/context.py` |
| Schema `phishguard_rls`, functions `verified_user()`, `verified_role()` | Accept the identity only for a live, unrevoked session of an active account, and read the role fresh at every statement |
| 14 policies for all roles | Owners see and add their own rows; evidence follows its analysis; administrators widen access only when they ask and the database confirms their role |
| 4 policies for the table owner only | `maintenance` (retention purge, repairs) and `aggregate` (the counting function below) |
| `phishguard_rls.global_statistics()`, the only `SECURITY DEFINER` function | Organization-wide counts for analysts and administrators, with no row content |

The runtime role can read and add history but never update, delete or
truncate it, and it cannot change the policies or the schema.
