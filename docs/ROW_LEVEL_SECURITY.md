# Row-level security

PhishGuard enforces analysis ownership twice: in the application, which adds
the owner to every SQL `WHERE` clause, and in PostgreSQL, whose row-level
security (RLS) policies limit every query to the rows the caller may see.
The database check does not depend on the application's filter. If a future
query forgets the owner filter, the database still returns only the caller's
records.

This document describes that database layer: how it is designed, what it
protects against, and how to run it. It does not claim the database makes
the application secure. Section 8 states exactly where it stops.

Related: [AUTHORIZATION.md](AUTHORIZATION.md) (who may do what) ·
[IDENTITY_TRUST.md](IDENTITY_TRUST.md) (why the context below can be trusted, migration 0004) ·
[SECURITY.md](SECURITY.md) (threat model, residual risks) ·
[DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md) (migrations, backups).

## 1. At a glance

| | |
|---|---|
| Protected tables | `analyses`, `url_findings`, `detection_indicators` |
| Mode | `ENABLE` and `FORCE ROW LEVEL SECURITY`, so the table owner is held to the policies too |
| Identity | Three transaction-local settings plus, since 0004, an HMAC assertion that signs them for this one transaction. Bound at the start of every transaction by one hook in `app/db/engine.py` |
| Verified in the database | The session is live (not revoked, not expired), belongs to the user, and the account is active. The role is read fresh on every statement |
| Missing, malformed or unsigned context | No rows (fail closed) |
| Runtime role on history | `SELECT` and `INSERT` only: no `UPDATE`, `DELETE` or `TRUNCATE` |
| Analysts | Organization-wide **counts** through one hardened function; never row access to other users' analyses |
| Administrators | All records or legacy records only in a transaction that explicitly asks, and only while the database confirms the admin role |
| Migration | `0003_row_level_security`. It changes no data |
| Tests | `tests/test_row_level_security.py` (runtime role, 45 tests), `tests/test_rls_migration.py`, `tests/test_database_context.py` |

## 2. Protected tables

| Table | Contents | Policy |
|---|---|---|
| `analyses` | Message text, URLs, the stored result | Visible according to the context (section 4) |
| `url_findings` | URLs extracted from a message | Visible exactly when its analysis is visible |
| `detection_indicators` | Matched phrases and URL signals | Visible exactly when its analysis is visible |

The identity tables (`users`, `user_sessions`, `account_tokens`,
`audit_events`, `system_settings`) do not use RLS. Sign-in must read
`users` and `user_sessions` *before* anyone is known. Privileges protect these
tables instead: since migration 0004 the runtime role may only read them
(never `password_hash`) and changes them through capability-checked
functions ([IDENTITY_TRUST.md](IDENTITY_TRUST.md)); `audit_events` is
append-only. See
[SECURITY.md § Least privilege](SECURITY.md#least-privilege-in-the-database).

## 3. The identity context

### Settings

| Setting | Value |
|---|---|
| `phishguard.user_id` | The signed-in user's UUID, or `''` |
| `phishguard.session_id` | The server-side session that authenticated the request, or `''` |
| `phishguard.access` | What the transaction is for: `standard`, `workspace`, `history_all`, `history_legacy`, `maintenance` |
| `phishguard.assertion` | Since 0004: `<key id>:<HMAC>` over the three values above and this transaction (backend PID, start time). Without a valid one, only the owner-only `maintenance` and `aggregate` modes count ([IDENTITY_TRUST.md § 3](IDENTITY_TRUST.md#3-design)) |

The application only sets these with `set_config(name, value, true)`, the
parameterized form of `SET LOCAL`. The values are bound parameters, never
formatted into SQL.

### Lifecycle

```text
request ──► access policy hook resolves the session cookie
            (SessionStore.resolve: not revoked, not expired, not idle, account active)
        ──► route asks app/auth/access.py for an OwnerScope (permission check, audit)
        ──► repository opens Database.session(elevation=…)
              BEGIN
              SELECT pg_backend_pid(), <transaction start µs>      ◄── after_begin hook (signed contexts)
              SELECT set_config('phishguard.user_id', …, true),
                     set_config('phishguard.session_id', …, true),
                     set_config('phishguard.access', …, true),
                     set_config('phishguard.assertion', …, true)   ◄── HMAC with DB_IDENTITY_KEY
              … the repository's queries, filtered twice: WHERE clause + policies …
              COMMIT / ROLLBACK  ──► the settings are gone
        ──► connection returns to the pool with no identity
```

**Where the identity comes from** (`app/auth/runtime.py`,
`database_identity_provider`):

- **Sign-in disabled:** the local *workspace*: unowned records only.
- **Sign-in enabled:** the principal the current request has already
  resolved (`g`). Reading it never triggers resolution, because resolving a
  session is itself a database transaction.
- **Anything else:** *anonymous*, which sees no protected row. That covers
  no request, another application's context, a background thread, the CLI,
  or a request where nobody is signed in.

The identity lives in the request context, never in a process-wide variable.

**Where the access mode comes from:** the repository maps the `OwnerScope`
kind. A user scope becomes `standard`. The wide scopes, which only
`app/auth/access.py` hands out and only after a permission check and an
audit, become `history_all` or `history_legacy`. The local workspace always
runs as `workspace`, and an anonymous caller always as `standard`. The access
mode only *asks*. The policies decide.

### What the database verifies itself

`phishguard_rls.verified_user()` returns the context's user only if all of
these hold right now:

- the assertion is valid for this transaction (since 0004);
- a `user_sessions` row with that id exists, and it belongs to that user;
- the session is not revoked and not expired (`now()` is the transaction
  start time);
- the account's status is `active`.

`verified_role()` returns that account's current role. A demotion,
suspension or revocation therefore applies to the very next statement, even
inside a request whose principal was resolved before the change (tested).
The idle timeout is application configuration and is checked only by the
application.

Malformed values parse to `NULL` and match nothing. That covers anything
other than a lower-case UUID, the nil UUID, and unknown access modes.

## 4. Policies

All policies are created by migration `0003`. Permissive policies combine
with **OR**, restrictive ones with **AND**.

**`analyses`**

| Policy | Kind | Command | Rule |
|---|---|---|---|
| `analyses_require_context` | restrictive | all | The access mode is one of the known values |
| `analyses_insert_as_self` | restrictive | insert | `user_id` equals the verified user (`NULL` for the workspace), unless the mode is `maintenance` |
| `analyses_owner_select` / `_insert` | permissive | select / insert | `user_id = verified_user()` |
| `analyses_workspace_select` / `_insert` | permissive | select / insert | `user_id IS NULL`, mode `workspace`, and an anonymous context |
| `analyses_admin_select_all` | permissive | select | Mode `history_all` and verified role `admin` |
| `analyses_admin_select_legacy` | permissive | select | `user_id IS NULL`, mode `history_legacy` and verified role `admin` |
| `analyses_aggregate` | permissive, **schema owner only** | select | Mode `aggregate` (set only inside `global_statistics()`) |
| `analyses_maintenance` | permissive, **schema owner only** | all | Mode `maintenance` |

**`url_findings`, `detection_indicators`**

| Policy | Kind | Rule |
|---|---|---|
| `…_require_context` | restrictive | As above |
| `…_follow_analysis_select` | permissive | The row's analysis is visible. That subquery is itself filtered by the `analyses` policies |
| `…_follow_analysis_insert` | permissive | The analysis is visible **and** belongs to the verified user (or is the workspace's own) |
| `…_maintenance` | permissive, schema owner only | Mode `maintenance` |

There are no `UPDATE` or `DELETE` policies for the runtime role, and the
role has no such privileges either. History is write-once, as the API
already makes it (405 on `PUT`, `PATCH`, `DELETE`). The two restrictive
policies keep holding if a later migration adds a careless permissive one.

**The effective result** (tested by querying as the runtime role, not
inferred from the policy text):

| Caller | Own | Other users' | Legacy (unowned) |
|---|---|---|---|
| User, any mode | read, insert | — | — |
| Analyst, any mode | read, insert | counts only, through `global_statistics()` | counts only |
| Admin, `standard` | read, insert | — | — |
| Admin, `history_all` | read | read | read |
| Admin, `history_legacy` | read | — | read |
| Workspace (sign-in off) | — | — | read, insert |
| Anonymous, malformed, revoked, expired, suspended | — | — | — |
| Schema owner, `maintenance` | read, write, delete | read, write, delete | read, write, delete |

## 5. Organization-wide statistics

RLS works row by row. It cannot express "count these rows but never show
them". Analysts are entitled to exactly that (`stats:read_global`: counts,
never content). A row-level mode for analysts would therefore give them more
in the database than the application allows. Instead,
`phishguard_rls.global_statistics(window_start, window_end)` computes the
five aggregates the dashboard needs inside the database. It is the only
`SECURITY DEFINER` function, and it is hardened:

- `SET search_path = pg_catalog, pg_temp` and schema-qualified table names,
  so no object the caller creates can be picked up. The runtime role cannot
  create objects anyway;
- no dynamic SQL; the only inputs are two timestamps;
- it first checks the caller's **verified** role (`analyst` or `admin`) and
  raises `insufficient_privilege` otherwise;
- it returns counts, score sums, codes and signal titles: no message text,
  URL or record ID;
- it switches to the owner-only `aggregate` mode while counting and restores
  the caller's mode before returning. If it fails half-way, the caller's
  transaction is aborted, which discards the switch as well;
- `EXECUTE` is revoked from `PUBLIC` and granted to the runtime role only.

A test checks that the function and the application's own per-row queries
compute identical results. Another checks that the role list in the
migration equals the roles that hold `stats:read_global` in
`app/auth/permissions.py`.

## 6. Transactions and connection pooling

- **Two statements per signed transaction** bind the context: one reads the
  transaction binding that the signature covers, one sets the four settings.
  The anonymous and maintenance contexts are unsigned and need only the
  second. `test_history_page_costs_two_queries_regardless_of_size` accounts
  for both explicitly.
- **Transaction-local only.** The settings end at `COMMIT` or `ROLLBACK`.
  Tests reuse one physical connection for user A, then user B, then
  anonymous, and check that each sees only its own rows. After the
  transaction, the connection carries empty settings.
- **Exceptions and rollbacks** leave nothing behind (tested with an
  application error and a database error).
- **Planted values do not reach the application.** Every application
  transaction overwrites all three settings, so a session-level `SET` made by
  someone else on a pooled connection cannot widen an application
  transaction (tested).
- **Raw `engine.connect()` connections have no identity.** Protected tables
  look empty through them. They are used only for catalog probes: readiness,
  `flask db status` and the posture check.
- **Read-only transactions** (`REPEATABLE READ`, `READ ONLY`) bind the
  context the same way.
- **Concurrency:** eight identities sharing a three-connection pool for 25
  rounds each, with deliberate rollbacks mixed in, never saw each other's
  rows. Concurrent API requests from four users stayed isolated.
- **No nested transactions** are used. A savepoint would inherit the outer
  context.
- **Background work:** the mail executor thread never touches history. Any
  thread without a request context runs as anonymous.
- **CLI commands** run anonymous (sign-in on) or as the workspace (sign-in
  off). `flask history purge` alone uses `maintenance`, on the schema owner's
  connection. Since 0004 the `flask users …` commands connect as the schema
  owner too (IDENTITY_TRUST.md § 3, operators).

## 7. Database privileges

| Object | Runtime role (`DB_RUNTIME_ROLE`, default `phishguard_app`) |
|---|---|
| `analyses`, `url_findings`, `detection_indicators` | `SELECT`, `INSERT`. Since 0003 there is no `DELETE`: the purge runs as the owner |
| `alembic_version` | `SELECT` (readiness). `INSERT` and `DELETE` came from the bootstrap's default privileges and are revoked |
| Schema `phishguard_rls` | `USAGE`, and `EXECUTE` on its nine functions (seven from 0003, `assertion_valid` and `assertion_state` from 0004). No `CREATE` |
| Identity tables, `phishguard_auth`, `phishguard_keys` | Since 0004: read-only identity tables, `EXECUTE` on the account functions, nothing on the key store ([IDENTITY_TRUST.md](IDENTITY_TRUST.md)) |
| Schema `public`, the database | `USAGE` / `CONNECT` only. No `CREATE`, no `TEMP` |
| Future tables | `SELECT` only by default. Each migration grants what it needs explicitly |
| Role attributes | Not a superuser; no `BYPASSRLS`, `CREATEROLE`, `CREATEDB` or `REPLICATION`; not a member of the owner role |

The runtime role cannot disable or alter RLS, drop or create policies, take
ownership, give itself `BYPASSRLS`, assume the owner role, create or replace
functions, read server files, or rewrite the audit trail. Each of these was
attempted in `TestPrivilegeEscalation`.

The migration role (`MIGRATION_DATABASE_URL`) owns the schema. It runs
migrations and the retention purge, and nothing else should use it.

## 8. Trust boundary: what this does and does not protect against

| Threat | Protected? | Why |
|---|---|---|
| A query that forgets the ownership filter | **Yes** | The database adds its own filter from the context. Tested with a bare `SELECT id FROM analyses` and with a wrong scope passed to the store |
| Application-level access mistakes: a wide scope for the wrong caller, a stale principal, a demoted or suspended admin, a revoked session mid-request | **Yes, for history** | Wide modes need a database-verified admin role and a live session |
| A malicious analyst | **Yes** | There is no row access to others' analyses, only counts |
| Arbitrary SQL executed as the runtime role (SQL injection with statement control, a stolen `DATABASE_URL`) | **Yes, since 0004, against forged contexts.** **Yes, for history integrity.** Injection *inside* an application transaction keeps that transaction's identity | See below and [IDENTITY_TRUST.md](IDENTITY_TRUST.md) |
| A holder of `DB_IDENTITY_KEY` | **No** | The key is what the database trusts |
| A compromised schema owner (`MIGRATION_DATABASE_URL`) | **No** | The owner can disable RLS |
| A compromised superuser or database administrator | **No** | Superusers bypass RLS |
| A stolen backup | **No** | RLS filters queries. It does not encrypt data |

**Arbitrary SQL as the runtime role, before and after 0004.** Under 0003 the
context settings were ordinary custom settings that any SQL running as the
runtime role could set, session IDs are readable, and the runtime role could
create sessions and change roles itself. Someone with its credentials could
therefore impersonate anyone, including an administrator.

Migration 0004 closes that path. The policies' functions now honour a context
only together with an HMAC assertion made for the current transaction with
`DB_IDENTITY_KEY`, which the runtime role never sees. The runtime role can no
longer write the identity tables at all; it changes them only through
functions that demand a signed capability. Details, guarantees and the
remaining limits are in [IDENTITY_TRUST.md](IDENTITY_TRUST.md).

What still holds independently comes from **privileges**: stored analyses
cannot be modified, deleted or truncated, the audit trail cannot be rewritten,
and the schema, the policies and the database role cannot be changed.

**What this means in practice.** All SQL goes through SQLAlchemy with bound
parameters, and no request data is formatted into SQL. RLS is the safety net
for *application mistakes*; identity trust removes the runtime credentials as
a way to *become* someone. Protect `DATABASE_URL` and, above all,
`DB_IDENTITY_KEY` like any other production secret.

## 9. Legacy records

Analyses created before accounts existed have `user_id = NULL`. Migration
0003 leaves them untouched: it assigns no owner and deletes nothing. The
upgrade test fingerprints every row before and after.

- Users and analysts cannot read them in any mode (tested directly and
  through the API).
- A signed-in deployment cannot *create* unowned records. The insert policy
  refuses them, so an application mistake can no longer add rows to the
  administrators' legacy view.
- Administrators read them with `scope=legacy` or by opening a record. The
  database requires the `history_legacy` or `history_all` mode and a
  verified admin. The application audits the read (`history.read_all`).

## 10. Administrative access

Administrators get no wider access by default. In an ordinary transaction an
admin sees only their own records, like everyone else. Wider access needs
all three of these:

1. the application's permission check (`history:read_all`) in
   `app/auth/access.py`, which also writes the audit event;
2. the explicit `history_all` or `history_legacy` mode for that transaction;
3. the database's own confirmation that the session is live and the account
   is an active admin.

Wider reads run in `READ ONLY` transactions. Nothing grants an administrator
write access to other users' records.

## 11. Operations

### Applying the migration

```bash
pg_dump --format=custom --file=phishguard-before-0003.dump "$MIGRATION_DATABASE_URL"   # 1. back up
flask --app wsgi db upgrade --sql > 0003.sql     # 2. optional: review the exact SQL
flask --app wsgi db upgrade                      # 3. as the owner (MIGRATION_DATABASE_URL)
flask --app wsgi db status                       # 4. as the runtime role
```

Set `DB_RUNTIME_ROLE` before step 3 if your runtime role is not called
`phishguard_app`. Grants are skipped when that role does not exist. The
migration takes brief `ACCESS EXCLUSIVE` locks on the three tables. It scans
nothing, so it completes in milliseconds.

`flask db status` should then print `row security: enforced` (and, after
0004, `identity trust: enforced`). Row security values:

| State | Meaning | Fix |
|---|---|---|
| `weak` | The app connects as the table owner, or the role still has `UPDATE`/`DELETE`/`TRUNCATE` on history | Use the separate runtime role (DATABASE_SETUP.md) |
| `bypassed` | Superuser or `BYPASSRLS` role, or RLS is off on a table | Use the runtime role; re-run the migration |
| `missing` | The schema has not been migrated | `flask db upgrade` |

With `DB_REQUIRE_ROW_SECURITY=true` (the production default), `/health/ready`
answers 503 unless the state is `enforced`, and startup logs
`database_row_security_not_enforced` at error level.

### Production requirements

- [ ] The application connects as the runtime role. Never as the schema
      owner or a superuser, and never with `BYPASSRLS`.
- [ ] `MIGRATION_DATABASE_URL` exists only where migrations and the purge
      run (CI or an operator host), not in the web workers' environment.
- [ ] `/health/ready` reports `"row_security": "enforced"` and, since 0004,
      `"identity_trust": "enforced"` (IDENTITY_TRUST.md § 7).
- [ ] TLS to the database (`sslmode=require` is the production default).
- [ ] The pool size fits the server (`DB_POOL_SIZE` + `DB_MAX_OVERFLOW` per
      process). Identity is per transaction, so no pool setting affects
      isolation.

### Backups after the migration

The owner role is held to the policies too (`FORCE`), and that changes how it
takes backups. Verified on a migrated copy of the development database:

- A plain `pg_dump` as the owner **fails** (`query would be affected by
  row-level security policy`). It never writes a partial file silently.
- `pg_dump --enable-row-security` as the owner, on its own, **succeeds with
  no analyses in it**. Never use it without the maintenance context.
- As the owner, back up in the maintenance context:

  ```bash
  PGOPTIONS="-c phishguard.access=maintenance" \
  pg_dump --enable-row-security --format=custom --file=phishguard.dump "$MIGRATION_DATABASE_URL"
  ```

  Restored into a new database, this matched the live database table by
  table. A superuser's plain `pg_dump` did too.
- `pg_restore` into a new database needs nothing extra: the archive switches
  row-level security on after loading the rows. The policies, the function
  owner and the runtime grants came back intact.

Full procedure: [DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md), section 2.

### Rolling back

`flask --app wsgi db downgrade 0002_identity_access` removes the policies and
functions and restores the 0002 grants. It changes no data, but it removes
this security layer: use it only to roll back a release. The downgrade stops
(and changes nothing) if someone added their own objects to `phishguard_rls`.

## 12. Emergency access

For incident response or data repair, connect as the **schema owner** and
state the purpose explicitly, in one transaction:

```sql
BEGIN;
SET LOCAL phishguard.access = 'maintenance';
SELECT count(*) FROM analyses WHERE created_at > now() - interval '1 day';
-- … the minimum needed …
COMMIT;   -- or ROLLBACK
```

- `maintenance` applies only to the schema owner role. The runtime role
  gets nothing from it (tested).
- Record what you did and why in your incident log. Direct SQL is not
  written to `audit_events`.
- A superuser bypasses RLS entirely. Reserve that for when the owner
  role is unavailable.
- Do not `ALTER TABLE … DISABLE ROW LEVEL SECURITY` on a live system, and
  never grant `BYPASSRLS` to the runtime role. If a policy blocks legitimate
  application traffic, roll back the release (section 11) or fix forward.

## 13. Testing methodology

The adversarial tests need two database URLs on a disposable database whose
name contains `test`:

```bash
export TEST_DATABASE_URL=postgresql://phishguard_owner:…@127.0.0.1:5432/phishguard_test
export TEST_RUNTIME_DATABASE_URL=postgresql://phishguard_app:…@127.0.0.1:5432/phishguard_test
python -m pytest tests/test_row_level_security.py tests/test_rls_migration.py -v
```

- **Every protection is shown with the runtime role.** The owner is used only
  to set up data and to read the ground truth, in the `maintenance` context.
  The suite refuses a runtime URL that uses the owner's user name or another
  database.
- With `TEST_RUNTIME_DATABASE_URL` set, the **whole** PostgreSQL suite runs
  the application as the runtime role, so every API test also runs through
  RLS.
- Coverage:
  - the posture checks;
  - direct SQL with no filter, and with forged, malformed, mismatched,
    revoked, expired and suspended contexts;
  - foreign-owner inserts, updates, deletes and `TRUNCATE`;
  - `COPY`, and `pg_stats` leakage;
  - role separation and the aggregate function;
  - escalation attempts;
  - connection reuse;
  - concurrent identities;
  - workspace mode, the purge and readiness.
- **Mutation checks.** Each protection was broken in turn and the 45-test
  suite failed every time. All files were then restored byte-for-byte:

  | # | Deliberate weakening | Tests that failed |
  |---|---|---|
  | 1 | An owner policy that lets everyone read | 20 |
  | 2 | The context hook removed | 38 |
  | 3 | Revoked sessions accepted | 2 |
  | 4 | The statistics role check disabled | 2 |
  | 5 | The context set at session level instead of per transaction | 1 |
  | 6 | `DELETE` left with the runtime role | 7 |
  | 7 | The admin modes not checking the role | 5 |

  **Re-run after migration 0004 (2026-12-11).** The same seven weakenings were
  applied again, against the live code, with the row-level security,
  migration, identity-trust and data-isolation suites plus
  `test_identity_trust_migration.py` (99 tests, about 450 subtests, as the
  runtime role). All were caught. Distinct failing tests:

  | # | Distinct failing tests (failed tests + subtests) |
  |---|---|
  | 1 | 20 (43) |
  | 2 | 54 (54) |
  | 3, live 0004 definition | 3 (3) |
  | 3, superseded 0003 text | 1 (1): `test_after_a_downgrade_0003_still_refuses_dead_sessions`, added because this weakening was missed before |
  | 4 | 2 (6) |
  | 5 | 1 (1) |
  | 6 | 10 (17) |
  | 7 | 5 (7) |

  Migration 0004 replaces the 0003 session check, so a weakened 0003 text
  only matters after a downgrade. Until that test existed, the weakening
  survived every suite.

  Mutations 3 to 5 are each caught by only one to three tests. Keep those tests
  (`…revoked_expired_and_suspended…`, `…revoked_session_loses_access_mid_request`,
  `…organization_wide_counts_need_an_analyst…`,
  `…context_ends_with_the_transaction`) when refactoring.
- Passing tests show the behaviour for the cases exercised. They are not a
  proof that no other path exists.

## 14. Known limitations

- Arbitrary SQL as the runtime role no longer defeats confidentiality by
  forging a context (0004), but SQL injected *into* an application
  transaction reads what that transaction's user may read (section 8,
  IDENTITY_TRUST.md § 9).
- The idle timeout is enforced by the application only. The database checks
  revocation, expiry and account status.
- Constraint errors are not filtered by RLS. Inserting an existing analysis
  ID would reveal that the ID exists. The API never accepts client-chosen
  IDs, so this needs arbitrary SQL.
- Since 0004 the `workspace` mode must be signed like any other, so the
  runtime role can no longer claim it in its own SQL. A holder of
  `DB_IDENTITY_KEY` can, which is the trust boundary of IDENTITY_TRUST.md.
- The identity tables are protected by privileges, not RLS.
- The aggregate function duplicates five statistics queries in SQL. A test
  keeps both implementations equal; change them together.
- Owner-role tools see what the policies allow. Backups, exports and repairs
  run as the owner need the maintenance context (section 11), or they fail or
  come back without analyses. The backup case is documented and was verified;
  check any other tool's row counts before trusting its output.
