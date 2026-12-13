# Identity trust

Migration `0004_identity_trust` makes the database's idea of *who is asking*
trustworthy even when someone can run arbitrary SQL as the restricted runtime
role. Before it, the row-level security context (ROW_LEVEL_SECURITY.md) was a
set of plain custom settings, and the runtime role could write the identity
tables directly. A stolen `DATABASE_URL` or an injected statement was enough
to become any user, including an administrator.

This document covers the design, the guarantees and their limits, key
management, operations and testing. It does not claim the database is now
safe against every attacker. Section 2 states exactly which ones it stops and
section 9 lists what remains.

Related: [ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md) (the policies this
builds on) · [SECURITY.md](SECURITY.md) (overall threat model) ·
[ACCOUNT_OPERATIONS.md](ACCOUNT_OPERATIONS.md) (operator commands) ·
[DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md) (migrations, backups).

## 1. At a glance

| | |
|---|---|
| Migration | `0004_identity_trust`. Changes no rows. Existing sessions stay valid |
| Mechanism | HMAC-SHA256 over the identity context and over each account change, bound to the current transaction |
| Key | `DB_IDENTITY_KEY` (application config) and its HMAC pads in `phishguard_keys.identity_keys` (schema owner only) |
| Cryptography | PostgreSQL core `sha256()` only. No `pgcrypto`, no extension, no new Python dependency (`hmac` from the standard library) |
| Runtime role on identity tables | `SELECT` only (never `password_hash`). No `INSERT`, `UPDATE`, `DELETE` |
| Account changes | Only through 20 `SECURITY DEFINER` functions in `phishguard_auth`, each demanding a capability |
| Without the key | Signed-in and workspace requests are refused by the database (fail closed); production refuses to start |
| Cost | One extra round trip per signed transaction (reading the transaction binding) |
| Tests | `tests/test_identity_trust.py` (runtime role, 31 tests), `tests/test_identity_trust_migration.py` (6) |

## 2. Threats

| | Attacker | Has | Result after 0004 |
|---|---|---|---|
| **A** | Stolen runtime credentials (`DATABASE_URL`) | Arbitrary SQL as the runtime role in their own connections; no key | **Stopped** from forging identities, creating sessions, changing roles, statuses or passwords, planting reset links, reading password hashes or other users' analyses (section 4). Can still *read* identity metadata (section 9) |
| **B** | SQL injection in the application | Statements inside an application transaction; no key | Same as A for anything outside the current transaction. **Inside** it, the injected SQL acts with that transaction's identity: it can read what that user may read. It cannot widen that identity or change accounts with arguments of its own choosing |
| **C** | Compromised application process or leaked `DB_IDENTITY_KEY` | The key | **Not stopped.** The key holder is, by design, the party the database trusts. Rotate the key and treat it as a full incident (section 6) |
| **D** | Compromised schema owner or superuser | DDL, the key pads | **Not stopped.** The owner owns the functions and the key store |

The aim is to make threat A and the escalation part of threat B cost the
attacker the key, not just a database password.

## 3. Design

### Two kinds of signature

**Identity assertion** — one per transaction, set alongside the three
row-level security settings:

```text
phishguard.assertion = <key_id>:<hex HMAC-SHA256 of
   canonical["phishguard-identity-v1", key_id, backend_pid, transaction_start_us,
             user_id, session_id, access]>
```

`phishguard_rls.assertion_valid()` recomputes it from the settings actually
in force. `context_access()`, `verified_user()` and `verified_role()` (the
functions every policy calls) now return a value only when it is valid. The
0003 policies did not change. An unsigned or wrongly signed context is
treated as no context: no rows. The schema owner's `maintenance` and
`aggregate` modes stay unsigned, because their policies name the owner role.

**Capability** — one per account-changing call:

```text
p_capability = <key_id>:<hex HMAC-SHA256 of
   canonical["phishguard-capability-v1", key_id, backend_pid, transaction_start_us,
             function_name, arg1, arg2, …]>
```

Each `phishguard_auth` function's first statement checks its own capability
over its own name and every argument it received. A capability for
`admin_suspend(alice)` cannot suspend Bob, cannot revoke Alice's sessions
(another function with the same argument types), and is worthless in the next
transaction.

### Binding to the transaction (replay protection)

Both signatures cover `pg_backend_pid()` and the transaction start time in
microseconds (`now()`), which the application reads from the server
(`TRANSACTION_BINDING`, the extra round trip) and the database recomputes when
verifying. A signature copied to another connection fails on the PID. Kept
for a later transaction on the same connection, it fails on the start time.
Signatures are therefore not secrets: seeing one in `pg_stat_activity` or a
log is useless (tested). Only the key is secret.

### Canonical encoding

Each part is written as `<length>:<value>` (`~` for SQL `NULL`) and the parts
are joined with `|`. Lengths are in characters on both sides. No choice of
values makes two different argument lists produce the same message:
`["a", "b|c"]` and `["a|b", "c"]` differ, as do `NULL` and `"~"`. Arguments
are converted the same way in Python (`app/db/assertions.py`,
`canonical_value`) and SQL:

| Type | Encoding |
|---|---|
| `uuid` | lower-case hyphenated (`uuid::text`) |
| `timestamptz` | microseconds since the Unix epoch (`phishguard_keys.micros`) |
| `bytea` | lower-case hex |
| `integer` | decimal |
| `boolean` | `true` / `false` |
| `text` | unchanged |

A test compares both implementations on awkward inputs (separators, `~`,
`NULL`, empty strings, non-ASCII text, timestamps before 1970), and compares
the database's MAC with Python's `hmac` module.

### HMAC without an extension

PostgreSQL core has `sha256()` but no HMAC. The key store keeps the two
RFC 2104 pads (`key XOR 0x36…` and `key XOR 0x5c…`, 64 bytes each) and the
database computes `sha256(outer_pad || sha256(inner_pad || message))`, which
is HMAC-SHA256 by definition. Keys are limited to 32–64 bytes, so no key
pre-hashing is involved. The pads are as sensitive as the key.

PostgreSQL has no constant-time comparison. `signature_valid` therefore
compares the SHA-256 digests of the expected and the presented signature,
not the strings themselves. How long that comparison takes can only reveal
how much of the two *digests* match, which says nothing useful about which
characters of a guessed signature were right. This is the usual "compare
hashes" mitigation, not a formal constant-time guarantee.

### The narrow account interface

The runtime role's only way to change identity data:

| Function | Who may call it in practice | Re-checks in the database |
|---|---|---|
| `register_user` | anyone (registration) | role is always `user`; Argon2id hash format |
| `login_credentials` | sign-in | returns the hash for one email only |
| `complete_sign_in`, `record_failed_sign_in` | sign-in | account still active; lockout bounds |
| `start_session`, `touch_session`, `end_session` | session lifecycle | account active; `end_session` needs the raw cookie token (no capability) |
| `issue_account_token`, `consume_password_reset`, `verify_email` | recovery | active account; lifetime ≤ 7 days; single use, row-locked, expiry against `now()` |
| `current_password_hash`, `change_password`, `update_display_name`, `revoke_own_session`, `revoke_other_sessions` | the signed-in user | act on `verified_user()` only, never on a caller-supplied user ID |
| `admin_set_role`, `admin_suspend`, `admin_reactivate`, `admin_revoke_sessions`, `set_registration_open` | administrators | caller is a verified, *currently* active admin (`IA007`); not on their own account (`IA002`); last active admin kept (`IA003`, all admin rows locked in a fixed order) |

All functions are `SECURITY DEFINER`, owned by the table owner, pin
`search_path = pg_catalog, pg_temp`, and are not executable by `PUBLIC`.
Errors use documented SQLSTATEs (`IA001` not found … `IA007` admin required,
`42501` no valid capability or identity), which `app/auth/identity_store.py`
turns into the same API errors as before. Audit events are still written by
the application in the same transaction.

**Operators.** A connection whose login role is (a member of) the table owner
— the `flask users …` CLI on `MIGRATION_DATABASE_URL` — may call the admin
functions and `issue_account_token` without a capability. It then acts as
nobody: the self-protection rules do not apply, the last-admin rule does.
A signed-in identity on such a connection is still treated as that identity.

### Where things live

| | Who can use it |
|---|---|
| `phishguard_keys` (schema): `identity_keys`, `canonical`, `micros`, `mac`, `signature_valid`, `is_operator`, `require_capability` | Schema owner only. The runtime role has no `USAGE` |
| `phishguard_rls.assertion_valid()`, `assertion_state()` | Runtime role may `EXECUTE`. They return a boolean / a state word, never key material |
| `phishguard_auth` (schema) | Runtime role: `USAGE` and `EXECUTE` on the 20 public functions; not on `keep_one_admin` |

Default privileges: functions created by the owner no longer default to
`EXECUTE` for `PUBLIC` (deny by default).

## 4. What the runtime role can and cannot do

Verified as the real runtime role in `tests/test_identity_trust.py`:

**Cannot**

- see any analysis by binding a context by hand, even naming a live session
  it read from `user_sessions`, in any access mode, at transaction or session
  level;
- edit a genuine signed context (user, session or access mode), or reuse one
  in another transaction or connection;
- insert, update or delete users, sessions, one-time tokens or settings, or
  truncate them;
- read `password_hash` (column privilege), the key store, or call the key
  functions or `keep_one_admin`;
- call any `phishguard_auth` function without a valid capability (`NULL`,
  empty, garbage, zero MAC, unknown key ID), or with one made for other
  arguments, another function or another transaction;
- replace, alter, drop, re-own or re-grant the functions or schemas, assume
  the owner role, or create objects (no `CREATE` anywhere, no `TEMP`).

**Even with a valid capability** (a key holder), the database still refuses:
admin actions by a non-admin or unsigned caller, self-demotion and
self-suspension, removing the last admin, sign-in or sessions for suspended
accounts, overlong links, non-Argon2id hashes, used or unknown tokens, and
account changes without a verified identity.

**Can** (by design, section 9): read account metadata (emails, roles,
statuses, timestamps), session metadata (IDs, token digests, IP addresses,
user agents), one-time token digests, settings and the audit trail; insert
audit events; end a session whose raw cookie token it knows.

## 5. Configuration

| Variable | Meaning |
|---|---|
| `DB_IDENTITY_KEY` | URL-safe base64 of 32–64 random bytes. Generate: `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `DB_IDENTITY_KEY_ID` | Short name for the key (`a-z`, `0-9`, `_`, `-`; default `k1`). Never reuse an ID |

- A value that is set but malformed stops startup in every environment.
- Production (`APP_ENV=production`) with the PostgreSQL backend refuses to
  start without a key.
- In development without a key, nothing is signed, and the database refuses
  signed-in and workspace requests (`503 STORAGE_UNAVAILABLE`, log
  `identity_call_refused`). There is no insecure fallback.
- The key is a secret like `SECRET_KEY`: environment or secret manager,
  never the repository, logs or tickets. `.env.example` holds an empty
  placeholder.

## 6. Key management

Install (after `flask db upgrade`, as the schema owner, with the key in the
environment):

```bash
flask --app wsgi db identity-key install    # stores the pads under DB_IDENTITY_KEY_ID; never overwrites
flask --app wsgi db identity-key status     # key IDs, active/retired, and whether DB_IDENTITY_KEY matches
flask --app wsgi db status                  # as the runtime role: "identity trust: enforced"
```

None of these commands print key material. `status` compares the configured
key with the stored one inside the database and exits non-zero if the
configured key is not installed and active.

**Rotation** (no downtime):

1. Generate a new key. `install` it with a **new** `DB_IDENTITY_KEY_ID`. Both
   keys now verify.
2. Deploy the application with the new key and ID.
3. `flask db identity-key retire <old-id>`. Signatures live for one
   transaction, so nothing signed with the old key survives the deploy.

`retire` refuses to retire the last active key (`--allow-last` does it
deliberately and locks everything). Retired rows are kept so an ID is never
reused.

**Compromise of the key (threat C).** Install a new key, deploy it, retire the
old one at once, then follow the incident steps in ACCOUNT_OPERATIONS.md
(revoke sessions, review the audit trail). Until the old key is retired, its
holder can act as anyone.

## 7. Operations

### `flask db status` / readiness

`identity trust:` and `/health/ready` (with `DB_REQUIRE_ROW_SECURITY`, the
production default) report:

| State | Meaning | Fix |
|---|---|---|
| `enforced` | No direct identity writes, no hash or key access, and a context signed with the configured key verifies | — |
| `weak` | The connected role can write identity tables, read password hashes or see the key store (owner, superuser, extra grants) | Connect as the runtime role |
| `no_key` | `DB_IDENTITY_KEY` is not configured | Configure it |
| `key_not_installed` | The key ID is unknown or retired in the database | `identity-key install` |
| `key_mismatch` | The ID is installed with different key material | Configure the right key, or rotate |
| `missing` | Migration 0004 is not applied | `flask db upgrade` |

Readiness answers 503 unless both `row_security` and `identity_trust` are
`enforced`. Startup logs `database_identity_trust_not_enforced`.

### Applying the migration

```bash
pg_dump … (verified backup, DATABASE_OPERATIONS.md § 2)      # 1
flask --app wsgi db upgrade --sql > 0004.sql                 # 2. optional review
flask --app wsgi db upgrade                                  # 3. as the owner
flask --app wsgi db identity-key install                     # 4. as the owner
# 5. restart the app with DB_IDENTITY_KEY / DB_IDENTITY_KEY_ID
flask --app wsgi db status                                   # 6. "identity trust: enforced"
```

Between steps 3 and 5, signed-in requests fail with 503 (fail closed). Plan
the upgrade as a short maintenance window, or install the key and deploy the
configured application immediately after the migration.

The migration takes no long locks and scans nothing. Grants are applied to
`DB_RUNTIME_ROLE` (default `phishguard_app`) only if that role exists.

### Operator commands

`flask users …` and `flask auth cleanup` connect as the schema owner
(`MIGRATION_DATABASE_URL`) and refuse to run on the runtime role. See
ACCOUNT_OPERATIONS.md.

### Rolling back

`flask db downgrade 0003_row_level_security` restores the 0003 functions
(unsigned contexts are honoured again) and the 0002 grants (the runtime role
can write identity tables again), and drops both schemas. Because that gives
the threat-A attacker back everything this migration took away, it refuses
while any identity key is installed. Set `ALLOW_DESTRUCTIVE_DOWNGRADE=1` to
proceed deliberately. `DROP SCHEMA … RESTRICT` stops it, changing nothing, if
someone added objects of their own to the new schemas.

## 8. Testing

Needs the same two URLs as ROW_LEVEL_SECURITY.md § 13. Each test run
generates its own random key (`tests/pg_support.py`), installs it after
migrating, and gives it only to the application under test and to the tests
that model a key holder.

```bash
python -m pytest tests/test_identity_trust.py tests/test_identity_trust_migration.py -v
```

Coverage: forged, edited, malformed and foreign-key assertions; replay across
connections and transactions; signatures visible in `pg_stat_activity`; every
direct write; hash and key-store reads; takeover attempts on the functions,
schemas and grants; every function without a capability and with a
capability for other arguments, another function or another transaction;
defence in depth with valid capabilities; Python/SQL parity; fail-closed
behaviour without or with the wrong key; readiness states; key rotation and
the CLI; migration data safety, existing sessions surviving the upgrade, the
downgrade guards and `RESTRICT`; and, after a downgrade, that the restored
0003 functions still refuse revoked, expired and suspended sessions (without
that test, weakening the 0003 text went unnoticed, because 0004 replaces it).

**Mutation checks.** Each protection was broken in turn, the identity-trust,
row-level security, auth API and migration suites were run, and every file
was restored byte-for-byte (SHA-256 verified):

| # | Weakening | Where | Result | Tests that failed |
|---|---|---|---|---|
| M1 | `signature_valid` returns true for anything | migration | **caught** (10 failed, 120 passed) | `TestAccountFunctions::test_a_capability_covers_one_function_its_exact_arguments_and_one_transaction` (test_identity_trust)<br>`TestAccountFunctions::test_every_function_refuses_without_a_valid_capability` (test_identity_trust)<br>`TestFailClosed::test_readiness_reports_the_key_state` (test_identity_trust)<br>`TestFailClosed::test_without_the_right_key_nothing_is_created_or_revealed` (test_identity_trust)<br>`TestForgedContexts::test_a_hand_set_context_naming_a_live_session_grants_nothing` (test_identity_trust)<br>`TestForgedContexts::test_a_signature_is_bound_to_its_transaction_and_connection` (test_identity_trust)<br>`TestForgedContexts::test_a_signed_context_cannot_be_edited` (test_identity_trust)<br>`TestForgedContexts::test_malformed_and_foreign_signatures_are_refused` (test_identity_trust)<br>`TestForgedContexts::test_signatures_visible_in_pg_stat_activity_are_useless` (test_identity_trust)<br>`TestKeyManagement::test_rotation_without_downtime` (test_identity_trust) |
| M2 | the access mode is left out of the signed assertion | migration + Python | **caught** (2 failed, 128 passed) | `TestForgedContexts::test_a_signed_context_cannot_be_edited` (test_identity_trust)<br>`TestSignatureParity::test_an_assertion_signed_in_python_verifies_in_sql` (test_identity_trust) |
| M3 | the session is left out of the signed assertion | migration + Python | **caught** (2 failed, 128 passed) | `TestForgedContexts::test_a_signed_context_cannot_be_edited` (test_identity_trust)<br>`TestSignatureParity::test_an_assertion_signed_in_python_verifies_in_sql` (test_identity_trust) |
| M4 | the runtime role may `INSERT` sessions directly | migration grants | **caught** (3 failed, 127 passed) | `TestDirectIdentityWrites::test_no_identity_table_can_be_written_directly` (test_identity_trust)<br>`TestFailClosed::test_readiness_reports_the_key_state` (test_identity_trust)<br>`TestApplicationIntegration::test_readiness_requires_enforced_row_security_when_configured` (test_row_level_security) |
| M5 | the runtime role may `UPDATE` the `role` column | migration grants | **caught** (1 failed, 129 passed) | `TestDirectIdentityWrites::test_no_identity_table_can_be_written_directly` (test_identity_trust) |
| M6 | a revoked session still counts as current | migration | **caught** (3 failed, 127 passed) | `TestForgedContexts::test_a_revoked_session_stays_dead_even_with_a_valid_signature` (test_identity_trust)<br>`TestConnectionPooling::test_a_revoked_session_loses_access_mid_request` (test_row_level_security)<br>`TestIdentityIsolation::test_revoked_expired_and_suspended_identities_see_nothing` (test_row_level_security) |
| M7 | the functions no longer check that the account is active | migration | **caught** (1 failed, 129 passed) | `TestAccountFunctions::test_the_functions_recheck_status_tokens_and_their_own_rules` (test_identity_trust) |
| M8 | a capability no longer covers the call's arguments | migration + Python | **caught** (1 failed, 129 passed) | `TestAccountFunctions::test_a_capability_covers_one_function_its_exact_arguments_and_one_transaction` (test_identity_trust) |
| M9 | signatures are no longer bound to connection and transaction (replay) | migration + Python | **caught** (4 failed, 126 passed) | `TestAccountFunctions::test_a_capability_covers_one_function_its_exact_arguments_and_one_transaction` (test_identity_trust)<br>`TestForgedContexts::test_a_signature_is_bound_to_its_transaction_and_connection` (test_identity_trust)<br>`TestForgedContexts::test_signatures_visible_in_pg_stat_activity_are_useless` (test_identity_trust)<br>`TestSignatureParity::test_an_assertion_signed_in_python_verifies_in_sql` (test_identity_trust) |
| M10 | one-time links may have any lifetime | migration | **caught** (1 failed, 129 passed) | `TestAccountFunctions::test_the_functions_recheck_status_tokens_and_their_own_rules` (test_identity_trust) |

Each run covered `tests/test_identity_trust.py`, `tests/test_row_level_security.py`,
`tests/test_auth_api.py` and `tests/test_identity_trust_migration.py` (130 tests),
against PostgreSQL 17.12 as the real runtime role. M1 was run again after the
digest comparison (§ 3) replaced the plain one: the same 10 tests failed.
Weakenings that only change timing, such as going back to a plain string
comparison, cannot be detected by a functional test and were not attempted.

Passing tests show the behaviour for the cases exercised. They are not a
proof that no other path exists.

### Measured cost

**Setup**
- **Machine:** Windows 10, Intel Core i7-4500U (2 cores, 4 threads), 7.9 GB
  RAM. A laptop, not a server.
- **Software:** PostgreSQL 17.12 and Python 3.14.2 on the same machine, over
  loopback without TLS. Client and server compete for the same CPU.
- **Two identical scratch databases:** one at `0003` (unsigned context), one
  at `0004` (signed context).
- **Data in each:** 10,000 analyses, 5,000 of them the benchmark user's; one
  live session; `ANALYZE`d.
- **Workload:** run through the application's own `Database` and
  `PostgresHistoryStore`, as the real runtime role:
  - "count": the owner-scoped history count;
  - "page": a 20-row history page with its count.
- **Latency:** 2,000 iterations per query, alternating between the two
  databases in blocks.
- **Throughput:** 10 s per thread count.
- **Repeats:** the whole run twice. Both results are shown.

| Query | 0003 p50 / p95 (ms) | 0004 p50 / p95 (ms) | Added (p50) |
|---|---|---|---|
| count, run 1 | 6.53 / 8.86 | 7.89 / 10.17 | +1.37 ms |
| count, run 2 | 6.23 / 9.44 | 8.13 / 13.50 | +1.90 ms |
| page, run 1 | 7.55 / 10.64 | 8.82 / 11.03 | +1.27 ms |
| page, run 2 | 7.27 / 11.43 | 8.69 / 14.41 | +1.42 ms |

| Threads | 0003 page tx/s (run 1 / run 2) | 0004 page tx/s (run 1 / run 2) | Change |
|---|---|---|---|
| 1 | 131.6 / 103.7 | 114.1 / 84.9 | −13 % / −18 % |
| 4 | 259.5 / 184.8 | 221.6 / 212.8 | −15 % / +15 % (run 2's 0003 figure is an outlier) |
| 8 | 261.9 / 242.1 | 213.8 / 203.1 | −18 % / −16 % |
| 16 | 255.0 / 245.7 | 208.9 / 201.4 | −18 % / −18 % |

No transaction failed. Both databases returned the same 5,000 rows.

**Where the time goes.**
- **One extra round trip per transaction.** Binding the signed assertion adds
  one statement: count 2 → 3, page 3 → 4. About 0.27 ms on loopback, the same
  as a `SELECT 1`.
- **Signing in Python:** about 16 µs.
- **Verifying in SQL:** about 78 µs per `signature_valid` call. That is
  HMAC-SHA-256 written in SQL, because PostgreSQL has no HMAC without an
  extension (§ 3). Counted with `track_functions`, a row-level-security query
  verifies about 2.3 times.
- **Plans:** `EXPLAIN ANALYZE` shows identical plans on both databases. The
  identity functions run once per query as InitPlans, not once per row.
- **The cost is per query, not per row.** It does not grow with table size.
- **Not isolated:** the remainder of the roughly 1.3 ms, which is function-call
  overhead in the RLS helpers.

**In practice.**
- About 1.3–1.9 ms is added to each history request on this hardware. That is
  small next to the network, the analysis engine or the optional AI call.
- At CPU saturation, throughput falls by roughly 16–18 %. Size the database
  CPU with that margin.
- A faster server or a C HMAC (for example the `pgcrypto` extension, if your
  platform allows it) would reduce the SQL part. No security check was removed
  or weakened to obtain these numbers.

## 9. Residual risks

- **The key is the trust anchor.** Whoever has `DB_IDENTITY_KEY` (the
  application process, its environment, its host) can act as anyone. This
  design moves the boundary from "the database password" to "the key"; it
  does not remove it.
- **SQL injection inside a request** runs with that request's identity:
  everything that user may read, nothing more. It cannot change accounts
  with arguments of its own choosing. Capabilities travel as bound
  parameters, so the injected SQL does not normally see them; if it did, it
  could only repeat, within the same transaction, a call the application
  already authorized with the same arguments. Repeats are refused (duplicate
  IDs, consumed tokens) or change nothing more, except that a repeated
  `record_failed_sign_in` counts one more failed sign-in.
- **Identity metadata stays readable by the runtime role:** emails, roles,
  statuses, session IDs, token digests, IP addresses, user agents, settings
  and the full audit trail. Sign-in needs to read accounts before anyone is
  known. Token digests are SHA-256 of 256-bit random tokens and cannot be
  turned back into cookies or links.
- **Audit events can be forged** (the runtime role keeps `INSERT` on
  `audit_events`; it still cannot change or delete existing ones).
- **One owner for everything.** The functions run as the table owner. A bug
  in one of them runs with the owner's rights. A dedicated, narrower
  definer role would limit that, but creating roles needs `CREATEROLE`,
  which the migration deliberately does not assume.
- **Operators are trusted.** Any member of the owner role (and any
  superuser) is an operator for the admin functions and can read the key
  pads (threat D).
- **Clock rollback.** Replaying a signature on the *same* backend requires a
  later transaction with the same start microsecond, which only a server
  clock stepping backwards could produce, and the attacker would also need
  to be on that same pooled connection.
- **Denial of service** by the runtime role (heavy queries, holding
  connections) is out of scope.

## 10. Design alternatives considered

- **`pgcrypto` `hmac()`**: not assumed to be installed, and the pad-based
  HMAC in core SQL is equivalent.
- **Public-key signatures**: the database would need an extension to verify
  them. HMAC needs only `sha256()`, and the verifying party (the database)
  is trusted with the pads anyway.
- **Binding to the raw session token**: the token would travel to the
  database on every transaction and could end up in statement logs. The
  transaction-bound assertion carries nothing reusable.
- **A separate, more privileged login role for identity writes**: the
  application would hold both passwords, so the same attacker who steals one
  steals the other. The capability design keeps a single runtime role and
  moves the secret out of the database's reach.
