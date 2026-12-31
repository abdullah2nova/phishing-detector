# Authorization

Who may do what, how it is enforced, and whose analyses each person can see.
Authentication (who you are) is in [AUTHENTICATION.md](AUTHENTICATION.md).

## 1. Roles and permissions

Authorization checks **permissions**, never role names. Roles are just named
bundles of permissions, defined in one place: `app/auth/permissions.py`.

| Permission | user | analyst | admin |
|---|:-:|:-:|:-:|
| `account:read_own`: view own profile | ✓ | ✓ | ✓ |
| `account:update_own`: display name, password | ✓ | ✓ | ✓ |
| `sessions:manage_own`: list and revoke own sessions | ✓ | ✓ | ✓ |
| `analysis:create`: analyze messages, check URLs | ✓ | ✓ | ✓ |
| `history:read_own`: own history | ✓ | ✓ | ✓ |
| `stats:read_own`: own statistics | ✓ | ✓ | ✓ |
| `incident:create`: escalate own persisted analysis (SOC enabled) | ✓ | ✓ | ✓ |
| `incident:read`: visible metadata-only incident register | ✓ | ✓ | ✓ |
| `incident:triage`: claim/release/close as permitted by case assignment | | ✓ | ✓ |
| `stats:read_global`: organization-wide counts (no content) | | ✓ | ✓ |
| `history:read_all`: other users' analyses (audited) | | | ✓ |
| `users:read`: list and view accounts | | | ✓ |
| `users:manage`: change roles, suspend, reactivate or unlock | | | ✓ |
| `sessions:revoke_any`: sign any user out | | | ✓ |
| `audit:read`: read the audit log | | | ✓ |
| `settings:manage`: change runtime settings | | | ✓ |

- **user**: the default for every new account. It works only with its own data.
- **analyst**: everything a user can do, plus aggregate statistics across all
  accounts and opt-in SOC triage of metadata-only cases. Analysts cannot read other people's messages or administer accounts.
- **admin**: account and access management, the audit log, runtime settings,
  and (audited) read access to every analysis.

A test pins this exact matrix, so a permission can't silently be added to a role.

## 2. How it is enforced

```mermaid
flowchart LR
    R[Request] --> P{"Endpoint has a<br/>declared policy?"}
    P -- no --> D403["403 FORBIDDEN<br/>+ log access_policy_missing"]
    P -- public --> H[Handler]
    P -- permission --> S{Signed-in<br/>session?}
    S -- no --> D401[401 AUTH_REQUIRED]
    S -- yes --> C{"Role grants the<br/>permission?"}
    C -- no --> D403b[403 FORBIDDEN]
    C -- yes --> H
    H --> O{"Data scoped to<br/>the caller?"}
```

- **Declared on every endpoint.** Each view is decorated with either
  `@public_endpoint` or `@require_permission(Permission.X)`
  (`app/auth/policy.py`).
- **Deny by default.** A `before_request` hook enforces the policy. An endpoint
  nobody declared is refused with 403, and the event is logged. A test walks
  the whole URL map, fails if any endpoint lacks a policy, and pins the exact
  set of public endpoints (`/`, health checks, and the sign-in endpoints).
- **Server-side only.** The role is read from the database on every request.
  Nothing the client sends (headers, body fields, the console's state) can
  grant a permission. Request bodies are validated against an allow-list of
  fields, so mass-assignment attempts such as `{"role": "admin"}` on
  registration or profile updates are rejected.
- **401 vs 403.** No valid session gives `401 AUTH_REQUIRED`. A valid session
  without the permission gives `403 FORBIDDEN`.
- **The console is cosmetic.** It hides links and shows "You don't have access"
  to save pointless requests. Removing that code in devtools unlocks nothing.

In the local workspace (no accounts) the policy hook does nothing: there is
one analyst and no one to tell apart. Account and admin endpoints don't exist
in that mode.

## 3. Data isolation

Every analysis records its owner in `analyses.user_id`. New analyses are
stamped with the signed-in user's id, taken from the session and never from
the request.

### History and statistics scopes

| Request | Who | Returns |
|---|---|---|
| `GET /api/history` (default `scope=mine`) | everyone | Your own analyses |
| `GET /api/history?scope=all` | `history:read_all` | Every analysis. Writes a `history.read_all` audit event |
| `GET /api/history?scope=legacy` | `history:read_all` | Records with no owner (see section 4). Audited |
| `GET /api/stats` (default `scope=mine`) | everyone | Your own figures |
| `GET /api/stats?scope=all` | `stats:read_global` | Organization-wide counts and averages, with no message text |
| `GET /api/history/<id>` | everyone | Your own record. Admins may open any record, and each such read is audited |

Filtering happens in SQL (`WHERE user_id = :caller`), not after the fact.
Statistics apply the same condition to every aggregate, including the
per-indicator and per-classification counts.

### The ownership contract

The history store cannot be asked for "everything" by accident:

- **No defaults.** Every read (`query`, `stats`, `recent`, `get`) needs an
  explicit `owner=` scope, and every write (`add`, `save_to_history`) an
  explicit `owner_id=`. A forgotten argument is a `TypeError`, not an
  unfiltered query.
- **Validated scopes.** An `OwnerScope` is one user (a real, non-nil UUID),
  unowned records, or everything. Anything else (`None`, an empty string, a
  bare id, an unknown kind) is refused before any SQL runs.
- **One place hands out wide scopes.** Only `app/auth/access.py` returns the
  "everything" or "unowned" scope, and only after checking `history:read_all`
  or `stats:read_global` (and auditing history reads). A source-level test
  fails if any other application module imports those scopes or builds one.
- **Signed-in writes are always owned.** With sign-in on, a new analysis takes
  its owner from the session; a request without one is refused rather than
  stored as unowned.
- **No modify or delete path.** Analyses are immutable through the API: `PUT`,
  `PATCH` and `DELETE` on history answer 405 for every role, whether or not
  the record exists. Deletion is the operator's age-based `flask history purge`.

`tests/test_ownership_contract.py` enforces all of this, for both store
implementations and through every analysis route.

### Enforced again by the database

With PostgreSQL, row-level security repeats the rule independently
([ROW_LEVEL_SECURITY.md](ROW_LEVEL_SECURITY.md)). Every transaction starts by
telling the database who is asking (the signed-in user and their session)
and what for, signed for that one transaction with `DB_IDENTITY_KEY` so that
nobody else with database access can claim the same
([IDENTITY_TRUST.md](IDENTITY_TRUST.md)). The policies then decide, whatever
the query says:

| Caller | Rows the database returns |
|---|---|
| User or analyst | Their own analyses, and evidence belonging to them |
| Analyst asking for organization-wide statistics | No rows: counts come from `phishguard_rls.global_statistics()`, which checks the role itself |
| Admin, ordinary request | Their own analyses only |
| Admin with `scope=all` / `scope=legacy` or opening someone else's record | Everything / unowned records, in a read-only transaction that asked for it, while the database confirms a live session and the admin role |
| Local workspace (sign-in off) | Unowned records |
| Anyone else: no session, revoked or expired session, suspended account, malformed or unsigned context | Nothing |

A route that passed the wrong scope, or a query that forgot its `WHERE`
clause, therefore gets the caller's own records and nothing more. A role
change or a session revocation counts from the very next statement. The two
layers are deliberately redundant, so keep both: the Python checks produce
the right HTTP answers (403, 404) and the audit events, and the database
catches whatever they miss.

### Insecure direct object references

Record ids are random UUIDs, but isolation doesn't depend on that. A record
that exists but belongs to someone else answers exactly like one that doesn't
exist: `404 "Analysis not found."`. The same rule applies to sessions:
`DELETE /api/account/sessions/<id>` checks ownership inside the `UPDATE`
statement, so someone else's session id matches nothing and returns 404.
Account endpoints take no user id at all. They act on the session's own
user, so there is no id to tamper with.

## 4. Ownership and retention policy

**Legacy records.** Analyses stored before accounts existed have
`user_id = NULL`. The migration deliberately does **not** assign them to
anyone. There is no reliable way to know who made them, and guessing would
leak them.

- Ordinary users and analysts never see them: they are not "theirs", and
  organization-wide statistics for analysts count them but never expose
  their content.
- Administrators can view them with `scope=legacy`, and every view is audited.
- In the local workspace (sign-in off) the console sees only unowned records.
  Records created by signed-in users therefore stay hidden even if someone
  later switches sign-in off.

**Deleting or deactivating users never destroys history.**

- Accounts are **suspended**, not deleted. A suspended account cannot sign in,
  and all its sessions end at once. Its analyses, its audit trail and the row
  itself are kept, and reactivation restores access.
- There is no delete-user endpoint or CLI command. The database backs this up:
  the runtime role has no `DELETE` privilege on `users`, and
  `analyses.user_id` references `users` with `ON DELETE RESTRICT`, so even the
  schema owner cannot remove a user who still owns analyses without first
  dealing with them explicitly.
- Audit events reference users with `ON DELETE SET NULL`. If an operator ever
  removes a user by hand (for example to honor an erasure request after
  exporting or anonymizing their analyses), the audit trail survives without
  the link.

**Retention**: nothing is deleted automatically. `flask history purge`
applies `HISTORY_RETENTION_DAYS` to analyses regardless of owner. It is an
operator task that connects as the schema owner (`MIGRATION_DATABASE_URL`),
because the runtime role cannot delete history at all. Each confirmed purge
is audited as `history.purged`. `flask auth cleanup` removes only dead
sessions and used or expired one-time tokens (see ACCOUNT_OPERATIONS.md).
Accounts and audit events are never purged by the application.

## 5. Administration

All administrative endpoints live under `/api/admin` and name their
permission:

| Endpoint | Permission |
|---|---|
| `GET /api/admin/users?q=&role=&status=&limit=&offset=` | `users:read` |
| `GET /api/admin/users/<id>` | `users:read` |
| `PUT /api/admin/users/<id>/role` `{"role"}` | `users:manage` |
| `POST /api/admin/users/<id>/suspend` | `users:manage` |
| `POST /api/admin/users/<id>/reactivate` (lifts a suspension or a sign-in lockout) | `users:manage` |
| `POST /api/admin/users/<id>/sessions/revoke` | `sessions:revoke_any` |
| `GET /api/admin/audit?action=&user=&limit=&offset=` | `audit:read` |
| `GET` / `PATCH /api/admin/settings` | `settings:manage` |

**Guard rails, enforced in the shared service layer** (so the API and the CLI
behave the same) **and again by the database** (migration 0004: the
`phishguard_auth.admin_*` functions check them themselves, and accept a web
request only from a verified, currently active administrator):

- Administrators cannot change their own role, suspend themselves, or revoke
  their own sessions from the admin API. Those requests return 409. A slip
  of the mouse never locks out the person at the keyboard.
- The last active administrator cannot be demoted or suspended. The check
  locks every active admin row first (`SELECT … FOR UPDATE`), so two admins
  demoting each other at the same moment cannot both succeed.
- Role changes and suspensions take effect on the target's very next
  request, because roles are never cached in the session.
- The runtime database role cannot change roles, statuses or sessions with
  its own SQL: every such change needs a capability signed by the
  application for that call ([IDENTITY_TRUST.md](IDENTITY_TRUST.md)).

There is no default administrator and no hardcoded credential. The first
administrator is created on the server with `flask users create-admin`
(ACCOUNT_OPERATIONS.md).

## 6. Audit log

`audit_events` records security-relevant actions with the actor, the target,
the time, the request id and the client IP:

- sign-in success, failure, block and lockout; logout
- registration (and duplicate attempts)
- password reset requested and completed; email confirmed
- profile, password and session changes
- every administrative action
- every cross-user history read
- settings changes

`details` holds small structured facts (`{"from": "user", "to": "analyst"}`),
never passwords, tokens or message content. Action names are validated
against a fixed list, and the database checks their format. The runtime
database role can only `INSERT` and `SELECT` audit rows: `UPDATE`, `DELETE`
and `TRUNCATE` are revoked, so the application cannot rewrite history even if
it is compromised. Only the schema owner can.

## 7. Extending the model

To add a capability:

1. Add a `Permission` member in `app/auth/permissions.py` and grant it to the
   right roles in `ROLE_PERMISSIONS`.
2. Decorate the endpoint with `@require_permission(Permission.NEW)`.
3. Update the matrix test in `tests/test_auth_unit.py`, and the mirror in
   `frontend/src/types/auth.ts` if the console should react to it.

A new role needs one more step: add it to `ROLES` in
`app/db/account_models.py` and to the `ck_users_role_valid` CHECK constraint
through a migration. An import-time assertion keeps the Python enum and the
database list in step.

Moving `stats:read_global` or `history:read_all` between roles also needs a
migration. The database encodes which roles may count across users and
which may review every record (`GLOBAL_STATISTICS_ROLES` and
`HISTORY_REVIEW_ROLES` in migration 0003). `tests/test_database_context.py`
fails until the migration and `permissions.py` agree again.
