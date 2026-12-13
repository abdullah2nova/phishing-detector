# Account Operations

Runbook for operators of a Phishing Guard deployment with sign-in enabled.
How accounts work: [AUTHENTICATION.md](AUTHENTICATION.md). Roles and data
access: [AUTHORIZATION.md](AUTHORIZATION.md). Threats and residual risks:
[SECURITY.md](SECURITY.md). Backups, migrations and the history store:
[DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md).

All commands run from the project root. `flask` loads `.env` automatically;
in CI or production, export the variables instead. The account commands need
sign-in enabled (`DATABASE_URL` set, `AUTH_ENABLED` unset or `true`) and the
schema at `0002_identity_access` or later. Each one changes the database
through the same code as the console, and records an audit event with
`"via": "cli"`.

Since migration `0004_identity_trust` these commands **connect as the schema
owner** (`MIGRATION_DATABASE_URL`, falling back to `DATABASE_URL`) and refuse
to run on the runtime role, which can no longer change accounts directly.
They act as an *operator*: the database functions accept them without a
signed capability, and the last-administrator rule still applies. Run them
where the owner credentials live (an operator host or CI), not in the web
workers' environment. See [IDENTITY_TRUST.md](IDENTITY_TRUST.md).

| Command | Purpose |
|---|---|
| `flask --app wsgi users create-admin --email E [--display-name N] [--password-stdin]` | create an administrator (prompts for the password) |
| `flask --app wsgi users list` | every account: email, role, status, verified or not |
| `flask --app wsgi users set-role EMAIL {user,analyst,admin}` | change a role |
| `flask --app wsgi users suspend EMAIL` | suspend, and end every session at once |
| `flask --app wsgi users reactivate EMAIL` | lift a suspension or a sign-in lockout |
| `flask --app wsgi users revoke-sessions EMAIL` | sign the account out everywhere |
| `flask --app wsgi users reset-link EMAIL` | print a one-time password reset link |
| `flask --app wsgi auth cleanup [--older-than-days N] [--yes]` | delete long-dead sessions and tokens (dry run by default) |
| `flask --app wsgi db identity-key install` / `retire KEY_ID` / `status` | manage the database identity key (migration 0004, [IDENTITY_TRUST.md § 6](IDENTITY_TRUST.md#6-key-management)) |

The guard rails in [AUTHORIZATION.md](AUTHORIZATION.md#5-administration) apply
to the CLI too. The last active administrator cannot be demoted or suspended,
whoever asks.

## 1. Turning accounts on

An installation that already stores history (schema `0001`) gains accounts
with migration `0002_identity_access`.

1. **Back up** the database (DATABASE_OPERATIONS.md, section 2).
2. **Name the runtime role** if it is not `phishguard_app`: set
   `DB_RUNTIME_ROLE` for the migration run. The migration grants that role
   exactly what the application needs on the new tables, column by column
   where it updates rows. If the role does not exist, the grants are skipped.
   This is normal for a single-role development database. If you create the
   role later, apply the statements in `RUNTIME_GRANTS` in
   `migrations/versions/0002_identity_access.py` by hand.
3. **Review, then apply**, as the owner role:

   ```bash
   flask --app wsgi db upgrade --sql    # prints the SQL for review; changes nothing
   flask --app wsgi db upgrade
   flask --app wsgi db check
   ```

   The whole upgrade is one transaction. If any statement fails, nothing is
   applied. On a large `analyses` table, run it in a quiet period: the new
   foreign key and index read the whole table, and history reads and writes
   wait until the migration commits.
4. **Create the first administrator** (section 2) before you open the console
   to anyone.
5. **Decide on registration** (section 5). It is open by default.

What the migration does to existing data: nothing destructive. Existing
analyses keep `user_id = NULL`. They become *unowned* (legacy) records, which
only administrators can see (section 9).

The downgrade refuses while accounts, owned analyses or audit events exist.
`ALLOW_DESTRUCTIVE_DOWNGRADE=1` overrides it. Use it only after a verified
backup, and only if that data should really be discarded.

## 2. The first administrator

There is no default administrator and no built-in password. Create one:

```bash
flask --app wsgi users create-admin --email security-lead@example.com --display-name "Security lead"
```

The command prompts for the password twice, without echo. The same strength
rules apply as at registration: at least `PASSWORD_MIN_LENGTH` characters
(default 12), not a common or repetitive password, and not containing the
name part of the email address.
The address is marked verified, because the operator vouches for it.

For automation, pipe the password in from a secret store. It then never
appears on a command line or in shell history:

```bash
your-secret-tool read phishguard/admin-password | flask --app wsgi users create-admin --email security-lead@example.com --password-stdin
```

If the address already has an account, `create-admin` refuses. Promote that
account instead:

```bash
flask --app wsgi users set-role security-lead@example.com admin
```

Keep at least two active administrators in production. The second one can
then recover the first.

## 3. Everyday administration

Administrators do most of this in the console under **Administration → User
Management**. The CLI exists for automation, and for when nobody can sign in.

| Task | Console | CLI |
|---|---|---|
| Find an account | search by email or name, filter by role and status | `users list` |
| Change a role | user detail → Role → **Change role** (asks to confirm) | `users set-role EMAIL ROLE` |
| Suspend | **Suspend account** (asks to confirm) | `users suspend EMAIL` |
| Lift a suspension | **Reactivate account** | `users reactivate EMAIL` |
| Lift a lockout early | **Unlock sign-in** (shown while the account is locked) | `users reactivate EMAIL` |
| End every session | **Sign out everywhere** | `users revoke-sessions EMAIL` |
| See what happened | **Audit Log**, or *View this account's audit trail* on the user | SQL, section 11 |

Roles take effect on the user's very next request; nobody needs to sign out.
Suspension also ends every open session at once. Administrators cannot change
their own role, suspend themselves, or revoke their own sessions from the
admin pages. They manage their own sessions under **Account → Sessions**.

## 4. Sign-in problems

**Forgotten password, email delivery configured.** The user follows *Forgot
password?* on the sign-in page. The link is valid once, for
`AUTH_RESET_TOKEN_MINUTES` (default 30). Completing the reset ends all of
that user's sessions and clears any lockout.

**Forgotten password, no email delivery** (`EMAIL_PROVIDER=none`). The
forgot-password page tells the user to contact an administrator. Confirm
who you are talking to through a channel you already trust, then:

```bash
flask --app wsgi users reset-link person@example.com
```

The command prints a link such as
`https://phishguard.example.com/reset-password#token=…`, plus how long it
lasts. Without `PUBLIC_BASE_URL` the link starts with `<console URL>`;
replace that with the address the user opens the console at. Treat the link
like a password:

- It is valid once, for `AUTH_RESET_TOKEN_MINUTES`.
- It appears only in your terminal. It is never logged, and the database
  keeps only a hash of it.
- Issuing it is audited as `user.reset_link_issued`.

Hand it over through the trusted channel, not a shared chat room.

**"Email or password is incorrect" for a known user.** The account may be
locked. After `AUTH_LOCKOUT_THRESHOLD` (default 10) consecutive failures, it
is locked for `AUTH_LOCKOUT_MINUTES` (default 15). The answer stays generic
on purpose (see AUTHENTICATION.md). The user detail page shows a **Locked**
badge. Either wait it out, or confirm with the user that the failures were
theirs and then use **Unlock sign-in** or `users reactivate EMAIL`. A run of
`auth.account_locked` events for one account that its owner did not cause
is an attack. Section 10 covers that case.

**"Confirm your email address first."** This shows only when
`REQUIRE_EMAIL_VERIFICATION=true`. The user can request a new link from the
confirmation page; each address gets at most 3 emails per 15 minutes. As an
exception, you can mark an address verified with SQL. Do it only after
confirming the address by other means:

```sql
UPDATE users SET email_verified_at = now() WHERE email = 'person@example.com';
```

Addresses are stored trimmed and lower-cased. `users list` shows them
exactly as stored.

## 5. Registration policy

Anyone who can reach the console can create an account while registration is
open. New accounts always get the `user` role, which sees only its own
analyses. Nobody can choose a role at registration.

- `REGISTRATION_OPEN` (default `true`) sets the starting policy.
- An administrator can change it at runtime in **Settings → Access control**
  (or `PATCH /api/admin/settings {"registration_open": false}`). The change
  is audited as `settings.updated`.
- From then on, the database value wins over the environment variable. To go
  back to the environment default, delete the stored value as the owner role:
  `DELETE FROM system_settings WHERE key = 'registration_open';`

When registration is closed, the registration form is refused with `403`, and
existing accounts keep working. For an invite-only deployment, set
`REGISTRATION_OPEN=false`. Create the first administrator with the CLI. While
registration is open, invited people register themselves, and an
administrator then assigns their roles. There is no invitation-link feature
yet.

## 6. Email delivery

| `EMAIL_PROVIDER` | Behaviour | Use |
|---|---|---|
| `none` (default) | No email is sent, and the console never claims it was. Registration signs the user in directly. Password help goes through an administrator (section 4) | Local and small deployments |
| `file` | Each message is written as an `.eml` file under `EMAIL_FILE_DIR` (default `var/mail`, gitignored) | Development only. Refused in production |
| `smtp` | Delivered through `SMTP_HOST`:`SMTP_PORT` with `SMTP_SECURITY` `starttls` (default) or `ssl` | Production. `none` security is refused in production |

Any provider other than `none` needs `EMAIL_FROM` and `PUBLIC_BASE_URL`, so
that links point at the console. The app refuses to start without them.
Delivery failures are logged as `email_delivery_failed`, without the
recipient or the link. The user still sees the same generic answer, so
check the log when someone reports a missing email. The `.eml` files of the
`file` provider contain live links: delete them once you have used them.

## 7. Housekeeping

Expired and revoked sessions and used reset and verification tokens stay in
the database until you remove them. They are harmless, because the
database holds only hashes and expired rows are never accepted, but the
tables grow.

```bash
flask --app wsgi auth cleanup                         # dry run: counts what would go
flask --app wsgi auth cleanup --older-than-days 30 --yes
```

It deletes only sessions and tokens that expired, or were revoked or used,
more than N days ago (default 30, minimum 1). Accounts, analyses and audit
events are never touched. Run it from cron or a scheduled job if you like;
nothing runs it automatically.

Audit events are kept indefinitely. If your policy sets a limit, delete old
events as the owner role (the runtime role cannot):
`DELETE FROM audit_events WHERE occurred_at < now() - interval '400 days';`

## 8. Offboarding and erasure

**Offboarding: suspend, don't delete.** A suspended account cannot sign in,
and its sessions end at once. Its analyses and audit trail are kept. This is
the default for people leaving, and reactivation restores everything.

**Erasure** (for example, a data-subject request) is a manual, deliberate
procedure. The runtime role cannot delete accounts. That is on purpose:
`analyses.user_id` uses `ON DELETE RESTRICT`, so an account with analyses
cannot be deleted by accident. As the owner role, in one transaction:

```sql
BEGIN;
-- 0. Row-level security applies to the owner role too. Without this line
--    step 3 deletes nothing, and says so only as "DELETE 0".
SET LOCAL phishguard.access = 'maintenance';

-- 1. Find the account, and make sure it is not the last active administrator.
SELECT id, role, status FROM users WHERE email = 'person@example.com';
SELECT count(*) FROM users
 WHERE role = 'admin' AND status = 'active' AND email <> 'person@example.com';

-- 2. Strip client IP addresses from the account's audit events. The events
--    themselves stay, as the record of what was done.
UPDATE audit_events SET ip_address = NULL
 WHERE actor_user_id = '<id>' OR target_user_id = '<id>';

-- 3. Delete the account's analyses (URL findings and indicators cascade).
DELETE FROM analyses WHERE user_id = '<id>';

-- 4. Delete the account. Sessions and tokens cascade. Audit events and
--    settings keep their rows, with the user reference set to NULL.
DELETE FROM users WHERE id = '<id>';
COMMIT;
```

Then let backups age out, or re-take them.

The SQL path bypasses the application. No audit event records the erasure
itself, so log the request and its completion in your own records.
`maintenance` mode works only for the owner role. The runtime role cannot use
it, and has no DELETE privilege on analyses at all (ROW_LEVEL_SECURITY.md,
section 12).

## 9. Legacy (unowned) analyses

Analyses stored before migration `0002`, or recorded with sign-in disabled,
have no owner. They are:

- visible only to administrators: History → *Records from: Unowned*, or
  `GET /api/history?scope=legacy`. Every such read is audited as
  `history.read_all`.
- counted only in organization-wide statistics, never in a user's own.
- removed by the normal retention purge (`flask history purge`) like any
  other record. The purge connects as the owner role (`MIGRATION_DATABASE_URL`)
  and is audited as `history.purged`.
- protected by the database itself: row-level security shows them only to a
  verified, active administrator who asked for them, whatever query the
  application runs (ROW_LEVEL_SECURITY.md, section 9).

They are never assigned to an account automatically, and the application has
no tool to assign them. Ordinary users and analysts cannot reach them by any
route: not in their history, not by ID (404), not in their own statistics.
Administrators reach them only by asking explicitly (`scope=legacy`, or opening
a record by ID), and each such read is audited. If one provably belongs to a specific person, the
owner role can set `user_id` by hand, inside a transaction that first runs
`SET LOCAL phishguard.access = 'maintenance';`. That is a deliberate
data-governance decision, so record it.

## 10. Incident response

| Situation | Do this |
|---|---|
| One account is compromised | `users suspend EMAIL` (ends its sessions at once). Review its audit trail and its recent analyses. Once the owner is verified, `users reset-link EMAIL` or the email reset, then `users reactivate EMAIL` |
| Many lockouts for one account (targeted lockout) | Check `auth.account_locked` and `auth.login_failed` events and the client IPs. Block the source upstream. The owner can still reset their password, which clears the lock |
| An administrator account is suspect | Use another administrator to suspend it and revoke its sessions. With no other administrator, `users suspend` from the CLI works the same, except on the last active administrator: create a second one first |
| Every session must end now | As the owner (since 0004 the runtime role cannot): `UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'admin_revoked' WHERE revoked_at IS NULL;`. Not audited, so record it yourself. Row-level security checks sessions on every statement, so revoked sessions lose access to stored analyses at once, even in the middle of a request |
| The runtime database password may have leaked | Rotate it (`ALTER ROLE phishguard_app PASSWORD ...` as the superuser) and update `DATABASE_URL`. Since 0004 that password alone cannot forge identities, change accounts or read password hashes or other users' analyses, but it does expose account and session metadata and the audit trail, and allows inserting audit events. Review recent `audit_events` with that in mind |
| `DB_IDENTITY_KEY` may have leaked | Treat it as a full compromise of identities: generate a new key, `db identity-key install` it under a new ID, deploy it, `db identity-key retire` the old ID at once, then end every session (row above) and review the audit trail. See IDENTITY_TRUST.md § 6 |
| `SECRET_KEY` may have leaked | Rotate it and restart. CSRF tokens derive from it, so every open tab's next state-changing request fails once with `CSRF_FAILED`, and the console then fetches a new token. Sessions survive the rotation. End them too (row above) if the leak came with database access |
| The database (or a backup) leaked | Session, reset and verification tokens are stored only as SHA-256 hashes of random values, so the copy cannot be replayed as cookies or links. Password hashes are Argon2id: slow to attack, but weak passwords can still fall. End every session, and ask users to change their passwords. There is no forced-reset flag yet |

The structured log events worth alerting on are listed in SECURITY.md,
section 7.

## 11. Reviewing the audit trail

The **Audit Log** page filters by event and by user. Details are shown as
plain text. Passwords, tokens and analysed content are never written to it.
For ad-hoc review:

```sql
-- The last day of administrative and security events
SELECT e.occurred_at, e.action, a.email AS actor, t.email AS target, e.ip_address, e.details
  FROM audit_events e
  LEFT JOIN users a ON a.id = e.actor_user_id
  LEFT JOIN users t ON t.id = e.target_user_id
 WHERE e.occurred_at > now() - interval '1 day'
 ORDER BY e.occurred_at DESC;

-- Who read beyond their own analyses (scope=all or scope=legacy)
SELECT occurred_at, actor_user_id, details FROM audit_events
 WHERE action = 'history.read_all' ORDER BY occurred_at DESC LIMIT 50;
```

The runtime role can only add audit events. It cannot change or delete them.
Because it can add them, someone holding the runtime role's password could
insert misleading entries (IDENTITY_TRUST.md § 9); ship the audit trail to an
external store if that matters to you.
Retention purges are recorded as `history.purged`, with the cutoff, the
retention period and the number of analyses deleted.
