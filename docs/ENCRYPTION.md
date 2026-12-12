# Encryption and cryptography

What PhishGuard protects with cryptography, what it leaves to the
infrastructure, and how keys are created, stored, rotated and recovered.

Each control below carries one status:

- **Enforced by the application**: code in this repository does it, and tests
  cover it.
- **Operator responsibility**: the application cannot do it for you. This
  document says what to configure. Nothing here claims it is switched on in
  any particular deployment.
- **Not implemented**: assessed and deliberately deferred (section 8).

| Area | Control | Status |
|---|---|---|
| Passwords | Argon2id hashes with production cost floors | Enforced by the application |
| Session and account tokens | 256-bit random values; only SHA-256 digests are stored | Enforced by the application |
| CSRF | HMAC-SHA-256 of the session token under `SECRET_KEY` | Enforced by the application |
| Database identities | HMAC-SHA-256 assertions under `DB_IDENTITY_KEY`, checked inside PostgreSQL | Enforced by the application ([IDENTITY_TRUST.md](IDENTITY_TRUST.md)) |
| Production secrets | Refuses a placeholder, short or reused `SECRET_KEY` at startup | Enforced by the application |
| Browser ↔ server | HTTPS at the reverse proxy; `Secure` `__Host-` cookie; HSTS on by default in production | TLS: operator. Cookie and HSTS: enforced |
| Application ↔ PostgreSQL | Production refuses connection settings that allow plaintext; the negotiated transport is logged | Enforced by the application. Certificates: operator |
| Migrations ↔ PostgreSQL | Migrations use the same `DB_SSLMODE` as the application | Enforced by the application |
| Application ↔ SMTP | STARTTLS or implicit TLS with certificate verification | Enforced by the application |
| Application ↔ Anthropic API | HTTPS with certificate verification (SDK default) | Library default |
| Database files, WAL, replicas | Storage or volume encryption | **Operator responsibility** |
| Backups | Public-key authenticated encryption, private key held separately | **Operator responsibility** (procedure verified, section 7) |
| Selected columns | Application-level AES-256-GCM | **Not implemented** (section 8) |

## 1. Hashing, MACs, encryption and signatures

PhishGuard uses four different tools. They are not interchangeable:

| Tool | What it gives | Used for |
|---|---|---|
| Password hashing (Argon2id) | One-way and deliberately slow. Cannot be reversed | Passwords |
| Cryptographic hash (SHA-256) | One-way and fast. Safe only for high-entropy inputs | Digests of random session and account tokens |
| MAC (HMAC-SHA-256) | Integrity and authenticity under a shared secret key. No confidentiality | CSRF tokens; identity assertions |
| Authenticated encryption (TLS; OpenPGP AES-256 with AEAD for backups) | Confidentiality and integrity | Network transport; backups |

PhishGuard uses **no digital signatures**. Where [IDENTITY_TRUST.md](IDENTITY_TRUST.md)
says an identity is "signed", it means an HMAC: anyone who can verify it holds
the same key and could also create one. That is why `DB_IDENTITY_KEY` is the
trust anchor (SECURITY.md R20).

All randomness comes from Python's `secrets` module, which is the operating
system's CSPRNG, or from PostgreSQL's `gen_random_uuid()`. No cryptographic
primitive is implemented in this repository. The libraries used are:
- `argon2-cffi`, for password hashing;
- `hashlib` and `hmac` from the standard library;
- `ssl` from the standard library, through libpq and smtplib;
- PostgreSQL's built-in `hmac()` and `sha256()`.

## 2. Data classification

| Data | Where | Sensitivity | Protection today |
|---|---|---|---|
| Analyzed messages and URLs (`analyses.input_text`, `search_extra`, `result`) | PostgreSQL | **Personal data.** Users paste real emails | Row-level security (owner-scoped); TLS in transit; at-rest and backup encryption by the operator |
| Findings and indicators | PostgreSQL | Derived from the above | Same as above |
| Email addresses, roles, statuses | `users` | Personal data | Least-privilege grants; TLS; operator at rest |
| Password hashes | `users.password_hash` | Secret-derived | Argon2id, plus `CHECK (password_hash LIKE '$argon2id$%')`; the runtime role cannot read the column |
| Session and account tokens | `user_sessions`, `account_tokens` | Credentials | Only SHA-256 digests are stored; the raw token exists only in the cookie or the emailed link |
| Identity key pads | `phishguard_keys.identity_keys` | **Key material**, equivalent to `DB_IDENTITY_KEY` | Owner-only schema; left out of backups (section 7) |
| Audit events | `audit_events` | Security records | Append-only for the runtime role |
| Secrets (`SECRET_KEY`, `DB_IDENTITY_KEY`, database and SMTP passwords, `ANTHROPIC_API_KEY`) | Process environment | Key material | Never logged; never stored in the database |

## 3. Passwords

- **Argon2id** (`argon2-cffi`), 16-byte random salt, 32-byte output.
- **Defaults:** `ARGON2_TIME_COST=3`, `ARGON2_MEMORY_COST_KIB=65536` (64 MiB), `ARGON2_PARALLELISM=4`.
- **Production refuses to start** below 19 MiB of memory or time cost 2. This is the OWASP minimum.
- **Before hashing:** passwords are NFKC-normalized, so the same password typed on different keyboards still matches.
- **Rehash on sign-in:** a hash made with weaker parameters is replaced when the user next signs in successfully.
- **Unknown accounts:** sign-in still spends one full hash on a decoy, so response timing does not reveal whether an account exists.
- **Never encrypted, only hashed:** no key can turn a hash back into a password.

## 4. Tokens and application secrets

| Secret | Format | Used for | Stored |
|---|---|---|---|
| Session cookie | `secrets.token_urlsafe(32)` (256 bits) | Sign-in session | SHA-256 digest in `user_sessions.token_hash` (`CHECK` length 32) |
| Email verification and reset links | Same | One-time account actions | SHA-256 digest in `account_tokens` |
| CSRF token | HMAC-SHA-256(`SECRET_KEY`, context ‖ session token) | `X-CSRF-Token` header | Not stored; recomputed and compared in constant time |
| `SECRET_KEY` | 32+ random characters | CSRF tokens | Environment only |
| `DB_IDENTITY_KEY` | 32–64 random bytes, URL-safe base64 | Identity assertions | Environment of the web workers; the database holds only its HMAC pads |

**Fail-safe startup.** In production, startup refuses a `SECRET_KEY` that is:
- missing;
- a known placeholder, such as the `.env.example` value, `change-me` or `secret`;
- shorter than 32 characters;
- made of fewer than 8 distinct characters;
- equal to `DB_IDENTITY_KEY`.

The error message never contains the key. The two keys must stay separate:
- `SECRET_KEY` protects browser-facing CSRF tokens.
- `DB_IDENTITY_KEY` is the database's trust anchor.

Sharing one value would mean a leak of either breaks both.

Generate a key with:
`python -c "import secrets; print(secrets.token_urlsafe(48))"`

## 5. Encryption in transit

### 5.1 Browser ↔ application

TLS is terminated by your reverse proxy or load balancer. Flask never serves
TLS itself, so the certificate, protocol versions and ciphers are the proxy's
configuration.

The application adds the following.

- **Cookie.** In production the session cookie is `Secure`, `HttpOnly`,
  `SameSite=Lax` and `Path=/`, with the `__Host-` prefix. The prefix means
  HTTPS only, and no `Domain` attribute, so a subdomain cannot set the cookie.
- **HSTS.** `HSTS_ENABLED` now **defaults to true in production**. Set
  `HSTS_ENABLED=false` only if TLS is genuinely absent, and then nothing else
  is safe either. Development and testing keep it off.
- **Verified in a real browser.** Microsoft Edge 158, driven by Playwright,
  against an HTTPS test server showed:
  - `__Host-phishguard_session` with `Secure`, `HttpOnly` and `SameSite=Lax`;
  - no access to the cookie from JavaScript;
  - a `Strict-Transport-Security` header.

### 5.2 Application ↔ PostgreSQL

libpq's `sslmode` decides whether the connection is encrypted and whether the
server is authenticated:

| `sslmode` | Encrypted | Server identity checked | Production |
|---|---|---|---|
| `disable`, `allow`, `prefer` (libpq's default) | Not guaranteed: an attacker can downgrade it to plaintext | No | **Refused at startup** |
| `require` | Yes | No: a man-in-the-middle can still pose as the server | Allowed. **Logged as a warning** (`database_transport_server_not_verified`) |
| `verify-ca` | Yes | Certificate chain only, not the host name | Allowed. Logged as a warning |
| `verify-full` | Yes | Chain **and** host name | **Recommended** |

**How the application applies it**
- It is configured with `DB_SSLMODE`. Production defaults to `require`.
- An `sslmode` written into `DATABASE_URL` takes precedence. A URL that
  weakens it, such as `?sslmode=prefer`, is refused too.
- The same check applies to `MIGRATION_DATABASE_URL`.
- Migrations used to ignore `DB_SSLMODE` and connect with libpq's default.
  They now apply it, both through `flask db upgrade` and through plain
  `alembic` with `DB_SSLMODE` in the environment. With `APP_ENV=production`,
  plain `alembic` follows the production rule too: an unset `DB_SSLMODE`
  means `require`, and a URL or setting that allows plaintext is refused
  before any connection is attempted.

**Certificates.** For `verify-full`:
- give libpq the CA that signed the server certificate, with
  `PGSSLROOTCERT=/path/ca.pem` or `sslrootcert=` in the URL;
- or, with libpq 16 or later, use `sslrootcert=system` to trust the operating
  system's store;
- managed services publish their CA bundles.

**Local TLS proxies.** Some deployments reach the database through a proxy on
the same host that encrypts the onward connection: Cloud SQL Auth Proxy,
PgBouncer with server TLS, or stunnel. Set `DB_TLS_TERMINATED_LOCALLY=true`
to accept a plaintext-capable `sslmode` in that case. It is accepted **only**
when everything libpq will actually connect to is loopback or a Unix socket:
every host in the URL (or `PGHOST` when the URL has none) and every
`hostaddr` (from the URL, else `PGHOSTADDR`), because libpq dials `hostaddr`
and uses `host` only as a name. With a remote address anywhere, startup
refuses.

**Visibility**
- At startup the application logs the negotiated protocol from
  `pg_stat_ssl`.
- In production it logs an error if a supposedly encrypted connection turns
  out to be plaintext.
- `flask db status` prints a line such as:

  ```text
  transport: verified, negotiated TLSv1.3
  ```

**Verified on a scratch PostgreSQL 17.12 with TLS on** (self-signed
certificate for `127.0.0.1`, separate from any real system):

| Check | Result |
|---|---|
| `DB_SSLMODE=verify-full`, correct CA | `transport: verified, negotiated TLSv1.3` |
| `require` | `encrypted_unverified, negotiated TLSv1.3` |
| libpq default | `plaintext_possible`, which happened to negotiate TLSv1.3 |
| `disable` | `plaintext_possible, negotiated plaintext` |
| `flask db upgrade`, `verify-full`, **wrong** CA | Fails: `certificate verify failed`. This proves migrations apply the mode |
| `flask db upgrade`, `verify-full`, correct CA | `Database schema is at head.` |
| Production with `DB_SSLMODE=prefer` | Refuses to start, without echoing credentials |
| Production with `require` | Starts; logs `database_transport_server_not_verified` |
| Production with `verify-full` | Starts; logs `database_transport` `verified negotiated=TLSv1.3` |
| Production with the `.env.example` `SECRET_KEY` | Refuses to start |

### 5.3 Other connections

- **SMTP.** The connection uses `SMTP_SECURITY=starttls` (default) or `ssl`,
  with `ssl.create_default_context()`, so certificates and host names are
  verified. Production refuses plaintext SMTP.
- **Anthropic API.** The official SDK uses HTTPS with certificate
  verification. PhishGuard does not override it.

## 6. Encryption at rest (database files) — operator responsibility

**PhishGuard does not encrypt the database files, and community PostgreSQL has
no built-in transparent data encryption.** TLS protects data in transit only.
It does nothing for data on disk.

Encrypt the storage underneath PostgreSQL. That means the data directory, the
WAL, WAL archives, replicas and temporary files:

| Deployment | What to enable | Key held by |
|---|---|---|
| Managed PostgreSQL (RDS, Cloud SQL, Azure Database) | Storage encryption, often on by default. Prefer a customer-managed KMS key if you need to revoke access or audit key use | Cloud KMS |
| Self-hosted Linux | LUKS / dm-crypt on the data and WAL volumes | TPM or an unlock service, not the same disk |
| Self-hosted Windows | BitLocker on the data volume | TPM plus a recovery key held offline |
| Docker (development) | The host's full-disk encryption | Host |

What this protects against: stolen disks, snapshots and decommissioned
hardware. What it does **not** protect against: anyone who can log in to the
running database. A superuser or the owner role sees plaintext, as does an
attacker with the application's credentials, within the limits of row-level
security.

## 7. Backup encryption — operator responsibility, procedure verified

Backups hold every analyzed message, so they are personal data. Encrypt them
**to a public key**, so that the machine taking and storing backups can write
them but never read them:

```bash
# Once, on the key custodian's machine (offline, or a hardware token):
gpg --quick-gen-key "PhishGuard backups <ops@example.com>" future-default default 2y
gpg --export ops@example.com > phishguard-backup-public.gpg   # ship ONLY this to the backup host

# On the backup host (public key only), streaming: no plaintext file is ever written.
set -o pipefail
PGOPTIONS="-c phishguard.access=maintenance" PGSSLMODE=verify-full \
pg_dump -h HOST -U phishguard_owner -d phishguard --enable-row-security \
        --exclude-table-data=phishguard_keys.identity_keys -Fc \
  | gpg --batch --encrypt --recipient ops@example.com -o backups/phishguard-$(date +%F).dump.gpg

# Restore (custodian): decrypt to a protected file first and check that gpg succeeded,
# so a damaged or tampered archive never feeds pg_restore.
gpg --batch --decrypt -o /secure/tmp/restore.dump backups/phishguard-YYYY-MM-DD.dump.gpg && \
pg_restore -h HOST -U phishguard_owner -d phishguard_restored --no-owner --exit-on-error /secure/tmp/restore.dump
shred -u /secure/tmp/restore.dump      # then: flask --app wsgi db identity-key install
```

**Rules**
- **The private key never lives with the backups or on the database host.**
  Keep it offline or in a hardware token, with a second, sealed escrow copy.
  If it is lost, every backup is lost.
- **Keep `--exclude-table-data=phishguard_keys.identity_keys`.** Encryption
  does not replace it. Key material stays out of backups, so a decrypted
  backup still cannot forge identities.
- **Use a dedicated backup key.** Do not reuse `DB_IDENTITY_KEY`,
  `SECRET_KEY` or a TLS key.
- **`age -r <recipient>` is an equally good choice.** So is the managed
  service's backup encryption with a customer-managed KMS key.
- Expire backups on the same schedule as `HISTORY_RETENTION_DAYS`.

**Verified on a scratch database** (migration 0004, sample data; a one-off
drill, not a script shipped in this repository):

| Step | Result |
|---|---|
| Key pair | Ed25519 / Curve25519. The backup host's keyring held the public key only |
| Dump over `verify-full` TLS, streamed into gpg | Exit 0. 197 KB archive |
| Packets | Public-key session key (ECDH) + `aead encrypted packet: cipher=9 aead=2`, i.e. AES-256 with OCB |
| Known plaintext from the database in the archive | Not found. No `PGDMP` header either |
| Decrypt on the backup host | Refused: `No secret key` |
| One byte flipped in the middle | Refused (exit 2) |
| Decrypt and restore into a new database | Every table identical row for row, except `identity_keys`: 1 row in the source, 0 restored, as intended. Revision 0004; row-level security still forced |
| gpg failing (no usable key: an earlier, misconfigured run) | `pg_dump` also failed (`could not write to output file`); no archive was written |

## 8. Application-level (field) encryption — assessed, not implemented

**Threat it would address.** Someone reads `analyses.input_text` and related
columns through a path that bypasses the other controls. Examples:
- a DBA, or the database owner role;
- a leaked unencrypted backup;
- a compromised read replica.

**Why the existing protections are mostly sufficient.**
- Row-level security and least-privilege roles stop the application's own
  credentials from reading other users' rows.
- Storage encryption (section 6) covers lost media.
- Backup encryption (section 7) covers leaked backups.

Field encryption would add protection only against people with **live
database access but no access to the application's keys**. That gain is real
only if the keys live in a KMS that the database operators cannot use.

**What it would break**

| Feature | Why |
|---|---|
| History search | Substring `ILIKE '%…%'` over `input_text` and `search_extra`. Ciphertext cannot be searched. Blind indexes support exact match only, not substrings |
| Server-side filtering and sorting on JSON `result` fields | Ciphertext is opaque |
| Email sign-in lookup and uniqueness | Would need a keyed blind index (a second key) alongside the ciphertext |
| Operator purge, export and erasure | Need the key in the operator's environment |

Organization statistics would keep working, because they read the separate
`risk_level` and `analysis_type` columns.

**If a deployment needs it later, the design should be:**
- **Cipher.** AES-256-GCM from the `cryptography` package (`AESGCM`), or
  ChaCha20-Poly1305. Use a random 96-bit nonce per value. Use associated data
  of table, column, row id and key id, so ciphertexts cannot be swapped between
  rows.
- **Keys.** Envelope encryption: a data key wrapped by a KMS key-encryption
  key, held by the web workers only. Use a new environment variable. **Never
  `DB_IDENTITY_KEY` or `SECRET_KEY`.** Prefix each value with its key id so
  keys can rotate gradually.
- **Performance.** Microseconds per field. Negligible next to the round trips
  measured in [IDENTITY_TRUST.md](IDENTITY_TRUST.md).
- **Migration.**
  1. Add nullable ciphertext columns.
  2. Backfill as the owner in the maintenance context.
  3. Read from both during the switch.
  4. Drop the plaintext.
  5. Rewrite the tables (`VACUUM FULL` or `pg_repack`): old row versions still
     hold plaintext.
  6. Let old backups expire.

  Rollback: decrypt back into the plaintext columns before dropping the
  ciphertext.
- **Decision needed first.** The product must accept losing substring search,
  or redesign it. A KMS must be available.

**Decision: deferred.** It needs a product decision (search) and external key
management. Neither can be settled here. Until then, rely on row-level
security, storage encryption and backup encryption.

## 9. Key inventory, rotation and recovery

| Key | Lives in | Rotate | If lost | If exposed |
|---|---|---|---|---|
| `SECRET_KEY` | Secret store → web worker environment | Deploy a new value. Sessions survive (they are database tokens). Open tabs get `403 CSRF_FAILED` on their next change until the console reloads | Generate a new one; the effect is the same as a rotation | Rotate at once. Old CSRF tokens become invalid |
| `DB_IDENTITY_KEY` / `DB_IDENTITY_KEY_ID` | Secret store → web workers; HMAC pads in `phishguard_keys` | `identity-key install` with a new id, deploy, then `retire` the old one ([IDENTITY_TRUST.md § 6](IDENTITY_TRUST.md)) | Install a new key and deploy. The data is untouched | Rotate and retire the old id. Review `audit_events` |
| Backup key pair | Public key: backup host. Private key: custodian, offline, plus escrow | Yearly: new key pair. Keep the old private key until the backups it protects expire | **Backups encrypted to it are unrecoverable.** Hence the escrow | New key pair; re-take backups; delete the old ones once their retention allows |
| PostgreSQL server certificate | Database server | Before expiry. Clients trust the CA, not the leaf certificate | Reissue | Revoke and reissue. Check for `require`-mode clients that would not notice |
| HTTPS certificate | Reverse proxy | ACME automation | Reissue | Revoke and reissue |
| Database role passwords | Secret store; `DATABASE_URL` (runtime) and `MIGRATION_DATABASE_URL` (owner) are separate | `ALTER ROLE … PASSWORD`, then deploy | Reset as a superuser | Rotate; review connections |
| `SMTP_PASSWORD`, `ANTHROPIC_API_KEY` | Secret store | At the provider | Reissue at the provider | Revoke at the provider |

Do not store keys next to the data they protect:
- application keys do not go in the database;
- backup private keys do not go on the backup host;
- none of them go in the repository (`.env` is git-ignored, and `.env.example`
  holds placeholders only).

## 10. Limitations

- Data at rest and in backups is protected only if the operator does what
  sections 6 and 7 describe. The application cannot detect whether the disk is
  encrypted.
- `sslmode=require` encrypts but does not authenticate the server. It is
  accepted with a warning, for compatibility with providers that do not ship
  a CA bundle.
- `DB_TLS_TERMINATED_LOCALLY` trusts the local proxy to encrypt and verify
  the onward connection. PhishGuard cannot see that hop.
- Whoever holds `DB_IDENTITY_KEY` can impersonate any user in the database
  (R20). Whoever holds `SECRET_KEY` and a session cookie can forge that
  session's CSRF tokens, but the cookie is the real credential.
- Analyzed content is plaintext to anyone with live database access that
  passes row-level security, and to superusers (section 8).
- The scratch verification used a self-signed certificate and local loopback
  connections. Re-check with your real CA and network path
  (`flask db status`).
