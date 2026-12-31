# Release checklist

How a Phishing Guard release is identified, built, verified, shipped and
rolled back. The other documents hold the details; this one is the list to
walk through, in order, for every release.

> **Current review candidate: `1.0.0-rc.1`** (the `VERSION` file), in
> [PR #2](https://github.com/abdullah2nova/phishing-detector/pull/2) targeting
> `development`. See [PROJECT_CLOSEOUT.md](PROJECT_CLOSEOUT.md) for the
> verified source snapshot. The closeout does not create a release tag,
> merge or deploy. Owner approval and operational checks are required before
> release. Passing CI does not by itself make a public launch safe (§ 8).

## 1. Release identity

| What | Where | Rule |
|---|---|---|
| Version | `VERSION` (one line) | `MAJOR.MINOR.PATCH`, optionally `-alpha.N`, `-beta.N` or `-rc.N`. Anything else reads as `unknown` |
| Console version | `frontend/package.json`, `frontend/package-lock.json` | the same string (`tests/test_release.py` checks it) |
| Running version | `phishguard_build_info{version="…"} 1` on each API instance's `/metrics` | the API image copies `VERSION`; the CI smoke test checks the built image reports it |
| Schema | `flask --app wsgi db status` | the reviewed candidate expects `0008_soc_backup_access` |
| Source | the commit the images were built from | record its full hash with the release |
| Images | registry digests (`sha256:…`) | deploy and roll back by digest, never by a moving tag |

Bump `VERSION` and both frontend files in the same commit. Go from
`-rc.N` to the final version without other changes once a candidate is
accepted.

## 2. Gates (every one must pass on the release commit)

| Gate | How | Evidence |
|---|---|---|
| Backend tests with PostgreSQL 17, none skipped | CI `backend` job | junit annotations; a skip fails the job |
| Migrations: empty database → head, drift check, downgrade to base, upgrade again | CI `backend` job | `flask db check`, `flask db current` in the log |
| Every migration's own round trip | `tests/test_*migration*.py`, `TestMigration` in `test_shared_rate_limits.py` | — |
| Backup, encrypted restore and verification | CI `backend` job (`scripts/backup/rehearsal.sh`) | `Rehearsal passed.` plus duration notices |
| Python dependency audit | CI `pip-audit` over `requirements.lock`, `requirements-dev.lock`, `loadtest/requirements.lock` | no known vulnerabilities |
| Console: tests, type check, lint, production build, `npm audit` | CI `frontend` job | — |
| Secret scan of the full history | CI gitleaks | no findings |
| Images: hadolint, build, production-like stack, smoke test | CI `docker` job (`.github/scripts/compose-smoke-test.sh`) | TLS-only database, non-root read-only containers, headers, sign-in, CSRF, limits, metrics, version, graceful shutdown |
| Load smoke (normal mix, saturation, database partition) | CI `docker` job | `loadtest/summarize.py` checks |
| Full benchmark set | `[benchmark]` in a commit message, or Actions → Benchmark → all | [PERFORMANCE.md](PERFORMANCE.md); needed when the request path, limits or database access changed |
| PgBouncer probes | `.github/workflows/pgbouncer.yml` | informational: no pooler is supported ([SCALABILITY.md § 4.1](SCALABILITY.md#41-connection-poolers-pgbouncer)) |
| Evidence integrity and regression checks | CI `repository` job; `python scripts/verify_closeout.py` | verifies pinned artifact hashes and offline release status; not a fresh CI attestation |
| Security review of the changes | [SECURITY.md](SECURITY.md) § 10 style: internal review, risks decided | not an external penetration test |

Read CI results on the run page; do not accept "green" without opening a
failed or skipped annotation.

## 3. Reproducible builds

- Python: `requirements.lock` is hash-locked and installed with
  `--require-hashes --no-deps --only-binary=:all:`; the image never resolves
  versions itself.
- Console: `npm ci` from `package-lock.json` (integrity hashes).
- Base images (`python`, `node`, `nginx-unprivileged`, `postgres`) are pinned
  by digest in the Dockerfiles and compose files; GitHub Actions are pinned
  by commit SHA.
- Build contexts are allow-lists (`.dockerignore`, `frontend/.dockerignore`):
  only the files the Dockerfiles copy can enter an image.
- Limits: the images are not bit-for-bit reproducible (file timestamps,
  compiled bytecode), there is no SBOM and no image signature yet. Build
  once in CI, then promote that digest; never rebuild for production.

## 4. Secrets

- The repository holds no secret (gitleaks over the full history on every
  push). `.env`, `.env.production` and the `.env*.local` variants are
  git-ignored; only `.env.example` (placeholders) is tracked.
- Images hold no secret: the build contexts are allow-lists, and every
  credential is read from the environment at start-up.
- CI and the benchmark and PgBouncer workflows generate throwaway passwords,
  keys and certificates per run, mask them in the log, and need no
  repository secret. Nothing from a run is reused.
- Production secrets (`SECRET_KEY`, `DB_IDENTITY_KEY`, database passwords,
  `METRICS_TOKEN`, optional AI and SMTP keys) come only from the platform's
  secret store ([ENVIRONMENT.md](ENVIRONMENT.md)). Generate them on the
  platform; never copy a development `.env` or a CI value.
- The images run with `APP_ENV=production` and `FLASK_SKIP_DOTENV=1`, so no
  development default or local `.env` file can take effect. Production
  start-up refuses placeholder, short or reused keys and plaintext database
  connections.
- The load-test overlay (`loadtest/docker-compose.loadtest.yml`, R26) is
  never part of a release: check that the deployment uses only the images
  and the production configuration.

## 5. Ship

1. **Back up** and check the backup restores ([DISASTER_RECOVERY.md § 3](DISASTER_RECOVERY.md#3-procedures)).
   Keep it until the release is confirmed.
2. Promote the CI-built image digests.
3. Migrations: the reviewed candidate adds SOC tables (`0007`) and owner-only
   backup access (`0008`). Do not skip the verified backup and maintenance
   window. Readiness reports `schema: outdated` while code and schema differ,
   so follow the maintenance-window order in
   [DEPLOYMENT.md § 4](DEPLOYMENT.md#4-releases): drain → `flask db upgrade`
   (owner credentials) → roll out → readiness → reopen.
4. Verify on every instance: `/health/ready` 200 with row security and
   identity trust `enforced`; `phishguard_build_info{version="1.0.0-rc.1"}`;
   `flask db status` shows `0008_soc_backup_access`; a sign-in and an
   analysis work; metrics show no `5xx` growth.

## 6. Roll back

| Situation | Action |
|---|---|
| New code misbehaves, schema unchanged | redeploy the previous image digests; confirm the old version on `/metrics` |
| SOC feature misbehaves, current code and schema compatible | Disable `ENABLE_SOC_INCIDENTS`; verify access and health. Do not downgrade SOC tables just to turn off the feature. See [SOC_INCIDENTS.md](SOC_INCIDENTS.md). |
| New schema is incompatible with the previous release | Stop writes; restore a verified pre-release backup into a new database in a maintenance window and validate it before reconnecting the previous image digests. Destructive downgrades require separate review and explicit approval ([DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md)). |
| Data damaged by a release | stop writes, restore the pre-release backup into a new database, point the previous release at it ([DISASTER_RECOVERY.md](DISASTER_RECOVERY.md)) |

Afterwards: record what happened, keep the failed release's digests for
analysis, and do not delete the pre-release backup until the cause is known.

## 7. Operational readiness

Before the first production release, each line needs an owner and a yes:

- [ ] Hosting, domain and TLS chosen and paid for (owner decision,
      [HOSTING.md](HOSTING.md)).
- [ ] Managed PostgreSQL 17 with TLS (`verify-full`), automated backups and
      point-in-time recovery; its restore tested on that platform.
- [ ] Encrypted logical backups (`scripts/backup/`) scheduled to separate
      storage; private key escrowed away from the backups; monthly restore
      drill booked.
- [ ] Secrets generated in the secret store; the production hardening
      checklist in [SECURITY.md § 7](SECURITY.md#7-production-hardening-checklist) completed.
- [ ] Prometheus scraping every instance, alerts from
      [OBSERVABILITY.md](OBSERVABILITY.md) wired to someone who answers them;
      log forwarding and retention matching the privacy policy.
- [ ] Connection budget computed ([SCALABILITY.md § 4](SCALABILITY.md#4-database-connections));
      no PgBouncer with default settings.
- [ ] AI layer decision (off, or on with budgets and a provider spend limit),
      privacy policy and terms published.
- [ ] Benchmark run against the target platform; external security review or
      penetration test.
- [ ] A named person who can deploy, roll back and restore, with these
      documents to hand.

## 8. Status of `1.0.0-rc.1`

The [engineering closeout](PROJECT_CLOSEOUT.md) records the passed checks
for the pinned Phase 2–5.5 source snapshot, including short load smoke tests.
A full target-platform benchmark and external security review are outstanding;
not every gate in § 2 runs on each push. § 7 remains an owner-approved
operational checklist. The review candidate is not a production release.
