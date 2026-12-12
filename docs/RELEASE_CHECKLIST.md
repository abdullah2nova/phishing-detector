# Release checklist

How a Phishing Guard release is identified, built, verified, shipped and
rolled back. The other documents hold the details; this one is the list to
walk through, in order, for every release.

> **Current release candidate: `1.0.0-rc.1`** (the `VERSION` file), on the
> `development` branch. It is **prepared, not deployed**. No hosting,
> production database or production secret exists yet. The Git tag
> `v1.0.0-rc.1` has **not** been created: tagging, merging to `main` and any
> deployment need the owner's approval. Passing CI does not by itself make a
> release safe to put in front of users (§ 8).

## 1. Release identity

| What | Where | Rule |
|---|---|---|
| Version | `VERSION` (one line) | `MAJOR.MINOR.PATCH`, optionally `-alpha.N`, `-beta.N` or `-rc.N`. Anything else reads as `unknown` |
| Console version | `frontend/package.json`, `frontend/package-lock.json` | the same string (`tests/test_release.py` checks it) |
| Running version | `phishguard_build_info{version="…"} 1` on each API instance's `/metrics` | the API image copies `VERSION`; the CI smoke test checks the built image reports it |
| Schema | `flask --app wsgi db status` | `1.0.0-rc.1` expects `0006_rate_limit_window_race` |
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
3. Migrations: `1.0.0-rc.1` adds `0006`, which replaces one function body
   (no table change). Readiness reports `schema: outdated` while code and
   schema differ, so follow the maintenance-window order in
   [DEPLOYMENT.md § 4](DEPLOYMENT.md#4-releases): drain → `flask db upgrade`
   (owner credentials) → roll out → readiness → reopen.
4. Verify on every instance: `/health/ready` 200 with row security and
   identity trust `enforced`; `phishguard_build_info{version="1.0.0-rc.1"}`;
   `flask db status` shows `0006_rate_limit_window_race`; a sign-in and an
   analysis work; metrics show no `5xx` growth.

## 6. Roll back

| Situation | Action |
|---|---|
| New code misbehaves, schema unchanged | redeploy the previous image digests; confirm the old version on `/metrics` |
| Released with `0006` and must go back to code that expects `0005` | `flask --app wsgi db downgrade 0005_shared_rate_limits` (owner credentials; restores the 0005 function body, keeps counters), then redeploy the previous digests. The 0005 body has the boundary race fixed by 0006, so do this only if the old code is needed ([DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md)) |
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

All gates in § 2 are automated and run on GitHub-hosted runners for every
push; the results for the release-candidate commits are recorded in the
final report of the release work and on each Actions run page. § 7 is open:
nothing there can be done without the owner's decisions and accounts. The
candidate is therefore ready for a **staging** deployment once a staging
platform exists, and not yet for production.
