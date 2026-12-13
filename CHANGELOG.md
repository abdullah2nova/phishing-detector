# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Arabic, Gulf-dialect and Arabizi social-engineering indicators in message
  analysis ([docs/ARABIC_DETECTION.md](docs/ARABIC_DETECTION.md)).
- Link extraction from Arabic text, and Saudi and Gulf brands (Absher, Al Rajhi
  Bank, STC, Aramex, SMSA, Emirates NBD) in brand-impersonation checks.
- Synthetic demo dataset, `GET /api/samples` and a reproducible rule evaluation
  (`scripts/evaluate_rules.py`).
- Arabic right-to-left console with a light theme, Arabic sign-in, registration
  and account pages, and live synthetic samples in the analyzer and scanner.
- Guided five-step demo at `/demo` that analyses synthetic samples live
  ([docs/DEMO.md](docs/DEMO.md)).
- Demo guide, MVP validation report and Arabic interface notes.
- Project governance: MIT `LICENSE`, `CONTRIBUTING.md`, a security policy
  (`SECURITY.md`), issue and pull request templates, `CODEOWNERS` and this
  changelog.
- README: overview, badges, architecture diagram, screenshots and an Arabic
  summary.

### Fixed

- Console: the select caret sits on the inline-end side in Arabic, and the
  "Info" signal severity is translated.

## [1.0.0-rc.1] - 2026-12-12

First release candidate of the full-stack platform.

### Added

- Analyst web console (React 19, TypeScript, Vite): dashboard, message
  analyzer, URL scanner, history, threat reports and settings; history and
  statistics API extended for it.
- PostgreSQL persistence with SQLAlchemy 2 and Alembic migrations.
- Accounts and access control: registration, sign-in, password reset, email
  confirmation, Argon2id hashing, server-side sessions with CSRF protection,
  `user` / `analyst` / `admin` roles and an append-only audit log.
- Database-enforced isolation: row-level security and signed database identity
  (HMAC bound to one connection and transaction) with narrow account functions.
- Rate limits and AI provider budgets shared across processes through
  PostgreSQL.
- Protected Prometheus metrics with multi-process aggregation.
- Encrypted backups, verified restores and a recovery rehearsal.
- Production images (Gunicorn API, nginx console), a production-like compose
  stack, and hash-pinned dependency installs.
- Reproducible Locust load tests with fault injection, and resilience tests for
  AI provider, database and shutdown failures.
- GitHub Actions CI: tests against PostgreSQL 17 (no skips allowed), migration
  checks, dependency audits, gitleaks secret scan, image builds, a stack smoke
  test and a backup/restore rehearsal.
- Deployment, architecture, environment, hosting, scalability, performance,
  observability, disaster-recovery and security documentation.

### Security

- Production refuses a weak `SECRET_KEY`; HSTS is enabled by default.
- Encrypted database transport is enforced in production, and every address
  libpq dials is checked before the local TLS proxy exception applies.
- CORS and CSRF allow-lists accept only bare origins.
- pytest upgraded to 9.0.3 for PYSEC-2026-1845.

### Fixed

- URL extraction is linear-time, removing a CPU-exhaustion path on crafted
  input.
- A vanished database server is detected within seconds.
- Administrator changes aborted by PostgreSQL deadlock detection are retried.
- Rate-limit hits are counted in the correct window when callers race a
  boundary.
- Metrics from dead worker processes are folded into archives.

## [0.2.0] - 2026-08-27

### Added

- Hardened backend: security headers, request size limits, a rate limiter,
  URL intelligence and brand-impersonation detection, health endpoints and a
  WSGI entry point.

### Security

- Application configuration moved to environment variables.

## [0.1.0] - 2026-08-26

### Added

- Initial Flask API with keyword, URL and behaviour-pattern analysis, an
  optional AI layer and a Pytest suite.

[Unreleased]: https://github.com/abdullah2nova/phishing-detector/compare/v1.0.0-rc.1...HEAD
[1.0.0-rc.1]: https://github.com/abdullah2nova/phishing-detector/releases/tag/v1.0.0-rc.1
[0.2.0]: https://github.com/abdullah2nova/phishing-detector/commit/b6fe4f2
[0.1.0]: https://github.com/abdullah2nova/phishing-detector/commit/482ffc9
