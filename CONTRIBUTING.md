# Contributing to Phishing Guard

Thank you for taking the time to contribute. This guide explains how the
project is developed and what a pull request needs before it can be merged.

## Ground rules

- **Discuss first.** For anything beyond a small fix, open an issue describing
  the problem and the proposed change before writing code.
- **Keep changes focused.** One logical change per pull request. Refactors go
  in their own pull request, separate from behaviour changes.
- **Never weaken a security control to make a test pass.** If a check is in
  the way, raise it in the issue.
- **Report vulnerabilities privately.** See [SECURITY.md](SECURITY.md); do not
  open a public issue.

## Branching model

| Branch | Purpose |
|---|---|
| `main` | Stable, released code. Protected: changes arrive only through reviewed pull requests with green CI. |
| `development` | Integration branch for the next release. |
| `feature/<topic>`, `fix/<topic>`, `docs/<topic>` | Short-lived work branches, opened as pull requests into `development`. |

Releases are cut by merging `development` into `main` with a merge commit,
then tagging the merge commit (`vX.Y.Z`). History on shared branches is never
rewritten.

## Development setup

```bash
# Backend (Python 3.11+)
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python run.py                        # API on http://127.0.0.1:5000

# Frontend (Node 24)
cd frontend
npm ci
npm run dev                          # console on http://localhost:5173
```

PostgreSQL is optional in development. To run the full integration suite,
start the database with `docker compose up -d --wait postgres` (role passwords come from an env file; see `.github/workflows/ci.yml` for a working example) and set
`TEST_DATABASE_URL` and `TEST_RUNTIME_DATABASE_URL` as described in the
README's *Testing* section. Architectural conventions (routes stay thin,
services hold the logic, models shape responses) are described in
[DEVELOPMENT.md](DEVELOPMENT.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Before you open a pull request

Run the same checks CI runs:

```bash
# Backend: every test must pass; PostgreSQL tests must run, not skip
python -m pytest -q
python -m pytest --cov=app --cov-report=term-missing

# Frontend
cd frontend
npm test
npm run typecheck
npm run lint
npm run build
```

Pull request expectations:

- New behaviour comes with tests; every bug fix comes with a regression test
  that fails without the fix.
- Coverage must not decrease.
- No secrets, credentials or real personal data in code, tests or fixtures.
  Test samples must be synthetic.
- Documentation (README, `docs/`, `CHANGELOG.md` under *Unreleased*) is
  updated in the same pull request as the change it describes.
- Database changes ship as an Alembic migration with a working downgrade and
  are covered by the migration tests.

## Commit messages

The project follows [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<optional scope>): <imperative summary>

<optional body: what changed and why>
```

Types in use: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `style`,
`build`, `ci`, `chore`. Examples from this repository:

```
fix(analysis): make URL extraction linear-time to stop CPU exhaustion
feat(security): reject weak production SECRET_KEY and enable HSTS by default
test(resilience): inject AI provider, database and shutdown failures
```

## Code style

- **Python:** type hints on public functions, standard-library first, no
  network calls in the analysis pipeline.
- **TypeScript/React:** ESLint must pass with no warnings; untrusted content is
  rendered as text, never as HTML.
- No trailing whitespace (CI checks the whole tree with `git diff --check`).

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
