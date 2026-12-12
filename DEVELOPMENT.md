"""
DEVELOPMENT GUIDE

This document provides guidance for contributing to or extending PhishGuard.

## Architecture Overview

PhishGuard uses a layered, test-driven architecture:

    HTTP Request
        ↓
    Route (app/routes/)           ← Only parses requests, calls services
        ↓
    Service (app/services/)        ← Contains all analysis logic
        ↓
    Models (app/models/)           ← Shapes data for JSON responses
        ↓
    HTTP Response (JSON)

### Key Principles

1. **Separation of Concerns**
   - Routes: HTTP parsing only
   - Services: Pure logic (no framework, no side effects)
   - Models: Data shape only (dataclasses)
   - Utils: Shared helpers (validation, errors, scoring)

2. **Testability**
   - Services are pure functions with no Flask/HTTP dependency
   - Can test entire analysis pipeline without HTTP layer
   - Each service is independently testable

3. **Explainability**
   - Every score includes detailed reasoning
   - No "black box" verdicts; always explain why

4. **Modularity**
   - Analysis layers are independent (keyword, URL, pattern, AI)
   - Each layer can be tested separately or combined
   - Easy to add new layers without touching existing ones

## File Structure

```
app/
├── __init__.py                 # Flask app factory
├── routes/
│   ├── __init__.py
│   ├── analyze_routes.py       # POST /api/analyze
│   ├── url_routes.py           # POST /api/url-check
│   ├── history_routes.py       # GET /api/history, /api/history/<id>
│   ├── stats_routes.py         # GET /api/stats
│   ├── auth_routes.py          # /api/auth/*  (sign-in, registration, recovery)
│   ├── account_routes.py       # /api/account/*  (own profile, password, sessions)
│   ├── admin_routes.py         # /api/admin/*  (users, audit log, settings)
│   └── index_routes.py         # GET / (health check)
├── auth/                       # Identity and access: policy, permissions, sessions, accounts, CLI
├── services/
│   ├── __init__.py
│   ├── phishing_analyzer.py    # Keyword + pattern analysis
│   ├── url_analyzer.py         # URL extraction + scoring
│   ├── threat_classifier.py    # Orchestrator + AI integration
│   └── history_service.py      # Backend selection + in-memory store
├── db/                         # PostgreSQL: models (incl. account_models.py), repository, engine, CLI
├── models/
│   ├── __init__.py
│   └── analysis_result.py      # Dataclasses for JSON responses
└── utils/
    ├── __init__.py
    ├── errors.py               # Exception hierarchy
    ├── scoring.py              # risk_level() helper
    └── validators.py           # require_string_field()

config.py                        # App configuration
run.py                          # Entry point
requirements.txt                # Dependencies
tests/                          # Test suite (see README for counts)
migrations/                     # Alembic migrations (flask db ...)
docs/                           # Database, authentication, authorization, security, operations
examples.py                     # Demo script
README.md                       # User documentation
.gitignore                      # VCS exclusions
```

## Adding a New Analysis Signal

To add a new phishing detection signal (e.g., detecting misspelled brand names):

### Step 1: Add the signal function to a service

In `app/services/url_analyzer.py` or `app/services/phishing_analyzer.py`:

```python
def detect_brand_misspellings(url: str) -> tuple[str, int] | None:
    """Return (brand, typo_confidence) if URL misspells a brand name."""
    # Implementation
    return ("amazon", 85)  # brand name, confidence 0-100
```

### Step 2: Integrate into analyze_url() or analyze_message()

Modify the relevant `analyze_*` function:

```python
def analyze_url(url: str) -> dict[str, object]:
    # ... existing code ...

    # Add new signal
    brand_typo = detect_brand_misspellings(url)
    if brand_typo:
        brand, confidence = brand_typo
        score += int(30 * (confidence / 100))
        reasons.append(f"May be misspelling {brand} ({confidence}% confidence).")

    # ... rest of code ...
```

### Step 3: Add comprehensive tests

In `tests/test_url_analyzer.py`:

```python
class TestBrandMisspellings(unittest.TestCase):
    def test_detects_common_misspellings(self) -> None:
        result = detect_brand_misspellings("ammazon.com")
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "amazon")

    def test_ignores_official_spelling(self) -> None:
        self.assertIsNone(detect_brand_misspellings("amazon.com"))

    def test_returns_confidence_score(self) -> None:
        result = detect_brand_misspellings("ammazon.com")
        brand, confidence = result
        self.assertGreaterEqual(confidence, 0)
        self.assertLessEqual(confidence, 100)
```

### Step 4: Run tests

```bash
python -m unittest discover -s tests -v
```

### Step 5: Document the signal

Update README.md to include the new signal in the detection table.

## Adding a New Analysis Layer

To add a completely new layer (e.g., sender reputation checking):

### Step 1: Create a new service module

Create `app/services/sender_checker.py`:

```python
"""Sender reputation and verification analysis."""

def check_sender_reputation(email_address: str) -> dict[str, object]:
    """Check if a sender address looks suspicious.

    Returns:
        {
            "score": 0-100,
            "level": "LOW" | "MEDIUM" | "HIGH",
            "signals": ["reason1", "reason2", ...],
        }
    """
    score = 0
    signals = []

    # Check for common impersonation patterns
    if "@" not in email_address:
        score += 50
        signals.append("Invalid email format")

    return {"score": score, "level": risk_level(score), "signals": signals}
```

### Step 2: Integrate into threat_classifier.py

```python
def classify_message(message: str) -> AnalysisResult:
    # ... existing layers ...

    sender_finding = check_sender_reputation(extracted_sender_email)
    sender_score = sender_finding["score"]

    overall_score = max(keyword_score, url_score, pattern_score, ai_score, sender_score)

    # Add sender_finding to AnalysisResult
    # ... rest of code ...
```

### Step 3: Update AnalysisResult dataclass

Modify `app/models/analysis_result.py` to include sender findings:

```python
@dataclass
class AnalysisResult:
    # ... existing fields ...
    sender_score: int
    sender_signals: list[str]
```

### Step 4: Test thoroughly

- Test in isolation (sender_checker_test.py)
- Test integration with full pipeline
- Verify overall score logic (max of layers)
- Run full test suite

## History Persistence (memory or PostgreSQL)

History has one interface and two implementations. The application factory
picks one through `create_history_store(app)` in
`app/services/history_service.py`:

| Backend | Class | Selected when |
|---|---|---|
| memory | `InMemoryHistoryStore` (`app/services/history_service.py`) | `HISTORY_BACKEND=memory`, or no `DATABASE_URL` |
| PostgreSQL | `PostgresHistoryStore` (`app/db/history_repository.py`) | `HISTORY_BACKEND=database`, or `DATABASE_URL` set |

Routes reach the store only through `get_history_store()` and `save_to_history()`, and depend only on this interface:

| Method | Used by |
|---|---|
| `add(record, processing_time_ms=None, owner_id=None)` | `save_to_history()` ← `/api/analyze`, `/api/url-check` (when `STORE_ANALYSIS_HISTORY` is true) |
| `query(record_type=, levels=, search=, limit=, offset=, owner=) -> (records, total)` | `/api/history` |
| `get(record_id, owner=)` | `/api/history/<id>` |
| `stats(days=, owner=) -> dict` | `/api/stats` |
| `recent(limit, owner=)` | kept for compatibility |

`owner` is an `OwnerScope`: one user's records, unowned records, or everyone.
It is **required**, with no default, on every read; `owner_id` is required on
every write (a UUID, or `None` for the local workspace). Get scopes from
`app/auth/access.py` (`history_scope()`, `stats_scope()`, `own_scope()`,
`cross_user_record_scope()`); never import `EVERYONE` or `UNOWNED` elsewhere.
`tests/test_ownership_contract.py` checks this in the source, and fails when a
new module starts touching the store. Add an isolation case to
`tests/test_data_isolation.py` for any new route.

### Row-level security: the second check

On PostgreSQL the database repeats the ownership check on its own (migration
`0003`, [docs/ROW_LEVEL_SECURITY.md](docs/ROW_LEVEL_SECURITY.md)). A query
that forgets its `WHERE user_id = ...` still returns only the caller's rows,
so a mistake fails closed. For contributors:

- **Open sessions only through `Database.session()`.** Its `after_begin` hook
  sends the request's identity (user, session, access mode) as the first
  statement of every transaction, with `set_config(..., true)`, so it ends with
  the transaction and never leaks to the next request on a pooled connection.
  A connection opened any other way has no identity and sees no rows.
- **Never call `set_config` or `SET phishguard.*` yourself.** Only
  `app/db/context.py` may, and `tests/test_database_context.py` fails
  otherwise.
- **Administrator reads pass an elevation:** `session(elevation="all")` or
  `session(elevation="unowned")`. The repository derives it from the
  `OwnerScope`, so routes never choose it. An elevation only *asks*: the
  database grants it only to a live session of an active administrator,
  checked at every statement.
- **There is no general bypass.** `Database.maintenance_session()` (the
  `maintenance` mode) works only for the schema owner and is used only by
  `HistoryRetention` for `flask history purge`. A test fails if any other
  module reaches it.
- **New table holding user data?** Enable and force row-level security in its
  migration, add policies, grant the runtime role only what it needs, and add
  attack cases to `tests/test_row_level_security.py`. New tables otherwise
  start read-only for the runtime role.
- **New role or permission?** The role lists in migration `0003`
  (`GLOBAL_STATISTICS_ROLES`, `HISTORY_REVIEW_ROLES`) must match
  `app/auth/permissions.py`; a test compares them. Changing them needs a new
  migration.

### Identity trust: signed contexts and account functions

Since migration `0004` ([docs/IDENTITY_TRUST.md](docs/IDENTITY_TRUST.md)) the
database honours the identity context only with an HMAC signature made for
the current transaction with `DB_IDENTITY_KEY`, and the runtime role cannot
write accounts, sessions, one-time tokens or settings at all. For
contributors:

- **Set `DB_IDENTITY_KEY` locally** (`python -c "import secrets;
  print(secrets.token_urlsafe(32))"`) and run `flask --app wsgi db
  identity-key install` once as the owner. Without it, sign-in answers 503:
  that is the intended fail-closed behaviour, not a bug.
- **Change identity data only through `app/auth/identity_store.py`.** Each
  call names a `phishguard_auth` function; the store signs a capability for
  that function, its exact arguments and the current transaction. Never
  `session.add(User(...))`, `update(UserSession)` and so on in web code: the
  runtime role has no privilege for it. (The operator CLI, connected as the
  owner, is the one exception, for `create-admin` and `auth cleanup`.)
- **`User.password_hash` is deferred and raise-loaded.** The runtime role
  cannot read that column; use `login_credentials` / `current_password_hash`.
- **New account operation?** Add a function to migration code (a *new*
  migration, never 0004 itself), give it a capability check as its first
  statement, re-check in SQL what the database can know (status, role,
  ownership), add it to `FUNCTIONS` in `identity_store.py`, and extend
  `tests/test_identity_trust.py`: the argument-binding test then covers it
  automatically, and a test compares the signature list with the migration.
- **Tests sign with a per-run key** (`tests/pg_support.py`). Tests that model
  an attacker bind contexts *without* it.

A record is either an `AnalysisResult` (`record_type == "message"`) or a
`UrlScanResult` (`record_type == "url"`). Both expose `id`, `created_at`,
`overall_score`, `overall_level`, `searchable_text()` and `to_dict()`. The
PostgreSQL store returns `StoredAnalysis` read models whose `to_dict()` is
identical to the original response.

**Rules for persistence code:**
- All SQL lives in `app/db/history_repository.py`; routes and services never import SQLAlchemy.
- Wrap driver errors in `StorageUnavailableError` (HTTP 503, generic message). Never return or log SQL, parameters or URLs.
- Reads select columns explicitly; no lazy-loaded relationships. A history page is two data statements after the identity context, and a test enforces it.
- Schema changes go through `app/db/models.py` plus a reviewed migration (`flask --app wsgi db revision -m "..." --autogenerate`). See `docs/DATABASE_OPERATIONS.md`.
- New behavior needs tests in both suites. `tests/test_postgres_history.py` re-runs `tests/test_history_api.py` against PostgreSQL by subclassing it.

**Privacy:** persisted history stores full message text at rest. Retention is
explicit (`flask history purge`). With sign-in enabled, each analysis records
its owner and users see only their own, which the database enforces again.
Without sign-in, the history endpoints are unauthenticated: keep them to a
single-user local setup.

## Accounts and Access Control

Sign-in is on whenever the PostgreSQL backend is (override with
`AUTH_ENABLED`). The pieces a contributor touches most:

- **New route?** Declare who may call it: `@public_endpoint` or
  `@require_permission(Permission.X)` from `app/auth/policy.py`. An undeclared
  route is refused at runtime, and `tests/test_auth_unit.py` fails until the
  route has a policy (public routes must also be added to `EXPECTED_PUBLIC`
  there, which makes every new public route a reviewed decision).
- **New permission?** Add it to `Permission` and the role matrix in
  `app/auth/permissions.py`, update the exact matrix in
  `tests/test_auth_unit.py`, and mirror it in `frontend/src/types/auth.ts`.
  The frontend only uses permissions to hide what a role can't use; the
  server decides.
- **Reading analyses?** Pass an `OwnerScope` from `app/auth/access.py` (above).
- **Audit-worthy action?** `audit.record(session, "area.verb", ...)` inside the
  same transaction, and add the action to `AUDIT_ACTIONS` in
  `app/auth/audit.py` and `frontend/src/types/auth.ts`. Never put passwords,
  tokens or analysed content in `details`.
- **State-changing request from the console?** Use the API client
  (`frontend/src/services/api/client.ts`). It adds the CSRF header and the
  right `credentials` mode; never store tokens in `localStorage`.

Design and threat model: `docs/AUTHENTICATION.md`, `docs/AUTHORIZATION.md`,
`docs/SECURITY.md`. Operator tasks: `docs/ACCOUNT_OPERATIONS.md`.

## Testing Strategy

### Unit Tests

Test individual functions in isolation:

```python
def test_analyze_url_flags_ip():
    result = analyze_url("http://192.168.1.1/login")
    assert result["score"] >= 30
    assert "IP address" in str(result["reasons"])
```

### Integration Tests

Test how layers work together:

```python
def test_overall_score_is_max_of_layers():
    result = classify_message("Click here to verify your PayPal password")
    # Multiple layers trigger; overall should be maximum
    assert result.overall_score >= max(
        result.keyword_score,
        max(f.score for f in result.url_findings) if result.url_findings else 0,
        result.pattern_score,
    )
```

### Running Tests

```bash
# Run all tests
python -m unittest discover -s tests -v

# Run specific test file
python -m unittest tests.test_url_analyzer -v

# Run with coverage
pytest tests/ --cov=app --cov-report=html

# Include the PostgreSQL suites (history, accounts, authorization, isolation,
# migrations, row-level security, identity trust). Use a DISPOSABLE database
# whose name contains "test". The first URL is the owner (fixtures and
# migrations), the second the runtime role on the same database (the
# application and the attacks). Without the second, tests/test_row_level_security.py
# and tests/test_identity_trust.py are skipped. The suite generates its own
# identity key per run; do not set DB_IDENTITY_KEY for tests.
TEST_DATABASE_URL=postgresql://phishguard_owner:CHANGE_ME@127.0.0.1:5432/phishguard_test \
TEST_RUNTIME_DATABASE_URL=postgresql://phishguard_app:CHANGE_ME@127.0.0.1:5432/phishguard_test \
python -m pytest -q

# Run only new tests (example)
python -m unittest tests.test_url_analyzer.TestBrandMisspellings -v
```

### Test Checklist for New Features

- [ ] Unit tests for the new function
- [ ] Integration tests with threat_classifier
- [ ] Edge case tests (empty input, invalid input, boundary values)
- [ ] Test with both legitimate and suspicious examples
- [ ] Verify all existing tests still pass
- [ ] Check test coverage (aim for >90%)

## Performance Considerations

PhishGuard is designed for low-latency analysis:

- All analysis is synchronous and runs in <100ms for typical messages
- No database queries during analysis (history is recorded after)
- No external API calls except optional Claude integration
- Memory footprint is minimal (mostly fixed at startup)

### Optimization Tips

1. **Caching**: Results for identical messages could be cached
2. **Parallel Scoring**: URL scoring could run in parallel with keyword analysis
3. **Lazy Loading**: AI analysis could be optional and deferred
4. **Database Indexing**: Implemented. See `docs/DATABASE.md` for the indexes and measured query plans

## Deployment

### Development

```bash
export FLASK_DEBUG=true
export ANTHROPIC_API_KEY=sk-ant-...
python run.py
```

### Production

Production uses the images, never `run.py` or `flask run`:

```bash
docker build -t phishguard-api .                 # Gunicorn with gunicorn.conf.py, uid 10001
docker build -t phishguard-web ./frontend        # nginx: console + /api proxy on one origin
```

`docker-compose.prod.yml` runs both with a TLS-only PostgreSQL and
`APP_ENV=production`; the full procedure (first deployment, migrations as a
one-off owner job, releases, sizing) is in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), and every setting in
[docs/ENVIRONMENT.md](docs/ENVIRONMENT.md). Each Gunicorn worker has its own
database pool: keep `WEB_CONCURRENCY × (DB_POOL_SIZE + DB_MAX_OVERFLOW)` per
instance below the server's connection limit. Use `/health` for liveness and
`/health/ready` for readiness.

## Documentation Standards

All modules and functions should have comprehensive docstrings:

```python
def analyze_url(url: str) -> dict[str, object]:
    """Score a single URL based on explainable phishing signals.

    Args:
        url: The URL to analyze (with or without scheme).

    Returns:
        A dictionary with keys: url, hostname, score, level, reasons.

    Example:
        >>> result = analyze_url("http://192.168.1.1/login")
        >>> assert result["level"] in ("LOW", "MEDIUM", "HIGH")

    Note:
        - Score is capped at 100
        - Hostname is normalized to lowercase
    """
```

## Contributing Checklist

Before submitting changes:

- [ ] Code follows PEP 8 style (use `black` formatter)
- [ ] All functions have docstrings with Args, Returns, Example, Note sections
- [ ] Type hints on all function signatures
- [ ] All new code has tests (aim for >90% coverage)
- [ ] All existing tests pass
- [ ] No secrets or API keys committed
- [ ] README updated if needed
- [ ] Examples updated if behavior changed

## Common Pitfalls

### ❌ Don't

- Add complex logic in routes; move it to services
- Create hidden dependencies between services
- Use global state outside of `history_store` singleton
- Hardcode thresholds in multiple places (put in constants at module top)
- Forget to validate input in routes
- Commit secrets or API keys
- Open database connections outside `Database.session()`, or set `phishguard.*` settings by hand
- Prove a database protection with the owner or a superuser: they can switch it off

### ✅ Do

- Keep services pure (no side effects)
- Write tests first when possible
- Document assumptions and limitations
- Use type hints consistently
- Explain why signals are weighted the way they are
- Test edge cases (empty, None, very long, very short inputs)

## Future Enhancements

See README.md "Future Improvements" section for high-priority items:

- Sender verification (SPF, DKIM, DMARC)
- Database integration
- Admin dashboard
- Batch analysis endpoint
- Webhook notifications
- Multi-language support
- Feedback loop for tuning

Feel free to tackle any of these!

"""
