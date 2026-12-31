"""Environment-based configuration for PhishGuard."""

from __future__ import annotations

import os


def _get_bool(name: str, default: bool = False) -> bool:
    """Read a boolean environment variable safely."""
    return os.environ.get(name, str(default)).strip().lower() in {
        "true",
        "1",
        "yes",
        "on",
    }


def _get_int(name: str, default: int, *, minimum: int = 0) -> int:
    """Read a bounded integer setting, failing early on invalid values."""
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer.") from exc
    if value < minimum:
        raise RuntimeError(f"{name} must be at least {minimum}.")
    return value


def _get_float(name: str, default: float, *, minimum: float = 0.0) -> float:
    """Read a bounded float setting, failing early on invalid values."""
    try:
        value = float(os.environ.get(name, str(default)))
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a number.") from exc
    if value < minimum:
        raise RuntimeError(f"{name} must be at least {minimum}.")
    return value


def _get_optional_bool(name: str) -> bool | None:
    """Read a tri-state flag: unset means "let the profile decide"."""
    raw_value = os.environ.get(name, "").strip().lower()
    if not raw_value:
        return None
    if raw_value in {"true", "1", "yes", "on"}:
        return True
    if raw_value in {"false", "0", "no", "off"}:
        return False
    raise RuntimeError(f"{name} must be true or false.")


def _get_flag(name: str, default: bool) -> bool:
    """A security flag: empty keeps the profile default, an unrecognised value stops startup.

    Unlike ``_get_bool``, a blank line copied from .env.example or a typo can
    never switch a protection off silently.
    """
    value = _get_optional_bool(name)
    return default if value is None else value


def _get_origins(name: str = "CORS_ORIGINS") -> tuple[str, ...]:
    """Parse a comma-separated origin allow-list without enabling wildcards.

    Each entry must be a bare origin (scheme://host[:port]). Browsers send
    exactly that in the Origin header, so a path, credentials or a typo could
    never match and would only hide a misconfiguration.
    """
    raw_origins = os.environ.get(name, "")
    # Browsers send scheme and host in lower case.
    origins = tuple(origin.strip().rstrip("/").lower() for origin in raw_origins.split(",") if origin.strip())
    if "*" in origins:
        raise RuntimeError(f"{name} must list explicit origins; '*' is not supported.")
    for origin in origins:
        if not _is_bare_origin(origin):
            raise RuntimeError(
                f"{name} entries must be origins such as https://console.example.com "
                "(scheme and host, optional port; no path, query or credentials)."
            )
    return origins


def _is_bare_origin(origin: str) -> bool:
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(origin)
        parts.port  # noqa: B018 -- raises ValueError for an invalid port
    except ValueError:
        return False
    return (
        parts.scheme in ("http", "https")
        and bool(parts.hostname)
        and "@" not in parts.netloc
        and not parts.path
        and not parts.query
        and not parts.fragment
        and origin == f"{parts.scheme}://{parts.netloc}"
    )


def normalize_public_base_url(raw_url: str | None) -> str | None:
    """Validate the browser-facing URL used to build links in emails.

    Only absolute http(s) URLs are accepted, so a typo cannot turn a password
    reset link into something like ``javascript:``.
    """
    if raw_url is None or not raw_url.strip():
        return None
    url = raw_url.strip().rstrip("/")
    scheme, separator, remainder = url.partition("://")
    if not separator or scheme.lower() not in ("http", "https") or not remainder or "@" in remainder:
        raise RuntimeError("PUBLIC_BASE_URL must be an absolute http(s) URL such as https://phishguard.example.com.")
    return url


def _get_choice(name: str, choices: tuple[str, ...], default: str | None = None) -> str | None:
    """Read an optional setting restricted to a fixed set of lower-case values."""
    raw_value = os.environ.get(name, "").strip().lower()
    if not raw_value:
        return default
    if raw_value not in choices:
        raise RuntimeError(f"{name} must be one of: {', '.join(choices)}.")
    return raw_value


# --- Database -------------------------------------------------------------

HISTORY_BACKENDS = ("memory", "database")
RATE_LIMIT_BACKENDS = ("memory", "database")
RATE_LIMIT_FAILURE_MODES = ("closed", "local")
SSL_MODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")
# libpq modes that may start or fall back to an unencrypted connection. "prefer"
# (libpq's default) silently continues in clear text if TLS is unavailable, and an
# active attacker on the network can make it unavailable.
PLAINTEXT_CAPABLE_SSL_MODES = ("disable", "allow", "prefer")
# Encrypted, but the server's identity is not (fully) checked: "require" accepts any
# certificate, "verify-ca" does not check the host name. Only verify-full stops an
# active man-in-the-middle.
UNVERIFIED_SSL_MODES = ("require", "verify-ca")
_LOCAL_DATABASE_HOSTS = ("localhost", "127.0.0.1", "::1")
_POSTGRES_SCHEMES = ("postgresql", "postgres", "postgresql+psycopg")


def normalize_database_url(raw_url: str | None, *, setting: str = "DATABASE_URL") -> str | None:
    """Validate a PostgreSQL URL and pin it to the psycopg 3 driver.

    Accepts ``postgresql://``, ``postgres://`` (Heroku-style) and
    ``postgresql+psycopg://``. Any other scheme -- including the former
    ``sqlite:///`` placeholder -- is rejected with an error that names the
    setting but never echoes the URL, so credentials cannot leak into logs.
    """
    if raw_url is None or not raw_url.strip():
        return None
    url = raw_url.strip()
    scheme, separator, remainder = url.partition("://")
    if not separator or scheme.lower() not in _POSTGRES_SCHEMES or not remainder:
        raise RuntimeError(
            f"{setting} must be a PostgreSQL URL such as "
            "postgresql://USER:PASSWORD@HOST:5432/DATABASE."
        )
    return f"postgresql+psycopg://{remainder}"


def _get_database_url(name: str) -> str | None:
    return normalize_database_url(os.environ.get(name), setting=name)


def _url_parameter(database_url: str, name: str) -> str | None:
    from sqlalchemy.engine import make_url

    value = make_url(database_url).query.get(name)
    if isinstance(value, tuple):  # repeated: libpq uses the last one
        value = value[-1] if value else None
    return value.strip() if isinstance(value, str) and value.strip() else None


def effective_sslmode(database_url: str, configured: str | None) -> str:
    """The sslmode libpq will use: the URL's own, else DB_SSLMODE, else libpq's default ("prefer").

    Mirrors app/db/engine.py and migrations/env.py, which never override an
    sslmode written in the URL.
    """
    mode = (_url_parameter(database_url, "sslmode") or configured or "prefer").lower()
    if mode not in SSL_MODES:
        raise RuntimeError(f"Unknown sslmode in the database URL; use one of: {', '.join(SSL_MODES)}.")
    return mode


def _split_hosts(value: str | None) -> list[str]:
    return [part.strip() for part in (value or "").split(",") if part.strip()]


def _is_loopback_address(value: str) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(value.strip("[]")).is_loopback
    except ValueError:
        return False


def database_host_is_local(database_url: str) -> bool:
    """True when libpq can only reach loopback or a Unix-domain socket (no network hop).

    Checks what libpq actually dials, not just the URL's host name:
    ``hostaddr`` (from the URL, else PGHOSTADDR) is the address libpq connects
    to, with ``host`` used only for naming, so every ``hostaddr`` must be
    loopback too. Without a host in the URL, libpq falls back to PGHOST.
    """
    from sqlalchemy.engine import make_url

    url = make_url(database_url)
    addresses = _split_hosts(_url_parameter(database_url, "hostaddr") or os.environ.get("PGHOSTADDR"))
    if not all(_is_loopback_address(address) for address in addresses):
        return False
    hosts = _split_hosts(url.host) + _split_hosts(_url_parameter(database_url, "host"))
    if not hosts:
        hosts = _split_hosts(os.environ.get("PGHOST"))
    if not hosts:
        return True  # libpq's default: the local Unix-domain socket (localhost on Windows)
    return all(
        host.lower() in _LOCAL_DATABASE_HOSTS or _is_loopback_address(host) or host.startswith("/")
        for host in hosts
    )


def require_encrypted_transport(database_url: str, configured: str | None, *, setting: str,
                                terminated_locally: bool = False) -> None:
    """The production rule: refuse a connection that could fall back to clear text.

    Shared by ProductionConfig (application start, `flask db ...`) and by
    migrations/env.py, so plain `alembic` cannot skip it. Errors name the
    setting and sslmode, never the URL.
    """
    mode = effective_sslmode(database_url, configured)
    if mode not in PLAINTEXT_CAPABLE_SSL_MODES:
        return
    if terminated_locally:
        if database_host_is_local(database_url):
            return
        raise RuntimeError(
            f"DB_TLS_TERMINATED_LOCALLY applies only to a loopback or Unix-socket host, "
            f"but {setting} names a remote host (sslmode={mode})."
        )
    raise RuntimeError(
        f"{setting} would allow an unencrypted database connection (sslmode={mode}). Production "
        "requires sslmode=require or stricter; verify-full is recommended (docs/ENCRYPTION.md)."
    )


def migration_sslmode(database_url: str, configured: str | None, *, environment: str,
                      terminated_locally: bool = False) -> str | None:
    """The sslmode migrations/env.py passes to libpq (None: leave it to the URL or libpq).

    ``configured`` is DB_SSLMODE (from `flask db ...` or the environment). In
    production an unset value means "require", exactly like ProductionConfig,
    and the production transport rule applies -- also for plain `alembic`,
    which never builds the application configuration.
    """
    mode = (configured or "").strip().lower() or None
    if mode is not None and mode not in SSL_MODES:
        raise RuntimeError(f"DB_SSLMODE must be one of: {', '.join(SSL_MODES)}.")
    if environment.strip().lower() == "production":
        mode = mode or "require"
        require_encrypted_transport(database_url, mode, setting="The migration database URL",
                                    terminated_locally=terminated_locally)
    return mode


def database_transport(database_url: str, configured: str | None, *, terminated_locally: bool = False) -> str:
    """Classify a database connection's transport protection for logs and `flask db status`.

    ``verified`` (verify-full), ``encrypted_unverified`` (require / verify-ca),
    ``local_proxy`` (plaintext to a loopback proxy that encrypts onward, by
    declaration) or ``plaintext_possible``.
    """
    mode = effective_sslmode(database_url, configured)
    if mode == "verify-full":
        return "verified"
    if mode in UNVERIFIED_SSL_MODES:
        return "encrypted_unverified"
    if terminated_locally and database_host_is_local(database_url):
        return "local_proxy"
    return "plaintext_possible"


# Values copied from documentation must never become a production signing key.
SECRET_KEY_PLACEHOLDERS = frozenset({
    "replace-with-a-random-secret-in-production",
    "change-me", "changeme", "secret", "secret-key", "dev", "development",
})
MIN_PRODUCTION_SECRET_KEY_LENGTH = 32
MIN_METRICS_TOKEN_LENGTH = 32


def resolve_history_backend(configured: str | None, database_url: str | None) -> str:
    """Pick the history backend: explicit setting first, else database when a URL is set."""
    if configured:
        return configured
    return "database" if database_url else "memory"


def resolve_auth_enabled(configured: bool | None, history_backend: str) -> bool:
    """Accounts live in PostgreSQL, so sign-in follows the database by default.

    An explicit AUTH_ENABLED always wins (validation rejects impossible
    combinations such as accounts without a database).
    """
    if configured is not None:
        return configured
    return history_backend == "database"


# --- Identity & access ---------------------------------------------------

EMAIL_PROVIDERS = ("none", "file", "smtp")
SMTP_SECURITY_MODES = ("starttls", "ssl", "none")
COOKIE_SAMESITE_MODES = ("lax", "strict")
# OWASP's floor for Argon2id (m=19 MiB, t=2, p=1). Production refuses weaker settings.
ARGON2_MIN_PRODUCTION_MEMORY_KIB = 19_456
ARGON2_MIN_PRODUCTION_TIME_COST = 2


class BaseConfig:
    """Shared safe defaults. Environment-specific classes refine these values."""

    ENVIRONMENT = "base"
    DEBUG = False
    TESTING = False
    JSON_SORT_KEYS = False

    SECRET_KEY = os.environ.get("SECRET_KEY")
    API_PREFIX = os.environ.get("API_PREFIX", "/api")
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

    MAX_CONTENT_LENGTH = _get_int("MAX_REQUEST_SIZE", 1_048_576, minimum=1)
    MAX_MESSAGE_LENGTH = _get_int("MAX_MESSAGE_LENGTH", 100_000, minimum=1)
    MAX_URL_LENGTH = _get_int("MAX_URL_LENGTH", 8_192, minimum=1)
    REQUEST_TIMEOUT = _get_float("REQUEST_TIMEOUT", 10.0, minimum=0.1)
    # Analysis requests per minute per client network (IPv4 address or IPv6 /64)
    # and per signed-in account; 0 disables a limit. See app/limits.py.
    RATE_LIMIT = _get_int("RATE_LIMIT", 60, minimum=0)
    USER_RATE_LIMIT = _get_int("USER_RATE_LIMIT", 30, minimum=0)
    # Where counters live: "database" (shared by every process and instance;
    # the default with PostgreSQL) or "memory" (per process).
    RATE_LIMIT_BACKEND = _get_choice("RATE_LIMIT_BACKEND", RATE_LIMIT_BACKENDS)
    # When the database cannot be asked: "closed" answers 503 (production
    # default), "local" falls back to per-process counters (logged as an
    # error each time). The AI budget always fails closed.
    RATE_LIMIT_FAILURE_MODE = _get_choice("RATE_LIMIT_FAILURE_MODE", RATE_LIMIT_FAILURE_MODES)
    # Optional AI layer (ANTHROPIC_API_KEY): one shared, billed account for all
    # clients. The first two cap every client together, the third each account
    # (or client network without sign-in); 0 = no cap. Shared by every process
    # with the database backend. Only the first AI_MAX_INPUT_CHARS characters
    # of a message are sent.
    AI_MAX_CALLS_PER_MINUTE = _get_int("AI_MAX_CALLS_PER_MINUTE", 30, minimum=0)
    AI_MAX_CALLS_PER_DAY = _get_int("AI_MAX_CALLS_PER_DAY", 1_000, minimum=0)
    AI_MAX_CALLS_PER_USER_PER_DAY = _get_int("AI_MAX_CALLS_PER_USER_PER_DAY", 100, minimum=0)
    AI_MAX_INPUT_CHARS = _get_int("AI_MAX_INPUT_CHARS", 20_000, minimum=1)
    CORS_ORIGINS = _get_origins()
    HSTS_ENABLED = _get_bool("HSTS_ENABLED", False)
    # Bearer token for GET /metrics (Prometheus). Unset: the endpoint does not
    # exist (404). At least 32 characters; never the same as SECRET_KEY.
    METRICS_TOKEN = os.environ.get("METRICS_TOKEN", "").strip() or None

    # Optional local ML candidate: observes only, off by default; no request can enable it.
    ML_SHADOW_ENABLED = _get_bool("ML_SHADOW_ENABLED", False)
    ML_SHADOW_MODEL_PATH = os.environ.get("ML_SHADOW_MODEL_PATH", "")
    ML_SHADOW_MODEL_SHA256 = os.environ.get("ML_SHADOW_MODEL_SHA256", "").strip()

    MAX_HISTORY_ITEMS = _get_int("MAX_HISTORY_ITEMS", 1_000, minimum=1)
    STORE_ANALYSIS_HISTORY = _get_bool("STORE_ANALYSIS_HISTORY", False)
    ENABLE_HISTORY_ENDPOINTS = _get_bool("ENABLE_HISTORY_ENDPOINTS", False)
    ENABLE_SOC_INCIDENTS = _get_bool("ENABLE_SOC_INCIDENTS", False)

    # History persistence. DATABASE_URL is a PostgreSQL URL (no default: a
    # database is never created implicitly). HISTORY_BACKEND is "memory" or
    # "database"; when unset, a configured DATABASE_URL selects "database".
    DATABASE_URL = _get_database_url("DATABASE_URL")
    HISTORY_BACKEND = _get_choice("HISTORY_BACKEND", HISTORY_BACKENDS)
    # Optional privileged URL (schema owner) used only by `flask db ...`
    # migrations, so the runtime DATABASE_URL role never needs DDL rights.
    MIGRATION_DATABASE_URL = _get_database_url("MIGRATION_DATABASE_URL")

    # Connection pool and timeouts (per application process).
    DB_POOL_SIZE = _get_int("DB_POOL_SIZE", 5, minimum=1)
    DB_MAX_OVERFLOW = _get_int("DB_MAX_OVERFLOW", 5, minimum=0)
    DB_POOL_TIMEOUT = _get_float("DB_POOL_TIMEOUT", 10.0, minimum=0.1)
    DB_POOL_RECYCLE = _get_int("DB_POOL_RECYCLE", 1_800, minimum=0)
    DB_CONNECT_TIMEOUT = _get_int("DB_CONNECT_TIMEOUT", 5, minimum=1)
    DB_STATEMENT_TIMEOUT_MS = _get_int("DB_STATEMENT_TIMEOUT_MS", 5_000, minimum=0)
    # Client-side bound for a database that stops answering without closing
    # the connection (host crash, network partition): the server-side
    # statement timeout cannot fire then. TCP keepalives probe idle and
    # waiting connections; TCP_USER_TIMEOUT drops one whose data stays
    # unacknowledged this long. Linux only (libpq ignores it elsewhere); 0 disables.
    DB_TCP_USER_TIMEOUT_MS = _get_int("DB_TCP_USER_TIMEOUT_MS", 10_000, minimum=0)
    # libpq sslmode. Unset keeps the driver default ("prefer"); production
    # defaults to "require". An sslmode inside DATABASE_URL always wins.
    DB_SSLMODE = _get_choice("DB_SSLMODE", SSL_MODES)
    # Declares that a local proxy (e.g. a cloud SQL auth proxy on 127.0.0.1)
    # encrypts the connection onward, so the hop to it may be plaintext. Accepted
    # only for loopback or Unix-socket hosts; see docs/ENCRYPTION.md.
    DB_TLS_TERMINATED_LOCALLY = _get_flag("DB_TLS_TERMINATED_LOCALLY", False)
    # Log statements slower than this many milliseconds (0 disables). Only the
    # SQL text with placeholders is logged -- never bound parameters.
    DB_SLOW_QUERY_MS = _get_int("DB_SLOW_QUERY_MS", 0, minimum=0)
    # Probe the database once at startup and log the outcome. The app still
    # starts when the database is down; /health/ready reports it.
    DB_STARTUP_CHECK = _get_bool("DB_STARTUP_CHECK", True)
    # Readiness fails unless the runtime role is really held to row-level
    # security (RLS forced, not a superuser/BYPASSRLS role, not the table
    # owner, no UPDATE/DELETE/TRUNCATE on history). On by default in production.
    DB_REQUIRE_ROW_SECURITY = _get_flag("DB_REQUIRE_ROW_SECURITY", False)
    # Identity trust (migration 0004, docs/IDENTITY_TRUST.md): the HMAC key
    # that signs every database identity and every account change. URL-safe
    # base64 of 32-64 random bytes, installed with `flask db identity-key
    # install`. Unset: nothing is signed and the database refuses signed-in
    # and workspace requests (fails closed); production refuses to start.
    # A malformed value always stops startup. Never commit a real key.
    DB_IDENTITY_KEY = os.environ.get("DB_IDENTITY_KEY", "").strip() or None
    DB_IDENTITY_KEY_ID = os.environ.get("DB_IDENTITY_KEY_ID", "").strip() or "k1"

    # Retention: days of history to keep when an operator runs
    # `flask history purge`. 0 keeps everything. Nothing is ever deleted
    # automatically.
    HISTORY_RETENTION_DAYS = _get_int("HISTORY_RETENTION_DAYS", 0, minimum=0)

    # --- Identity & access (see docs/AUTHENTICATION.md) -------------------
    # Unset: sign-in is on whenever history lives in PostgreSQL. Without
    # accounts the console runs as a single local workspace.
    AUTH_ENABLED = _get_optional_bool("AUTH_ENABLED")

    # Server-side sessions: an absolute lifetime plus an idle timeout.
    AUTH_SESSION_LIFETIME_HOURS = _get_int("AUTH_SESSION_LIFETIME_HOURS", 12, minimum=1)
    AUTH_SESSION_IDLE_MINUTES = _get_int("AUTH_SESSION_IDLE_MINUTES", 30, minimum=1)
    # Secure cookies get the __Host- prefix (HTTPS only, no Domain, Path=/).
    AUTH_COOKIE_SECURE = _get_bool("AUTH_COOKIE_SECURE", False)
    AUTH_COOKIE_SAMESITE = _get_choice("AUTH_COOKIE_SAMESITE", COOKIE_SAMESITE_MODES, default="lax")
    # Extra origins allowed to send state-changing requests (the API's own
    # host is always allowed). Needed only when a proxy rewrites Host.
    CSRF_TRUSTED_ORIGINS = _get_origins("CSRF_TRUSTED_ORIGINS")

    # Per-client-IP limits, requests per minute (0 disables a limit).
    AUTH_LOGIN_RATE_LIMIT = _get_int("AUTH_LOGIN_RATE_LIMIT", 10, minimum=0)
    AUTH_REGISTER_RATE_LIMIT = _get_int("AUTH_REGISTER_RATE_LIMIT", 5, minimum=0)
    AUTH_RECOVERY_RATE_LIMIT = _get_int("AUTH_RECOVERY_RATE_LIMIT", 5, minimum=0)
    # Per-account lockout after consecutive failed sign-ins.
    AUTH_LOCKOUT_THRESHOLD = _get_int("AUTH_LOCKOUT_THRESHOLD", 10, minimum=1)
    AUTH_LOCKOUT_MINUTES = _get_int("AUTH_LOCKOUT_MINUTES", 15, minimum=1)

    AUTH_RESET_TOKEN_MINUTES = _get_int("AUTH_RESET_TOKEN_MINUTES", 30, minimum=5)
    AUTH_VERIFY_TOKEN_HOURS = _get_int("AUTH_VERIFY_TOKEN_HOURS", 48, minimum=1)
    REQUIRE_EMAIL_VERIFICATION = _get_bool("REQUIRE_EMAIL_VERIFICATION", False)
    # Initial value only: administrators can open or close registration at runtime.
    REGISTRATION_OPEN = _get_bool("REGISTRATION_OPEN", True)

    PASSWORD_MIN_LENGTH = _get_int("PASSWORD_MIN_LENGTH", 12, minimum=8)
    # argon2-cffi defaults (RFC 9106 "low memory" profile): 64 MiB, t=3, p=4.
    ARGON2_TIME_COST = _get_int("ARGON2_TIME_COST", 3, minimum=1)
    ARGON2_MEMORY_COST_KIB = _get_int("ARGON2_MEMORY_COST_KIB", 65_536, minimum=8)
    ARGON2_PARALLELISM = _get_int("ARGON2_PARALLELISM", 4, minimum=1)

    # Number of reverse proxies in front of the app whose X-Forwarded-*
    # headers are trusted. 0 = use the socket address (no proxy).
    TRUSTED_PROXY_COUNT = _get_int("TRUSTED_PROXY_COUNT", 0, minimum=0)

    # Outbound email (verification and password reset links).
    EMAIL_PROVIDER = _get_choice("EMAIL_PROVIDER", EMAIL_PROVIDERS, default="none")
    EMAIL_FROM = os.environ.get("EMAIL_FROM", "").strip() or None
    EMAIL_FILE_DIR = os.environ.get("EMAIL_FILE_DIR", "var/mail").strip() or "var/mail"
    SMTP_HOST = os.environ.get("SMTP_HOST", "").strip() or None
    SMTP_PORT = _get_int("SMTP_PORT", 587, minimum=1)
    SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "").strip() or None
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD") or None
    SMTP_SECURITY = _get_choice("SMTP_SECURITY", SMTP_SECURITY_MODES, default="starttls")
    SMTP_TIMEOUT = _get_float("SMTP_TIMEOUT", 10.0, minimum=1.0)
    # Browser-facing origin of the console, used to build links in emails.
    PUBLIC_BASE_URL = normalize_public_base_url(os.environ.get("PUBLIC_BASE_URL"))

    @classmethod
    def history_backend(cls) -> str:
        return resolve_history_backend(cls.HISTORY_BACKEND, cls.DATABASE_URL)

    @classmethod
    def auth_enabled(cls) -> bool:
        return resolve_auth_enabled(cls.AUTH_ENABLED, cls.history_backend())

    @classmethod
    def validate(cls) -> None:
        """Reject inconsistent persistence settings before the app starts."""
        backend = resolve_history_backend(cls.HISTORY_BACKEND, cls.DATABASE_URL)
        if backend == "database" and not cls.DATABASE_URL:
            raise RuntimeError("HISTORY_BACKEND=database requires DATABASE_URL to be set.")
        if cls.DB_SSLMODE is not None and cls.DB_SSLMODE not in SSL_MODES:
            raise RuntimeError(f"DB_SSLMODE must be one of: {', '.join(SSL_MODES)}.")
        if cls.RATE_LIMIT_BACKEND == "database" and backend != "database":
            raise RuntimeError("RATE_LIMIT_BACKEND=database requires the PostgreSQL backend (DATABASE_URL).")
        if cls.METRICS_TOKEN and len(cls.METRICS_TOKEN) < MIN_METRICS_TOKEN_LENGTH:
            raise RuntimeError(f"METRICS_TOKEN must be at least {MIN_METRICS_TOKEN_LENGTH} characters.")
        cls._validate_identity_key()
        cls._validate_identity(backend)
        if cls.ENABLE_SOC_INCIDENTS and not (backend == "database" and cls.auth_enabled()
                                             and cls.STORE_ANALYSIS_HISTORY and cls.ENABLE_HISTORY_ENDPOINTS):
            raise RuntimeError("ENABLE_SOC_INCIDENTS requires authenticated PostgreSQL history storage and endpoints.")

    @classmethod
    def _validate_identity_key(cls) -> None:
        """A key that is set must be usable: a typo never degrades to "no key"."""
        if not cls.DB_IDENTITY_KEY:
            return
        from app.db.assertions import IdentityKeyError, check_key_id, parse_key

        try:
            parse_key(cls.DB_IDENTITY_KEY)
            check_key_id(cls.DB_IDENTITY_KEY_ID)
        except IdentityKeyError as exc:
            raise RuntimeError(str(exc)) from None

    @classmethod
    def _validate_identity(cls, backend: str) -> None:
        if resolve_auth_enabled(cls.AUTH_ENABLED, backend) and backend != "database":
            raise RuntimeError(
                "AUTH_ENABLED requires the PostgreSQL backend: accounts and sessions are stored "
                "in the database. Set DATABASE_URL, or AUTH_ENABLED=false for a local workspace."
            )
        if cls.AUTH_SESSION_IDLE_MINUTES > cls.AUTH_SESSION_LIFETIME_HOURS * 60:
            raise RuntimeError("AUTH_SESSION_IDLE_MINUTES cannot exceed AUTH_SESSION_LIFETIME_HOURS.")
        # The database refuses one-time links valid for more than 7 days and
        # lockout thresholds above 1000 (migration 0004); fail at startup instead.
        if cls.AUTH_VERIFY_TOKEN_HOURS > 168:
            raise RuntimeError("AUTH_VERIFY_TOKEN_HOURS cannot exceed 168 (7 days).")
        if cls.AUTH_RESET_TOKEN_MINUTES > 7 * 24 * 60:
            raise RuntimeError("AUTH_RESET_TOKEN_MINUTES cannot exceed 10080 (7 days).")
        if cls.AUTH_LOCKOUT_THRESHOLD > 1000:
            raise RuntimeError("AUTH_LOCKOUT_THRESHOLD cannot exceed 1000.")
        if cls.REQUIRE_EMAIL_VERIFICATION and cls.EMAIL_PROVIDER == "none":
            raise RuntimeError("REQUIRE_EMAIL_VERIFICATION needs an EMAIL_PROVIDER to deliver the links.")
        if cls.EMAIL_PROVIDER != "none":
            if not cls.EMAIL_FROM:
                raise RuntimeError("EMAIL_FROM must be set when EMAIL_PROVIDER is configured.")
            if not cls.PUBLIC_BASE_URL:
                raise RuntimeError("PUBLIC_BASE_URL must be set so emailed links point at the console.")
        if cls.EMAIL_PROVIDER == "smtp" and not cls.SMTP_HOST:
            raise RuntimeError("EMAIL_PROVIDER=smtp requires SMTP_HOST.")


class DevelopmentConfig(BaseConfig):
    ENVIRONMENT = "development"
    DEBUG = _get_bool("FLASK_DEBUG", False)
    RATE_LIMIT = _get_int("RATE_LIMIT", 0, minimum=0)
    USER_RATE_LIMIT = _get_int("USER_RATE_LIMIT", 0, minimum=0)
    STORE_ANALYSIS_HISTORY = _get_bool("STORE_ANALYSIS_HISTORY", True)
    ENABLE_HISTORY_ENDPOINTS = _get_bool("ENABLE_HISTORY_ENDPOINTS", True)


class TestingConfig(BaseConfig):
    """Isolated, in-memory profile. Never reads DATABASE_URL, so automated
    tests cannot write to a developer or production database. PostgreSQL
    integration tests opt in explicitly through TEST_DATABASE_URL."""

    ENVIRONMENT = "testing"
    TESTING = True
    RATE_LIMIT = 0
    USER_RATE_LIMIT = 0
    RATE_LIMIT_BACKEND = None
    RATE_LIMIT_FAILURE_MODE = None
    AI_MAX_CALLS_PER_MINUTE = 30
    AI_MAX_CALLS_PER_DAY = 1_000
    AI_MAX_CALLS_PER_USER_PER_DAY = 100
    AI_MAX_INPUT_CHARS = 20_000
    STORE_ANALYSIS_HISTORY = True
    ENABLE_HISTORY_ENDPOINTS = True
    DATABASE_URL = None
    MIGRATION_DATABASE_URL = None
    HISTORY_BACKEND = "memory"
    DB_STARTUP_CHECK = False
    HISTORY_RETENTION_DAYS = 0
    # PostgreSQL tests generate a throwaway key per run (tests/pg_support.py).
    DB_IDENTITY_KEY = None
    DB_IDENTITY_KEY_ID = "k1"

    # The default suite exercises the anonymous local workspace. Identity
    # tests opt in with their own subclasses. Every auth knob is pinned here
    # so a developer's shell environment cannot change test behaviour.
    SECRET_KEY = "testing-only-secret-key-not-for-real-use"
    AUTH_ENABLED = False
    ENABLE_SOC_INCIDENTS = False
    AUTH_COOKIE_SECURE = False
    AUTH_COOKIE_SAMESITE = "lax"
    CSRF_TRUSTED_ORIGINS: tuple[str, ...] = ()
    AUTH_LOGIN_RATE_LIMIT = 0
    AUTH_REGISTER_RATE_LIMIT = 0
    AUTH_RECOVERY_RATE_LIMIT = 0
    AUTH_LOCKOUT_THRESHOLD = 10
    AUTH_LOCKOUT_MINUTES = 15
    REQUIRE_EMAIL_VERIFICATION = False
    REGISTRATION_OPEN = True
    PASSWORD_MIN_LENGTH = 12
    # Deliberately cheap hashing so the suite stays fast. Never use outside tests.
    ARGON2_TIME_COST = 1
    ARGON2_MEMORY_COST_KIB = 1_024
    ARGON2_PARALLELISM = 1
    TRUSTED_PROXY_COUNT = 0
    EMAIL_PROVIDER = "none"
    EMAIL_FROM = None
    PUBLIC_BASE_URL = None
    METRICS_TOKEN = None
    ML_SHADOW_ENABLED = False
    ML_SHADOW_MODEL_PATH = ""
    ML_SHADOW_MODEL_SHA256 = ""


class ProductionConfig(BaseConfig):
    """Production profile: history remains private unless explicitly enabled."""

    ENVIRONMENT = "production"
    DB_SSLMODE = _get_choice("DB_SSLMODE", SSL_MODES, default="require")
    DB_REQUIRE_ROW_SECURITY = _get_flag("DB_REQUIRE_ROW_SECURITY", True)
    AUTH_COOKIE_SECURE = _get_bool("AUTH_COOKIE_SECURE", True)
    # Production already requires Secure cookies, i.e. HTTPS. Browsers ignore
    # the header on plain HTTP, so sending it by default cannot lock anyone out
    # of an HTTP-only deployment; HSTS_ENABLED=false still turns it off.
    HSTS_ENABLED = _get_flag("HSTS_ENABLED", True)

    @classmethod
    def validate(cls) -> None:
        if not cls.SECRET_KEY:
            raise RuntimeError("SECRET_KEY must be configured when APP_ENV=production.")
        cls._validate_secret_key()
        super().validate()
        cls._validate_database_transport()
        history_enabled = cls.STORE_ANALYSIS_HISTORY or cls.ENABLE_HISTORY_ENDPOINTS
        if history_enabled and cls.HISTORY_BACKEND is None and not cls.DATABASE_URL:
            # Never silently keep production history in volatile memory.
            raise RuntimeError(
                "Production history requires DATABASE_URL (PostgreSQL). "
                "Set HISTORY_BACKEND=memory explicitly to accept non-persistent history."
            )
        cls._validate_production_identity()

    @classmethod
    def _validate_secret_key(cls) -> None:
        """SECRET_KEY signs CSRF tokens: it must be a real random key, and its own key."""
        import hmac

        key = cls.SECRET_KEY or ""
        generate = 'generate one with: python -c "import secrets; print(secrets.token_urlsafe(48))"'
        if key.strip().lower() in SECRET_KEY_PLACEHOLDERS:
            raise RuntimeError(f"SECRET_KEY is still a placeholder value; {generate}.")
        # Length alone lets "xxxx..." through; a generated key never has so few distinct characters.
        if len(key) < MIN_PRODUCTION_SECRET_KEY_LENGTH or len(set(key)) < 8:
            raise RuntimeError(
                f"SECRET_KEY must be at least {MIN_PRODUCTION_SECRET_KEY_LENGTH} random characters in production; "
                f"{generate}."
            )
        if cls.DB_IDENTITY_KEY and hmac.compare_digest(key.encode(), cls.DB_IDENTITY_KEY.strip().encode()):
            raise RuntimeError("SECRET_KEY and DB_IDENTITY_KEY must be different keys (docs/ENCRYPTION.md).")
        if cls.METRICS_TOKEN and hmac.compare_digest(key.encode(), cls.METRICS_TOKEN.encode()):
            raise RuntimeError("METRICS_TOKEN must not be the SECRET_KEY: it is shared with the monitoring system.")

    @classmethod
    def _validate_database_transport(cls) -> None:
        """Production never lets a database connection fall back to clear text.

        Applies to the runtime URL and to the owner URL used by migrations and
        operator commands (the most privileged credentials of all).
        """
        for setting in ("DATABASE_URL", "MIGRATION_DATABASE_URL"):
            url = getattr(cls, setting, None)
            if url:
                require_encrypted_transport(url, cls.DB_SSLMODE, setting=setting,
                                            terminated_locally=cls.DB_TLS_TERMINATED_LOCALLY)

    @classmethod
    def _validate_production_identity(cls) -> None:
        if cls.history_backend() == "database" and not cls.DB_IDENTITY_KEY:
            # Without it every signed-in request would be refused by the database.
            raise RuntimeError(
                "DB_IDENTITY_KEY must be configured with the PostgreSQL backend in production "
                "(docs/IDENTITY_TRUST.md)."
            )
        auth_enabled = cls.auth_enabled()
        if cls.ENABLE_HISTORY_ENDPOINTS and not auth_enabled:
            # History holds analyzed messages; in production it is never anonymous.
            raise RuntimeError("ENABLE_HISTORY_ENDPOINTS requires AUTH_ENABLED in production.")
        if cls.EMAIL_PROVIDER == "file":
            raise RuntimeError("EMAIL_PROVIDER=file writes links to disk and is for development only.")
        if cls.EMAIL_PROVIDER == "smtp" and cls.SMTP_SECURITY == "none":
            raise RuntimeError("Production SMTP must use SMTP_SECURITY=starttls or ssl.")
        if cls.PUBLIC_BASE_URL and not cls.PUBLIC_BASE_URL.startswith("https://"):
            raise RuntimeError("PUBLIC_BASE_URL must use https in production.")
        for setting in ("CORS_ORIGINS", "CSRF_TRUSTED_ORIGINS"):
            if any(not origin.startswith("https://") for origin in getattr(cls, setting, ())):
                # A plain-http origin can be impersonated by anyone on the network path.
                raise RuntimeError(f"{setting} must list https origins only in production.")
        if not auth_enabled:
            return
        if not cls.AUTH_COOKIE_SECURE:
            raise RuntimeError("AUTH_COOKIE_SECURE cannot be disabled in production.")
        if (
            cls.ARGON2_MEMORY_COST_KIB < ARGON2_MIN_PRODUCTION_MEMORY_KIB
            or cls.ARGON2_TIME_COST < ARGON2_MIN_PRODUCTION_TIME_COST
        ):
            raise RuntimeError(
                "Argon2 parameters are below the production floor "
                f"(ARGON2_MEMORY_COST_KIB >= {ARGON2_MIN_PRODUCTION_MEMORY_KIB}, "
                f"ARGON2_TIME_COST >= {ARGON2_MIN_PRODUCTION_TIME_COST})."
            )


def get_config() -> type[BaseConfig]:
    """Select a configuration profile from APP_ENV (development by default)."""
    environment = os.environ.get("APP_ENV", "development").strip().lower()
    configs: dict[str, type[BaseConfig]] = {
        "development": DevelopmentConfig,
        "testing": TestingConfig,
        "production": ProductionConfig,
    }
    try:
        return configs[environment]
    except KeyError as exc:
        valid = ", ".join(sorted(configs))
        raise RuntimeError(f"APP_ENV must be one of: {valid}.") from exc


# Compatibility alias for callers that previously used ``config.Config``.
Config = DevelopmentConfig
