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


def _get_origins() -> tuple[str, ...]:
    """Parse a comma-separated CORS allow-list without enabling wildcards."""
    raw_origins = os.environ.get("CORS_ORIGINS", "")
    origins = tuple(origin.strip() for origin in raw_origins.split(",") if origin.strip())
    if "*" in origins:
        raise RuntimeError("CORS_ORIGINS must list explicit origins; '*' is not supported.")
    return origins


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
SSL_MODES = ("disable", "allow", "prefer", "require", "verify-ca", "verify-full")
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


def resolve_history_backend(configured: str | None, database_url: str | None) -> str:
    """Pick the history backend: explicit setting first, else database when a URL is set."""
    if configured:
        return configured
    return "database" if database_url else "memory"


class BaseConfig:
    """Shared safe defaults. Environment-specific classes refine these values."""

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
    RATE_LIMIT = _get_int("RATE_LIMIT", 60, minimum=0)
    CORS_ORIGINS = _get_origins()
    HSTS_ENABLED = _get_bool("HSTS_ENABLED", False)

    MAX_HISTORY_ITEMS = _get_int("MAX_HISTORY_ITEMS", 1_000, minimum=1)
    STORE_ANALYSIS_HISTORY = _get_bool("STORE_ANALYSIS_HISTORY", False)
    ENABLE_HISTORY_ENDPOINTS = _get_bool("ENABLE_HISTORY_ENDPOINTS", False)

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
    # libpq sslmode. Unset keeps the driver default ("prefer"); production
    # defaults to "require". An sslmode inside DATABASE_URL always wins.
    DB_SSLMODE = _get_choice("DB_SSLMODE", SSL_MODES)
    # Log statements slower than this many milliseconds (0 disables). Only the
    # SQL text with placeholders is logged -- never bound parameters.
    DB_SLOW_QUERY_MS = _get_int("DB_SLOW_QUERY_MS", 0, minimum=0)
    # Probe the database once at startup and log the outcome. The app still
    # starts when the database is down; /health/ready reports it.
    DB_STARTUP_CHECK = _get_bool("DB_STARTUP_CHECK", True)

    # Retention: days of history to keep when an operator runs
    # `flask history purge`. 0 keeps everything. Nothing is ever deleted
    # automatically.
    HISTORY_RETENTION_DAYS = _get_int("HISTORY_RETENTION_DAYS", 0, minimum=0)

    @classmethod
    def validate(cls) -> None:
        """Reject inconsistent persistence settings before the app starts."""
        backend = resolve_history_backend(cls.HISTORY_BACKEND, cls.DATABASE_URL)
        if backend == "database" and not cls.DATABASE_URL:
            raise RuntimeError("HISTORY_BACKEND=database requires DATABASE_URL to be set.")
        if cls.DB_SSLMODE is not None and cls.DB_SSLMODE not in SSL_MODES:
            raise RuntimeError(f"DB_SSLMODE must be one of: {', '.join(SSL_MODES)}.")


class DevelopmentConfig(BaseConfig):
    DEBUG = _get_bool("FLASK_DEBUG", False)
    RATE_LIMIT = _get_int("RATE_LIMIT", 0, minimum=0)
    STORE_ANALYSIS_HISTORY = _get_bool("STORE_ANALYSIS_HISTORY", True)
    ENABLE_HISTORY_ENDPOINTS = _get_bool("ENABLE_HISTORY_ENDPOINTS", True)


class TestingConfig(BaseConfig):
    """Isolated, in-memory profile. Never reads DATABASE_URL, so automated
    tests cannot write to a developer or production database. PostgreSQL
    integration tests opt in explicitly through TEST_DATABASE_URL."""

    TESTING = True
    RATE_LIMIT = 0
    STORE_ANALYSIS_HISTORY = True
    ENABLE_HISTORY_ENDPOINTS = True
    DATABASE_URL = None
    MIGRATION_DATABASE_URL = None
    HISTORY_BACKEND = "memory"
    DB_STARTUP_CHECK = False
    HISTORY_RETENTION_DAYS = 0


class ProductionConfig(BaseConfig):
    """Production profile: history remains private unless explicitly enabled."""

    DB_SSLMODE = _get_choice("DB_SSLMODE", SSL_MODES, default="require")

    @classmethod
    def validate(cls) -> None:
        if not cls.SECRET_KEY:
            raise RuntimeError("SECRET_KEY must be configured when APP_ENV=production.")
        super().validate()
        history_enabled = cls.STORE_ANALYSIS_HISTORY or cls.ENABLE_HISTORY_ENDPOINTS
        if history_enabled and cls.HISTORY_BACKEND is None and not cls.DATABASE_URL:
            # Never silently keep production history in volatile memory.
            raise RuntimeError(
                "Production history requires DATABASE_URL (PostgreSQL). "
                "Set HISTORY_BACKEND=memory explicitly to accept non-persistent history."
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
