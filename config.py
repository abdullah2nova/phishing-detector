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


class BaseConfig:
    """Shared safe defaults. Environment-specific classes refine these values."""

    DEBUG = False
    TESTING = False
    JSON_SORT_KEYS = False

    SECRET_KEY = os.environ.get("SECRET_KEY")
    DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///phishing_detector.db")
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

    @classmethod
    def validate(cls) -> None:
        """Hook for configuration profiles with stricter requirements."""


class DevelopmentConfig(BaseConfig):
    DEBUG = _get_bool("FLASK_DEBUG", False)
    RATE_LIMIT = _get_int("RATE_LIMIT", 0, minimum=0)
    STORE_ANALYSIS_HISTORY = _get_bool("STORE_ANALYSIS_HISTORY", True)
    ENABLE_HISTORY_ENDPOINTS = _get_bool("ENABLE_HISTORY_ENDPOINTS", True)


class TestingConfig(BaseConfig):
    TESTING = True
    RATE_LIMIT = 0
    STORE_ANALYSIS_HISTORY = True
    ENABLE_HISTORY_ENDPOINTS = True


class ProductionConfig(BaseConfig):
    """Production profile: history remains private unless explicitly enabled."""

    @classmethod
    def validate(cls) -> None:
        if not cls.SECRET_KEY:
            raise RuntimeError("SECRET_KEY must be configured when APP_ENV=production.")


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
