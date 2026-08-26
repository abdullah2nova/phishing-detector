"""Application configuration, read from environment variables."""

from __future__ import annotations

import os


def _get_bool(name: str, default: bool = False) -> bool:
    """Read a boolean environment variable safely."""
    return os.environ.get(name, str(default)).lower() in {
        "true",
        "1",
        "yes",
        "on",
    }


class Config:
    # Flask
    DEBUG = _get_bool("FLASK_DEBUG", False)
    JSON_SORT_KEYS = False

    # Application
    MAX_HISTORY_ITEMS = int(
        os.environ.get("MAX_HISTORY_ITEMS", "1000")
    )

    # API
    API_PREFIX = os.environ.get("API_PREFIX", "/api")

    # Database
    DATABASE_URL = os.environ.get(
        "DATABASE_URL",
        "sqlite:///phishing_detector.db",
    )

    # Security
    SECRET_KEY = os.environ.get(
        "SECRET_KEY",
        "development-only-secret-key",
    )