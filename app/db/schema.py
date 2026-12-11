"""Alembic integration: locate migrations and compare the applied revision."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = PROJECT_ROOT / "migrations"
ALEMBIC_INI = PROJECT_ROOT / "alembic.ini"


def alembic_config(database_url: str | None = None, *, connection: Any = None, sslmode: str | None = None):
    """Build an Alembic ``Config`` without writing credentials into it.

    The URL travels in ``config.attributes`` (read by migrations/env.py),
    never through ``set_main_option``, so it is not interpolated, persisted
    or echoed by Alembic. ``sslmode`` (DB_SSLMODE) is applied by env.py
    unless the URL names its own, exactly like the application's engine.
    """
    from alembic.config import Config

    config = Config(str(ALEMBIC_INI)) if ALEMBIC_INI.is_file() else Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    if database_url is not None:
        config.attributes["database_url"] = database_url
    if connection is not None:
        config.attributes["connection"] = connection
    if sslmode is not None:
        config.attributes["sslmode"] = sslmode
    # Keep the host application's logging configuration intact.
    config.attributes["configure_logger"] = False
    return config


@lru_cache(maxsize=1)
def expected_head() -> str | None:
    """The newest migration revision shipped with this code (None if unavailable)."""
    if not MIGRATIONS_DIR.is_dir():
        return None
    from alembic.script import ScriptDirectory

    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def schema_state(current_revision: str | None) -> str:
    """Classify the applied revision: ``ok``, ``missing``, ``outdated`` or ``unknown``."""
    head = expected_head()
    if head is None:
        return "unknown"
    if current_revision is None:
        return "missing"
    return "ok" if current_revision == head else "outdated"
