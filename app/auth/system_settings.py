"""Runtime settings administrators may change.

Only keys listed in ``SETTINGS`` exist. Each has a type and a default taken
from configuration, so a fresh database behaves exactly like the
environment says until an administrator decides otherwise.
"""

from __future__ import annotations

import uuid
from typing import Any

from flask import current_app
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import audit, clock, identity_store
from app.db.account_models import SystemSetting
from app.db.engine import Database
from app.utils.errors import ValidationError

# key -> (python type, config key holding the default)
SETTINGS: dict[str, tuple[type, str]] = {
    "registration_open": (bool, "REGISTRATION_OPEN"),
}
# key -> the phishguard_auth function that stores it (administrators only, migration 0004)
SETTERS: dict[str, str] = {
    "registration_open": "set_registration_open",
}


def read_settings(session: Session) -> dict[str, Any]:
    stored = {row.key: row.value for row in session.scalars(select(SystemSetting))}
    values: dict[str, Any] = {}
    for key, (expected_type, config_key) in SETTINGS.items():
        value = stored.get(key)
        values[key] = value if isinstance(value, expected_type) else current_app.config.get(config_key)
    return values


def registration_open(session: Session) -> bool:
    return bool(read_settings(session)["registration_open"])


def update_settings(
    session: Session, changes: dict[str, Any], *, actor_id: uuid.UUID | None, database: Database,
) -> dict[str, Any]:
    if not isinstance(changes, dict) or not changes:
        raise ValidationError("Provide at least one setting to change.")
    for key, value in changes.items():
        if key not in SETTINGS:
            raise ValidationError(f"Unknown setting '{key}'.")
        expected_type = SETTINGS[key][0]
        # bool is a subclass of int; be strict so "1" or 1 never sneak through.
        if type(value) is not expected_type:
            raise ValidationError(f"Setting '{key}' must be {expected_type.__name__}.")

    before = read_settings(session)
    now = clock.utcnow()
    for key, value in changes.items():
        # The database records the verified administrator as updated_by.
        identity_store.call(database, session, SETTERS[key], value, now)
        if before.get(key) != value:
            audit.record(session, "settings.updated", actor_id=actor_id, details={
                "key": key, "from": before.get(key), "to": value,
            })
    return read_settings(session)
