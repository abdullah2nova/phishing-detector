"""Identity key store operations (migration 0004): install, retire, inspect.

The database stores each identity key as its two HMAC pads in
``phishguard_keys.identity_keys``, a table only the schema owner can read.
These helpers run on the owner's connection (``flask db identity-key ...``).
They send key material only as bound parameters and never return, print or
log it: ``status`` reports whether the configured key *matches* a stored one,
computed inside the database.

Rotation (docs/IDENTITY_TRUST.md):

1. ``install`` the new key under a new key ID (both keys are now accepted);
2. deploy the application with the new ``DB_IDENTITY_KEY`` / ``DB_IDENTITY_KEY_ID``;
3. ``retire`` the old key ID. Signatures are only valid inside the transaction
   that made them, so nothing signed with the old key outlives the deploy.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.engine import Connection

from app.db.assertions import IdentitySigner, check_key_id

_INSERT = text(
    "INSERT INTO phishguard_keys.identity_keys (key_id, inner_pad, outer_pad) "
    "VALUES (:key_id, :inner_pad, :outer_pad) ON CONFLICT (key_id) DO NOTHING"
)
_RETIRE = text(
    "UPDATE phishguard_keys.identity_keys SET retired_at = now() WHERE key_id = :key_id AND retired_at IS NULL"
)
_ACTIVE_OTHERS = text(
    "SELECT count(*) FROM phishguard_keys.identity_keys WHERE retired_at IS NULL AND key_id <> :key_id"
)
_LIST = text(
    "SELECT key_id, created_at, retired_at, "
    "(inner_pad = :inner_pad AND outer_pad = :outer_pad) AS matches "
    "FROM phishguard_keys.identity_keys ORDER BY created_at, key_id"
)


class KeyStoreError(RuntimeError):
    """A refused key operation, with a message safe to show an operator."""


@dataclass(frozen=True)
class StoredKey:
    key_id: str
    created_at: datetime
    retired_at: datetime | None
    matches_configured: bool


def install(connection: Connection, signer: IdentitySigner) -> None:
    """Store the configured key's pads. Never overwrites: a key ID is used once."""
    inner_pad, outer_pad = signer.pads()
    inserted = connection.execute(
        _INSERT, {"key_id": signer.key_id, "inner_pad": inner_pad, "outer_pad": outer_pad}
    ).rowcount
    if not inserted:
        raise KeyStoreError(
            f"Key ID '{signer.key_id}' already exists (active or retired). Key IDs are never reused: "
            "choose a new DB_IDENTITY_KEY_ID for a new key."
        )


def retire(connection: Connection, key_id: str, *, allow_last: bool = False) -> None:
    """Stop accepting signatures made with ``key_id``. Its row stays, so the ID is never reused."""
    check_key_id(key_id)
    if not allow_last and not connection.execute(_ACTIVE_OTHERS, {"key_id": key_id}).scalar():
        raise KeyStoreError(
            "Refusing to retire the last active key: every signed-in request would be refused. "
            "Install the replacement first, or pass --allow-last to lock everything deliberately."
        )
    if not connection.execute(_RETIRE, {"key_id": key_id}).rowcount:
        raise KeyStoreError(f"No active key with ID '{key_id}'.")


def stored_keys(connection: Connection, signer: IdentitySigner | None) -> list[StoredKey]:
    """Every stored key, and whether it is the configured one (compared in the database)."""
    inner_pad, outer_pad = signer.pads() if signer else (b"", b"")
    rows = connection.execute(_LIST, {"inner_pad": inner_pad, "outer_pad": outer_pad}).all()
    return [
        StoredKey(
            key_id=row.key_id,
            created_at=row.created_at,
            retired_at=row.retired_at,
            matches_configured=bool(signer and row.key_id == signer.key_id and row.matches),
        )
        for row in rows
    ]
