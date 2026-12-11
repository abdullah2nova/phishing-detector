"""Signed identity assertions and capabilities for the database (migration 0004).

Why this exists
---------------
Row-level security (migration 0003) trusted three custom settings. Anyone who
could run SQL as the runtime role could set them, so a stolen database
password or an injected statement could claim any live session. From
migration 0004 on, PostgreSQL accepts an identity only together with an
HMAC-SHA256 signature made with a key that the runtime role cannot read:

* the **assertion** signs the user, the session, the access mode *and* the
  transaction it was made for (backend process ID plus the transaction's
  start time, both read from the server). Copied into any other transaction
  it no longer verifies.
* a **capability** signs one call to one identity function (registration,
  sign-in, a role change, ...) with all of its arguments, bound to the
  transaction in the same way. The runtime role has no other way to change
  accounts, sessions or one-time tokens.

The key lives in the application's configuration (``DB_IDENTITY_KEY``) and,
as HMAC pads, in ``phishguard_keys.identity_keys``, which only the schema
owner can read. Signatures are not secrets: they are useless outside the one
transaction they were made for. Only the key must never leak.

Canonical messages are length-prefixed (``<length>:<value>``, ``~`` for
NULL) and joined with ``|``, so no choice of values can make two different
argument lists produce the same message. The SQL side
(``phishguard_keys.canonical``) builds byte-for-byte the same string; a
test compares the two implementations.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Iterable, NamedTuple

from sqlalchemy import text

KEY_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
MIN_KEY_BYTES = 32
MAX_KEY_BYTES = 64  # one SHA-256 block: longer keys would be hashed first, keep it simple
HMAC_BLOCK = 64

ASSERTION_DOMAIN = "phishguard-identity-v1"
CAPABILITY_DOMAIN = "phishguard-capability-v1"

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

# The two values a signature is bound to. Read from the server, never computed
# by the application, so they match what the verifying function sees.
TRANSACTION_BINDING = text("SELECT pg_backend_pid(), (extract(epoch FROM now()) * 1000000)::bigint")


class TransactionBinding(NamedTuple):
    backend_pid: int
    transaction_start_us: int


class IdentityKeyError(ValueError):
    """The configured identity key or key ID is unusable."""


def parse_key(raw: str | None) -> bytes:
    """Decode ``DB_IDENTITY_KEY`` (URL-safe base64, padding optional)."""
    if not raw or not raw.strip():
        raise IdentityKeyError("DB_IDENTITY_KEY is empty.")
    value = raw.strip()
    try:
        key = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise IdentityKeyError("DB_IDENTITY_KEY must be URL-safe base64.") from exc
    if not MIN_KEY_BYTES <= len(key) <= MAX_KEY_BYTES:
        raise IdentityKeyError(
            f"DB_IDENTITY_KEY must decode to {MIN_KEY_BYTES}-{MAX_KEY_BYTES} bytes "
            "(generate one with: python -c \"import secrets; print(secrets.token_urlsafe(32))\")."
        )
    return key


def check_key_id(key_id: str | None) -> str:
    if not key_id or not KEY_ID_PATTERN.fullmatch(key_id):
        raise IdentityKeyError("DB_IDENTITY_KEY_ID must be 1-32 characters: a-z, 0-9, '_' or '-', starting alphanumeric.")
    return key_id


def hmac_pads(key: bytes) -> tuple[bytes, bytes]:
    """The inner and outer HMAC pads (RFC 2104) the database stores instead of the raw key.

    PostgreSQL core has ``sha256()`` but no HMAC; with precomputed pads the
    database computes ``sha256(outer || sha256(inner || message))`` without
    an extension. The pads are as sensitive as the key itself.
    """
    padded = key.ljust(HMAC_BLOCK, b"\x00")
    return bytes(b ^ 0x36 for b in padded), bytes(b ^ 0x5C for b in padded)


def canonical_value(value: object) -> str | None:
    """How one argument is written into a signed message (mirrored in SQL)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("Signed timestamps must be timezone-aware.")
        return str((value - _EPOCH) // timedelta(microseconds=1))
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, str):
        return value
    raise TypeError(f"Cannot sign a {type(value).__name__}.")


def canonical(parts: Iterable[str | None]) -> str:
    return "|".join("~" if part is None else f"{len(part)}:{part}" for part in parts)


class IdentitySigner:
    """Signs assertions and capabilities with one key. Never logs or exposes the key."""

    def __init__(self, key_id: str, key: bytes) -> None:
        self.key_id = check_key_id(key_id)
        if not MIN_KEY_BYTES <= len(key) <= MAX_KEY_BYTES:
            raise IdentityKeyError("Identity key has the wrong length.")
        self._key = bytes(key)

    def __repr__(self) -> str:
        return f"IdentitySigner(key_id={self.key_id!r})"

    def _sign(self, parts: list[str | None]) -> str:
        mac = hmac.new(self._key, canonical(parts).encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{self.key_id}:{mac}"

    def assertion(self, binding: TransactionBinding, user_id: str, session_id: str, access: str) -> str:
        """Sign the context exactly as the settings will hold it ('' for an absent user/session)."""
        return self._sign([
            ASSERTION_DOMAIN, self.key_id, str(binding.backend_pid), str(binding.transaction_start_us),
            user_id, session_id, access,
        ])

    def capability(self, binding: TransactionBinding, purpose: str, args: Iterable[object]) -> str:
        """Authorize one call of ``phishguard_auth.<purpose>`` with exactly these arguments."""
        return self._sign([
            CAPABILITY_DOMAIN, self.key_id, str(binding.backend_pid), str(binding.transaction_start_us),
            purpose, *(canonical_value(arg) for arg in args),
        ])

    def pads(self) -> tuple[bytes, bytes]:
        """For installing the key into the database (flask db identity-key install)."""
        return hmac_pads(self._key)
