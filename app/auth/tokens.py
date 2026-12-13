"""Random tokens and their digests. Standard library primitives only.

* Session and account tokens are 256-bit values from ``secrets``. The
  browser (or the email) gets the token; the database gets its SHA-256
  digest. A slow hash is unnecessary here: these are not human-chosen
  secrets, so there is nothing to brute-force.
* The CSRF token is an HMAC of the session token under ``SECRET_KEY``. It
  is bound to one session, needs no storage, and is useless without the
  HttpOnly session cookie it was derived from.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

TOKEN_BYTES = 32
# token_urlsafe(32) yields 43 characters; anything far off that shape is
# rejected before it reaches the database.
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_CSRF_CONTEXT = b"phishguard/csrf/v1:"


def new_token() -> tuple[str, bytes]:
    """Return ``(token, digest)``: hand out the first, store the second."""
    token = secrets.token_urlsafe(TOKEN_BYTES)
    return token, token_digest(token)


def token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


def looks_like_token(value: object) -> bool:
    return isinstance(value, str) and TOKEN_PATTERN.fullmatch(value) is not None


def csrf_token_for(session_token: str, secret_key: str) -> str:
    mac = hmac.new(secret_key.encode("utf-8"), _CSRF_CONTEXT + session_token.encode("ascii"), hashlib.sha256)
    return mac.hexdigest()


def csrf_token_matches(supplied: str | None, session_token: str, secret_key: str) -> bool:
    if not supplied:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), csrf_token_for(session_token, secret_key).encode("ascii"))
