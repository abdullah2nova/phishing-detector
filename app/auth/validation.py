"""Input validation for identity endpoints.

Let's not trust anything coming from the client: every payload is checked
against an explicit list of fields. Extra fields are rejected rather than
ignored, so a request that tries to sneak in ``role`` or ``status`` fails
loudly instead of half-working.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from flask import request

from app.db.account_models import MAX_DISPLAY_NAME_LENGTH, MAX_EMAIL_LENGTH
from app.utils.errors import ValidationError

# Pragmatic, not RFC 5322: the shapes real mail providers hand out. No
# quoted local parts, no IP-literal domains, no consecutive dots.
_EMAIL_PATTERN = re.compile(
    r"^(?=.{3,254}$)"
    r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
MAX_LOCAL_PART_LENGTH = 64


def json_payload(*, required: tuple[str, ...], optional: tuple[str, ...] = ()) -> dict[str, Any]:
    """The request's JSON object, restricted to the named fields."""
    payload = request.get_json(silent=True) if request.is_json else None
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a JSON object.")
    allowed = set(required) | set(optional)
    unexpected = sorted(key for key in payload if key not in allowed)
    if unexpected:
        raise ValidationError(f"Unexpected field '{unexpected[0]}'.")
    for name in required:
        if name not in payload or payload[name] is None:
            raise ValidationError(f"Field '{name}' is required.")
    return payload


def normalize_email(value: object) -> str:
    """Trim and lower-case an address, then check its shape."""
    if not isinstance(value, str):
        raise ValidationError("Enter a valid email address.")
    email = value.strip().lower()
    local_part = email.split("@", 1)[0]
    if (
        len(email) > MAX_EMAIL_LENGTH
        or len(local_part) > MAX_LOCAL_PART_LENGTH
        or not _EMAIL_PATTERN.fullmatch(email)
    ):
        raise ValidationError("Enter a valid email address.")
    return email


def normalize_display_name(value: object) -> str | None:
    """Optional display name: trimmed, printable, at most 80 characters."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError("Display name must be text.")
    name = " ".join(unicodedata.normalize("NFC", value).split())
    if not name:
        return None
    if len(name) > MAX_DISPLAY_NAME_LENGTH:
        raise ValidationError(f"Display name must be at most {MAX_DISPLAY_NAME_LENGTH} characters.")
    if any(unicodedata.category(character).startswith("C") for character in name):
        raise ValidationError("Display name contains characters that are not allowed.")
    return name


def string_field(payload: dict[str, Any], name: str, *, max_length: int = 1_024) -> str:
    value = payload.get(name)
    if not isinstance(value, str):
        raise ValidationError(f"Field '{name}' must be a string.")
    if len(value) > max_length:
        raise ValidationError(f"Field '{name}' is too long.")
    return value
