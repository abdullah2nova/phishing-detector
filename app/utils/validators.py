"""Small request-validation helpers shared by route handlers."""

from __future__ import annotations

from app.utils.errors import ValidationError


def require_string_field(payload: dict, field_name: str) -> str:
    """Return a trimmed, non-empty string field from a JSON payload.

    Raises ValidationError (-> HTTP 400) if the field is missing, not a
    string, or empty after stripping whitespace.
    """
    value = payload.get(field_name) if isinstance(payload, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"Field '{field_name}' is required and must be a non-empty string.")
    return value.strip()
