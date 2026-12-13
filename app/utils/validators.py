"""Small request-validation helpers shared by route handlers."""

from __future__ import annotations

import unicodedata
from urllib.parse import urlsplit

from app.utils.errors import ValidationError


def require_json_object(payload: object) -> dict:
    """Require a decoded JSON object rather than accepting arbitrary JSON."""
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a valid JSON object.")
    return payload


def require_string_field(payload: dict, field_name: str, *, max_length: int | None = None) -> str:
    """Return a trimmed, non-empty string field from a JSON payload.

    Raises ValidationError (-> HTTP 400) if the field is missing, not a
    string, or empty after stripping whitespace.
    """
    value = payload.get(field_name) if isinstance(payload, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"Field '{field_name}' is required and must be a non-empty string.")
    cleaned_value = value.strip()
    if max_length is not None and len(cleaned_value) > max_length:
        raise ValidationError(f"Field '{field_name}' must not exceed {max_length} characters.")
    return cleaned_value


def validate_url_input(value: str) -> str:
    """Validate a URL for offline analysis without dereferencing it.

    HTTP(S) URLs and bare hostnames are accepted for backward compatibility.
    Credentials, control characters, whitespace, unsupported schemes, and
    malformed ports are rejected. The original normalized text is returned so
    the existing API response contract remains unchanged.
    """
    if any(char.isspace() or unicodedata.category(char).startswith("C") for char in value):
        raise ValidationError("Field 'url' must not contain whitespace or control characters.")

    lowered_value = value.casefold()
    if lowered_value.startswith(("javascript:", "data:", "file:", "ftp:", "gopher:")):
        raise ValidationError("Field 'url' must use the http or https scheme.")

    has_explicit_scheme = "://" in value
    parsed = urlsplit(value if has_explicit_scheme else f"//{value}")
    if has_explicit_scheme and parsed.scheme.casefold() not in {"http", "https"}:
        raise ValidationError("Field 'url' must use the http or https scheme.")
    if not parsed.hostname:
        raise ValidationError("Field 'url' must include a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ValidationError("Field 'url' must not include embedded credentials.")

    try:
        port = parsed.port
        parsed.hostname.encode("idna")
    except (UnicodeError, ValueError) as exc:
        raise ValidationError("Field 'url' is malformed.") from exc
    if port is not None and not 1 <= port <= 65_535:
        raise ValidationError("Field 'url' must use a valid port.")

    return value
