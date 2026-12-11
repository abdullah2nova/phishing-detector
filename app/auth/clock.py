"""The one place identity code asks for the time.

Every expiry decision (sessions, lockouts, one-time tokens) compares against
``utcnow()``, and the value is passed to SQL as a parameter. Tests patch this
function to fast-forward through idle timeouts without sleeping.
"""

from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
