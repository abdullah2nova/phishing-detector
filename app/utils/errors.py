"""Application-level exceptions.

Routes raise these instead of returning ad-hoc error responses; the app
factory registers a single error handler per class (see app/__init__.py)
so every endpoint returns the same JSON error shape.
"""

from __future__ import annotations


class AppError(Exception):
    """Base class for all handled application errors."""

    status_code = 500
    error_code = "INTERNAL_ERROR"

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class ValidationError(AppError):
    """Raised when request input fails validation. Maps to HTTP 400."""

    status_code = 400
    error_code = "INVALID_INPUT"


class AnalysisError(AppError):
    """Raised when an analysis dependency (e.g. the AI provider) fails. Maps to HTTP 502."""

    status_code = 502
    error_code = "EXTERNAL_SERVICE_ERROR"


class DatabaseAccessDenied(AppError):
    """The database's own access rules refused the operation. Maps to HTTP 403.

    Raised when row-level security disagrees with the application -- for
    example a role demoted between the permission check and the query.
    """

    status_code = 403
    error_code = "FORBIDDEN"

    def __init__(self, message: str = "You do not have permission to perform this action.") -> None:
        super().__init__(message)


class StorageUnavailableError(AppError):
    """Raised when the history database cannot complete an operation. Maps to HTTP 503.

    The public message is deliberately generic: driver errors, SQL and
    connection details are logged by type only and never returned.
    """

    status_code = 503
    error_code = "STORAGE_UNAVAILABLE"

    def __init__(self, message: str = "History storage is temporarily unavailable. Please try again later.") -> None:
        super().__init__(message)
