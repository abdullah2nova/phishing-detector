"""Identity and access errors.

All of them travel through the application's single ``AppError`` handler, so
the response shape never changes. Messages are written for end users and
deliberately vague where precision would help an attacker (which accounts
exist, why exactly a sign-in failed).
"""

from __future__ import annotations

from app.utils.errors import AppError


class AuthenticationRequired(AppError):
    status_code = 401
    error_code = "AUTH_REQUIRED"

    def __init__(self, message: str = "Sign in to continue.") -> None:
        super().__init__(message)


class InvalidCredentials(AppError):
    """One message for unknown email, wrong password and locked account."""

    status_code = 401
    error_code = "INVALID_CREDENTIALS"

    def __init__(self) -> None:
        super().__init__("Email or password is incorrect.")


class PermissionDenied(AppError):
    status_code = 403
    error_code = "FORBIDDEN"

    def __init__(self, message: str = "You do not have permission to perform this action.") -> None:
        super().__init__(message)


class CsrfRejected(AppError):
    status_code = 403
    error_code = "CSRF_FAILED"

    def __init__(self) -> None:
        super().__init__("The request could not be verified. Refresh the page and try again.")


class AccountSuspended(AppError):
    status_code = 403
    error_code = "ACCOUNT_SUSPENDED"

    def __init__(self) -> None:
        super().__init__("This account is suspended. Contact an administrator.")


class EmailNotVerified(AppError):
    status_code = 403
    error_code = "EMAIL_NOT_VERIFIED"

    def __init__(self) -> None:
        super().__init__("Confirm your email address before signing in. Check your inbox for the link.")


class RegistrationClosed(AppError):
    status_code = 403
    error_code = "REGISTRATION_CLOSED"

    def __init__(self) -> None:
        super().__init__("Registration is currently closed. Ask an administrator for access.")


class EmailUnavailable(AppError):
    status_code = 409
    error_code = "EMAIL_UNAVAILABLE"

    def __init__(self) -> None:
        super().__init__("This email address cannot be used to register.")


class InvalidToken(AppError):
    status_code = 400
    error_code = "INVALID_TOKEN"

    def __init__(self) -> None:
        super().__init__("This link is invalid or has expired. Request a new one.")


class EmailNotConfigured(AppError):
    status_code = 503
    error_code = "EMAIL_NOT_CONFIGURED"

    def __init__(self) -> None:
        super().__init__(
            "Email delivery is not configured on this server. Ask an administrator for a reset link."
        )


class NotFound(AppError):
    status_code = 404
    error_code = "NOT_FOUND"

    def __init__(self, message: str = "Not found.") -> None:
        super().__init__(message)


class Conflict(AppError):
    status_code = 409
    error_code = "CONFLICT"
