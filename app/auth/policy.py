"""Access policies: who may call which endpoint, enforced in one place.

Every view declares a policy with ``@public_endpoint`` or
``@require_permission(...)``. A single ``before_request`` hook enforces it,
and anything without a declaration is refused. Forgetting the decorator on
a new route therefore fails closed (and a test lists every route to catch
it before review).

State-changing requests also pass two CSRF checks here:

1. Origin check: the Origin (or Referer) must be this host or a configured
   trusted origin. Covers sign-in and other requests made before a session
   exists.
2. Session-bound token: when a session cookie is present, ``X-CSRF-Token``
   must equal the HMAC derived from it. A cross-site page can make the
   browser send the cookie, but it cannot read the token.

Together with SameSite cookies and JSON-only request bodies (which a plain
HTML form cannot produce), that is defence in depth rather than one lock.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Callable, TypeVar
from urllib.parse import urlsplit

from flask import Flask, Response, current_app, g, request

from app.auth import clock
from app.auth.errors import AuthenticationRequired, CsrfRejected, PermissionDenied
from app.auth.permissions import Permission
from app.auth.runtime import auth_enabled, auth_runtime, current_principal, session_cookie_value
from app.auth.sessions import IssuedSession
from app.auth.tokens import csrf_token_matches, looks_like_token

ViewFunc = TypeVar("ViewFunc", bound=Callable)
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class AccessPolicy:
    public: bool = False
    permissions: frozenset[Permission] = frozenset()


PUBLIC = AccessPolicy(public=True)


def public_endpoint(view: ViewFunc) -> ViewFunc:
    """Anyone may call this endpoint, signed in or not."""
    view.access_policy = PUBLIC  # type: ignore[attr-defined]
    return view


def require_permission(*permissions: Permission) -> Callable[[ViewFunc], ViewFunc]:
    """Only signed-in users whose role grants every listed permission."""
    if not permissions:
        raise ValueError("require_permission needs at least one permission.")

    def decorate(view: ViewFunc) -> ViewFunc:
        view.access_policy = AccessPolicy(permissions=frozenset(permissions))  # type: ignore[attr-defined]
        return view

    return decorate


def policy_for(view: Callable | None) -> AccessPolicy | None:
    return getattr(view, "access_policy", None)


def init_policy_hooks(app: Flask) -> None:
    @app.before_request
    def enforce_access_policy() -> None:
        if not auth_enabled():
            return  # local workspace: no accounts, nothing to enforce
        if request.method == "OPTIONS" or request.endpoint is None:
            return  # CORS preflight, or a 404/405 the router will answer
        if request.method in UNSAFE_METHODS:
            _check_origin()
            _check_csrf_token()
        _authorize()

    @app.after_request
    def apply_session_cookie(response: Response) -> Response:
        update = getattr(g, "_auth_cookie", None)
        if update is None or "auth" not in current_app.extensions:
            return response
        runtime = auth_runtime()
        if isinstance(update, IssuedSession):
            response.set_cookie(
                runtime.cookie_name,
                update.token,
                max_age=_seconds_until(update.expires_at),
                path="/",
                secure=runtime.cookie_secure,
                httponly=True,
                samesite=runtime.cookie_samesite,
            )
        else:
            response.delete_cookie(
                runtime.cookie_name,
                path="/",
                secure=runtime.cookie_secure,
                httponly=True,
                samesite=runtime.cookie_samesite,
            )
        return response


def _check_origin() -> None:
    origin = request.headers.get("Origin")
    if origin is None:
        referer = request.headers.get("Referer")
        if not referer:
            # Not a browser (curl, scripts): there is no ambient cookie for a
            # third-party site to ride, and the token check below still applies.
            return
        parts = urlsplit(referer)
        origin = f"{parts.scheme}://{parts.netloc}"
    if _origin_allowed(origin):
        return
    current_app.logger.warning("csrf_origin_rejected", extra={
        "request_id": getattr(g, "request_id", None),
        "endpoint": request.endpoint,
    })
    raise CsrfRejected()


def _origin_allowed(origin: str) -> bool:
    if origin == "null":
        return False
    netloc = urlsplit(origin).netloc.lower()
    if not netloc:
        return False
    # Same host as this request. The scheme is not compared because TLS is
    # usually terminated by a proxy; HSTS and Secure cookies cover downgrade.
    if netloc == request.host.lower():
        return True
    return origin.rstrip("/") in current_app.config.get("CSRF_TRUSTED_ORIGINS", ())


def _check_csrf_token() -> None:
    token = session_cookie_value()
    if not looks_like_token(token):
        return  # no usable session cookie, so there is no session to protect
    supplied = request.headers.get("X-CSRF-Token")
    if not csrf_token_matches(supplied, token, auth_runtime().secret_key):  # type: ignore[arg-type]
        current_app.logger.warning("csrf_token_rejected", extra={
            "request_id": getattr(g, "request_id", None),
            "endpoint": request.endpoint,
        })
        raise CsrfRejected()


def _authorize() -> None:
    view = current_app.view_functions.get(request.endpoint)
    policy = policy_for(view)
    if policy is None:
        if request.endpoint == "static":
            return
        # Deny by default: an endpoint nobody thought about is not public.
        current_app.logger.error("access_policy_missing", extra={"endpoint": request.endpoint})
        raise PermissionDenied()
    if policy.public:
        return
    principal = current_principal()
    if principal is None:
        raise AuthenticationRequired()
    missing = policy.permissions - principal.permissions
    if missing:
        current_app.logger.warning("authorization_denied", extra={
            "request_id": getattr(g, "request_id", None),
            "endpoint": request.endpoint,
            "user_id": str(principal.user_id),
            "permission": sorted(permission.value for permission in missing)[0],
        })
        raise PermissionDenied()


def _seconds_until(moment: datetime) -> int:
    return max(0, int((moment - clock.utcnow()).total_seconds()))
