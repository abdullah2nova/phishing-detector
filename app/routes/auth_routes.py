"""Authentication endpoints under /api/auth.

  GET  /session          who am I? (+ CSRF token). Always available; reports
                         auth_enabled=false in the local workspace.
  POST /register         create an account (role is always "user")
  POST /login            start a session (sets the HttpOnly cookie)
  POST /logout           end the current session
  POST /password/forgot  email a reset link (generic answer)
  POST /password/reset   set a new password with a reset link
  POST /email/verify     confirm an email address with a link
  POST /email/resend     send a fresh verification link (generic answer)

Everything except /session answers 404 while sign-in is disabled.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, abort, current_app, jsonify, request

from app.auth.accounts import (
    MAX_PASSWORD_INPUT,
    principal_profile,
    register,
    request_password_reset,
    reset_password,
    resend_verification,
    sign_in,
    sign_out,
    throttle,
    transaction,
    verify_email,
)
from app.auth.policy import public_endpoint
from app.auth.runtime import auth_enabled, auth_runtime, current_principal
from app.auth.sessions import IssuedSession
from app.auth.system_settings import registration_open
from app.auth.tokens import csrf_token_for
from app.auth.validation import json_payload, normalize_display_name, normalize_email, string_field

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.before_request
def _available_only_with_accounts() -> None:
    if not auth_enabled() and request.endpoint != "auth.session_route":
        abort(404)


def _session_block(expires_at: str) -> dict[str, Any]:
    return {
        "expires_at": expires_at,
        "idle_timeout_seconds": int(auth_runtime().sessions.idle_timeout.total_seconds()),
    }


def _signed_in(profile: dict[str, Any], issued: IssuedSession) -> dict[str, Any]:
    return {
        "authenticated": True,
        "user": profile,
        # The token lives in memory in the console, never in localStorage.
        "csrf_token": csrf_token_for(issued.token, auth_runtime().secret_key),
        "session": _session_block(issued.expires_at.isoformat()),
    }


@auth_bp.route("/session", methods=["GET"])
@public_endpoint
def session_route():
    if not auth_enabled():
        return jsonify({"auth_enabled": False, "authenticated": False}), 200
    runtime = auth_runtime()
    principal = current_principal()
    with transaction(read_only=True) as session:
        open_for_registration = registration_open(session)
    body: dict[str, Any] = {
        "auth_enabled": True,
        "authenticated": principal is not None,
        "registration_open": open_for_registration,
        "email_enabled": runtime.mail.configured,
        "require_email_verification": current_app.config["REQUIRE_EMAIL_VERIFICATION"],
        "password_min_length": current_app.config["PASSWORD_MIN_LENGTH"],
    }
    if current_app.config.get("ENABLE_SOC_INCIDENTS", False):
        body["soc_enabled"] = True
    if principal is not None:
        body["user"] = principal_profile(principal)
        body["csrf_token"] = csrf_token_for(principal.session_token, runtime.secret_key)
        body["session"] = _session_block(principal.session_expires_at.isoformat())
    return jsonify(body), 200


@auth_bp.route("/register", methods=["POST"])
@public_endpoint
def register_route():
    throttle("register", "AUTH_REGISTER_RATE_LIMIT")
    payload = json_payload(required=("email", "password"), optional=("display_name",))
    result = register(
        email=normalize_email(payload["email"]),
        password=string_field(payload, "password", max_length=MAX_PASSWORD_INPUT),
        display_name=normalize_display_name(payload.get("display_name")),
    )
    if result.signed_in and result.issued is not None and result.profile is not None:
        return jsonify(_signed_in(result.profile, result.issued)), 201
    return jsonify({
        "status": "check_email",
        "message": "Check your inbox. If this address can be registered, we've emailed the next step.",
    }), 202


@auth_bp.route("/login", methods=["POST"])
@public_endpoint
def login_route():
    throttle("login", "AUTH_LOGIN_RATE_LIMIT")
    payload = json_payload(required=("email", "password"))
    result = sign_in(email=normalize_email(payload["email"]), password=payload["password"])
    return jsonify(_signed_in(result.profile, result.issued)), 200


@auth_bp.route("/logout", methods=["POST"])
@public_endpoint
def logout_route():
    sign_out(current_principal())
    return jsonify({"authenticated": False}), 200


@auth_bp.route("/password/forgot", methods=["POST"])
@public_endpoint
def forgot_password_route():
    throttle("recovery", "AUTH_RECOVERY_RATE_LIMIT")
    payload = json_payload(required=("email",))
    request_password_reset(normalize_email(payload["email"]))
    return jsonify({
        "status": "check_email",
        "message": "If an account exists for that address, a reset link is on its way.",
    }), 202


@auth_bp.route("/password/reset", methods=["POST"])
@public_endpoint
def reset_password_route():
    throttle("recovery", "AUTH_RECOVERY_RATE_LIMIT")
    payload = json_payload(required=("token", "password"))
    reset_password(payload["token"], payload["password"])
    return jsonify({
        "status": "password_reset",
        "message": "Your password was updated and every session was signed out. Sign in with the new password.",
    }), 200


@auth_bp.route("/email/verify", methods=["POST"])
@public_endpoint
def verify_email_route():
    throttle("recovery", "AUTH_RECOVERY_RATE_LIMIT")
    payload = json_payload(required=("token",))
    verify_email(payload["token"])
    return jsonify({"status": "verified", "message": "Email address confirmed."}), 200


@auth_bp.route("/email/resend", methods=["POST"])
@public_endpoint
def resend_verification_route():
    throttle("recovery", "AUTH_RECOVERY_RATE_LIMIT")
    payload = json_payload(required=("email",))
    resend_verification(normalize_email(payload["email"]))
    return jsonify({
        "status": "check_email",
        "message": "If that address has an unconfirmed account, a new link is on its way.",
    }), 202
