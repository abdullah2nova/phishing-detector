"""The signed-in user's own account, under /api/account.

  GET    /                        profile
  PATCH  /                        update display name
  POST   /password                change password (rotates this session, ends the others)
  GET    /sessions                active sessions
  DELETE /sessions/<id>           sign out one session
  POST   /sessions/revoke-others  sign out everywhere else

Every handler works on the principal from the session cookie. No route
takes a user ID, so there is no ID to tamper with.
"""

from __future__ import annotations

from flask import Blueprint, jsonify

from app.auth import accounts
from app.auth.errors import NotFound
from app.auth.permissions import Permission
from app.auth.policy import require_permission
from app.auth.runtime import auth_runtime, require_principal
from app.auth.tokens import csrf_token_for
from app.auth.validation import json_payload, normalize_display_name
from app.services.history_service import parse_record_id

account_bp = Blueprint("account", __name__, url_prefix="/api/account")


@account_bp.route("", methods=["GET"])
@require_permission(Permission.ACCOUNT_READ_OWN)
def profile_route():
    return jsonify({"user": accounts.principal_profile(require_principal())}), 200


@account_bp.route("", methods=["PATCH"])
@require_permission(Permission.ACCOUNT_UPDATE_OWN)
def update_profile_route():
    payload = json_payload(required=(), optional=("display_name",))
    profile = accounts.update_profile(require_principal(), normalize_display_name(payload.get("display_name")))
    return jsonify({"user": profile}), 200


@account_bp.route("/password", methods=["POST"])
@require_permission(Permission.ACCOUNT_UPDATE_OWN)
def change_password_route():
    payload = json_payload(required=("current_password", "new_password"))
    issued = accounts.change_password(require_principal(), payload["current_password"], payload["new_password"])
    return jsonify({
        "status": "password_changed",
        "message": "Password changed. Your other sessions were signed out.",
        "csrf_token": csrf_token_for(issued.token, auth_runtime().secret_key),
        "session": {"expires_at": issued.expires_at.isoformat()},
    }), 200


@account_bp.route("/sessions", methods=["GET"])
@require_permission(Permission.SESSIONS_MANAGE_OWN)
def sessions_route():
    return jsonify({"sessions": accounts.list_own_sessions(require_principal())}), 200


@account_bp.route("/sessions/<session_id>", methods=["DELETE"])
@require_permission(Permission.SESSIONS_MANAGE_OWN)
def revoke_session_route(session_id: str):
    parsed = parse_record_id(session_id)
    if parsed is None:
        raise NotFound("Session not found.")
    principal = require_principal()
    accounts.revoke_own_session(principal, parsed)
    return jsonify({"revoked": 1, "signed_out": parsed == principal.session_id}), 200


@account_bp.route("/sessions/revoke-others", methods=["POST"])
@require_permission(Permission.SESSIONS_MANAGE_OWN)
def revoke_other_sessions_route():
    return jsonify({"revoked": accounts.revoke_other_sessions(require_principal())}), 200
