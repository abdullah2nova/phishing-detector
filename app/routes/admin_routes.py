"""Administration, under /api/admin. Every route names its permission.

  GET   /users                        list and search accounts       users:read
  GET   /users/<id>                   one account                    users:read
  PUT   /users/<id>/role              change role                    users:manage
  POST  /users/<id>/suspend           suspend (ends all sessions)    users:manage
  POST  /users/<id>/reactivate        lift a suspension or lockout   users:manage
  POST  /users/<id>/sessions/revoke   sign the user out everywhere   sessions:revoke_any
  GET   /audit                        audit trail                    audit:read
  GET   /settings                     runtime settings               settings:manage
  PATCH /settings                     change runtime settings        settings:manage
"""

from __future__ import annotations

import uuid

from flask import Blueprint, jsonify, request

from app.auth import admin
from app.auth.accounts import transaction
from app.auth.errors import NotFound
from app.auth.permissions import Permission, is_valid_role
from app.auth.policy import require_permission
from app.auth.runtime import auth_runtime, require_principal
from app.auth.system_settings import SETTINGS, read_settings, update_settings
from app.auth.validation import json_payload
from app.services.history_service import parse_record_id
from app.utils.errors import ValidationError

admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")

MAX_PAGE_SIZE = 100
MAX_SEARCH_LENGTH = 200


def _target(user_id: str) -> uuid.UUID:
    parsed = parse_record_id(user_id)
    if parsed is None:
        raise NotFound("User not found.")
    return parsed


def _page() -> tuple[int, int]:
    limit = max(1, min(request.args.get("limit", default=25, type=int) or 25, MAX_PAGE_SIZE))
    offset = max(0, request.args.get("offset", default=0, type=int) or 0)
    return limit, offset


@admin_bp.route("/users", methods=["GET"])
@require_permission(Permission.USERS_READ)
def list_users_route():
    limit, offset = _page()
    search = request.args.get("q", default="").strip() or None
    if search is not None and len(search) > MAX_SEARCH_LENGTH:
        raise ValidationError(f"Parameter 'q' must not exceed {MAX_SEARCH_LENGTH} characters.")
    role = request.args.get("role", default="").strip() or None
    if role is not None and not is_valid_role(role):
        raise ValidationError("Parameter 'role' must be one of: user, analyst, admin.")
    items, total = admin.list_users(
        search=search,
        role=role,
        status=admin.parse_status(request.args.get("status", default="").strip()),
        limit=limit,
        offset=offset,
    )
    return jsonify({"count": len(items), "total": total, "offset": offset, "limit": limit, "results": items}), 200


@admin_bp.route("/users/<user_id>", methods=["GET"])
@require_permission(Permission.USERS_READ)
def get_user_route(user_id: str):
    return jsonify({"user": admin.get_user(_target(user_id))}), 200


@admin_bp.route("/users/<user_id>/role", methods=["PUT"])
@require_permission(Permission.USERS_MANAGE)
def change_role_route(user_id: str):
    payload = json_payload(required=("role",))
    user = admin.change_role(require_principal().user_id, _target(user_id), payload["role"])
    return jsonify({"user": user}), 200


@admin_bp.route("/users/<user_id>/suspend", methods=["POST"])
@require_permission(Permission.USERS_MANAGE)
def suspend_user_route(user_id: str):
    return jsonify({"user": admin.suspend_user(require_principal().user_id, _target(user_id))}), 200


@admin_bp.route("/users/<user_id>/reactivate", methods=["POST"])
@require_permission(Permission.USERS_MANAGE)
def reactivate_user_route(user_id: str):
    return jsonify({"user": admin.reactivate_user(require_principal().user_id, _target(user_id))}), 200


@admin_bp.route("/users/<user_id>/sessions/revoke", methods=["POST"])
@require_permission(Permission.SESSIONS_REVOKE_ANY)
def revoke_user_sessions_route(user_id: str):
    revoked = admin.revoke_user_sessions(require_principal().user_id, _target(user_id))
    return jsonify({"revoked": revoked}), 200


@admin_bp.route("/audit", methods=["GET"])
@require_permission(Permission.AUDIT_READ)
def audit_route():
    limit, offset = _page()
    raw_user = request.args.get("user", default="").strip()
    user_id = parse_record_id(raw_user) if raw_user else None
    if raw_user and user_id is None:
        raise ValidationError("Parameter 'user' must be a user ID.")
    items, total = admin.list_audit_events(
        action=request.args.get("action", default="").strip() or None,
        user_id=user_id,
        limit=limit,
        offset=offset,
    )
    return jsonify({"count": len(items), "total": total, "offset": offset, "limit": limit, "results": items}), 200


@admin_bp.route("/settings", methods=["GET"])
@require_permission(Permission.SETTINGS_MANAGE)
def get_settings_route():
    with transaction(read_only=True) as session:
        return jsonify({"settings": read_settings(session)}), 200


@admin_bp.route("/settings", methods=["PATCH"])
@require_permission(Permission.SETTINGS_MANAGE)
def update_settings_route():
    payload = json_payload(required=(), optional=tuple(SETTINGS))
    with transaction() as session:
        settings = update_settings(session, payload, actor_id=require_principal().user_id,
                                   database=auth_runtime().database)
    return jsonify({"settings": settings}), 200
