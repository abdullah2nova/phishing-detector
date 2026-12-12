"""POST /api/analyze -- full message analysis."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from app.auth.access import analysis_owner_id
from app.auth.permissions import Permission
from app.auth.policy import require_permission
from app.security import ai_budget_decision
from app.services.history_service import save_to_history
from app.services.threat_classifier import ai_is_configured, classify_message
from app.utils.validators import require_json_object, require_string_field

analyze_bp = Blueprint("analyze", __name__)


@analyze_bp.route("/api/analyze", methods=["POST"])
@require_permission(Permission.ANALYSIS_CREATE)
def analyze_message_route():
    if not request.is_json:
        payload = None
    else:
        payload = request.get_json(silent=True)
    message = require_string_field(
        require_json_object(payload),
        "message",
        max_length=current_app.config["MAX_MESSAGE_LENGTH"],
    )

    # Spend the shared AI budget only when the AI layer would really be called.
    budget = ai_budget_decision() if ai_is_configured() else None
    result = classify_message(
        message,
        request_timeout=current_app.config["REQUEST_TIMEOUT"],
        ai_allowed=budget is None or budget.allowed,
        ai_skip_reason=budget.reason if budget is not None else None,
        ai_max_input_chars=current_app.config["AI_MAX_INPUT_CHARS"],
    )
    save_to_history(result, owner_id=analysis_owner_id())

    return jsonify(result.to_dict()), 200
