"""POST /api/analyze -- full message analysis."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from app.services.history_service import get_history_store
from app.services.threat_classifier import classify_message
from app.utils.validators import require_json_object, require_string_field

analyze_bp = Blueprint("analyze", __name__)


@analyze_bp.route("/api/analyze", methods=["POST"])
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

    result = classify_message(message, request_timeout=current_app.config["REQUEST_TIMEOUT"])
    if current_app.config["STORE_ANALYSIS_HISTORY"]:
        get_history_store().add(result)

    return jsonify(result.to_dict()), 200
