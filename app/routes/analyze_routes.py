"""POST /api/analyze -- full message analysis."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.services.history_service import history_store
from app.services.threat_classifier import classify_message
from app.utils.validators import require_string_field

analyze_bp = Blueprint("analyze", __name__)


@analyze_bp.route("/api/analyze", methods=["POST"])
def analyze_message_route():
    payload = request.get_json(silent=True) or {}
    message = require_string_field(payload, "message")

    result = classify_message(message)
    history_store.add(result)

    return jsonify(result.to_dict()), 200
