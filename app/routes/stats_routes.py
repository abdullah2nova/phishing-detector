"""GET /api/stats -- aggregate stats over analysis history."""

from __future__ import annotations

from flask import Blueprint, abort, current_app, jsonify

from app.services.history_service import get_history_store

stats_bp = Blueprint("stats", __name__)


@stats_bp.route("/api/stats", methods=["GET"])
def stats_route():
    if not current_app.config["ENABLE_HISTORY_ENDPOINTS"]:
        abort(404)
    return jsonify(get_history_store().stats()), 200
