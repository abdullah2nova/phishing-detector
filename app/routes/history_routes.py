"""GET /api/history -- recent analysis results."""

from __future__ import annotations

from flask import Blueprint, abort, current_app, jsonify, request

from app.services.history_service import get_history_store

history_bp = Blueprint("history", __name__)


@history_bp.route("/api/history", methods=["GET"])
def history_route():
    if not current_app.config["ENABLE_HISTORY_ENDPOINTS"]:
        abort(404)
    limit = request.args.get("limit", default=50, type=int) or 50
    limit = max(1, min(limit, 200))

    items = get_history_store().recent(limit)
    return jsonify({
        "count": len(items),
        "results": [item.to_dict() for item in items],
    }), 200
