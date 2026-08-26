"""GET /api/history -- recent analysis results."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.services.history_service import history_store

history_bp = Blueprint("history", __name__)


@history_bp.route("/api/history", methods=["GET"])
def history_route():
    limit = request.args.get("limit", default=50, type=int) or 50
    limit = max(1, min(limit, 200))

    items = history_store.recent(limit)
    return jsonify({
        "count": len(items),
        "results": [item.to_dict() for item in items],
    }), 200
