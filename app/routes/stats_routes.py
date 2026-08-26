"""GET /api/stats -- aggregate stats over analysis history."""

from __future__ import annotations

from flask import Blueprint, jsonify

from app.services.history_service import history_store

stats_bp = Blueprint("stats", __name__)


@stats_bp.route("/api/stats", methods=["GET"])
def stats_route():
    return jsonify(history_store.stats()), 200
