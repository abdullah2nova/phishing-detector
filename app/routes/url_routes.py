"""POST /api/url-check -- analyze a single URL in isolation."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.models.analysis_result import UrlFinding
from app.services.url_analyzer import analyze_url
from app.utils.validators import require_string_field

url_bp = Blueprint("url_check", __name__)


@url_bp.route("/api/url-check", methods=["POST"])
def url_check_route():
    payload = request.get_json(silent=True) or {}
    url = require_string_field(payload, "url")

    raw = analyze_url(url)
    finding = UrlFinding(
        url=str(raw["url"]),
        hostname=str(raw["hostname"]),
        score=int(raw["score"]),
        level=str(raw["level"]),
        reasons=list(raw["reasons"]),
    )

    return jsonify(finding.to_dict()), 200
