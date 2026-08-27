"""POST /api/url-check -- analyze a single URL in isolation."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from app.services.url_intelligence import UrlAnalysisEngine
from app.utils.validators import require_json_object, require_string_field, validate_url_input

url_bp = Blueprint("url_check", __name__)
url_engine = UrlAnalysisEngine()


@url_bp.route("/api/url-check", methods=["POST"])
def url_check_route():
    if not request.is_json:
        payload = None
    else:
        payload = request.get_json(silent=True)
    url = require_string_field(
        require_json_object(payload),
        "url",
        max_length=current_app.config["MAX_URL_LENGTH"],
    )
    url = validate_url_input(url)

    return jsonify(url_engine.analyze(url).to_dict()), 200
