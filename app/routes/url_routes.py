"""POST /api/url-check -- analyze a single URL in isolation.

The URL is analyzed offline (no DNS, HTTP, or redirect following), so a
submitted URL is never dereferenced by the server.
"""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

from app.auth.access import analysis_owner_id
from app.auth.permissions import Permission
from app.auth.policy import require_permission
from app.models.analysis_result import UrlScanResult, new_id, now_iso
from app.services.history_service import save_to_history
from app.services.url_intelligence import UrlAnalysisEngine
from app.utils.validators import require_json_object, require_string_field, validate_url_input

url_bp = Blueprint("url_check", __name__)
url_engine = UrlAnalysisEngine()


@url_bp.route("/api/url-check", methods=["POST"])
@require_permission(Permission.ANALYSIS_CREATE)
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

    result = UrlScanResult(id=new_id(), created_at=now_iso(), finding=url_engine.analyze(url))
    save_to_history(result, owner_id=analysis_owner_id())

    return jsonify(result.to_dict()), 200
