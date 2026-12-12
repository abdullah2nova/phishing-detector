"""GET /api/samples -- the synthetic samples of the guided demo.

The response is static text from app/demo/dataset.json. A sample is
analysed only when the client sends its text to POST /api/analyze or
POST /api/url-check, under the same authentication, rate limits and AI
budget as any other input: there is no demo path around those controls.
"""

from __future__ import annotations

from flask import Blueprint, jsonify

from app.auth.permissions import Permission
from app.auth.policy import require_permission
from app.demo import demo_samples, load_dataset

samples_bp = Blueprint("samples", __name__)


@samples_bp.route("/api/samples", methods=["GET"])
@require_permission(Permission.ANALYSIS_CREATE)
def samples_route():
    dataset = load_dataset()
    return jsonify({
        "dataset": {key: dataset[key] for key in ("name", "version", "synthetic", "notice")},
        "samples": demo_samples(),
    }), 200
