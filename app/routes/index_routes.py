"""GET / -- human-friendly status page listing the available endpoints."""

from __future__ import annotations

from flask import Blueprint, render_template

from app.auth.policy import public_endpoint

index_bp = Blueprint("index", __name__)


@index_bp.route("/", methods=["GET"])
@public_endpoint
def index_route():
    return render_template("index.html")
