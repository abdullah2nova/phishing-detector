"""GET / -- human-friendly status page listing the available endpoints."""

from __future__ import annotations

from flask import Blueprint, render_template

index_bp = Blueprint("index", __name__)


@index_bp.route("/", methods=["GET"])
def index_route():
    return render_template("index.html")
