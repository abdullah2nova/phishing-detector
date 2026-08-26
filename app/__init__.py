"""Flask application factory."""

from __future__ import annotations

from flask import Flask, jsonify

from app.utils.errors import AppError


def create_app(config_object: str | object | None = None) -> Flask:
    app = Flask(__name__)

    if config_object is not None:
        app.config.from_object(config_object)

    _register_blueprints(app)
    _register_error_handlers(app)

    return app


def _register_blueprints(app: Flask) -> None:
    from app.routes.analyze_routes import analyze_bp
    from app.routes.history_routes import history_bp
    from app.routes.index_routes import index_bp
    from app.routes.stats_routes import stats_bp
    from app.routes.url_routes import url_bp

    app.register_blueprint(index_bp)
    app.register_blueprint(analyze_bp)
    app.register_blueprint(url_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(stats_bp)


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(AppError)
    def handle_app_error(err: AppError):
        response = jsonify({"error": {"message": err.message, "type": type(err).__name__}})
        response.status_code = err.status_code
        return response

    @app.errorhandler(404)
    def handle_not_found(err):
        return jsonify({"error": {"message": "Not found.", "type": "NotFound"}}), 404

    @app.errorhandler(405)
    def handle_method_not_allowed(err):
        return jsonify({"error": {"message": "Method not allowed.", "type": "MethodNotAllowed"}}), 405

    @app.errorhandler(Exception)
    def handle_unexpected_error(err):
        app.logger.exception("Unhandled error")
        return jsonify({"error": {"message": "Internal server error.", "type": "InternalServerError"}}), 500
