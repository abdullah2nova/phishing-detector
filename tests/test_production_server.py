"""Production serving: Gunicorn settings, the development-server guard, error logging.

Gunicorn itself runs only on Linux/macOS; its settings file is plain Python
and is checked here on any platform. The container build in CI runs
`gunicorn --check-config` and starts the real server.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from app import JsonLogFormatter, create_app
from config import TestingConfig

ROOT = Path(__file__).resolve().parent.parent


def load_gunicorn_settings(env: dict[str, str] | None = None):
    clean = {key: value for key, value in os.environ.items()
             if key not in ("PORT", "WEB_CONCURRENCY", "GUNICORN_THREADS", "GUNICORN_TIMEOUT",
                            "GUNICORN_GRACEFUL_TIMEOUT", "GUNICORN_LOG_LEVEL")}
    clean.update(env or {})
    spec = importlib.util.spec_from_file_location("gunicorn_settings_under_test", ROOT / "gunicorn.conf.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    with patch.dict(os.environ, clean, clear=True):
        spec.loader.exec_module(module)
    return module


class TestGunicornSettings(unittest.TestCase):
    def test_defaults(self) -> None:
        settings = load_gunicorn_settings()
        self.assertEqual(settings.bind, "0.0.0.0:8000")
        self.assertEqual((settings.worker_class, settings.workers, settings.threads), ("gthread", 2, 4))
        # Graceful shutdown finishes before the worker timeout and the 30 s stop grace period.
        self.assertLess(settings.graceful_timeout, 30)
        self.assertLessEqual(settings.graceful_timeout, settings.timeout)

    def test_proxy_headers_are_trusted_only_through_the_application(self) -> None:
        settings = load_gunicorn_settings()
        self.assertEqual(settings.forwarded_allow_ips, "")
        self.assertEqual(settings.secure_scheme_headers, {})
        self.assertEqual(settings.forwarder_headers, "")
        self.assertEqual(settings.header_map, "drop")

    def test_no_access_log_no_preload_no_control_socket(self) -> None:
        settings = load_gunicorn_settings()
        self.assertIsNone(settings.accesslog)  # the app logs requests without query strings
        self.assertFalse(settings.preload_app)  # each worker opens its own database pool
        self.assertTrue(settings.control_socket_disable)

    def test_environment_overrides_are_validated(self) -> None:
        settings = load_gunicorn_settings({"PORT": "9000", "WEB_CONCURRENCY": "3", "GUNICORN_THREADS": "8"})
        self.assertEqual((settings.bind, settings.workers, settings.threads), ("0.0.0.0:9000", 3, 8))
        for name, value in (("WEB_CONCURRENCY", "0"), ("GUNICORN_THREADS", "many"), ("PORT", "70000")):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                load_gunicorn_settings({name: value})

    def test_the_lock_files_pin_gunicorn_and_keep_test_tools_out_of_the_runtime_set(self) -> None:
        runtime = (ROOT / "requirements.lock").read_text(encoding="utf-8")
        development = (ROOT / "requirements-dev.lock").read_text(encoding="utf-8")
        self.assertIn("gunicorn==", runtime)
        self.assertNotIn("pytest", runtime)
        self.assertIn("pytest==", development)
        for lock in (runtime, development):
            self.assertIn("--hash=sha256:", lock)


class TestDevelopmentServerGuard(unittest.TestCase):
    def test_run_py_refuses_production(self) -> None:
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("DATABASE_URL", "MIGRATION_DATABASE_URL", "DB_", "TEST_", "PG"))}
        env.update(
            APP_ENV="production",
            SECRET_KEY="a-production-like-secret-key-for-this-test-only-7f3k9q",
            HISTORY_BACKEND="memory",
            STORE_ANALYSIS_HISTORY="false",
            ENABLE_HISTORY_ENDPOINTS="false",
            AUTH_ENABLED="false",
        )
        result = subprocess.run([sys.executable, "run.py"], cwd=ROOT, env=env, capture_output=True, text=True,
                                timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("serve wsgi:app with Gunicorn", result.stderr)


class TestUnhandledErrors(unittest.TestCase):
    def test_client_gets_a_generic_error_and_the_log_names_type_and_place_only(self) -> None:
        app = create_app(TestingConfig)

        @app.route("/boom")
        def boom():  # noqa: ANN202
            raise ValueError("secret message text from a request")

        records: list[logging.LogRecord] = []
        handler = logging.Handler()
        handler.emit = records.append  # type: ignore[method-assign]
        app.logger.addHandler(handler)
        try:
            response = app.test_client().get("/boom")
        finally:
            app.logger.removeHandler(handler)

        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.get_json()["error"]["message"], "Internal server error.")
        self.assertNotIn("secret", response.get_data(as_text=True))
        logged = JsonLogFormatter().format(next(r for r in records if r.getMessage() == "unhandled_exception"))
        self.assertIn('"error_type": "ValueError"', logged)
        self.assertIn("test_production_server.py:", logged)
        self.assertNotIn("secret message", logged)
        self.assertNotIn("Traceback", logged)


if __name__ == "__main__":
    unittest.main()
