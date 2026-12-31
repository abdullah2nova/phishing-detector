"""Identity building blocks that need no database.

Password policy and hashing, tokens and CSRF, input validation, the
permission matrix, configuration rules, endpoint policy coverage, the
local-workspace mode, and the mail adapters.
"""

from __future__ import annotations

import secrets
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path

from flask import Flask

from app import create_app
from app.auth.mail import FileMailer, MailDispatcher, OutgoingEmail, create_dispatcher
from app.auth.passwords import PasswordService, password_problem
from app.auth.permissions import ROLE_PERMISSIONS, Permission, Role, permissions_for
from app.auth.policy import policy_for
from app.auth.tokens import csrf_token_for, csrf_token_matches, looks_like_token, new_token, token_digest
from app.auth.validation import json_payload, normalize_display_name, normalize_email
from app.security import InMemoryRateLimiter
from app.utils.errors import ValidationError
from config import BaseConfig, ProductionConfig, TestingConfig, normalize_public_base_url, resolve_auth_enabled

UNREACHABLE_URL = "postgresql+psycopg://phishguard_app:unused@127.0.0.1:1/phishguard_unit"


class OfflineAuthConfig(TestingConfig):
    """Sign-in enabled, database configured but never contacted at startup."""

    HISTORY_BACKEND = "database"
    DATABASE_URL = UNREACHABLE_URL
    DB_STARTUP_CHECK = False
    DB_CONNECT_TIMEOUT = 1
    AUTH_ENABLED = True


class TestPasswordPolicy(unittest.TestCase):
    def test_length_beats_complexity(self) -> None:
        self.assertIsNone(password_problem("purple monkey dishwasher", min_length=12))
        self.assertIsNone(password_problem("تفاحة زرقاء على الطاولة", min_length=12))
        self.assertIn("at least 12", password_problem("Sh0rt!pw", min_length=12))

    def test_common_repetitive_and_personal_passwords_are_refused(self) -> None:
        self.assertIn("too common", password_problem("Password1234", min_length=12))
        self.assertIn("too repetitive", password_problem("abababababab", min_length=12))
        self.assertIn("email", password_problem("my-name-is-jordan!", min_length=12, email="jordan@example.com"))
        self.assertIsNone(password_problem("my-name-is-jordan!", min_length=12, email="jo@example.com"))

    def test_absurdly_long_or_non_string_passwords_are_refused(self) -> None:
        self.assertIn("at most", password_problem("x" * 300, min_length=12))
        self.assertIsNotNone(password_problem(None, min_length=12))
        self.assertIsNotNone(password_problem(123456789012, min_length=12))


class TestPasswordHashing(unittest.TestCase):
    def setUp(self) -> None:
        self.service = PasswordService(time_cost=1, memory_cost_kib=1024, parallelism=1)

    def test_argon2id_hashes_are_salted_and_verifiable(self) -> None:
        first = self.service.hash("correct battery horse")
        second = self.service.hash("correct battery horse")
        self.assertTrue(first.startswith("$argon2id$"))
        self.assertNotEqual(first, second)
        self.assertTrue(self.service.verify(first, "correct battery horse"))
        self.assertFalse(self.service.verify(first, "correct battery horsE"))

    def test_unicode_is_normalized_before_hashing(self) -> None:
        stored = self.service.hash("café au lait 2026")  # composed é
        self.assertTrue(self.service.verify(stored, "café au lait 2026"))  # e + combining accent

    def test_corrupt_hashes_fail_closed(self) -> None:
        for broken in ("", "plaintext", "$argon2id$garbage"):
            self.assertFalse(self.service.verify(broken, "anything at all"))
            self.assertTrue(self.service.needs_rehash(broken))

    def test_stronger_settings_trigger_a_rehash(self) -> None:
        stored = self.service.hash("upgrade me please")
        stronger = PasswordService(time_cost=2, memory_cost_kib=2048, parallelism=1)
        self.assertFalse(self.service.needs_rehash(stored))
        self.assertTrue(stronger.needs_rehash(stored))
        self.assertTrue(stronger.verify(stored, "upgrade me please"))

    def test_burn_never_matches_and_never_raises(self) -> None:
        self.assertIsNone(self.service.burn("whatever the attacker typed"))


class TestTokens(unittest.TestCase):
    def test_tokens_are_random_and_stored_as_digests(self) -> None:
        token, digest = new_token()
        other, _ = new_token()
        self.assertNotEqual(token, other)
        self.assertTrue(looks_like_token(token))
        self.assertEqual(len(digest), 32)
        self.assertEqual(digest, token_digest(token))
        self.assertNotIn(token.encode(), digest)

    def test_token_shape_check_rejects_junk(self) -> None:
        for value in (None, "", "short", "a" * 200, "has spaces in it but is long enough!!", "ünïcödé" * 6, 42):
            self.assertFalse(looks_like_token(value), value)

    def test_csrf_tokens_are_bound_to_session_and_secret(self) -> None:
        session_token, _ = new_token()
        other_session, _ = new_token()
        csrf = csrf_token_for(session_token, "secret-one")
        self.assertTrue(csrf_token_matches(csrf, session_token, "secret-one"))
        self.assertFalse(csrf_token_matches(csrf, other_session, "secret-one"))
        self.assertFalse(csrf_token_matches(csrf, session_token, "secret-two"))
        self.assertFalse(csrf_token_matches(None, session_token, "secret-one"))
        self.assertFalse(csrf_token_matches("ü" * 64, session_token, "secret-one"))


class TestInputValidation(unittest.TestCase):
    def test_emails_are_normalized_and_shape_checked(self) -> None:
        self.assertEqual(normalize_email("  Mixed.Case+tag@Example.COM "), "mixed.case+tag@example.com")
        for bad in ("", "plain", "@example.com", "a@", "a@b", "a..b@example.com", ".a@example.com",
                    "a@-example.com", "a b@example.com", "a@example.c", None, 42):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                normalize_email(bad)

    def test_display_names_are_trimmed_and_printable(self) -> None:
        self.assertEqual(normalize_display_name("  Layla   Haddad "), "Layla Haddad")
        self.assertEqual(normalize_display_name("ليلى حداد"), "ليلى حداد")
        self.assertIsNone(normalize_display_name("   "))
        for bad in ("x" * 81, "bell\x07", "rtl‮override", 7):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                normalize_display_name(bad)

    def test_payloads_are_restricted_to_known_fields(self) -> None:
        app = Flask(__name__)
        with app.test_request_context(json={"email": "a@b.co", "role": "admin"}):
            with self.assertRaises(ValidationError) as ctx:
                json_payload(required=("email",))
            self.assertIn("role", ctx.exception.message)
        with app.test_request_context(json={"email": None}):
            with self.assertRaises(ValidationError):
                json_payload(required=("email",))
        with app.test_request_context(data="email=a", content_type="application/x-www-form-urlencoded"):
            with self.assertRaises(ValidationError):
                json_payload(required=("email",))


class TestPermissionModel(unittest.TestCase):
    def test_the_matrix_is_exactly_as_documented(self) -> None:
        user = {
            "account:read_own", "account:update_own", "sessions:manage_own",
            "analysis:create", "history:read_own", "stats:read_own", "incident:create", "incident:read",
        }
        analyst = user | {"stats:read_global", "incident:triage"}
        admin = analyst | {
            "history:read_all", "users:read", "users:manage", "sessions:revoke_any", "audit:read", "settings:manage",
        }
        actual = {role.value: {permission.value for permission in permissions}
                  for role, permissions in ROLE_PERMISSIONS.items()}
        self.assertEqual(actual, {"user": user, "analyst": analyst, "admin": admin})

    def test_unknown_roles_hold_nothing(self) -> None:
        for role in ("", "root", "ADMIN", "admin ", None):
            self.assertEqual(permissions_for(role), frozenset())  # type: ignore[arg-type]

    def test_analysts_hold_no_administrative_permission(self) -> None:
        administrative = {Permission.USERS_MANAGE, Permission.USERS_READ, Permission.AUDIT_READ,
                          Permission.SETTINGS_MANAGE, Permission.HISTORY_READ_ALL, Permission.SESSIONS_REVOKE_ANY}
        self.assertFalse(ROLE_PERMISSIONS[Role.ANALYST] & administrative)


class TestIdentityConfiguration(unittest.TestCase):
    def test_sign_in_follows_the_database_unless_configured(self) -> None:
        self.assertTrue(resolve_auth_enabled(None, "database"))
        self.assertFalse(resolve_auth_enabled(None, "memory"))
        self.assertFalse(resolve_auth_enabled(False, "database"))

    def test_accounts_require_postgresql(self) -> None:
        class MemoryWithAuth(BaseConfig):
            HISTORY_BACKEND = "memory"
            DATABASE_URL = None
            AUTH_ENABLED = True

        with self.assertRaises(RuntimeError) as ctx:
            MemoryWithAuth.validate()
        self.assertIn("PostgreSQL", str(ctx.exception))

    def test_email_settings_must_be_complete(self) -> None:
        class NoSender(BaseConfig):
            EMAIL_PROVIDER = "smtp"
            SMTP_HOST = "smtp.example.com"
            EMAIL_FROM = None
            PUBLIC_BASE_URL = "https://console.example.com"

        class NoHost(NoSender):
            EMAIL_FROM = "no-reply@example.com"
            SMTP_HOST = None

        class VerificationWithoutEmail(BaseConfig):
            REQUIRE_EMAIL_VERIFICATION = True
            EMAIL_PROVIDER = "none"

        for config in (NoSender, NoHost, VerificationWithoutEmail):
            with self.subTest(config=config.__name__), self.assertRaises(RuntimeError):
                config.validate()

    def test_public_base_url_must_be_http_or_https(self) -> None:
        self.assertEqual(normalize_public_base_url("https://console.example.com/"), "https://console.example.com")
        for bad in ("javascript:alert(1)", "ftp://x", "https://user:pass@x.example", "console.example.com"):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                normalize_public_base_url(bad)

    def _production(self, **overrides):
        attributes = {
            "SECRET_KEY": secrets.token_urlsafe(48),
            "DATABASE_URL": "postgresql+psycopg://u:p@db/app",
            "HISTORY_BACKEND": None,
            "AUTH_ENABLED": None,
            "AUTH_COOKIE_SECURE": True,
            "EMAIL_PROVIDER": "none",
            "PUBLIC_BASE_URL": None,
            "ENABLE_HISTORY_ENDPOINTS": True,
            "STORE_ANALYSIS_HISTORY": True,
            "ARGON2_TIME_COST": 3,
            "ARGON2_MEMORY_COST_KIB": 65_536,
            # Migration 0004: production with a database needs an identity key.
            "DB_IDENTITY_KEY": secrets.token_urlsafe(32),
            "DB_IDENTITY_KEY_ID": "k1",
        }
        attributes.update(overrides)
        return type("Production", (ProductionConfig,), attributes)

    def test_secure_production_defaults_validate(self) -> None:
        self._production().validate()

    def test_production_refuses_insecure_identity_settings(self) -> None:
        cases = {
            "anonymous history": {"AUTH_ENABLED": False},
            "insecure cookie": {"AUTH_COOKIE_SECURE": False},
            "weak hashing": {"ARGON2_MEMORY_COST_KIB": 4_096},
            "cheap hashing": {"ARGON2_TIME_COST": 1},
            "file mailer": {"EMAIL_PROVIDER": "file", "EMAIL_FROM": "a@b.co",
                            "PUBLIC_BASE_URL": "https://console.example.com"},
            "plain http links": {"PUBLIC_BASE_URL": "http://console.example.com"},
            "no identity key": {"DB_IDENTITY_KEY": None},
            "malformed identity key": {"DB_IDENTITY_KEY": "not base64!"},
            "short identity key": {"DB_IDENTITY_KEY": secrets.token_urlsafe(16)},
            "malformed key id": {"DB_IDENTITY_KEY_ID": "Bad Id"},
        }
        for name, overrides in cases.items():
            with self.subTest(case=name), self.assertRaises(RuntimeError):
                self._production(**overrides).validate()

    def test_idle_timeout_cannot_exceed_the_lifetime(self) -> None:
        class Inverted(TestingConfig):
            AUTH_SESSION_LIFETIME_HOURS = 1
            AUTH_SESSION_IDLE_MINUTES = 120

        with self.assertRaises(RuntimeError):
            Inverted.validate()

    def test_the_testing_profile_keeps_sign_in_off(self) -> None:
        self.assertFalse(TestingConfig.AUTH_ENABLED)
        app = create_app(TestingConfig)
        self.assertFalse(app.config["AUTH_ENABLED"])
        self.assertNotIn("auth", app.extensions)


class TestEndpointPolicies(unittest.TestCase):
    """Every route declares who may call it; the public surface is pinned."""

    EXPECTED_PUBLIC = {
        "index.index_route",
        "health.health_route",
        "health.liveness_route",
        "health.readiness_route",
        "auth.session_route",
        "auth.register_route",
        "auth.login_route",
        "auth.logout_route",
        "auth.forgot_password_route",
        "auth.reset_password_route",
        "auth.verify_email_route",
        "auth.resend_verification_route",
        # No session, but its own bearer token (METRICS_TOKEN), and 404 without one:
        # tests/test_observability.py.
        "metrics.metrics_route",
    }

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = create_app(OfflineAuthConfig)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.app.extensions["database"].dispose()

    def test_every_endpoint_declares_a_policy(self) -> None:
        undeclared = sorted(
            rule.endpoint for rule in self.app.url_map.iter_rules()
            if rule.endpoint != "static" and policy_for(self.app.view_functions[rule.endpoint]) is None
        )
        self.assertEqual(undeclared, [])

    def test_the_public_surface_is_exactly_the_expected_endpoints(self) -> None:
        public = {
            rule.endpoint for rule in self.app.url_map.iter_rules()
            if rule.endpoint != "static" and policy_for(self.app.view_functions[rule.endpoint]).public
        }
        self.assertEqual(public, self.EXPECTED_PUBLIC)

    def test_an_endpoint_without_a_policy_is_denied(self) -> None:
        app = create_app(OfflineAuthConfig)
        self.addCleanup(app.extensions["database"].dispose)
        app.add_url_rule("/api/forgotten", "forgotten", lambda: {"leaked": True})
        response = app.test_client().get("/api/forgotten")
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("leaked", response.get_data(as_text=True))

    def test_protected_endpoints_answer_401_without_touching_the_database(self) -> None:
        client = self.app.test_client()
        self.assertEqual(client.get("/api/history").status_code, 401)
        self.assertEqual(client.post("/api/analyze", json={"message": "x"}).status_code, 401)

    def test_liveness_ignores_session_cookies(self) -> None:
        client = self.app.test_client()
        client.set_cookie("phishguard_session", new_token()[0])
        self.assertEqual(client.get("/health").get_json(), {"status": "ok"})

    def test_api_responses_are_never_cached(self) -> None:
        response = self.app.test_client().get("/api/auth/register")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        csp = response.headers["Content-Security-Policy"]
        self.assertIn("object-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)


class TestLocalWorkspace(unittest.TestCase):
    def setUp(self) -> None:
        self.client = create_app(TestingConfig).test_client()

    def test_session_endpoint_reports_the_mode(self) -> None:
        response = self.client.get("/api/auth/session")
        self.assertEqual(response.get_json(), {"auth_enabled": False, "authenticated": False})

    def test_account_and_admin_endpoints_do_not_exist(self) -> None:
        self.assertEqual(self.client.post("/api/auth/login", json={}).status_code, 404)
        self.assertEqual(self.client.post("/api/auth/register", json={}).status_code, 404)
        self.assertEqual(self.client.get("/api/account").status_code, 404)
        self.assertEqual(self.client.get("/api/admin/users").status_code, 404)

    def test_history_records_can_be_opened_by_id(self) -> None:
        created = self.client.post("/api/url-check", json={"url": "https://example.com"}).get_json()
        response = self.client.get(f"/api/history/{created['id']}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), created)
        self.assertEqual(self.client.get(f"/api/history/{uuid.uuid4().hex}").status_code, 404)
        self.assertEqual(self.client.get("/api/history/not-an-id").status_code, 404)

    def test_wider_scopes_need_sign_in(self) -> None:
        self.assertEqual(self.client.get("/api/history?scope=all").status_code, 400)
        self.assertEqual(self.client.get("/api/stats?scope=all").status_code, 400)
        self.assertEqual(self.client.get("/api/history?scope=mine").status_code, 200)


class TestRateLimiter(unittest.TestCase):
    def test_windows_and_allowances(self) -> None:
        limiter = InMemoryRateLimiter()
        self.assertTrue(limiter.allow("k", 2, now=0.0, window_seconds=900))
        self.assertTrue(limiter.allow("k", 2, now=1.0, window_seconds=900))
        self.assertFalse(limiter.allow("k", 2, now=899.0, window_seconds=900))
        self.assertTrue(limiter.allow("k", 2, now=901.0, window_seconds=900))
        self.assertTrue(limiter.allow("off", 0, now=0.0))

    def test_idle_keys_are_pruned_under_pressure(self) -> None:
        limiter = InMemoryRateLimiter()
        limiter.MAX_TRACKED_KEYS = 10
        for index in range(20):
            limiter.allow(f"client-{index}", 5, now=float(index))
        limiter.allow("late", 5, now=1_000.0)
        self.assertLessEqual(len(limiter._requests), 11)


class TestMail(unittest.TestCase):
    def test_file_mailer_writes_one_message_per_email(self) -> None:
        directory = Path(tempfile.mkdtemp(prefix="phishguard-mail-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        FileMailer(directory).send("PhishGuard <no-reply@example.com>", OutgoingEmail("a@example.com", "Hi", "Body"))
        files = list(directory.glob("*.eml"))
        self.assertEqual(len(files), 1)
        self.assertIn("Subject: Hi", files[0].read_text(encoding="utf-8"))

    def test_no_provider_means_not_configured(self) -> None:
        dispatcher = create_dispatcher({"EMAIL_PROVIDER": "none", "TESTING": True}, root=Path("."), logger=None)
        self.assertFalse(dispatcher.configured)
        self.assertEqual(dispatcher.provider, "none")
        with self.assertRaises(RuntimeError):
            dispatcher.dispatch(OutgoingEmail("a@example.com", "s", "b"))

    def test_delivery_failures_are_logged_without_content(self) -> None:
        class Broken:
            provider = "smtp"

            def send(self, sender, message):
                raise ConnectionRefusedError(f"could not send {message.body}")

        import logging

        logger = logging.getLogger("phishguard-mail-test")
        dispatcher = MailDispatcher(Broken(), sender="x@example.com", logger=logger, synchronous=True)
        with self.assertLogs(logger, level="ERROR") as logs:
            dispatcher.dispatch(OutgoingEmail("a@example.com", "Reset", "secret-link-token"))
        record = logs.records[0]
        self.assertEqual(record.getMessage(), "email_delivery_failed")
        self.assertEqual(record.error_type, "ConnectionRefusedError")
        self.assertNotIn("secret-link-token", logs.output[0])


if __name__ == "__main__":
    unittest.main()


class TestMigrationRuntimeRole(unittest.TestCase):
    """Migration 0002 grants to DB_RUNTIME_ROLE; a copied .env leaves it empty."""

    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0002_identity_access.py"
        spec = importlib.util.spec_from_file_location("identity_migration_0002", path)
        assert spec is not None and spec.loader is not None
        cls.migration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.migration)

    def _role_with(self, value: str | None) -> str:
        from unittest import mock

        env = {} if value is None else {"DB_RUNTIME_ROLE": value}
        with mock.patch.dict("os.environ", env, clear=False):
            if value is None:
                import os

                os.environ.pop("DB_RUNTIME_ROLE", None)
            return self.migration.runtime_role()

    def test_unset_and_empty_mean_the_default_role(self) -> None:
        self.assertEqual(self._role_with(None), "phishguard_app")
        self.assertEqual(self._role_with(""), "phishguard_app")
        self.assertEqual(self._role_with("   "), "phishguard_app")

    def test_a_named_role_is_used(self) -> None:
        self.assertEqual(self._role_with("analytics_app"), "analytics_app")

    def test_anything_but_a_plain_role_name_is_refused(self) -> None:
        for value in ("App", "app; DROP TABLE users", 'app"', "1app"):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                self._role_with(value)


class TestLockConflictRetry(unittest.TestCase):
    """Admin operations re-run when PostgreSQL aborted them to break a lock cycle."""

    @staticmethod
    def storage_error(sqlstate: str | None) -> Exception:
        from sqlalchemy.exc import DBAPIError

        from app.utils.errors import StorageUnavailableError

        class DriverError(Exception):
            pass

        driver_error = DriverError("driver error")
        driver_error.sqlstate = sqlstate  # type: ignore[attr-defined]
        wrapped = DBAPIError("SELECT 1", {}, driver_error)
        error = StorageUnavailableError("Account storage is temporarily unavailable.")
        error.__cause__ = wrapped
        return error

    def operation(self, *failures: Exception):
        from app.auth.admin import _retry_lock_conflicts

        calls: list[tuple[tuple, dict]] = []
        queue = list(failures)

        @_retry_lock_conflicts
        def admin_operation(*args, **kwargs):
            calls.append((args, kwargs))
            if queue:
                raise queue.pop(0)
            return "done"

        return admin_operation, calls

    def test_deadlock_and_serialization_victims_run_again(self) -> None:
        for sqlstate in ("40P01", "40001"):
            with self.subTest(sqlstate=sqlstate):
                operation, calls = self.operation(self.storage_error(sqlstate))
                self.assertEqual(operation("actor", "target", via="api"), "done")
                self.assertEqual(calls, [(("actor", "target"), {"via": "api"})] * 2)

    def test_gives_up_after_three_attempts(self) -> None:
        from app.utils.errors import StorageUnavailableError

        operation, calls = self.operation(*(self.storage_error("40P01") for _ in range(3)))
        with self.assertRaises(StorageUnavailableError):
            operation()
        self.assertEqual(len(calls), 3)

    def test_other_storage_errors_are_not_retried(self) -> None:
        from app.utils.errors import StorageUnavailableError

        for sqlstate in ("08006", "42501", None):
            with self.subTest(sqlstate=sqlstate):
                operation, calls = self.operation(self.storage_error(sqlstate))
                with self.assertRaises(StorageUnavailableError):
                    operation()
                self.assertEqual(len(calls), 1)

    def test_demotion_and_suspension_are_retried(self) -> None:
        from app.auth import admin

        for function in (admin.change_role, admin.suspend_user):
            with self.subTest(function=function.__name__):
                self.assertTrue(hasattr(function, "__wrapped__"))
