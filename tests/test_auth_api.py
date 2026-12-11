"""Authentication against a real PostgreSQL database (opt-in via TEST_DATABASE_URL).

Registration, sign-in, lockout, session lifecycle (expiry, rotation,
fixation, revocation), CSRF, password change, password reset and email
verification.
"""

from __future__ import annotations

import io
import logging
import re
import shutil
import tempfile
from datetime import timedelta
from email import message_from_bytes
from email import policy as email_policy
from pathlib import Path
from unittest.mock import patch

import pg_support as pg
from pg_support import OTHER_PASSWORD, PASSWORD, AuthTestConfig, IdentityTestCase, requires_postgres

from app import JsonLogFormatter


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    pg.dispose()


@requires_postgres
class TestRegistration(IdentityTestCase):
    def test_registration_creates_a_least_privileged_user_and_signs_in(self) -> None:
        browser = self.browser()
        response = browser.register("Analyst.One@Example.com", display_name="  Analyst   One ")
        self.assertEqual(response.status_code, 201)
        body = response.get_json()
        self.assertTrue(body["authenticated"])
        self.assertEqual(body["user"]["email"], "analyst.one@example.com")
        self.assertEqual(body["user"]["display_name"], "Analyst One")
        self.assertEqual(body["user"]["role"], "user")
        self.assertNotIn("users:manage", body["user"]["permissions"])
        self.assertRegex(body["csrf_token"], r"^[0-9a-f]{64}$")

        cookie = response.headers["Set-Cookie"]
        self.assertIn("phishguard_session=", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Path=/", cookie)
        self.assertNotIn("Domain=", cookie)
        self.assertEqual(browser.get("/api/account").status_code, 200)

    def test_passwords_are_stored_only_as_argon2id_hashes(self) -> None:
        self.browser().register("hash@example.com")
        stored = pg.scalar("SELECT password_hash FROM users WHERE email = 'hash@example.com'")
        self.assertTrue(stored.startswith("$argon2id$"))
        self.assertNotIn(PASSWORD, stored)

    def test_duplicate_email_is_rejected_case_insensitively(self) -> None:
        self.browser().register("dup@example.com")
        response = self.browser().register("DUP@Example.COM", OTHER_PASSWORD)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.get_json()["error"]["code"], "EMAIL_UNAVAILABLE")
        self.assertNotIn("Set-Cookie", response.headers)
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 1)

    def test_invalid_email_addresses_are_rejected(self) -> None:
        for email in ("not-an-email", "a@b", "two@@example.com", "dots..@example.com", "x" * 250 + "@example.com"):
            with self.subTest(email=email):
                response = self.browser().register(email)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.get_json()["error"]["code"], "INVALID_INPUT")
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 0)

    def test_weak_passwords_are_rejected_with_a_helpful_reason(self) -> None:
        cases = {
            "short-one": "at least 12",
            "password1234": "too common",
            "aaaaaaaabbbbbbbb": "too repetitive",
            "jordan.smith-2026!": "email address",
        }
        for password, reason in cases.items():
            with self.subTest(password=password):
                response = self.browser().register("jordan.smith@example.com", password)
                self.assertEqual(response.status_code, 400)
                self.assertIn(reason, response.get_json()["error"]["message"])
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 0)

    def test_registration_cannot_assign_a_role_or_status(self) -> None:
        for field, value in (("role", "admin"), ("status", "active"), ("email_verified_at", "2026-01-01")):
            with self.subTest(field=field):
                response = self.browser().register("escalate@example.com", **{field: value})
                self.assertEqual(response.status_code, 400)
                self.assertIn("Unexpected field", response.get_json()["error"]["message"])
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 0)

    def test_closed_registration_is_refused(self) -> None:
        pg.execute("INSERT INTO system_settings (key, value) VALUES ('registration_open', 'false'::jsonb)")
        response = self.browser().register("late@example.com")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["error"]["code"], "REGISTRATION_CLOSED")
        session = self.browser().get("/api/auth/session").get_json()
        self.assertFalse(session["registration_open"])

    def test_malformed_requests_are_rejected(self) -> None:
        client = self.app.test_client()
        for kwargs in ({"data": "email=a@b.c", "content_type": "application/x-www-form-urlencoded"},
                       {"data": "{bad", "content_type": "application/json"},
                       {"json": ["a@b.c", PASSWORD]}):
            with self.subTest(kwargs=kwargs):
                response = client.post("/api/auth/register", **kwargs)
                self.assertEqual(response.status_code, 400)


@requires_postgres
class TestSignIn(IdentityTestCase):
    class LockoutConfig(AuthTestConfig):
        AUTH_LOCKOUT_THRESHOLD = 3
        AUTH_LOCKOUT_MINUTES = 15

    def test_sign_in_issues_a_session_and_csrf_token(self) -> None:
        self.browser().register("sam@example.com")
        browser = self.browser()
        response = browser.login("SAM@example.com")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["user"]["email"], "sam@example.com")
        self.assertIsNotNone(browser.session_token())
        self.assertEqual(browser.get("/api/auth/session").get_json()["authenticated"], True)
        self.assertIsNotNone(pg.scalar("SELECT last_login_at FROM users"))

    def test_unknown_email_and_wrong_password_look_identical(self) -> None:
        self.browser().register("real@example.com")
        unknown = self.browser().login("ghost@example.com")
        wrong = self.browser().login("real@example.com", OTHER_PASSWORD)
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(unknown.get_json()["error"], wrong.get_json()["error"])
        self.assertEqual(wrong.get_json()["error"]["code"], "INVALID_CREDENTIALS")
        self.assertNotIn("Set-Cookie", wrong.headers)

    def test_repeated_failures_lock_the_account_temporarily(self) -> None:
        self.use_config(self.LockoutConfig)
        self.browser().register("lock@example.com")
        for _ in range(3):
            self.assertEqual(self.browser().login("lock@example.com", OTHER_PASSWORD).status_code, 401)
        # Even the right password is refused while locked, with the same answer.
        locked = self.browser().login("lock@example.com")
        self.assertEqual(locked.status_code, 401)
        self.assertEqual(locked.get_json()["error"]["code"], "INVALID_CREDENTIALS")
        self.assertEqual(pg.scalar("SELECT count(*) FROM audit_events WHERE action = 'auth.account_locked'"), 1)
        with pg.time_travel(timedelta(minutes=16)):
            self.assertEqual(self.browser().login("lock@example.com").status_code, 200)
        self.assertEqual(pg.scalar("SELECT failed_login_count FROM users"), 0)

    def test_suspended_accounts_cannot_sign_in(self) -> None:
        self.browser().register("paused@example.com")
        pg.execute("UPDATE users SET status = 'suspended'")
        self.assertEqual(self.browser().login("paused@example.com", OTHER_PASSWORD).status_code, 401)
        response = self.browser().login("paused@example.com")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()["error"]["code"], "ACCOUNT_SUSPENDED")

    def test_sign_in_rotates_the_session_and_revokes_the_old_one(self) -> None:
        browser = self.browser()
        browser.register("rotate@example.com")
        first = browser.session_token()
        browser.login("rotate@example.com")
        second = browser.session_token()
        self.assertNotEqual(first, second)
        reason = pg.scalar("SELECT revoked_reason FROM user_sessions WHERE token_hash = :h", h=pg.digest(first))
        self.assertEqual(reason, "rotated")

        replay = self.app.test_client()
        replay.set_cookie("phishguard_session", first)
        self.assertEqual(replay.get("/api/account").status_code, 401)

    def test_a_planted_session_token_is_never_adopted(self) -> None:
        # Session fixation: an attacker plants a token in the victim's browser
        # (and, knowing it, even supplies the matching CSRF header). Sign-in
        # must issue a fresh token and never bind the planted one.
        self.browser().register("victim@example.com")
        planted = "attacker-chosen-session-value-0123456789abcdef"
        client = self.app.test_client()
        client.set_cookie("phishguard_session", planted)
        login = client.post("/api/auth/login", json={"email": "victim@example.com", "password": PASSWORD},
                            headers={"X-CSRF-Token": _csrf(self.app, planted)})
        self.assertEqual(login.status_code, 200)
        self.assertNotEqual(client.get_cookie("phishguard_session").value, planted)
        self.assertEqual(pg.scalar("SELECT count(*) FROM user_sessions WHERE token_hash = :h", h=pg.digest(planted)), 0)
        attacker = self.app.test_client()
        attacker.set_cookie("phishguard_session", planted)
        self.assertEqual(attacker.get("/api/account").status_code, 401)

    def test_logout_revokes_the_session_and_clears_the_cookie(self) -> None:
        browser = self.browser()
        browser.register("bye@example.com")
        token = browser.session_token()
        response = browser.logout()
        self.assertEqual(response.status_code, 200)
        self.assertIn("phishguard_session=;", response.headers["Set-Cookie"])
        self.assertEqual(
            pg.scalar("SELECT revoked_reason FROM user_sessions WHERE token_hash = :h", h=pg.digest(token)), "logout"
        )
        replay = self.app.test_client()
        replay.set_cookie("phishguard_session", token)
        self.assertEqual(replay.get("/api/account").status_code, 401)

    def test_sign_in_is_rate_limited_per_client(self) -> None:
        class Limited(AuthTestConfig):
            AUTH_LOGIN_RATE_LIMIT = 3

        self.use_config(Limited)
        browser = self.browser()
        statuses = [browser.login("nobody@example.com").status_code for _ in range(4)]
        self.assertEqual(statuses, [401, 401, 401, 429])

    def test_hashes_are_upgraded_when_the_cost_rises(self) -> None:
        self.browser().register("upgrade@example.com")
        self.assertIn("t=1", pg.scalar("SELECT password_hash FROM users"))

        class Stronger(AuthTestConfig):
            ARGON2_TIME_COST = 2

        self.use_config(Stronger)
        self.assertEqual(self.browser().login("upgrade@example.com").status_code, 200)
        self.assertIn("t=2", pg.scalar("SELECT password_hash FROM users"))
        self.assertEqual(self.browser().login("upgrade@example.com").status_code, 200)


def _csrf(app, token: str) -> str:
    from app.auth.tokens import csrf_token_for

    return csrf_token_for(token, app.config["SECRET_KEY"])


@requires_postgres
class TestSessionLifecycle(IdentityTestCase):
    def test_session_tokens_are_stored_hashed(self) -> None:
        browser = self.browser()
        browser.register("hashed@example.com")
        token = browser.session_token()
        stored = pg.scalar("SELECT token_hash FROM user_sessions")
        self.assertEqual(bytes(stored), pg.digest(token))
        self.assertNotIn(token.encode(), bytes(stored))

    def test_idle_sessions_expire(self) -> None:
        browser = self.browser()
        browser.register("idle@example.com")
        with pg.time_travel(timedelta(minutes=31)):
            response = browser.get("/api/account")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["error"]["code"], "AUTH_REQUIRED")
        self.assertIn("phishguard_session=;", response.headers["Set-Cookie"])

    def test_activity_keeps_a_session_alive(self) -> None:
        browser = self.browser()
        browser.register("busy@example.com")
        with pg.time_travel(timedelta(minutes=20)):
            self.assertEqual(browser.get("/api/account").status_code, 200)
        with pg.time_travel(timedelta(minutes=45)):
            self.assertEqual(browser.get("/api/account").status_code, 200)

    def test_absolute_lifetime_ends_even_an_active_session(self) -> None:
        class OneHour(AuthTestConfig):
            AUTH_SESSION_LIFETIME_HOURS = 1
            AUTH_SESSION_IDLE_MINUTES = 60

        self.use_config(OneHour)
        browser = self.browser()
        browser.register("long@example.com")
        with pg.time_travel(timedelta(minutes=40)):
            self.assertEqual(browser.get("/api/account").status_code, 200)
        with pg.time_travel(timedelta(minutes=61)):
            self.assertEqual(browser.get("/api/account").status_code, 401)

    def test_users_can_list_and_revoke_their_own_sessions(self) -> None:
        laptop = self.user("multi@example.com")
        phone = self.browser()
        phone.login("multi@example.com")

        sessions = laptop.get("/api/account/sessions").get_json()["sessions"]
        self.assertEqual(len(sessions), 2)
        self.assertEqual(sum(1 for item in sessions if item["current"]), 1)
        other = next(item for item in sessions if not item["current"])

        self.assertEqual(laptop.delete(f"/api/account/sessions/{other['id']}").status_code, 200)
        self.assertEqual(phone.get("/api/account").status_code, 401)
        self.assertEqual(laptop.get("/api/account").status_code, 200)
        self.assertEqual(laptop.delete(f"/api/account/sessions/{other['id']}").status_code, 404)

    def test_sign_out_everywhere_else(self) -> None:
        main = self.user("everywhere@example.com")
        extra = [self.browser() for _ in range(2)]
        for browser in extra:
            browser.login("everywhere@example.com")
        response = main.post("/api/account/sessions/revoke-others")
        self.assertEqual(response.get_json()["revoked"], 2)
        self.assertTrue(all(browser.get("/api/account").status_code == 401 for browser in extra))
        self.assertEqual(main.get("/api/account").status_code, 200)

    def test_another_users_session_id_cannot_be_revoked(self) -> None:
        alice = self.user("alice@example.com")
        bob = self.user("bob@example.com")
        bobs_session = bob.get("/api/account/sessions").get_json()["sessions"][0]["id"]
        self.assertEqual(alice.delete(f"/api/account/sessions/{bobs_session}").status_code, 404)
        self.assertEqual(bob.get("/api/account").status_code, 200)

    def test_garbage_cookies_are_rejected_without_a_database_error(self) -> None:
        client = self.app.test_client()
        for value in ("short", "x" * 500, "not/a/token=="):
            client.set_cookie("phishguard_session", value)
            self.assertEqual(client.get("/api/account").status_code, 401)


@requires_postgres
class TestCsrfProtection(IdentityTestCase):
    def test_state_changes_require_the_session_bound_token(self) -> None:
        browser = self.user("csrf@example.com")
        token = browser.csrf
        browser.csrf = None
        missing = browser.post("/api/analyze", {"message": "hello"})
        self.assertEqual(missing.status_code, 403)
        self.assertEqual(missing.get_json()["error"]["code"], "CSRF_FAILED")
        browser.csrf = "0" * 64
        self.assertEqual(browser.post("/api/analyze", {"message": "hello"}).status_code, 403)
        browser.csrf = token
        self.assertEqual(browser.post("/api/analyze", {"message": "hello"}).status_code, 200)

    def test_a_token_from_another_session_does_not_work(self) -> None:
        alice = self.user("alice@example.com")
        bob = self.user("bob@example.com")
        bob.csrf = alice.csrf
        self.assertEqual(bob.post("/api/analyze", {"message": "hello"}).status_code, 403)

    def test_cross_site_requests_are_refused_even_before_sign_in(self) -> None:
        self.browser().register("origin@example.com")
        for headers in ({"Origin": "https://evil.example"}, {"Referer": "https://evil.example/page"},
                        {"Origin": "null"}):
            with self.subTest(headers=headers):
                response = self.browser().post(
                    "/api/auth/login", {"email": "origin@example.com", "password": PASSWORD}, headers=headers
                )
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.get_json()["error"]["code"], "CSRF_FAILED")

    def test_same_origin_and_trusted_origins_are_accepted(self) -> None:
        class Trusted(AuthTestConfig):
            CSRF_TRUSTED_ORIGINS = ("https://console.example.test",)

        self.use_config(Trusted)
        self.browser().register("trusted@example.com")
        for origin in ("http://localhost", "https://console.example.test"):
            with self.subTest(origin=origin):
                response = self.browser().post(
                    "/api/auth/login", {"email": "trusted@example.com", "password": PASSWORD},
                    headers={"Origin": origin},
                )
                self.assertEqual(response.status_code, 200)

    def test_reads_need_no_token(self) -> None:
        browser = self.user("reader@example.com")
        browser.csrf = None
        self.assertEqual(browser.get("/api/history").status_code, 200)
        self.assertEqual(browser.get("/api/auth/session").status_code, 200)

    def test_session_endpoint_returns_the_current_token(self) -> None:
        browser = self.user("again@example.com")
        issued = browser.csrf
        browser.refresh()
        self.assertEqual(browser.csrf, issued)
        self.assertEqual(browser.csrf, _csrf(self.app, browser.session_token()))


@requires_postgres
class TestPasswordChange(IdentityTestCase):
    def test_changing_the_password_rotates_this_session_and_ends_the_others(self) -> None:
        main = self.user("change@example.com")
        other = self.browser()
        other.login("change@example.com")
        old_token = main.session_token()

        response = main.post("/api/account/password", {"current_password": PASSWORD, "new_password": OTHER_PASSWORD})
        self.assertEqual(response.status_code, 200)
        main.csrf = response.get_json()["csrf_token"]
        self.assertNotEqual(main.session_token(), old_token)
        self.assertEqual(main.get("/api/account").status_code, 200)
        self.assertEqual(other.get("/api/account").status_code, 401)
        self.assertEqual(self.browser().login("change@example.com", PASSWORD).status_code, 401)
        self.assertEqual(self.browser().login("change@example.com", OTHER_PASSWORD).status_code, 200)

    def test_the_current_password_is_required(self) -> None:
        browser = self.user("verify-first@example.com")
        response = browser.post("/api/account/password", {"current_password": "wrong-password-123",
                                                          "new_password": OTHER_PASSWORD})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"]["code"], "INVALID_CURRENT_PASSWORD")
        self.assertEqual(browser.get("/api/account").status_code, 200)

    def test_the_new_password_must_meet_the_policy(self) -> None:
        browser = self.user("policy@example.com")
        for new_password in ("short", PASSWORD):
            response = browser.post("/api/account/password", {"current_password": PASSWORD,
                                                              "new_password": new_password})
            self.assertEqual(response.status_code, 400)


class EmailConfig(AuthTestConfig):
    EMAIL_PROVIDER = "file"
    EMAIL_FROM = "PhishGuard <no-reply@phishguard.test>"
    PUBLIC_BASE_URL = "http://console.phishguard.test"


class MailboxMixin:
    """Points the file mailer at a temporary directory and reads messages back."""

    def setUp(self) -> None:  # noqa: D401
        self.mail_dir = Path(tempfile.mkdtemp(prefix="phishguard-mail-"))
        self.addCleanup(shutil.rmtree, self.mail_dir, ignore_errors=True)
        patcher = patch.object(EmailConfig, "EMAIL_FILE_DIR", str(self.mail_dir))
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()  # type: ignore[misc]

    def messages(self) -> list[str]:
        """Delivered messages, decoded the way a mail client would show them."""
        rendered = []
        for path in sorted(self.mail_dir.glob("*.eml")):
            message = message_from_bytes(path.read_bytes(), policy=email_policy.default)
            rendered.append(f"To: {message['To']}\nSubject: {message['Subject']}\n\n{message.get_content()}")
        return rendered

    def link_token(self, message: str) -> str:
        match = re.search(r"#token=([A-Za-z0-9_-]+)", message)
        assert match, "no link in message"
        return match.group(1)


@requires_postgres
class TestPasswordReset(MailboxMixin, IdentityTestCase):
    config = EmailConfig

    def _request_reset(self, email: str):
        return self.browser().post("/api/auth/password/forgot", {"email": email})

    def test_without_an_email_provider_the_server_says_so(self) -> None:
        self.use_config(AuthTestConfig)
        response = self.browser().post("/api/auth/password/forgot", {"email": "any@example.com"})
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["error"]["code"], "EMAIL_NOT_CONFIGURED")

    def test_the_answer_is_the_same_for_known_and_unknown_addresses(self) -> None:
        self.user("known@example.com")
        known = self._request_reset("known@example.com")
        unknown = self._request_reset("unknown@example.com")
        self.assertEqual(known.status_code, 202)
        self.assertEqual((known.status_code, known.get_json()), (unknown.status_code, unknown.get_json()))
        messages = [message for message in self.messages() if "Reset your" in message]
        self.assertEqual(len(messages), 1)
        self.assertIn("To: known@example.com", messages[0])

    def test_reset_sets_a_new_password_and_ends_every_session(self) -> None:
        signed_in = self.user("reset@example.com")
        self._request_reset("reset@example.com")
        token = self.link_token(self.messages()[-1])
        self.assertIn("http://console.phishguard.test/reset-password#token=", self.messages()[-1])
        self.assertEqual(pg.scalar("SELECT count(*) FROM account_tokens WHERE token_hash = :h",
                                   h=pg.digest(token)), 1)

        response = self.browser().post("/api/auth/password/reset", {"token": token, "password": OTHER_PASSWORD})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(signed_in.get("/api/account").status_code, 401)
        self.assertEqual(self.browser().login("reset@example.com", PASSWORD).status_code, 401)
        self.assertEqual(self.browser().login("reset@example.com", OTHER_PASSWORD).status_code, 200)

    def test_reset_links_work_exactly_once(self) -> None:
        self.user("once@example.com")
        self._request_reset("once@example.com")
        token = self.link_token(self.messages()[-1])
        first = self.browser().post("/api/auth/password/reset", {"token": token, "password": OTHER_PASSWORD})
        replay = self.browser().post("/api/auth/password/reset", {"token": token, "password": "Another-Fine-Phrase-77"})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(replay.status_code, 400)
        self.assertEqual(replay.get_json()["error"]["code"], "INVALID_TOKEN")

    def test_expired_links_are_refused(self) -> None:
        self.user("late@example.com")
        self._request_reset("late@example.com")
        token = self.link_token(self.messages()[-1])
        with pg.time_travel(timedelta(minutes=31)):
            response = self.browser().post("/api/auth/password/reset", {"token": token, "password": OTHER_PASSWORD})
        self.assertEqual(response.get_json()["error"]["code"], "INVALID_TOKEN")

    def test_a_new_request_retires_the_previous_link(self) -> None:
        self.user("twice@example.com")
        self._request_reset("twice@example.com")
        first = self.link_token(self.messages()[-1])
        self._request_reset("twice@example.com")
        second = self.link_token(self.messages()[-1])
        self.assertNotEqual(first, second)
        old = self.browser().post("/api/auth/password/reset", {"token": first, "password": OTHER_PASSWORD})
        self.assertEqual(old.status_code, 400)
        new = self.browser().post("/api/auth/password/reset", {"token": second, "password": OTHER_PASSWORD})
        self.assertEqual(new.status_code, 200)

    def test_a_rejected_new_password_keeps_the_link_usable(self) -> None:
        self.user("retry@example.com")
        self._request_reset("retry@example.com")
        token = self.link_token(self.messages()[-1])
        weak = self.browser().post("/api/auth/password/reset", {"token": token, "password": "short"})
        self.assertEqual(weak.status_code, 400)
        good = self.browser().post("/api/auth/password/reset", {"token": token, "password": OTHER_PASSWORD})
        self.assertEqual(good.status_code, 200)

    def test_forged_and_malformed_tokens_are_refused(self) -> None:
        for token in ("", "x", "A" * 43, "../../etc/passwd", 12345):
            response = self.browser().post("/api/auth/password/reset", {"token": token, "password": OTHER_PASSWORD})
            self.assertEqual(response.status_code, 400)

    def test_reset_emails_are_capped_per_address(self) -> None:
        self.user("flood@example.com")
        responses = [self._request_reset("flood@example.com") for _ in range(5)]
        self.assertTrue(all(response.status_code == 202 for response in responses))
        self.assertEqual(len([m for m in self.messages() if "Reset your" in m]), 3)

    def test_tokens_and_passwords_never_reach_the_logs(self) -> None:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(JsonLogFormatter())
        self.app.logger.addHandler(handler)
        self.addCleanup(self.app.logger.removeHandler, handler)
        self.app.logger.setLevel(logging.DEBUG)

        self.user("quiet@example.com")
        self.browser().login("quiet@example.com", OTHER_PASSWORD)
        self._request_reset("quiet@example.com")
        token = self.link_token(self.messages()[-1])
        self.browser().post("/api/auth/password/reset", {"token": token, "password": OTHER_PASSWORD})
        output = stream.getvalue()
        self.assertIn("request_completed", output)
        for secret in (token, PASSWORD, OTHER_PASSWORD, "quiet@example.com"):
            self.assertNotIn(secret, output)


@requires_postgres
class TestEmailVerification(MailboxMixin, IdentityTestCase):
    config = EmailConfig

    def test_registration_with_email_is_enumeration_safe(self) -> None:
        fresh = self.browser().register("new@example.com")
        repeat = self.browser().register("new@example.com", OTHER_PASSWORD)
        self.assertEqual(fresh.status_code, 202)
        self.assertEqual((fresh.status_code, fresh.get_json()), (repeat.status_code, repeat.get_json()))
        self.assertNotIn("Set-Cookie", fresh.headers)
        subjects = [re.search(r"Subject: (.*)", message).group(1) for message in self.messages()]
        self.assertEqual(sorted(subjects), ["Confirm your email for Phishing Guard",
                                            "You already have a Phishing Guard account"])
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 1)

    def test_verification_links_confirm_the_address_once(self) -> None:
        self.browser().register("confirm@example.com")
        token = self.link_token(self.messages()[-1])
        browser = self.browser()
        browser.login("confirm@example.com")
        self.assertFalse(browser.get("/api/account").get_json()["user"]["email_verified"])
        self.assertEqual(self.browser().post("/api/auth/email/verify", {"token": token}).status_code, 200)
        self.assertTrue(browser.get("/api/account").get_json()["user"]["email_verified"])
        self.assertEqual(self.browser().post("/api/auth/email/verify", {"token": token}).status_code, 400)

    def test_verification_can_be_required_before_sign_in(self) -> None:
        class Strict(EmailConfig):
            REQUIRE_EMAIL_VERIFICATION = True

        self.use_config(Strict)
        self.browser().register("strict@example.com")
        blocked = self.browser().login("strict@example.com")
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.get_json()["error"]["code"], "EMAIL_NOT_VERIFIED")
        token = self.link_token(self.messages()[-1])
        self.browser().post("/api/auth/email/verify", {"token": token})
        self.assertEqual(self.browser().login("strict@example.com").status_code, 200)


@requires_postgres
class TestAuditTrail(IdentityTestCase):
    def test_security_events_are_recorded_without_secrets(self) -> None:
        browser = self.user("audited@example.com")
        self.browser().login("audited@example.com", OTHER_PASSWORD)
        browser.logout()
        self.assertEqual(_audit_actions(), ["auth.registered", "auth.login_failed", "auth.logout"])
        details = pg.scalar("SELECT string_agg(details::text, ' ') FROM audit_events")
        self.assertNotIn(PASSWORD, details)
        self.assertNotIn(OTHER_PASSWORD, details)
        self.assertIsNotNone(pg.scalar("SELECT request_id FROM audit_events WHERE action = 'auth.logout'"))


def _audit_actions() -> list[str]:
    from sqlalchemy import text

    with pg.engine().connect() as connection:
        return list(connection.execute(text("SELECT action FROM audit_events ORDER BY id")).scalars())


if __name__ == "__main__":
    import unittest

    unittest.main()
