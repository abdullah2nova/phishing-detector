"""Role-based access control against a real PostgreSQL database (opt-in).

The permission matrix, deny-by-default, privilege escalation attempts,
immediate effect of role changes and suspensions, and the administrator
guard rails.
"""

from __future__ import annotations

import unittest
import uuid

import pg_support as pg
from pg_support import PASSWORD, IdentityTestCase, requires_postgres


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    pg.dispose()


# (method, path, body) -> minimum role. Covers every protected family once.
ROLE_MATRIX = (
    ("GET", "/api/account", None, "user"),
    ("GET", "/api/history", None, "user"),
    ("GET", "/api/stats", None, "user"),
    ("GET", "/api/samples", None, "user"),
    ("POST", "/api/url-check", {"url": "https://example.com"}, "user"),
    ("GET", "/api/stats?scope=all", None, "analyst"),
    ("GET", "/api/history?scope=all", None, "admin"),
    ("GET", "/api/history?scope=legacy", None, "admin"),
    ("GET", "/api/admin/users", None, "admin"),
    ("GET", "/api/admin/audit", None, "admin"),
    ("GET", "/api/admin/settings", None, "admin"),
    ("PATCH", "/api/admin/settings", {"registration_open": True}, "admin"),
)
RANK = {"user": 0, "analyst": 1, "admin": 2}


@requires_postgres
class TestRoleMatrix(IdentityTestCase):
    def _call(self, browser, method: str, path: str, body):
        if method == "GET":
            return browser.get(path)
        return getattr(browser, method.lower())(path, body)

    def test_each_role_gets_exactly_its_permissions(self) -> None:
        browsers = {role: self.user(f"{role}@example.com", role=role) for role in RANK}
        for method, path, body, minimum in ROLE_MATRIX:
            for role, browser in browsers.items():
                expected = 403 if RANK[role] < RANK[minimum] else 200
                with self.subTest(role=role, method=method, path=path):
                    response = self._call(browser, method, path, body)
                    self.assertEqual(response.status_code, expected, response.get_json())
                    if expected == 403:
                        self.assertEqual(response.get_json()["error"]["code"], "FORBIDDEN")

    def test_anonymous_callers_must_sign_in(self) -> None:
        client = self.app.test_client()
        for method, path, body, _ in ROLE_MATRIX + (("POST", "/api/analyze", {"message": "hi"}, "user"),):
            with self.subTest(method=method, path=path):
                response = client.open(path, method=method, json=body)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.get_json()["error"]["code"], "AUTH_REQUIRED")
        for path in ("/health", "/health/live", "/api/auth/session", "/"):
            self.assertEqual(client.get(path).status_code, 200, path)

    def test_session_reports_the_permissions_the_server_enforces(self) -> None:
        analyst = self.user("analyst@example.com", role="analyst")
        permissions = set(analyst.get("/api/auth/session").get_json()["user"]["permissions"])
        self.assertIn("stats:read_global", permissions)
        self.assertNotIn("history:read_all", permissions)
        self.assertNotIn("users:manage", permissions)


@requires_postgres
class TestPrivilegeEscalation(IdentityTestCase):
    def test_role_values_from_the_client_are_ignored_or_rejected(self) -> None:
        browser = self.user("mallory@example.com")
        forged_headers = {"X-Role": "admin", "X-User-Role": "admin", "X-Forwarded-User": "admin@example.com"}
        self.assertEqual(browser.get("/api/admin/users", headers=forged_headers).status_code, 403)
        browser.client.set_cookie("role", "admin")
        self.assertEqual(browser.get("/api/admin/users").status_code, 403)

        response = browser.patch("/api/account", {"display_name": "M", "role": "admin"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(pg.scalar("SELECT role FROM users WHERE email = 'mallory@example.com'"), "user")

    def test_users_and_analysts_cannot_change_roles(self) -> None:
        self.user("target@example.com")
        target = self.user_id("target@example.com")
        for role in ("user", "analyst"):
            browser = self.user(f"{role}-actor@example.com", role=role)
            own_id = self.user_id(f"{role}-actor@example.com")
            for user_id in (target, own_id):
                with self.subTest(role=role, user_id=user_id):
                    response = browser.put(f"/api/admin/users/{user_id}/role", {"role": "admin"})
                    self.assertEqual(response.status_code, 403)
        self.assertEqual(pg.scalar("SELECT count(*) FROM users WHERE role = 'admin'"), 0)

    def test_a_demotion_takes_effect_on_the_very_next_request(self) -> None:
        admin = self.user("boss@example.com", role="admin")
        self.assertEqual(admin.get("/api/admin/users").status_code, 200)
        pg.execute("UPDATE users SET role = 'user' WHERE email = 'boss@example.com'")
        self.assertEqual(admin.get("/api/admin/users").status_code, 403)

    def test_suspension_ends_existing_sessions_immediately(self) -> None:
        admin = self.user("admin@example.com", role="admin")
        member = self.user("member@example.com")
        member_id = self.user_id("member@example.com")
        response = admin.post(f"/api/admin/users/{member_id}/suspend")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["user"]["status"], "suspended")
        self.assertEqual(member.get("/api/account").status_code, 401)
        self.assertEqual(self.browser().login("member@example.com").status_code, 403)

        self.assertEqual(admin.post(f"/api/admin/users/{member_id}/reactivate").status_code, 200)
        self.assertEqual(self.browser().login("member@example.com").status_code, 200)


@requires_postgres
class TestAdministration(IdentityTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.admin = self.user("admin@example.com", role="admin")
        self.admin_id = self.user_id("admin@example.com")

    def test_list_and_search_users(self) -> None:
        for name in ("zoe", "zack", "amy"):
            self.user(f"{name}@example.com")
        body = self.admin.get("/api/admin/users?q=Z&limit=10").get_json()
        self.assertEqual(body["total"], 2)
        self.assertEqual({item["email"] for item in body["results"]}, {"zoe@example.com", "zack@example.com"})
        self.assertNotIn("password_hash", body["results"][0])
        self.assertEqual(self.admin.get("/api/admin/users?role=admin").get_json()["total"], 1)
        self.assertEqual(self.admin.get("/api/admin/users?role=root").status_code, 400)
        self.assertEqual(self.admin.get("/api/admin/users?q=%25").get_json()["total"], 0)

    def test_role_changes_are_validated_and_audited(self) -> None:
        self.user("promote@example.com")
        user_id = self.user_id("promote@example.com")
        self.assertEqual(self.admin.put(f"/api/admin/users/{user_id}/role", {"role": "root"}).status_code, 400)
        response = self.admin.put(f"/api/admin/users/{user_id}/role", {"role": "analyst"})
        self.assertEqual(response.get_json()["user"]["role"], "analyst")
        audit = self.admin.get(f"/api/admin/audit?action=user.role_changed&user={user_id}").get_json()
        self.assertEqual(audit["total"], 1)
        event = audit["results"][0]
        self.assertEqual(event["actor"]["email"], "admin@example.com")
        self.assertEqual(event["target"]["email"], "promote@example.com")
        self.assertEqual(event["details"], {"from": "user", "to": "analyst", "via": "api"})

    def test_admins_cannot_change_or_suspend_themselves(self) -> None:
        own = f"/api/admin/users/{self.admin_id}"
        self.assertEqual(self.admin.put(f"{own}/role", {"role": "user"}).status_code, 409)
        self.assertEqual(self.admin.post(f"{own}/suspend").status_code, 409)
        self.assertEqual(self.admin.post(f"{own}/sessions/revoke").status_code, 409)
        self.assertEqual(pg.scalar("SELECT role FROM users WHERE id = :id", id=uuid.UUID(self.admin_id)), "admin")

    def test_the_last_active_administrator_is_protected(self) -> None:
        runner = self.app.test_cli_runner()
        result = runner.invoke(args=["users", "set-role", "admin@example.com", "user"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("At least one active administrator", result.output)
        result = runner.invoke(args=["users", "suspend", "admin@example.com"])
        self.assertIn("At least one active administrator", result.output)
        self.assertEqual(pg.scalar("SELECT status FROM users WHERE role = 'admin'"), "active")

        self.user("second@example.com", role="admin")
        result = runner.invoke(args=["users", "set-role", "admin@example.com", "analyst"])
        self.assertEqual(result.exit_code, 0, result.output)

    def test_revoking_a_users_sessions(self) -> None:
        member = self.user("sessions@example.com")
        member_id = self.user_id("sessions@example.com")
        response = self.admin.post(f"/api/admin/users/{member_id}/sessions/revoke")
        self.assertEqual(response.get_json()["revoked"], 1)
        self.assertEqual(member.get("/api/account").status_code, 401)

    def test_reactivating_lifts_a_sign_in_lockout(self) -> None:
        member = self.user("locked@example.com")
        member_id = self.user_id("locked@example.com")
        pg.execute(
            "UPDATE users SET failed_login_count = 10, locked_until = now() + interval '15 minutes' "
            "WHERE email = 'locked@example.com'"
        )
        self.assertEqual(self.browser().login("locked@example.com").status_code, 401)
        self.assertTrue(self.admin.get(f"/api/admin/users/{member_id}").get_json()["user"]["locked"])

        response = self.admin.post(f"/api/admin/users/{member_id}/reactivate")
        self.assertEqual(response.status_code, 200)
        unlocked = response.get_json()["user"]
        self.assertFalse(unlocked["locked"])
        self.assertEqual(unlocked["status"], "active")
        # A lockout stops new sign-ins only; the session the member already had is still open.
        self.assertEqual(unlocked["active_sessions"], 1)
        self.assertEqual(member.get("/api/account").status_code, 200)
        self.assertEqual(self.browser().login("locked@example.com").status_code, 200)

        events = f"/api/admin/audit?action=user.reactivated&user={member_id}"
        audit = self.admin.get(events).get_json()
        self.assertEqual(audit["total"], 1)
        self.assertEqual(
            audit["results"][0]["details"], {"suspension_lifted": False, "lockout_lifted": True, "via": "api"}
        )
        # Nothing left to lift: answered, but not audited again.
        self.assertEqual(self.admin.post(f"/api/admin/users/{member_id}/reactivate").status_code, 200)
        self.assertEqual(self.admin.get(events).get_json()["total"], 1)

    def test_unknown_and_malformed_user_ids_are_404(self) -> None:
        for user_id in (uuid.uuid4().hex, "not-a-uuid", "1 OR 1=1"):
            with self.subTest(user_id=user_id):
                self.assertEqual(self.admin.get(f"/api/admin/users/{user_id}").status_code, 404)

    def test_settings_are_typed_and_audited(self) -> None:
        self.assertEqual(self.admin.patch("/api/admin/settings", {"registration_open": "no"}).status_code, 400)
        self.assertEqual(self.admin.patch("/api/admin/settings", {"debug": True}).status_code, 400)
        response = self.admin.patch("/api/admin/settings", {"registration_open": False})
        self.assertEqual(response.get_json()["settings"], {"registration_open": False})
        self.assertEqual(self.browser().register("blocked@example.com").status_code, 403)
        self.assertEqual(pg.scalar("SELECT count(*) FROM audit_events WHERE action = 'settings.updated'"), 1)

    def test_audit_filters_are_validated(self) -> None:
        self.assertEqual(self.admin.get("/api/admin/audit?action=drop.tables").status_code, 400)
        self.assertEqual(self.admin.get("/api/admin/audit?user=nope").status_code, 400)


@requires_postgres
class TestOperatorCommands(IdentityTestCase):
    def test_create_admin_prompts_and_never_echoes_the_password(self) -> None:
        runner = self.app.test_cli_runner()
        result = runner.invoke(args=["users", "create-admin", "--email", "ops@example.com"],
                               input=f"{PASSWORD}\n{PASSWORD}\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn(PASSWORD, result.output)
        self.assertEqual(pg.scalar("SELECT role FROM users WHERE email = 'ops@example.com'"), "admin")
        self.assertEqual(self.browser().login("ops@example.com").status_code, 200)

        duplicate = runner.invoke(args=["users", "create-admin", "--email", "ops@example.com", "--password-stdin"],
                                  input=f"{PASSWORD}\n")
        self.assertNotEqual(duplicate.exit_code, 0)

    def test_create_admin_enforces_the_password_policy(self) -> None:
        result = self.app.test_cli_runner().invoke(
            args=["users", "create-admin", "--email", "weak@example.com", "--password-stdin"], input="short\n"
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 0)

    def test_reset_link_is_printed_once_and_works(self) -> None:
        self.user("locked-out@example.com")
        result = self.app.test_cli_runner().invoke(args=["users", "reset-link", "locked-out@example.com"])
        self.assertEqual(result.exit_code, 0, result.output)
        token = result.output.split("#token=", 1)[1].split()[0]
        response = self.browser().post("/api/auth/password/reset", {"token": token, "password": pg.OTHER_PASSWORD})
        self.assertEqual(response.status_code, 200)

    def test_cleanup_is_a_dry_run_unless_confirmed(self) -> None:
        browser = self.user("tidy@example.com")
        browser.logout()
        pg.execute("UPDATE user_sessions SET revoked_at = now() - interval '40 days', "
                   "created_at = now() - interval '41 days', expires_at = now() - interval '40 days'")
        runner = self.app.test_cli_runner()
        dry = runner.invoke(args=["auth", "cleanup"])
        self.assertIn("Dry run: 1 session(s)", dry.output)
        self.assertEqual(pg.scalar("SELECT count(*) FROM user_sessions"), 1)
        done = runner.invoke(args=["auth", "cleanup", "--yes"])
        self.assertIn("Deleted 1 session(s)", done.output)
        self.assertEqual(pg.scalar("SELECT count(*) FROM user_sessions"), 0)
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 1)
        self.assertGreater(pg.scalar("SELECT count(*) FROM audit_events"), 0)


if __name__ == "__main__":
    unittest.main()
