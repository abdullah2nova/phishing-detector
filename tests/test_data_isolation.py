"""Data isolation between users (opt-in PostgreSQL integration tests).

A user sees only their own analyses -- in history, statistics and record
lookups -- no matter which IDs they try. Legacy (unowned) records stay
hidden from ordinary users. Wider views need explicit permissions and
leave an audit trail.
"""

from __future__ import annotations

import unittest
import uuid
from unittest.mock import patch

import pg_support as pg
from pg_support import BENIGN_MESSAGE, PHISHING_MESSAGE, AuthTestConfig, IdentityTestCase, requires_postgres
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.services.threat_classifier import classify_message


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    pg.dispose()


@requires_postgres
@patch.dict("os.environ", {"ANTHROPIC_API_KEY": ""})
class TestUserIsolation(IdentityTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.alice = self.user("alice@example.com")
        self.bob = self.user("bob@example.com")
        self.alice_record = self.alice.post("/api/analyze", {"message": PHISHING_MESSAGE}).get_json()
        self.alice.post("/api/url-check", {"url": "http://paypa1-secure-login.top/verify"})
        self.bob_record = self.bob.post("/api/analyze", {"message": BENIGN_MESSAGE}).get_json()
        self.legacy_id = self._add_legacy_record()

    def _add_legacy_record(self) -> str:
        """A record from before accounts existed (no owner), as the workspace wrote it."""
        record = classify_message("Legacy note from the single-analyst era.")
        pg.add_legacy_record(record)  # legacy: nobody's
        return record.id

    def test_new_analyses_belong_to_their_author(self) -> None:
        owner = pg.scalar("SELECT u.email FROM analyses a JOIN users u ON u.id = a.user_id WHERE a.id = :id",
                          id=uuid.UUID(self.alice_record["id"]))
        self.assertEqual(owner, "alice@example.com")
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses WHERE user_id IS NULL"), 1)

    def test_history_lists_only_the_callers_records(self) -> None:
        alice = self.alice.get("/api/history").get_json()
        bob = self.bob.get("/api/history").get_json()
        self.assertEqual(alice["total"], 2)
        self.assertEqual(bob["total"], 1)
        self.assertEqual([item["id"] for item in bob["results"]], [self.bob_record["id"]])
        self.assertNotIn(self.bob_record["id"], {item["id"] for item in alice["results"]})
        self.assertNotIn(self.legacy_id, {item["id"] for item in alice["results"] + bob["results"]})

    def test_search_and_filters_cannot_reach_other_users(self) -> None:
        for query in ("q=quarterly", "q=Legacy", "type=message&level=LOW", "q=%25"):
            with self.subTest(query=query):
                self.assertEqual(self.alice.get(f"/api/history?{query}").get_json()["total"], 0)

    def test_statistics_count_only_the_callers_records(self) -> None:
        alice = self.alice.get("/api/stats").get_json()
        bob = self.bob.get("/api/stats").get_json()
        self.assertEqual(alice["total_analyzed"], 2)
        self.assertEqual(bob["total_analyzed"], 1)
        self.assertEqual(bob["by_type"]["url"]["total"], 0)
        self.assertEqual(bob["urls_analyzed"], 0)
        self.assertEqual(bob["message_patterns"], [])
        self.assertEqual(sum(day["total"] for day in bob["timeline"]["series"]), 1)
        self.assertGreater(alice["urls_analyzed"], 0)

    def test_records_of_other_users_are_indistinguishable_from_missing_ones(self) -> None:
        own = self.alice.get(f"/api/history/{self.alice_record['id']}")
        self.assertEqual(own.status_code, 200)
        self.assertEqual(own.get_json()["message"], PHISHING_MESSAGE)

        someone_elses = self.alice.get(f"/api/history/{self.bob_record['id']}")
        legacy = self.alice.get(f"/api/history/{self.legacy_id}")
        missing = self.alice.get(f"/api/history/{uuid.uuid4().hex}")
        for response in (someone_elses, legacy, missing):
            self.assertEqual(response.status_code, 404)
            self.assertEqual(response.get_json()["error"], missing.get_json()["error"])

    def test_manipulated_ids_and_scopes_do_not_widen_access(self) -> None:
        dashed = str(uuid.UUID(self.bob_record["id"]))
        for path in (f"/api/history/{dashed}", f"/api/history/{self.bob_record['id'].upper()}",
                     "/api/history/' OR '1'='1", "/api/history/..%2F..%2Fadmin"):
            with self.subTest(path=path):
                self.assertEqual(self.alice.get(path).status_code, 404)
        for query in ("scope=all", "scope=legacy", "scope=ALL", "user_id=" + self.bob_record["id"]):
            with self.subTest(query=query):
                response = self.alice.get(f"/api/history?{query}")
                if query.startswith("user_id"):
                    self.assertEqual(response.get_json()["total"], 2)  # unknown params are ignored, scope stays "mine"
                else:
                    self.assertEqual(response.status_code, 403)
        self.assertEqual(self.alice.get("/api/history?scope=everything").status_code, 400)
        self.assertEqual(self.alice.get("/api/stats?scope=all").status_code, 403)


@requires_postgres
@patch.dict("os.environ", {"ANTHROPIC_API_KEY": ""})
class TestWiderViews(IdentityTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.member = self.user("member@example.com")
        self.member_record = self.member.post("/api/analyze", {"message": PHISHING_MESSAGE}).get_json()
        record = classify_message(BENIGN_MESSAGE)
        pg.add_legacy_record(record)  # legacy: nobody's
        self.legacy_id = record.id

    def test_analysts_see_global_counts_but_no_content(self) -> None:
        analyst = self.user("analyst@example.com", role="analyst")
        stats = analyst.get("/api/stats?scope=all").get_json()
        self.assertEqual(stats["total_analyzed"], 2)
        self.assertEqual(analyst.get("/api/history?scope=all").status_code, 403)
        self.assertEqual(analyst.get(f"/api/history/{self.member_record['id']}").status_code, 404)

    def test_administrators_can_review_everything_and_are_audited(self) -> None:
        admin = self.user("admin@example.com", role="admin")
        self.assertEqual(admin.get("/api/history").get_json()["total"], 0)  # "mine" is still the default
        everything = admin.get("/api/history?scope=all").get_json()
        legacy = admin.get("/api/history?scope=legacy").get_json()
        self.assertEqual(everything["total"], 2)
        self.assertEqual([item["id"] for item in legacy["results"]], [self.legacy_id])
        self.assertEqual(admin.get(f"/api/history/{self.member_record['id']}").status_code, 200)

        audited = pg.scalar("SELECT count(*) FROM audit_events WHERE action = 'history.read_all'")
        self.assertEqual(audited, 3)

    def test_suspending_a_user_keeps_their_history(self) -> None:
        admin = self.user("admin@example.com", role="admin")
        member_id = self.user_id("member@example.com")
        admin.post(f"/api/admin/users/{member_id}/suspend")
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses WHERE user_id = :id", id=uuid.UUID(member_id)), 1)
        self.assertEqual(admin.get(f"/api/history/{self.member_record['id']}").status_code, 200)

    def test_accounts_with_history_cannot_be_deleted_at_the_database_level(self) -> None:
        with self.assertRaises(IntegrityError) as ctx:
            pg.execute("DELETE FROM users WHERE email = 'member@example.com'")
        self.assertEqual(ctx.exception.orig.sqlstate, "23503")  # foreign_key_violation (RESTRICT)
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses"), 2)


@requires_postgres
@patch.dict("os.environ", {"ANTHROPIC_API_KEY": ""})
class TestLocalWorkspace(IdentityTestCase):
    """Switching sign-in off must not expose what signed-in users stored."""

    class LocalConfig(AuthTestConfig):
        AUTH_ENABLED = False

    def test_local_mode_sees_only_unowned_records(self) -> None:
        member = self.user("member@example.com")
        member.post("/api/analyze", {"message": PHISHING_MESSAGE})

        local = create_app(self.LocalConfig)
        self.addCleanup(local.extensions["database"].dispose)
        client = local.test_client()
        created = client.post("/api/analyze", json={"message": BENIGN_MESSAGE}).get_json()
        history = client.get("/api/history").get_json()
        self.assertEqual([item["id"] for item in history["results"]], [created["id"]])
        self.assertEqual(client.get("/api/stats").get_json()["total_analyzed"], 1)
        self.assertIsNone(pg.scalar("SELECT user_id FROM analyses WHERE id = :id", id=uuid.UUID(created["id"])))
        self.assertEqual(client.get("/api/history?scope=all").status_code, 400)

        # And the signed-in member still sees only their own record.
        self.assertEqual(member.get("/api/history").get_json()["total"], 1)


if __name__ == "__main__":
    unittest.main()
