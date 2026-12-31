"""SOC API and real PostgreSQL isolation, including concurrent claims."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID

from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

import pg_support as pg
from pg_support import IdentityTestCase, requires_postgres, requires_runtime_role


def setUpModule():
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule():
    pg.dispose()


class SocConfig(pg.AuthTestConfig):
    ENABLE_SOC_INCIDENTS = True


@requires_postgres
class TestSocIncidents(IdentityTestCase):
    config = SocConfig

    def setUp(self):
        super().setUp()
        self.owner = self.user("owner@example.com")
        self.other = self.user("other@example.com")
        self.analyst = self.user("analyst@example.com", role="analyst")
        response = self.owner.post("/api/analyze", {"message": "Private SOC test message, do not copy."})
        self.assertEqual(response.status_code, 200, response.get_json())
        self.analysis = response.get_json()["id"]

    def create(self):
        response = self.owner.post("/api/incidents", {"analysis_id": self.analysis})
        self.assertEqual(response.status_code, 201, response.get_json())
        return response.get_json()["id"]

    def test_lifecycle_and_minimal_metadata(self):
        incident = self.create()
        path = f"/api/incidents/{incident}"
        duplicate = self.owner.post("/api/incidents", {"analysis_id": self.analysis})
        self.assertEqual(duplicate.status_code, 200, duplicate.get_json())
        self.assertEqual(duplicate.get_json()["id"], incident)
        view = self.analyst.get("/api/incidents?scope=queue").get_json()["results"][0]
        self.assertIsNone(view["analysis_id"])
        self.assertEqual(view["status"], "open")
        self.assertNotIn("input_text", view)
        self.assertNotIn("result", view)
        self.assertEqual(self.analyst.get(f"/api/history/{self.analysis}").status_code, 404)
        owner_detail = self.owner.get(path).get_json()["investigation"]
        self.assertEqual(owner_detail["basis"], "message_contribution")
        reviewer_detail = self.analyst.get(path).get_json()["investigation"]
        self.assertEqual(reviewer_detail["basis"], "metadata_only")
        self.assertEqual(reviewer_detail["signals"], [])
        self.assertIsNone(reviewer_detail["rules_score"])
        admin = self.user("investigation-admin@example.com", role="admin")
        self.assertEqual(admin.get(path).get_json()["investigation"]["basis"], "metadata_only")
        claimed = self.analyst.post(path + "/transition", {"action": "claim", "version": 1})
        self.assertEqual(claimed.status_code, 200, claimed.get_json())
        self.assertTrue(claimed.get_json()["assigned_to_me"])
        stale = self.analyst.post(path + "/transition", {"action": "release", "version": 1})
        self.assertEqual(stale.status_code, 409)
        released = self.analyst.post(path + "/transition", {"action": "release", "version": 2})
        self.assertEqual(released.status_code, 200, released.get_json())
        claimed_again = self.analyst.post(path + "/transition", {"action": "claim", "version": 3})
        self.assertEqual(claimed_again.status_code, 200, claimed_again.get_json())
        closed = self.analyst.post(path + "/transition", {"action": "close", "version": 4, "resolution": "inconclusive"})
        self.assertEqual(closed.status_code, 200, closed.get_json())
        detail = self.owner.get(path).get_json()
        self.assertEqual(detail["status"], "closed")
        self.assertEqual(detail["resolution"], "inconclusive")
        self.assertEqual(detail["investigation"]["feedback_state"], "inconclusive")
        self.assertEqual(detail["investigation"]["comparison"], "inconclusive_review")
        self.assertEqual([event["action"] for event in detail["events"]],
                         ["created", "claimed", "released", "claimed", "closed"])
        self.assertEqual([event["version"] for event in detail["events"]], [1, 2, 3, 4, 5])
        self.assertTrue(detail["events"][0]["actor_is_me"])
        self.assertFalse(detail["events"][-1]["actor_is_me"])
        self.assertNotIn("Private SOC test message", str(detail))
        self.assertEqual(self.analyst.post(path + "/transition", {"action": "release", "version": 5}).status_code, 409)

    def test_access_and_validation(self):
        incident = self.create()
        path = f"/api/incidents/{incident}"
        self.assertEqual(self.app.test_client().get(path).status_code, 401)
        self.assertEqual(self.other.get(path).status_code, 404)
        self.assertEqual(self.other.post("/api/incidents", {"analysis_id": self.analysis}).status_code, 404)
        self.assertEqual(self.owner.get("/api/incidents?scope=queue").status_code, 403)
        self.assertEqual(self.owner.post(path + "/transition", {"action": "claim", "version": 1}).status_code, 403)
        self.assertEqual(self.analyst.post(path + "/transition", {"action": "close", "version": 1, "resolution": "benign"}).status_code, 409)
        self.assertEqual(self.analyst.post(path + "/transition", {"action": "claim", "version": True}).status_code, 400)
        self.assertEqual(self.analyst.post(path + "/transition", {"action": "claim", "version": 1, "assignee_id": "fake"}).status_code, 400)
        self.assertEqual(self.analyst.client.post(path + "/transition", json={"action": "claim", "version": 1}).status_code, 403)
        self.assertEqual(self.analyst.get("/api/incidents?scope=all").status_code, 403)
        self.assertEqual(self.analyst.get("/api/incidents?limit=500").status_code, 400)

    def test_reports_scope_counts_and_first_claim_timing(self):
        incident = self.create()
        path = f"/api/incidents/{incident}/transition"
        report = "/api/incidents/report"
        mine = self.owner.get(report + "?scope=mine&days=7")
        self.assertEqual(mine.status_code, 200, mine.get_json())
        data = mine.get_json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["status_counts"], {"open": 1, "in_review": 0, "closed": 0})
        self.assertEqual(sum(data["risk_counts"].values()), 1)
        self.assertEqual(data["claimed_sample"], 0)
        self.assertIsNone(data["mean_claim_seconds"])
        self.assertIsNone(data["mean_close_seconds"])
        self.assertEqual(self.other.get(report).get_json()["total"], 0)
        self.assertEqual(self.owner.get(report + "?scope=all").status_code, 403)
        self.assertEqual(self.analyst.get(report + "?scope=all").status_code, 403)
        self.assertEqual(self.app.test_client().get(report).status_code, 401)
        for query in ("?days=0", "?days=365", "?days=abc", "?scope=unknown"):
            self.assertEqual(self.owner.get(report + query).status_code, 400)
        self.assertEqual(self.analyst.get(report + "?scope=queue").get_json()["total"], 1)

        self.assertEqual(self.analyst.post(path, {"action": "claim", "version": 1}).status_code, 200)
        self.assertEqual(self.analyst.post(path, {"action": "release", "version": 2}).status_code, 200)
        self.assertEqual(self.analyst.post(path, {"action": "claim", "version": 3}).status_code, 200)
        self.assertEqual(self.analyst.post(path, {"action": "close", "version": 4,
                                                "resolution": "benign"}).status_code, 200)
        data = self.analyst.get(report + "?scope=assigned&days=30").get_json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["status_counts"]["closed"], 1)
        self.assertEqual(data["resolution_counts"]["benign"], 1)
        monitor = data["review_monitor"]
        risk = next(key for key, count in data["risk_counts"].items() if count)
        self.assertEqual(monitor["matrix"][risk]["benign"], 1)
        self.assertEqual(monitor["conclusive"], 1)
        self.assertEqual(monitor["contrast_flags"], int(risk == "HIGH"))
        self.assertEqual(monitor["medium_conclusive"], int(risk == "MEDIUM"))
        outsider_monitor = self.other.get(report).get_json()["review_monitor"]
        self.assertEqual(sum(sum(row.values()) for row in outsider_monitor["matrix"].values()), 0)
        self.assertEqual(data["claimed_sample"], 1)  # two claims, one case
        self.assertEqual(data["closed_sample"], 1)
        self.assertGreaterEqual(data["mean_claim_seconds"], 0)
        self.assertGreaterEqual(data["mean_close_seconds"], data["mean_claim_seconds"])
        self.assertNotIn(self.analysis, str(data))
        self.assertNotIn("Private SOC test message", str(data))
        self.assertEqual(self.analyst.get(report + "?scope=queue").get_json()["total"], 0)
        self.assertEqual(self.other.get(report).get_json()["total"], 0)
        admin = self.user("report-admin@example.com", role="admin")
        self.assertEqual(admin.get(report + "?scope=all&days=90").get_json()["total"], 1)

    def test_owner_url_explanation_does_not_return_raw_destination(self):
        response = self.owner.post("/api/url-check", {"url": "http://192.0.2.1/login?ref=PRIVATE-SOC-MARKER"})
        self.assertEqual(response.status_code, 200, response.get_json())
        case = self.owner.post("/api/incidents", {"analysis_id": response.get_json()["id"]})
        self.assertEqual(case.status_code, 201, case.get_json())
        detail = self.owner.get("/api/incidents/" + case.get_json()["id"]).get_json()
        guidance = detail["investigation"]
        self.assertEqual(guidance["basis"], "url_strength")
        self.assertTrue(guidance["signals"])
        self.assertNotIn("PRIVATE-SOC-MARKER", str(detail))
        self.assertNotIn("192.0.2.1", str(detail))

    def test_risk_filter_and_priority_order(self):
        self.create()
        response = self.owner.post("/api/analyze", {"message": "URGENT verify your account now at http://example.test/login"})
        self.assertEqual(response.status_code, 200, response.get_json())
        second = self.owner.post("/api/incidents", {"analysis_id": response.get_json()["id"]})
        self.assertEqual(second.status_code, 201, second.get_json())
        results = self.owner.get("/api/incidents?order=priority").get_json()["results"]
        self.assertEqual(len(results), 2)
        risk_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        def rank(row):
            return risk_rank[row["risk_level"]], -row["score"]

        self.assertEqual([rank(row) for row in results], sorted(rank(row) for row in results))
        risk = results[0]["risk_level"]
        filtered = self.owner.get("/api/incidents?risk=" + risk).get_json()["results"]
        self.assertTrue(filtered)
        self.assertTrue(all(row["risk_level"] == risk for row in filtered))
        for query in ("?risk=unknown", "?order=score%20DESC", "?order=unknown"):
            self.assertEqual(self.owner.get("/api/incidents" + query).status_code, 400)
        self.assertEqual(self.other.get("/api/incidents?order=priority").get_json()["results"], [])

    def test_competing_analysts_one_claim(self):
        incident = self.create()
        path = f"/api/incidents/{incident}"
        second = self.user("second@example.com", role="analyst")
        barrier = Barrier(2)

        def claim(browser):
            barrier.wait(timeout=10)
            return browser.post(path + "/transition", {"action": "claim", "version": 1}).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(claim, [self.analyst, second]))
        self.assertEqual(statuses.count(200), 1, statuses)
        self.assertTrue(all(status in (200, 404, 409) for status in statuses), statuses)
        detail = self.owner.get(path).get_json()
        self.assertEqual([event["action"] for event in detail["events"]], ["created", "claimed"])
        self.assertEqual(detail["version"], 2)

    def test_flag_off_keeps_incidents_unavailable(self):
        self.use_config(pg.AuthTestConfig)
        # Session remains valid in the fresh application; the route is absent.
        self.assertNotIn("soc_enabled", self.app.test_client().get("/api/auth/session").get_json())
        self.assertFalse(any(rule.rule.startswith("/api/incidents") for rule in self.app.url_map.iter_rules()))

    @requires_runtime_role
    def test_maintenance_backup_reads_cases_only_as_owner(self):
        self.create()
        self.assertEqual(pg.scalar("SELECT count(*) FROM soc_incidents"), 1)
        self.assertEqual(pg.scalar("SELECT count(*) FROM soc_incident_events"), 1)
        engine = create_engine(pg.RUNTIME_DATABASE_URL, poolclass=NullPool, hide_parameters=True)
        try:
            with engine.begin() as connection:
                connection.execute(text("SELECT set_config('phishguard.access', 'maintenance', true)"))
                self.assertEqual(connection.execute(text("SELECT count(*) FROM soc_incidents")).scalar(), 0)
                self.assertEqual(connection.execute(text("SELECT count(*) FROM soc_incident_events")).scalar(), 0)
        finally:
            engine.dispose()

    def test_source_purge_removes_incident_and_timeline(self):
        incident = self.create()
        pg.execute("DELETE FROM analyses WHERE id = :id", id=UUID(self.analysis))
        self.assertEqual(self.owner.get(f"/api/incidents/{incident}").status_code, 404)


@requires_runtime_role
class TestSocPrivileges(IdentityTestCase):
    config = SocConfig

    def test_runtime_cannot_forge_or_modify_events(self):
        engine = create_engine(pg.RUNTIME_DATABASE_URL, poolclass=NullPool, hide_parameters=True)
        try:
            with engine.connect() as connection:
                self.assertEqual(connection.execute(text("SELECT count(*) FROM soc_incidents")).scalar(), 0)
                self.assertEqual(connection.execute(text("SELECT count(*) FROM soc_incident_events")).scalar(), 0)
                for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
                    self.assertFalse(connection.execute(text(
                        "SELECT has_table_privilege(current_user, 'soc_incident_events', :p)"
                    ), {"p": privilege}).scalar())
                self.assertFalse(connection.execute(text(
                    "SELECT has_column_privilege(current_user, 'soc_incidents', 'owner_id', 'UPDATE')"
                )).scalar())
        finally:
            engine.dispose()
