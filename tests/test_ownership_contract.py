"""R15: the history store's ownership contract, and every path to analysis records.

The first half needs no server. It pins the store interface (no default owner
anywhere, nothing but an explicit ``OwnerScope`` accepted), the scope type
itself, and two architecture rules checked over the source tree: only the
access layer hands out wide scopes, and only the expected modules touch the
store. The second half runs against PostgreSQL and attacks the API directly
(BOLA/IDOR on read, modify and delete) as an ordinary user, an analyst and an
administrator.
"""

from __future__ import annotations

import ast
import inspect
import os
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import pg_support as pg
from pg_support import BENIGN_MESSAGE, PHISHING_MESSAGE, IdentityTestCase, requires_postgres

from app import create_app
from app.db.history_repository import PostgresHistoryStore
from app.services.history_service import (
    EVERYONE,
    NIL_UUID,
    UNOWNED,
    InMemoryHistoryStore,
    OwnerScope,
    save_to_history,
)
from app.services.threat_classifier import classify_message
from config import TestingConfig

APP_DIR = Path(__file__).resolve().parents[1] / "app"
STORE_CLASSES = (InMemoryHistoryStore, PostgresHistoryStore)
READ_METHODS = ("query", "stats", "recent", "get")
NOT_A_SCOPE = (None, "", "all", "mine", uuid.uuid4(), str(uuid.uuid4()), 0, {"kind": "all"})


def _relative(path: Path) -> str:
    return path.relative_to(APP_DIR.parent).as_posix()


def _python_sources() -> list[tuple[str, ast.Module]]:
    return [(_relative(path), ast.parse(path.read_text(encoding="utf-8"))) for path in sorted(APP_DIR.rglob("*.py"))]


class TestOwnerScopeType(unittest.TestCase):
    def test_a_user_scope_needs_a_real_user_id(self) -> None:
        for bad in (None, "", "   ", str(uuid.uuid4()), uuid.uuid4().hex, 42, NIL_UUID):
            with self.subTest(user_id=bad), self.assertRaises(ValueError):
                OwnerScope.owned_by(bad)  # type: ignore[arg-type]

    def test_unknown_kinds_and_misplaced_user_ids_are_refused(self) -> None:
        for kind, user_id in (("root", None), ("", None), ("ALL", None), ("all", uuid.uuid4()),
                              ("unowned", uuid.uuid4()), ("user", None)):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                OwnerScope(kind, user_id)

    def test_scopes_admit_exactly_what_they_say(self) -> None:
        alice, bob = uuid.uuid4(), uuid.uuid4()
        mine = OwnerScope.owned_by(alice)
        self.assertTrue(mine.admits(alice))
        self.assertFalse(mine.admits(bob))
        self.assertFalse(mine.admits(None))  # legacy records are never "mine"
        self.assertTrue(UNOWNED.admits(None))
        self.assertFalse(UNOWNED.admits(alice))
        self.assertTrue(all(EVERYONE.admits(owner) for owner in (alice, bob, None)))


class TestStoreInterface(unittest.TestCase):
    """Both implementations: no default owner, on any read or write."""

    def test_no_read_method_has_a_default_owner(self) -> None:
        for store_class in STORE_CLASSES:
            for name in READ_METHODS:
                with self.subTest(store=store_class.__name__, method=name):
                    parameter = inspect.signature(getattr(store_class, name)).parameters["owner"]
                    self.assertIs(parameter.default, inspect.Parameter.empty)
                    self.assertIs(parameter.kind, inspect.Parameter.KEYWORD_ONLY)

    def test_every_write_must_name_its_owner(self) -> None:
        for function in (InMemoryHistoryStore.add, PostgresHistoryStore.add, save_to_history):
            with self.subTest(function=function.__qualname__):
                parameter = inspect.signature(function).parameters["owner_id"]
                self.assertIs(parameter.default, inspect.Parameter.empty)


class TestInMemoryStoreContract(unittest.TestCase):
    def setUp(self) -> None:
        self.store = InMemoryHistoryStore()
        self.alice, self.bob = uuid.uuid4(), uuid.uuid4()
        self.alice_record = classify_message(PHISHING_MESSAGE)
        self.bob_record = classify_message(BENIGN_MESSAGE)
        self.legacy_record = classify_message("A note from before accounts existed.")
        self.store.add(self.alice_record, owner_id=self.alice)
        self.store.add(self.bob_record, owner_id=self.bob)
        self.store.add(self.legacy_record, owner_id=None)

    def test_reads_without_an_owner_fail_instead_of_returning_everything(self) -> None:
        record_id = uuid.UUID(self.bob_record.id)
        with self.assertRaises(TypeError):
            self.store.query()  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            self.store.stats()  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            self.store.recent()  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            self.store.get(record_id)  # type: ignore[call-arg]

    def test_anything_but_an_owner_scope_is_refused(self) -> None:
        record_id = uuid.UUID(self.bob_record.id)
        for bad in NOT_A_SCOPE:
            with self.subTest(owner=bad):
                for call in (lambda: self.store.query(owner=bad), lambda: self.store.stats(owner=bad),
                             lambda: self.store.recent(owner=bad), lambda: self.store.get(record_id, owner=bad)):
                    with self.assertRaises(TypeError):
                        call()

    def test_writes_refuse_a_missing_or_malformed_owner(self) -> None:
        record = classify_message(BENIGN_MESSAGE)
        with self.assertRaises(TypeError):
            self.store.add(record)  # type: ignore[call-arg]
        for bad in ("", "alice", str(self.alice), NIL_UUID, 7):
            with self.subTest(owner_id=bad), self.assertRaises(TypeError):
                self.store.add(record, owner_id=bad)  # type: ignore[arg-type]
        self.assertEqual(self.store.query(owner=EVERYONE)[1], 3)  # nothing slipped in

    def test_each_scope_sees_only_its_records(self) -> None:
        def ids(owner: OwnerScope) -> set[str]:
            return {item.id for item in self.store.query(owner=owner)[0]}

        self.assertEqual(ids(OwnerScope.owned_by(self.alice)), {self.alice_record.id})
        self.assertEqual(ids(OwnerScope.owned_by(self.bob)), {self.bob_record.id})
        self.assertEqual(ids(UNOWNED), {self.legacy_record.id})
        self.assertEqual(len(ids(EVERYONE)), 3)
        self.assertEqual(ids(OwnerScope.owned_by(uuid.uuid4())), set())

    def test_lookup_by_id_and_statistics_respect_the_scope(self) -> None:
        alice = OwnerScope.owned_by(self.alice)
        self.assertIsNone(self.store.get(uuid.UUID(self.bob_record.id), owner=alice))
        self.assertIsNone(self.store.get(uuid.UUID(self.legacy_record.id), owner=alice))
        self.assertIsNotNone(self.store.get(uuid.UUID(self.alice_record.id), owner=alice))
        self.assertEqual(self.store.stats(owner=alice)["total_analyzed"], 1)
        self.assertEqual(self.store.stats(owner=UNOWNED)["total_analyzed"], 1)
        self.assertEqual(self.store.recent(owner=alice)[0].id, self.alice_record.id)


class TestArchitectureRules(unittest.TestCase):
    """Source-level guards, so a future route cannot quietly widen access."""

    WIDE_SCOPE_MODULES = {"app/services/history_service.py", "app/auth/access.py"}
    STORE_MODULES = {
        "app/__init__.py",                 # creates the store
        "app/services/history_service.py", # defines it; save_to_history
        "app/db/cli.py",                   # operator retention purge (age-based, CLI only)
        "app/routes/history_routes.py",
        "app/routes/stats_routes.py",
    }

    def test_only_the_access_layer_hands_out_wide_scopes(self) -> None:
        offenders = []
        for module, tree in _python_sources():
            if module in self.WIDE_SCOPE_MODULES or module == "app/db/history_repository.py":
                continue
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Name):
                    names.append(node.id)
                elif isinstance(node, ast.alias):
                    names.append(node.asname or node.name)
                elif isinstance(node, ast.Attribute):
                    names.append(node.attr)
                if {"EVERYONE", "UNOWNED"} & set(names):
                    offenders.append(f"{module}:{getattr(node, 'lineno', '?')}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "OwnerScope":
                    offenders.append(f"{module}:{node.lineno} builds an OwnerScope directly")
        self.assertEqual(offenders, [], "Wide history scopes must come from app/auth/access.py")

    def test_only_known_modules_reach_the_history_store(self) -> None:
        reaching = set()
        for module, tree in _python_sources():
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id in {"get_history_store", "save_to_history"}:
                    reaching.add(module)
                if isinstance(node, ast.Constant) and node.value == "history_store":
                    reaching.add(module)
        writers = {"app/routes/analyze_routes.py", "app/routes/url_routes.py"}
        self.assertEqual(reaching - writers, self.STORE_MODULES,
                         "A new module touches the history store: give it an owner scope and an isolation test.")

    def test_route_reads_always_pass_an_owner(self) -> None:
        for module, tree in _python_sources():
            if not module.startswith("app/routes/"):
                continue
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                    continue
                target = node.func.value
                is_store = (isinstance(target, ast.Call) and getattr(target.func, "id", None) == "get_history_store") \
                    or (isinstance(target, ast.Name) and target.id == "store")
                if is_store and node.func.attr in READ_METHODS:
                    with self.subTest(module=module, line=node.lineno):
                        self.assertIn("owner", {keyword.arg for keyword in node.keywords})


class _LocalConfig(TestingConfig):
    AUTH_ENABLED = False


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestLocalWorkspaceOwnership(unittest.TestCase):
    """Sign-in off: analyses are unowned, and no route offers a wider view."""

    def setUp(self) -> None:
        self.app = create_app(_LocalConfig)
        self.client = self.app.test_client()

    def test_local_analyses_are_stored_unowned_and_listed(self) -> None:
        self.assertEqual(self.client.post("/api/analyze", json={"message": BENIGN_MESSAGE}).status_code, 200)
        store = self.app.extensions["history_store"]
        self.assertEqual(store.query(owner=UNOWNED)[1], 1)
        self.assertEqual(self.client.get("/api/history").get_json()["total"], 1)

    def test_wider_scopes_need_sign_in(self) -> None:
        for path in ("/api/history?scope=all", "/api/history?scope=legacy", "/api/stats?scope=all"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 400)


# -- PostgreSQL: the real store and the real routes -----------------------------------


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    pg.dispose()


@requires_postgres
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestPostgresStoreContract(IdentityTestCase):
    def test_reads_without_a_valid_scope_fail_before_any_query(self) -> None:
        store = self.app.extensions["history_store"]
        record = classify_message(BENIGN_MESSAGE)
        pg.add_legacy_record(record)
        record_id = uuid.UUID(record.id)
        with self.assertRaises(TypeError):
            store.query()  # type: ignore[call-arg]
        with self.assertRaises(TypeError):
            store.stats()  # type: ignore[call-arg]
        for bad in NOT_A_SCOPE:
            with self.subTest(owner=bad):
                for call in (lambda: store.query(owner=bad), lambda: store.stats(owner=bad),
                             lambda: store.recent(owner=bad), lambda: store.get(record_id, owner=bad)):
                    with self.assertRaises(TypeError):
                        call()

    def test_writes_refuse_a_missing_or_malformed_owner(self) -> None:
        store = self.app.extensions["history_store"]
        with self.assertRaises(TypeError):
            store.add(classify_message(BENIGN_MESSAGE))  # type: ignore[call-arg]
        for bad in ("", str(uuid.uuid4()), NIL_UUID):
            with self.subTest(owner_id=bad), self.assertRaises(TypeError):
                store.add(classify_message(BENIGN_MESSAGE), owner_id=bad)  # type: ignore[arg-type]
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses"), 0)

    def test_signed_in_analyses_always_record_their_author(self) -> None:
        member = self.user("author@example.com")
        member.post("/api/analyze", {"message": BENIGN_MESSAGE})
        member.post("/api/url-check", {"url": "http://192.168.0.7/login"})
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses WHERE user_id IS NULL"), 0)
        self.assertEqual(pg.scalar("SELECT count(DISTINCT user_id) FROM analyses"), 1)

    def test_with_accounts_on_a_missing_principal_never_means_unowned(self) -> None:
        from app.auth.access import analysis_owner_id
        from app.auth.errors import AuthenticationRequired

        with self.app.test_request_context("/api/analyze", method="POST"):
            with self.assertRaises(AuthenticationRequired):
                analysis_owner_id()


@requires_postgres
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestRecordAccessThroughTheApi(IdentityTestCase):
    """BOLA/IDOR: read, modify and delete, by role."""

    MUTATIONS = ("put", "patch", "delete")

    def setUp(self) -> None:
        super().setUp()
        self.alice = self.user("alice@example.com")
        self.bob = self.user("bob@example.com")
        self.alice_record = self.alice.post("/api/analyze", {"message": PHISHING_MESSAGE}).get_json()["id"]
        self.bob_record = self.bob.post("/api/analyze", {"message": BENIGN_MESSAGE}).get_json()["id"]
        legacy = classify_message("Legacy record, nobody's.")
        pg.add_legacy_record(legacy)
        self.legacy_record = legacy.id

    def _mutate(self, browser, method: str, path: str):
        return getattr(browser, method)(path)

    def _record_count(self) -> int:
        return pg.scalar("SELECT count(*) FROM analyses")

    def test_nobody_can_modify_or_delete_analyses_through_the_api(self) -> None:
        admin = self.user("admin@example.com", role="admin")
        analyst = self.user("analyst@example.com", role="analyst")
        targets = (self.alice_record, self.bob_record, self.legacy_record, uuid.uuid4().hex)
        for who, browser in (("alice", self.alice), ("analyst", analyst), ("admin", admin)):
            for record in targets:
                for method in self.MUTATIONS:
                    with self.subTest(who=who, record=record, method=method):
                        # 405 whether or not the record exists or belongs to the caller.
                        self.assertEqual(self._mutate(browser, method, f"/api/history/{record}").status_code, 405)
            for method in self.MUTATIONS:
                with self.subTest(who=who, collection=method):
                    self.assertEqual(self._mutate(browser, method, "/api/history").status_code, 405)
        self.assertEqual(self._record_count(), 3)
        self.assertEqual(
            pg.scalar("SELECT input_text FROM analyses WHERE id = :id", id=uuid.UUID(self.bob_record)),
            BENIGN_MESSAGE,
        )

    def test_reading_someone_elses_record_looks_exactly_like_a_missing_one(self) -> None:
        responses = {
            name: self.alice.get(f"/api/history/{record}")
            for name, record in (("bob", self.bob_record), ("legacy", self.legacy_record),
                                 ("missing", uuid.uuid4().hex))
        }
        bodies = {name: response.get_json()["error"] for name, response in responses.items()}
        for name, response in responses.items():
            with self.subTest(record=name):
                self.assertEqual(response.status_code, 404)
                self.assertEqual({k: v for k, v in bodies[name].items()}, bodies["missing"])
        self.assertEqual(self.alice.get(f"/api/history/{self.alice_record}").status_code, 200)

    def test_signed_out_callers_get_401_not_a_hint(self) -> None:
        anonymous = self.browser()
        for record in (self.alice_record, uuid.uuid4().hex):
            self.assertEqual(anonymous.get(f"/api/history/{record}").status_code, 401)
        self.assertEqual(anonymous.get("/api/history").status_code, 401)
        self.assertEqual(anonymous.get("/api/stats").status_code, 401)

    def test_scope_spellings_cannot_sneak_past_the_permission_check(self) -> None:
        for value in ("ALL", " all ", "Legacy", "all%00", "everyone", "mine,all", "*"):
            with self.subTest(scope=value):
                status = self.alice.get(f"/api/history?scope={value}").status_code
                self.assertIn(status, (400, 403))
        self.assertEqual(self.alice.get("/api/stats?scope=ALL").status_code, 403)
        self.assertEqual(pg.scalar("SELECT count(*) FROM audit_events WHERE action = 'history.read_all'"), 0)

    def test_user_statistics_never_include_other_or_legacy_evidence(self) -> None:
        alice_stats = self.alice.get("/api/stats").get_json()
        bob_stats = self.bob.get("/api/stats").get_json()
        self.assertEqual(alice_stats["total_analyzed"], 1)
        self.assertEqual(bob_stats["total_analyzed"], 1)
        # Alice's phishing message carries tactics and a scored URL; none of it reaches Bob.
        self.assertTrue(alice_stats["message_patterns"])
        self.assertEqual(bob_stats["message_patterns"], [])
        self.assertEqual(bob_stats["url_signals"], [])
        self.assertEqual(bob_stats["urls_analyzed"], 0)

    def test_analysts_get_counts_but_no_records_beyond_their_own(self) -> None:
        analyst = self.user("analyst@example.com", role="analyst")
        self.assertEqual(analyst.get("/api/stats?scope=all").get_json()["total_analyzed"], 3)
        for path in ("/api/history?scope=all", "/api/history?scope=legacy"):
            self.assertEqual(analyst.get(path).status_code, 403)
        for record in (self.alice_record, self.legacy_record):
            self.assertEqual(analyst.get(f"/api/history/{record}").status_code, 404)
        self.assertEqual(analyst.get("/api/history").get_json()["total"], 0)

    def test_administrators_read_legacy_records_explicitly_and_audited(self) -> None:
        admin = self.user("admin@example.com", role="admin")
        self.assertEqual(admin.get("/api/history").get_json()["total"], 0)  # own scope by default
        legacy = admin.get("/api/history?scope=legacy").get_json()
        self.assertEqual([item["id"] for item in legacy["results"]], [self.legacy_record])
        self.assertEqual(admin.get(f"/api/history/{self.legacy_record}").status_code, 200)
        events = pg.scalar("SELECT count(*) FROM audit_events WHERE action = 'history.read_all'")
        self.assertEqual(events, 2)
        # The admin's own lookups of non-existent IDs are not audited as reads.
        self.assertEqual(admin.get(f"/api/history/{uuid.uuid4().hex}").status_code, 404)
        self.assertEqual(pg.scalar("SELECT count(*) FROM audit_events WHERE action = 'history.read_all'"), 2)

    def test_administrators_cannot_delete_accounts_or_reach_data_through_admin_routes(self) -> None:
        admin = self.user("admin@example.com", role="admin")
        alice_id = self.user_id("alice@example.com")
        self.assertEqual(admin.delete(f"/api/admin/users/{alice_id}").status_code, 405)
        detail = admin.get(f"/api/admin/users/{alice_id}").get_json()["user"]
        self.assertNotIn("password_hash", detail)
        self.assertNotIn("analyses", detail)
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 3)


if __name__ == "__main__":
    unittest.main()
