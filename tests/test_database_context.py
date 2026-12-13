"""The row-level security context, without a database.

PostgreSQL behaviour is tested in tests/test_row_level_security.py (opt-in).
These tests pin the pieces that decide *what* the application asks the
database for, and source-level rules that keep the context in one place.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import re
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from flask import g

from app import create_app
from app.auth.permissions import Permission, Role, permissions_for
from app.auth.runtime import database_identity_provider
from app.auth.sessions import Principal
from app.db.context import (
    ACCESS_HISTORY_ALL,
    ACCESS_HISTORY_LEGACY,
    ACCESS_MODES,
    ACCESS_STANDARD,
    ACCESS_WORKSPACE,
    ANONYMOUS,
    WORKSPACE,
    DatabaseIdentity,
    access_mode,
    context_parameters,
)
from app.db.engine import Database
from config import ProductionConfig, TestingConfig

PROJECT = Path(__file__).resolve().parents[1]
UNUSED_URL = "postgresql+psycopg://nobody@127.0.0.1:1/never_connected"


def _migration():
    path = PROJECT / "migrations" / "versions" / "0003_row_level_security.py"
    spec = importlib.util.spec_from_file_location("migration_0003", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


class TestDatabaseIdentity(unittest.TestCase):
    def test_the_three_valid_shapes(self) -> None:
        user, session = uuid.uuid4(), uuid.uuid4()
        self.assertTrue(DatabaseIdentity.signed_in(user, session).is_signed_in)
        self.assertFalse(ANONYMOUS.is_signed_in)
        self.assertTrue(WORKSPACE.workspace)

    def test_half_identities_and_impossible_combinations_are_refused(self) -> None:
        user = uuid.uuid4()
        for kwargs in (
            {"user_id": user},
            {"session_id": user},
            {"user_id": uuid.UUID(int=0), "session_id": user},
            {"user_id": str(user), "session_id": user},
            {"user_id": user, "session_id": uuid.uuid4(), "workspace": True},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    DatabaseIdentity(**kwargs)


class TestAccessMode(unittest.TestCase):
    def test_wider_modes_need_a_signed_in_identity(self) -> None:
        signed_in = DatabaseIdentity.signed_in(uuid.uuid4(), uuid.uuid4())
        table = {
            (signed_in, None): ACCESS_STANDARD,
            (signed_in, "all"): ACCESS_HISTORY_ALL,
            (signed_in, "unowned"): ACCESS_HISTORY_LEGACY,
            (ANONYMOUS, None): ACCESS_STANDARD,
            (ANONYMOUS, "all"): ACCESS_STANDARD,
            (ANONYMOUS, "unowned"): ACCESS_STANDARD,
            (WORKSPACE, None): ACCESS_WORKSPACE,
            (WORKSPACE, "all"): ACCESS_WORKSPACE,
            (WORKSPACE, "unowned"): ACCESS_WORKSPACE,
        }
        for (identity, elevation), expected in table.items():
            with self.subTest(identity=identity, elevation=elevation):
                self.assertEqual(access_mode(identity, elevation), expected)

    def test_unknown_elevations_and_modes_are_refused(self) -> None:
        for elevation in ("everything", "ALL", "", "maintenance"):
            with self.subTest(elevation=elevation):
                with self.assertRaises(ValueError):
                    access_mode(ANONYMOUS, elevation)
        with self.assertRaises(ValueError):
            context_parameters(ANONYMOUS, "aggregate")  # only the database function sets it
        with self.assertRaises(TypeError):
            context_parameters({"user_id": "x"}, ACCESS_STANDARD)  # type: ignore[arg-type]

    def test_parameters_are_plain_strings(self) -> None:
        user, session = uuid.uuid4(), uuid.uuid4()
        self.assertEqual(
            context_parameters(DatabaseIdentity.signed_in(user, session), ACCESS_STANDARD),
            {"user_id": str(user), "session_id": str(session), "access": "standard", "assertion": ""},
        )
        self.assertEqual(context_parameters(ANONYMOUS, ACCESS_STANDARD),
                         {"user_id": "", "session_id": "", "access": "standard", "assertion": ""})
        self.assertEqual(context_parameters(ANONYMOUS, ACCESS_STANDARD, "k1:" + "0" * 64)["assertion"],
                         "k1:" + "0" * 64)


class TestDatabaseWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.database = Database(UNUSED_URL)  # the engine connects lazily; nothing here connects
        self.addCleanup(self.database.dispose)

    def test_without_a_provider_every_transaction_is_anonymous(self) -> None:
        self.assertEqual(self.database.identity(), ANONYMOUS)

    def test_a_provider_must_return_an_identity(self) -> None:
        self.database.use_identity_provider(lambda: "alice")  # type: ignore[arg-type, return-value]
        with self.assertRaises(TypeError):
            self.database.identity()
        with self.assertRaises(TypeError):
            self.database.use_identity_provider("alice")  # type: ignore[arg-type]

    def test_unknown_elevations_fail_before_connecting(self) -> None:
        with self.assertRaises(ValueError):
            with self.database.session(elevation="everything"):
                pass


class _AccountsConfig(TestingConfig):
    """In-memory app; AUTH_ENABLED is flipped by hand to exercise the provider."""


class TestRequestIdentityProvider(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(_AccountsConfig)
        self.provider = database_identity_provider(self.app)

    def _principal(self) -> Principal:
        return Principal(
            user_id=uuid.uuid4(), email="a@example.com", display_name=None, role="user", email_verified=True,
            session_id=uuid.uuid4(), session_expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            permissions=permissions_for("user"), session_token="t" * 43,
        )

    def test_sign_in_disabled_is_the_workspace(self) -> None:
        self.app.config["AUTH_ENABLED"] = False
        self.assertEqual(self.provider(), WORKSPACE)

    def test_signed_in_requests_carry_their_principal_and_nothing_else_does(self) -> None:
        self.app.config["AUTH_ENABLED"] = True
        self.assertEqual(self.provider(), ANONYMOUS)  # no application context
        other = create_app(_AccountsConfig)
        principal = self._principal()
        with self.app.test_request_context("/"):
            self.assertEqual(self.provider(), ANONYMOUS)  # not resolved yet
            g._principal, g._principal_resolved = principal, True
            self.assertEqual(self.provider(), DatabaseIdentity.signed_in(principal.user_id, principal.session_id))
            g._principal_resolved = False  # e.g. right after sign-in rotated the session
            self.assertEqual(self.provider(), ANONYMOUS)
        with other.test_request_context("/"):
            g._principal, g._principal_resolved = principal, True
            self.assertEqual(self.provider(), ANONYMOUS)  # another application's request


class TestMigrationMirrorsTheModel(unittest.TestCase):
    """The database encodes a few facts of the authorization model; keep them equal."""

    def roles_with(self, permission: Permission) -> set[str]:
        return {role.value for role in Role if permission in permissions_for(role.value)}

    def test_global_statistics_roles_are_the_stats_read_global_roles(self) -> None:
        self.assertEqual(set(_migration().GLOBAL_STATISTICS_ROLES), self.roles_with(Permission.STATS_READ_GLOBAL))

    def test_history_review_roles_are_the_history_read_all_roles(self) -> None:
        self.assertEqual(set(_migration().HISTORY_REVIEW_ROLES), self.roles_with(Permission.HISTORY_READ_ALL))

    def test_the_database_knows_every_application_access_mode(self) -> None:
        self.assertEqual(set(_migration().ACCESS_MODES), set(ACCESS_MODES) | {"aggregate"})

    def test_every_history_table_is_protected(self) -> None:
        from app.db.engine import PROTECTED_TABLES
        from app.db.models import Analysis, DetectionIndicator, UrlFindingRecord

        tables = {model.__tablename__ for model in (Analysis, DetectionIndicator, UrlFindingRecord)}
        self.assertEqual(set(_migration().HISTORY_TABLES), tables)
        self.assertEqual(set(PROTECTED_TABLES), tables)


def _app_sources():
    for path in sorted((PROJECT / "app").rglob("*.py")):
        yield path.relative_to(PROJECT).as_posix(), path.read_text(encoding="utf-8")


class TestArchitectureRules(unittest.TestCase):
    def test_only_the_context_module_writes_the_context(self) -> None:
        pattern = re.compile(r"set_config|SET\s+(LOCAL\s+)?phishguard\.", re.IGNORECASE)
        offenders = [module for module, source in _app_sources()
                     if pattern.search(source) and module != "app/db/context.py"]
        self.assertEqual(offenders, [], "The row-level security context is set in app/db/context.py only.")

    def test_maintenance_access_is_reached_only_by_the_retention_purge(self) -> None:
        reaching = set()
        for module, source in _app_sources():
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr == "maintenance_session":
                    reaching.add(module)
                if isinstance(node, ast.Name) and node.id == "HistoryRetention":
                    reaching.add(module)
        # engine.py defines maintenance_session (a FunctionDef, not counted);
        # only the retention class and the purge command may use it.
        self.assertEqual(reaching, {"app/db/history_repository.py", "app/db/cli.py"})


class TestConfiguration(unittest.TestCase):
    def test_production_requires_enforced_row_security_by_default(self) -> None:
        self.assertTrue(ProductionConfig.DB_REQUIRE_ROW_SECURITY)
        self.assertFalse(TestingConfig.DB_REQUIRE_ROW_SECURITY)

    def test_a_blank_or_mistyped_flag_never_switches_the_requirement_off(self) -> None:
        import config

        for value, expected in (("", True), ("  ", True), ("true", True), ("false", False), ("OFF", False)):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"DB_REQUIRE_ROW_SECURITY": value}):
                self.assertIs(config._get_flag("DB_REQUIRE_ROW_SECURITY", True), expected)
        for value in ("ture", "enforced", "2"):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"DB_REQUIRE_ROW_SECURITY": value}):
                with self.assertRaises(RuntimeError):
                    config._get_flag("DB_REQUIRE_ROW_SECURITY", True)

    def test_the_console_lists_every_audit_action(self) -> None:
        from app.auth.audit import AUDIT_ACTIONS

        source = (PROJECT / "frontend" / "src" / "types" / "auth.ts").read_text(encoding="utf-8")
        block = source.split("export const AUDIT_ACTIONS = [", 1)[1].split("]", 1)[0]
        self.assertEqual(tuple(re.findall(r"'([a-z_.]+)'", block)), AUDIT_ACTIONS)


if __name__ == "__main__":
    unittest.main()
