"""Post-restore validation for scripts/backup/restore-verify.sh.

Connects through the libpq environment (PGHOST, PGPORT, PGUSER, password
file) to the database named in RESTORE_TARGET_DB and checks that the restored
copy is a working PhishGuard database, not just a successful pg_restore:

* the Alembic revision is the backup's, and this code can serve it (or, with
  --upgrade, migrates it to head);
* row counts match the manifest;
* every constraint is validated; row-level security is on and forced on the
  history tables; the identity-key store and rate-limit counters are empty
  (left out of backups on purpose);
* the security-definer functions belong to the table owner, PUBLIC cannot
  execute them, and the runtime role has exactly its documented grants;
* with DB_IDENTITY_KEY set: the key is installed (as after a real restore) and,
  connected as the runtime role, row security and identity trust are both
  ``enforced`` and an unsigned connection sees no stored analysis.

Prints one line per check and exits non-zero if any fails. Never prints
connection details, keys or row contents.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.pool import NullPool  # noqa: E402

PROTECTED = ("analyses", "url_findings", "detection_indicators", "soc_incidents", "soc_incident_events")
SECURITY_SCHEMAS = ("phishguard_auth", "phishguard_rls", "phishguard_limits")


class Checks:
    def __init__(self) -> None:
        self.failed = 0

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {name}{': ' + detail if detail else ''}")
        if not ok:
            self.failed += 1


def engine(database: str, user: str | None = None):
    args = {"dbname": database, "application_name": "phishguard-restore-check"}
    if user:
        args["user"] = user
    return create_engine("postgresql+psycopg://", connect_args=args, poolclass=NullPool, hide_parameters=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--upgrade", action="store_true", help="apply this code's migrations to the restored copy")
    options = parser.parse_args()
    database = os.environ["RESTORE_TARGET_DB"]
    manifest = json.loads(Path(options.manifest).read_text(encoding="utf-8"))
    checks = Checks()

    from app.db.schema import expected_head

    admin = engine(database)
    with admin.connect() as connection:
        revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
    checks.check("revision matches the backup", revision == manifest["alembic_revision"], str(revision))

    head = expected_head()
    if options.upgrade and revision != head:
        from alembic import command

        from app.db.schema import alembic_config

        with admin.begin() as connection:
            command.upgrade(alembic_config(connection=connection), "head")
        with admin.connect() as connection:
            revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
        checks.check("migrated to this code's head", revision == head, f"{manifest['alembic_revision']} -> {revision}")
    else:
        checks.check("this code serves the revision", revision == head,
                     f"code expects {head}" + ("" if revision == head else "; run flask db upgrade on the copy"))

    with admin.connect() as connection:
        connection.execute(text("SELECT set_config('phishguard.access', 'maintenance', false)"))
        for table, expected in manifest.get("row_counts_at_backup", {}).items():
            actual = connection.execute(text(f'SELECT count(*) FROM public."{table}"')).scalar()
            checks.check(f"rows in {table}", actual == expected, f"{actual} (backup: {expected})")

        invalid = connection.execute(text(
            "SELECT count(*) FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace "
            "WHERE n.nspname = 'public' AND NOT c.convalidated")).scalar()
        checks.check("all constraints validated", invalid == 0, f"{invalid} not validated")

        for table in PROTECTED:
            row = connection.execute(text(
                "SELECT relrowsecurity, relforcerowsecurity, "
                "(SELECT count(*) FROM pg_policy WHERE polrelid = c.oid) AS policies "
                "FROM pg_class c WHERE oid = to_regclass(:t)"), {"t": f"public.{table}"}).one()
            checks.check(f"row-level security on {table}", row[0] and row[1] and row[2] > 0,
                         f"enabled={row[0]} forced={row[1]} policies={row[2]}")

        keys = connection.execute(text("SELECT count(*) FROM phishguard_keys.identity_keys")).scalar()
        checks.check("identity key pads not in the backup", keys == 0, f"{keys} stored")
        counters = connection.execute(text(
            "SELECT CASE WHEN to_regclass('phishguard_limits.counters') IS NULL THEN 0 "
            "ELSE (SELECT count(*) FROM phishguard_limits.counters) END")).scalar()
        checks.check("rate-limit counters start empty", counters == 0, str(counters))

        owner = connection.execute(text("SELECT tableowner FROM pg_tables WHERE tablename = 'users'")).scalar()
        functions = connection.execute(text(
            "SELECT n.nspname || '.' || p.proname AS name, pg_get_userbyid(p.proowner) AS owner, p.prosecdef, "
            "has_function_privilege('public', p.oid, 'EXECUTE') AS public_execute "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = ANY(:schemas)"),
            {"schemas": list(SECURITY_SCHEMAS)}).fetchall()
        wrong_owner = [f.name for f in functions if f.owner != owner]
        public = [f.name for f in functions if f.public_execute]
        checks.check("security functions owned by the table owner", bool(functions) and not wrong_owner,
                     f"{len(functions)} functions" + (f", wrong owner: {wrong_owner}" if wrong_owner else ""))
        checks.check("PUBLIC cannot execute security functions", not public, ", ".join(public))

        role = os.environ.get("RESTORE_RUNTIME_USER", "phishguard_app")
        grants = {
            "INSERT on analyses": ("SELECT has_table_privilege(:r, 'public.analyses', 'INSERT')", True),
            "no DELETE on analyses": ("SELECT has_table_privilege(:r, 'public.analyses', 'DELETE')", False),
            "no INSERT on users": ("SELECT has_table_privilege(:r, 'public.users', 'INSERT')", False),
            "no password hashes": ("SELECT has_column_privilege(:r, 'public.users', 'password_hash', 'SELECT')", False),
            "no key store": ("SELECT has_schema_privilege(:r, 'phishguard_keys', 'USAGE')", False),
            "no event INSERT": ("SELECT has_table_privilege(:r, 'public.soc_incident_events', 'INSERT')", False),
            "no event UPDATE": ("SELECT has_table_privilege(:r, 'public.soc_incident_events', 'UPDATE')", False),
            "no event DELETE": ("SELECT has_table_privilege(:r, 'public.soc_incident_events', 'DELETE')", False),
            "no incident owner UPDATE": ("SELECT has_column_privilege(:r, 'public.soc_incidents', 'owner_id', 'UPDATE')", False),
            "no counter reads": ("SELECT has_table_privilege(:r, 'phishguard_limits.counters', 'SELECT')", False),
        }
        if connection.execute(text("SELECT count(*) FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar():
            for name, (sql, wanted) in grants.items():
                if "phishguard_limits" in sql and not connection.execute(
                        text("SELECT to_regclass('phishguard_limits.counters') IS NOT NULL")).scalar():
                    continue
                checks.check(f"runtime role: {name}", connection.execute(text(sql), {"r": role}).scalar() is wanted)
        else:
            checks.check("runtime role exists on the restore server", False, role)

    key = os.environ.get("DB_IDENTITY_KEY", "").strip()
    if key:
        from app.db import identity_keys
        from app.db.assertions import IdentitySigner, parse_key
        from app.db.engine import Database

        signer = IdentitySigner(os.environ.get("DB_IDENTITY_KEY_ID", "k1").strip() or "k1", parse_key(key))
        with admin.begin() as connection:
            identity_keys.install(connection, signer)
        from sqlalchemy.engine import URL

        # No password in the URL: libpq reads it from the password file.
        runtime_url = URL.create("postgresql+psycopg", username=os.environ.get("RESTORE_RUNTIME_USER", "phishguard_app"),
                                 host=os.environ.get("PGHOST") or None,
                                 port=int(os.environ["PGPORT"]) if os.environ.get("PGPORT") else None,
                                 database=database)
        runtime = Database(runtime_url.render_as_string(hide_password=False), identity_signer=signer,
                           pool_size=1, max_overflow=0, application_name="phishguard-restore-check")
        try:
            checks.check("row security as the runtime role", runtime.row_security_state() == "enforced",
                         runtime.row_security_state())
            checks.check("identity trust with the re-installed key", runtime.identity_trust_state() == "enforced",
                         runtime.identity_trust_state())
            with runtime.engine.connect() as connection:
                visible = connection.execute(text("SELECT count(*) FROM analyses")).scalar()
                for table in ("soc_incidents", "soc_incident_events"):
                    count = connection.execute(text(f"SELECT count(*) FROM public.{table}")).scalar()
                    checks.check(f"unsigned runtime sees no {table}", count == 0, str(count))
            stored = manifest.get("row_counts_at_backup", {}).get("analyses", 0)
            checks.check("an unsigned runtime connection sees no analysis", visible == 0,
                         f"{visible} visible of {stored} stored")
        finally:
            runtime.dispose()
    else:
        print("skip identity-trust checks (DB_IDENTITY_KEY not set)")

    admin.dispose()
    print(f"verify: {'FAILED' if checks.failed else 'passed'} ({checks.failed} failed)")
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
