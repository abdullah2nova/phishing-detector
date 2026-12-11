"""Row-level security for analysis history; least-privilege runtime grants.

Revision ID: 0003_row_level_security
Revises: 0002_identity_access
Create Date: 2026-12-11

What this migration does to existing data: nothing. No row is inserted,
updated or deleted, and no owner changes: legacy analyses keep
``user_id = NULL`` and stay visible to administrators only.

What changes
------------
* ``analyses``, ``url_findings`` and ``detection_indicators`` get row-level
  security, ENABLED and FORCED. Forcing it holds the table owner to the
  policies too, so a single-role setup is not silently exempt (a superuser
  or BYPASSRLS role still is; the application reports that as "bypassed").
* Schema ``phishguard_rls`` holds the functions the policies use: the
  transaction-local context (``app/db/context.py`` sets it), the identity
  verified against ``user_sessions``/``users``, and ``global_statistics()``
  -- the one SECURITY DEFINER function, which returns counts only.
* Runtime role (``DB_RUNTIME_ROLE``, default ``phishguard_app``): SELECT and
  INSERT on history and nothing else -- DELETE moves to the schema owner
  (``flask history purge`` runs as MIGRATION_DATABASE_URL). SELECT only on
  ``alembic_version``. EXECUTE on the ``phishguard_rls`` functions. Tables
  created by later migrations no longer give the runtime role INSERT or
  DELETE by default; each migration grants what it needs explicitly.

Who sees which analysis afterwards (docs/AUTHORIZATION.md has the table):
a verified user their own; the local workspace (sign-in off) the unowned
ones; a verified, active admin every record or the legacy ones, but only in
a transaction that explicitly asked for it; nobody else anything. Only the
schema owner gains from the ``maintenance`` and ``aggregate`` modes.

Locks: ENABLE/FORCE ROW LEVEL SECURITY and CREATE POLICY take ACCESS
EXCLUSIVE locks on the three tables until the migration commits. Nothing
scans the tables, so that is milliseconds; requests queue behind it briefly.

Downgrade drops the policies and functions, turns row-level security off and
restores the 0002 grants (including the runtime role's DELETE). It changes
no data, but it removes a security layer: run it only to roll back a release.
"""

from __future__ import annotations

import os
import re
from typing import Sequence, Union

from alembic import op

revision: str = "0003_row_level_security"
down_revision: Union[str, Sequence[str], None] = "0002_identity_access"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ROLE_NAME_PATTERN = re.compile(r"[a-z_][a-z0-9_]{0,62}")
SCHEMA = "phishguard_rls"
HISTORY_TABLES = ("analyses", "url_findings", "detection_indicators")
EVIDENCE_TABLES = ("url_findings", "detection_indicators")

# Mirrors of the authorization model (app/auth/permissions.py); a test keeps
# them equal to the roles holding stats:read_global and history:read_all.
GLOBAL_STATISTICS_ROLES = ("analyst", "admin")
HISTORY_REVIEW_ROLES = ("admin",)

# Every mode the context may name (app/db/context.py ACCESS_MODES), plus the
# one global_statistics() sets for itself. Anything else counts as no context.
ACCESS_MODES = ("standard", "workspace", "history_all", "history_legacy", "maintenance", "aggregate")

_UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_NIL_UUID = "00000000-0000-0000-0000-000000000000"


def _quoted(values: Sequence[str]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def _uuid_setting_function(name: str, setting: str) -> str:
    # A malformed, upper-case or nil value parses to NULL, which matches nothing.
    return f"""
CREATE FUNCTION {SCHEMA}.{name}() RETURNS uuid
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
  SELECT CASE WHEN value ~ '{_UUID_PATTERN}' AND value <> '{_NIL_UUID}' THEN value::uuid END
  FROM (SELECT current_setting('{setting}', true) AS value) AS setting
$fn$"""


_VERIFIED_SESSION = f"""
  FROM public.user_sessions AS s
  JOIN public.users AS u ON u.id = s.user_id
  WHERE s.id = {SCHEMA}.context_session()
    AND s.user_id = {SCHEMA}.context_user()
    AND s.revoked_at IS NULL
    AND s.expires_at > now()
    AND u.status = 'active'"""

FUNCTIONS = (
    _uuid_setting_function("context_user", "phishguard.user_id"),
    _uuid_setting_function("context_session", "phishguard.session_id"),
    f"""
CREATE FUNCTION {SCHEMA}.context_access() RETURNS text
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
  SELECT CASE WHEN value IN ({_quoted(ACCESS_MODES)}) THEN value END
  FROM (SELECT current_setting('phishguard.access', true) AS value) AS setting
$fn$""",
    f"""
CREATE FUNCTION {SCHEMA}.context_is_anonymous() RETURNS boolean
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
  SELECT coalesce(current_setting('phishguard.user_id', true), '') = ''
     AND coalesce(current_setting('phishguard.session_id', true), '') = ''
$fn$""",
    # The context's user, if and only if its session is live right now and
    # the account is active: a revoked or expired session, a suspended user
    # or a user/session mismatch all yield NULL.
    f"""
CREATE FUNCTION {SCHEMA}.verified_user() RETURNS uuid
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
  SELECT s.user_id{_VERIFIED_SESSION}
$fn$""",
    # The verified user's role as stored *now*: a demotion counts immediately.
    f"""
CREATE FUNCTION {SCHEMA}.verified_role() RETURNS text
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
  SELECT u.role{_VERIFIED_SESSION}
$fn$""",
    # Organization-wide counts for analysts and administrators. SECURITY
    # DEFINER so it can count rows the caller may not read; hardened by a
    # pinned search_path, schema-qualified names, no dynamic SQL, a role check
    # on the caller's verified identity, and output that holds aggregates only.
    # It switches to the owner-only "aggregate" mode while it counts and puts
    # the caller's mode back before returning. (A function-level SET clause
    # would be neater, but PostgreSQL 15+ reserves that for superusers when
    # the setting is a custom one.) If it fails half-way, the caller's
    # transaction is aborted, which discards the switch as well.
    f"""
CREATE FUNCTION {SCHEMA}.global_statistics(window_start timestamptz, window_end timestamptz)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  caller_role text := {SCHEMA}.verified_role();
  caller_access text := current_setting('phishguard.access', true);
  result jsonb;
BEGIN
  IF caller_role IS NULL OR caller_role NOT IN ({_quoted(GLOBAL_STATISTICS_ROLES)}) THEN
    RAISE EXCEPTION 'organization-wide statistics need the analyst or admin role'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF window_start IS NULL OR window_end IS NULL OR window_end <= window_start THEN
    RAISE EXCEPTION 'invalid statistics window' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  PERFORM set_config('phishguard.access', 'aggregate', true);
  result := jsonb_build_object(
    'levels', (
      SELECT coalesce(jsonb_agg(jsonb_build_array(t.analysis_type, t.risk_level, t.hits, t.score_sum)), '[]'::jsonb)
      FROM (SELECT a.analysis_type, a.risk_level, count(*) AS hits, coalesce(sum(a.score), 0) AS score_sum
            FROM public.analyses AS a
            GROUP BY a.analysis_type, a.risk_level) AS t),
    'timeline', (
      SELECT coalesce(jsonb_agg(jsonb_build_array(t.day, t.analysis_type, t.risk_level, t.hits)), '[]'::jsonb)
      FROM (SELECT (timezone('UTC', a.created_at))::date AS day, a.analysis_type, a.risk_level, count(*) AS hits
            FROM public.analyses AS a
            WHERE a.created_at >= window_start AND a.created_at < window_end
            GROUP BY 1, 2, 3) AS t),
    'patterns', (
      SELECT coalesce(jsonb_agg(jsonb_build_array(t.code, t.hits) ORDER BY t.hits DESC, t.code), '[]'::jsonb)
      FROM (SELECT d.code, count(*) AS hits
            FROM public.detection_indicators AS d
            WHERE d.category = 'social_engineering'
            GROUP BY d.code) AS t),
    'signals', (
      SELECT coalesce(jsonb_agg(jsonb_build_array(t.code, t.title, t.hits) ORDER BY t.hits DESC, t.code), '[]'::jsonb)
      FROM (SELECT d.code, max(d.title) AS title, count(*) AS hits
            FROM public.detection_indicators AS d
            WHERE d.category = 'url_signal' AND d.weight > 0
            GROUP BY d.code) AS t),
    'classifications', (
      SELECT coalesce(jsonb_agg(jsonb_build_array(t.classification, t.hits)), '[]'::jsonb)
      FROM (SELECT f.classification, count(*) AS hits
            FROM public.url_findings AS f
            GROUP BY f.classification) AS t)
  );
  PERFORM set_config('phishguard.access', coalesce(caller_access, ''), true);
  RETURN result;
END
$fn$""",
)

FUNCTION_SIGNATURES = (
    "context_user()",
    "context_session()",
    "context_access()",
    "context_is_anonymous()",
    "verified_user()",
    "verified_role()",
    "global_statistics(timestamptz, timestamptz)",
)

_ACCESS = f"(SELECT {SCHEMA}.context_access())"
_VERIFIED_USER = f"(SELECT {SCHEMA}.verified_user())"
_VERIFIED_ROLE = f"(SELECT {SCHEMA}.verified_role())"
_WORKSPACE = f"{_ACCESS} = 'workspace' AND (SELECT {SCHEMA}.context_is_anonymous())"

# (name, table, "PERMISSIVE"/"RESTRICTIVE", command, USING, WITH CHECK) -- all TO PUBLIC.
# Permissive policies combine with OR, restrictive ones with AND: the two
# restrictive policies hold even if a later migration adds a careless
# permissive one.
POLICIES: tuple[tuple[str, str, str, str, str | None, str | None], ...] = (
    ("analyses_require_context", "analyses", "RESTRICTIVE", "ALL",
     f"{_ACCESS} IS NOT NULL", f"{_ACCESS} IS NOT NULL"),
    ("analyses_insert_as_self", "analyses", "RESTRICTIVE", "INSERT",
     None, f"user_id IS NOT DISTINCT FROM {_VERIFIED_USER} OR {_ACCESS} = 'maintenance'"),
    ("analyses_owner_select", "analyses", "PERMISSIVE", "SELECT", f"user_id = {_VERIFIED_USER}", None),
    ("analyses_owner_insert", "analyses", "PERMISSIVE", "INSERT", None, f"user_id = {_VERIFIED_USER}"),
    ("analyses_workspace_select", "analyses", "PERMISSIVE", "SELECT", f"user_id IS NULL AND {_WORKSPACE}", None),
    ("analyses_workspace_insert", "analyses", "PERMISSIVE", "INSERT", None, f"user_id IS NULL AND {_WORKSPACE}"),
    ("analyses_admin_select_all", "analyses", "PERMISSIVE", "SELECT",
     f"{_ACCESS} = 'history_all' AND {_VERIFIED_ROLE} IN ({_quoted(HISTORY_REVIEW_ROLES)})", None),
    ("analyses_admin_select_legacy", "analyses", "PERMISSIVE", "SELECT",
     f"user_id IS NULL AND {_ACCESS} = 'history_legacy' AND {_VERIFIED_ROLE} IN ({_quoted(HISTORY_REVIEW_ROLES)})",
     None),
) + tuple(
    policy
    for table in EVIDENCE_TABLES
    for policy in (
        (f"{table}_require_context", table, "RESTRICTIVE", "ALL", f"{_ACCESS} IS NOT NULL", f"{_ACCESS} IS NOT NULL"),
        # Evidence is visible exactly when its analysis is (that subquery is
        # itself filtered by the analyses policies).
        (f"{table}_follow_analysis_select", table, "PERMISSIVE", "SELECT",
         f"EXISTS (SELECT 1 FROM public.analyses AS a WHERE a.id = {table}.analysis_id)", None),
        # ...and is only ever attached to the inserting identity's own analysis.
        (f"{table}_follow_analysis_insert", table, "PERMISSIVE", "INSERT", None,
         f"EXISTS (SELECT 1 FROM public.analyses AS a WHERE a.id = {table}.analysis_id "
         f"AND a.user_id IS NOT DISTINCT FROM {_VERIFIED_USER})"),
    )
)

# Granted to the role that owns the history tables, never to the runtime role.
OWNER_POLICIES = (
    ("analyses_aggregate", "analyses", "SELECT", f"{_ACCESS} = 'aggregate'", None),
    ("analyses_maintenance", "analyses", "ALL", f"{_ACCESS} = 'maintenance'", f"{_ACCESS} = 'maintenance'"),
) + tuple(
    (f"{table}_maintenance", table, "ALL", f"{_ACCESS} = 'maintenance'", f"{_ACCESS} = 'maintenance'")
    for table in EVIDENCE_TABLES
)

RUNTIME_GRANTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {{role}}",
    "GRANT EXECUTE ON FUNCTION "
    + ", ".join(f"{SCHEMA}.{signature}" for signature in FUNCTION_SIGNATURES)
    + " TO {role}",
    # History rows are written once and never changed or deleted by the application.
    "REVOKE ALL ON analyses, url_findings, detection_indicators FROM {role}",
    "GRANT SELECT, INSERT ON analyses, url_findings, detection_indicators TO {role}",
    # Readiness reads the applied revision; nothing else.
    "REVOKE ALL ON alembic_version FROM {role}",
    "GRANT SELECT ON alembic_version TO {role}",
    # Future tables start read-only for the runtime role (bootstrap granted INSERT and DELETE).
    "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER "
    "ON TABLES FROM {role}",
)

RUNTIME_GRANTS_0002 = (
    "GRANT SELECT, INSERT, DELETE ON analyses, url_findings, detection_indicators TO {role}",
    "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT INSERT, DELETE ON TABLES TO {role}",
)


def runtime_role() -> str:
    """The role to grant to. An empty DB_RUNTIME_ROLE (as copied from .env.example) means unset."""
    role = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
    if not ROLE_NAME_PATTERN.fullmatch(role):
        raise RuntimeError("DB_RUNTIME_ROLE must be a plain lower-case PostgreSQL role name.")
    return role


def _policy_sql(name: str, table: str, kind: str, command: str, using: str | None, check: str | None,
                to: str = "PUBLIC") -> str:
    sql = f"CREATE POLICY {name} ON public.{table} AS {kind} FOR {command} TO {to}"
    if using is not None:
        sql += f" USING ({using})"
    if check is not None:
        sql += f" WITH CHECK ({check})"
    return sql


def _for_runtime_role(statements: Sequence[str]) -> None:
    role = runtime_role()
    body = "\n".join(f"    {sql.format(role=role)};" for sql in statements)
    # As in 0002: the role check runs inside the database, so `flask db
    # upgrade --sql` emits the same conditional for a DBA to review.
    op.execute(
        "DO $grants$\nBEGIN\n"
        f"  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN\n"
        f"{body}\n"
        "  END IF;\nEND\n$grants$;"
    )


def _owner_policies_sql() -> str:
    """Owner-only policies, addressed to whichever role owns ``analyses`` in this database."""
    statements = []
    for name, table, command, using, check in OWNER_POLICIES:
        template = _policy_sql(name, table, "PERMISSIVE", command, using, check, to="%I")
        statements.append(f"  EXECUTE format({_literal(template)}, owner_role);")
    statements.append(
        f"  EXECUTE format('ALTER FUNCTION {SCHEMA}.global_statistics(timestamptz, timestamptz) OWNER TO %I', "
        "owner_role);"
    )
    return (
        "DO $owner$\nDECLARE\n"
        "  owner_role text := (SELECT pg_get_userbyid(relowner) FROM pg_class "
        "WHERE oid = 'public.analyses'::regclass);\n"
        "BEGIN\n" + "\n".join(statements) + "\nEND\n$owner$;"
    )


def _literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def upgrade() -> None:
    op.execute(f"CREATE SCHEMA {SCHEMA}")
    op.execute(f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC")
    op.execute(f"COMMENT ON SCHEMA {SCHEMA} IS 'PhishGuard row-level security helpers (migration 0003).'")
    for function in FUNCTIONS:
        op.execute(function)
    for signature in FUNCTION_SIGNATURES:
        op.execute(f"REVOKE ALL ON FUNCTION {SCHEMA}.{signature} FROM PUBLIC")

    for table in HISTORY_TABLES:
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    for policy in POLICIES:
        op.execute(_policy_sql(*policy))
    op.execute(_owner_policies_sql())

    _for_runtime_role(RUNTIME_GRANTS)


def downgrade() -> None:
    for name, table, *_ in OWNER_POLICIES:
        op.execute(f"DROP POLICY {name} ON public.{table}")
    for name, table, *_ in POLICIES:
        op.execute(f"DROP POLICY {name} ON public.{table}")
    for table in HISTORY_TABLES:
        op.execute(f"ALTER TABLE public.{table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY")
    for signature in reversed(FUNCTION_SIGNATURES):
        op.execute(f"DROP FUNCTION {SCHEMA}.{signature}")
    # RESTRICT: anything else someone put in the schema stops the downgrade instead of vanishing.
    op.execute(f"DROP SCHEMA {SCHEMA} RESTRICT")

    _for_runtime_role(RUNTIME_GRANTS_0002)
