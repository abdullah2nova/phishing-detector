"""Shared rate limits: one set of counters for every API process and instance.

Revision ID: 0005_shared_rate_limits
Revises: 0004_identity_trust
Create Date: 2026-12-12

What this migration does to existing data: nothing. It adds one schema,
``phishguard_limits``, with one table and two functions.

Why
---
Until now every Gunicorn worker counted requests in its own memory, so the
real limits were RATE_LIMIT x workers x instances and the AI budget was
multiplied the same way. The counters now live in PostgreSQL, which every
process already shares, so a limit is a limit however many processes serve it.

What changes
------------
* ``phishguard_limits.counters`` -- one row per bucket: an opaque 32-byte
  HMAC of the scope and the client identifier (the application never sends a
  raw IP address, user ID or email), the start of the current fixed window,
  the hits counted in it and when the row stops mattering.
* ``phishguard_limits.take(buckets, limits, windows)`` -- the only way in.
  Atomically counts one hit in *every* bucket, or in none when any of them is
  full, and returns the 1-based position of the first full bucket (0: allowed).
  Rows are locked in a fixed order, so concurrent callers cannot deadlock, and
  ``lock_timeout`` bounds the wait on a hot bucket. A denied attempt is not
  counted. Time is the database server's clock, the same for every caller.
* ``phishguard_limits.purge_expired(max_rows)`` -- deletes rows whose window
  ended, at most ``max_rows`` per call (the application calls it now and then).
* Runtime role: USAGE on the schema and EXECUTE on the two functions, nothing
  on the table. It can add hits; it cannot read, lower or reset a counter.

Downgrade drops the schema (RESTRICT: anything someone else put there stops
it). Counters are disposable, so nothing of value is lost.
"""

from __future__ import annotations

import os
import re
from typing import Sequence, Union

from alembic import op

revision: str = "0005_shared_rate_limits"
down_revision: Union[str, Sequence[str], None] = "0004_identity_trust"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ROLE_NAME_PATTERN = re.compile(r"[a-z_][a-z0-9_]{0,62}")
LIMITS = "phishguard_limits"
_SAFE = "SET search_path = pg_catalog, pg_temp"

# Upper bounds the database enforces whatever the caller asks for.
MAX_BUCKETS_PER_CALL = 8
MAX_WINDOW_SECONDS = 31 * 86_400
MAX_LIMIT = 100_000_000
MAX_PURGE_ROWS = 100_000

FUNCTIONS = (
    "take(bytea[], integer[], integer[])",
    "purge_expired(integer)",
)

OBJECTS = (
    f"""
CREATE TABLE {LIMITS}.counters (
  bucket bytea PRIMARY KEY CHECK (octet_length(bucket) = 32),
  window_start timestamptz NOT NULL,
  hits integer NOT NULL CHECK (hits >= 0),
  expires_at timestamptz NOT NULL
)""",
    f"CREATE INDEX counters_expires_at_idx ON {LIMITS}.counters (expires_at)",
    f"COMMENT ON TABLE {LIMITS}.counters IS "
    "'Shared rate-limit counters (migration 0005). Buckets are HMACs: no IP, user ID or email is stored.'",
    f"""
CREATE FUNCTION {LIMITS}.take(p_buckets bytea[], p_limits integer[], p_windows integer[]) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER {_SAFE}
SET lock_timeout = '2s'
AS $fn$
DECLARE
  v_count integer := coalesce(cardinality(p_buckets), 0);
  v_now timestamptz := clock_timestamp();
  v_denied integer;
BEGIN
  IF v_count < 1 OR v_count > {MAX_BUCKETS_PER_CALL}
     OR cardinality(p_limits) IS DISTINCT FROM v_count OR cardinality(p_windows) IS DISTINCT FROM v_count THEN
    RAISE EXCEPTION 'take() needs 1 to {MAX_BUCKETS_PER_CALL} buckets with one limit and one window each'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF EXISTS (
    SELECT 1 FROM unnest(p_buckets, p_limits, p_windows) AS r(b, l, w)
    WHERE b IS NULL OR octet_length(b) <> 32 OR l IS NULL OR l < 1 OR l > {MAX_LIMIT}
       OR w IS NULL OR w < 1 OR w > {MAX_WINDOW_SECONDS}
  ) OR (SELECT count(DISTINCT b) FROM unnest(p_buckets) AS b) <> v_count THEN
    RAISE EXCEPTION 'take() got an invalid or repeated bucket, limit or window'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  -- Counters are disposable: don't wait for a disk flush at commit (this
  -- transaction only). A database crash may forget the last few hits.
  PERFORM set_config('synchronous_commit', 'off', true);

  -- Create or lock every bucket's row, in bucket order: concurrent callers
  -- with overlapping buckets queue instead of deadlocking, and purge_expired()
  -- (SKIP LOCKED) cannot delete a row between this and the update below.
  INSERT INTO {LIMITS}.counters AS c (bucket, window_start, hits, expires_at)
    SELECT b, v_now, 0, v_now FROM unnest(p_buckets) AS b ORDER BY b
    ON CONFLICT (bucket) DO UPDATE SET hits = c.hits;

  -- The current fixed window of each bucket (aligned to the epoch) and the
  -- hits already counted in it; a row from an earlier window counts as empty.
  SELECT r.i INTO v_denied
    FROM unnest(p_buckets, p_limits, p_windows) WITH ORDINALITY AS r(b, l, w, i)
    JOIN {LIMITS}.counters AS c ON c.bucket = r.b
   WHERE CASE WHEN c.window_start = to_timestamp(floor(extract(epoch FROM v_now) / r.w) * r.w)
              THEN c.hits ELSE 0 END >= r.l
   ORDER BY r.i
   LIMIT 1;
  IF v_denied IS NOT NULL THEN
    RETURN v_denied;
  END IF;

  UPDATE {LIMITS}.counters AS c
     SET hits = CASE WHEN c.window_start = s.start THEN c.hits + 1 ELSE 1 END,
         window_start = s.start,
         expires_at = s.start + make_interval(secs => s.w)
    FROM (SELECT b, w, to_timestamp(floor(extract(epoch FROM v_now) / w) * w) AS start
            FROM unnest(p_buckets, p_windows) AS r(b, w)) AS s
   WHERE c.bucket = s.b;
  RETURN 0;
END
$fn$""",
    f"""
CREATE FUNCTION {LIMITS}.purge_expired(p_max_rows integer) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER {_SAFE}
SET lock_timeout = '1s'
AS $fn$
DECLARE
  v_deleted integer;
BEGIN
  IF p_max_rows IS NULL OR p_max_rows < 1 OR p_max_rows > {MAX_PURGE_ROWS} THEN
    RAISE EXCEPTION 'purge_expired() takes 1 to {MAX_PURGE_ROWS} rows' USING ERRCODE = 'invalid_parameter_value';
  END IF;
  -- SKIP LOCKED: never wait for, or disturb, a bucket that is being counted right now.
  DELETE FROM {LIMITS}.counters AS c
   WHERE c.bucket IN (SELECT e.bucket FROM {LIMITS}.counters AS e
                       WHERE e.expires_at < clock_timestamp()
                       LIMIT p_max_rows FOR UPDATE SKIP LOCKED);
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END
$fn$""",
)


def runtime_role() -> str:
    """The role to grant to. An empty DB_RUNTIME_ROLE (as copied from .env.example) means unset."""
    role = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
    if not ROLE_NAME_PATTERN.fullmatch(role):
        raise RuntimeError("DB_RUNTIME_ROLE must be a plain lower-case PostgreSQL role name.")
    return role


def _owned_by_table_owner() -> str:
    """Every new object belongs to whoever owns ``users`` -- never to a superuser running the migration."""
    statements = [
        f"  EXECUTE format('ALTER SCHEMA {LIMITS} OWNER TO %I', owner_role);",
        f"  EXECUTE format('ALTER TABLE {LIMITS}.counters OWNER TO %I', owner_role);",
    ] + [f"  EXECUTE format('ALTER FUNCTION {LIMITS}.{signature} OWNER TO %I', owner_role);"
         for signature in FUNCTIONS]
    return (
        "DO $owner$\nDECLARE\n"
        "  owner_role text := (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public.users'::regclass);\n"
        "BEGIN\n" + "\n".join(statements) + "\nEND\n$owner$;"
    )


def upgrade() -> None:
    op.execute(f"CREATE SCHEMA {LIMITS}")
    op.execute(f"REVOKE ALL ON SCHEMA {LIMITS} FROM PUBLIC")
    op.execute(f"COMMENT ON SCHEMA {LIMITS} IS 'PhishGuard shared rate limits (migration 0005).'")
    for statement in OBJECTS:
        op.execute(statement)
    op.execute(f"REVOKE ALL ON TABLE {LIMITS}.counters FROM PUBLIC")
    for signature in FUNCTIONS:
        op.execute(f"REVOKE ALL ON FUNCTION {LIMITS}.{signature} FROM PUBLIC")
    op.execute(_owned_by_table_owner())

    role = runtime_role()
    functions = ", ".join(f"{LIMITS}.{signature}" for signature in FUNCTIONS)
    op.execute(
        "DO $grants$\nBEGIN\n"
        f"  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN\n"
        f"    GRANT USAGE ON SCHEMA {LIMITS} TO {role};\n"
        f"    GRANT EXECUTE ON FUNCTION {functions} TO {role};\n"
        "  END IF;\nEND\n$grants$;"
    )


def downgrade() -> None:
    for signature in FUNCTIONS:
        op.execute(f"DROP FUNCTION {LIMITS}.{signature}")
    op.execute(f"DROP TABLE {LIMITS}.counters")
    # RESTRICT: anything someone else put in this schema stops the downgrade instead of vanishing.
    op.execute(f"DROP SCHEMA {LIMITS} RESTRICT")
