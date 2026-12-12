"""Count rate-limit hits in the right window when callers race across a boundary.

Revision ID: 0006_rate_limit_window_race
Revises: 0005_shared_rate_limits
Create Date: 2026-12-12

The defect (0005): ``phishguard_limits.take()`` read the clock when it
*started*, then waited for the bucket row locks. Near a window boundary a
caller that read the clock in window *w* could get the lock after another
caller had already moved the row to window *w+1*. It then saw "a different
window", treated the row as empty, allowed the request and moved the row back
to *w* with one hit -- and the next caller in *w+1* did the same in reverse.
Under concurrency the counter kept resetting: a test with 16 threads, a limit
of 10 and one-second windows allowed 79 to 101 requests in about three windows
instead of at most 40.

The fix (this migration) replaces only the body of ``take()``:

* the clock is read *after* every bucket row is locked, so a caller never
  judges a row against a moment older than the last change to it;
* a row's window never moves backwards (``GREATEST``), so even a clock that
  steps back cannot reset a counter;
* a new row starts at ``-infinity`` with no hits, so its first window is the
  aligned one.

Signature, ``SECURITY DEFINER``, owner and grants are unchanged (``CREATE OR
REPLACE FUNCTION`` keeps the owner and privileges). Downgrade restores the
0005 body exactly.
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0006_rate_limit_window_race"
down_revision: Union[str, Sequence[str], None] = "0005_shared_rate_limits"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

LIMITS = "phishguard_limits"
_SAFE = "SET search_path = pg_catalog, pg_temp"
MAX_BUCKETS_PER_CALL = 8
MAX_WINDOW_SECONDS = 31 * 86_400
MAX_LIMIT = 100_000_000

_HEADER = f"""
CREATE OR REPLACE FUNCTION {LIMITS}.take(p_buckets bytea[], p_limits integer[], p_windows integer[]) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER {_SAFE}
SET lock_timeout = '2s'
AS $fn$"""

_VALIDATE = f"""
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
"""

FIXED_TAKE = _HEADER + """
DECLARE
  v_count integer := coalesce(cardinality(p_buckets), 0);
  v_now timestamptz;
  v_denied integer;""" + _VALIDATE + f"""
  -- Create or lock every bucket's row, in bucket order: concurrent callers
  -- with overlapping buckets queue instead of deadlocking, and purge_expired()
  -- (SKIP LOCKED) cannot delete a row between this and the update below.
  -- A new row has no window yet (-infinity) and no hits.
  INSERT INTO {LIMITS}.counters AS c (bucket, window_start, hits, expires_at)
    SELECT b, '-infinity'::timestamptz, 0, clock_timestamp() FROM unnest(p_buckets) AS b ORDER BY b
    ON CONFLICT (bucket) DO UPDATE SET hits = c.hits;

  -- Read the clock only now that every row is locked (migration 0006): any
  -- caller that changed these rows has committed, so this moment is no older
  -- than its own and a row is never judged against a window it already left.
  v_now := clock_timestamp();

  -- The current fixed window of each bucket (aligned to the epoch) and the
  -- hits already counted in it; a row from an earlier window counts as empty.
  -- A row whose window is LATER than ours (clock stepped back) keeps counting
  -- in its own window: windows never move backwards.
  SELECT r.i INTO v_denied
    FROM unnest(p_buckets, p_limits, p_windows) WITH ORDINALITY AS r(b, l, w, i)
    JOIN {LIMITS}.counters AS c ON c.bucket = r.b
   WHERE CASE WHEN c.window_start >= to_timestamp(floor(extract(epoch FROM v_now) / r.w) * r.w)
              THEN c.hits ELSE 0 END >= r.l
   ORDER BY r.i
   LIMIT 1;
  IF v_denied IS NOT NULL THEN
    RETURN v_denied;
  END IF;

  UPDATE {LIMITS}.counters AS c
     SET hits = CASE WHEN c.window_start >= s.start THEN c.hits + 1 ELSE 1 END,
         window_start = GREATEST(c.window_start, s.start),
         expires_at = GREATEST(c.window_start, s.start) + make_interval(secs => s.w)
    FROM (SELECT b, w, to_timestamp(floor(extract(epoch FROM v_now) / w) * w) AS start
            FROM unnest(p_buckets, p_windows) AS r(b, w)) AS s
   WHERE c.bucket = s.b;
  RETURN 0;
END
$fn$"""

# The 0005 body, verbatim, for downgrade.
ORIGINAL_TAKE = _HEADER + """
DECLARE
  v_count integer := coalesce(cardinality(p_buckets), 0);
  v_now timestamptz := clock_timestamp();
  v_denied integer;""" + _VALIDATE + f"""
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
$fn$"""


def upgrade() -> None:
    op.execute(FIXED_TAKE)


def downgrade() -> None:
    # A -infinity row written by the fixed body would read as "earlier window"
    # under the 0005 comparison (=), i.e. empty -- correct, so nothing to clean.
    op.execute(ORIGINAL_TAKE)
