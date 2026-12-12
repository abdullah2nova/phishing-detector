"""Concurrency of security-sensitive operations, against real PostgreSQL (opt-in).

Each test releases several requests at the same instant (a thread barrier,
one test client and one pooled connection per thread) and then checks an
invariant that would break under a lost update or a check-then-act race:

* a password-reset link works exactly once;
* lockout counts every failure (no lost increments);
* two administrators demoting or suspending each other leave one standing,
  and the one PostgreSQL aborts to break a lock cycle is retried, not
  answered with a 503;
* concurrent role changes form one consistent, audited sequence;
* a session revoked from several places is revoked once;
* a duplicate registration race yields one account and no server error.

Where the guarded critical section is only a few milliseconds long, the test
slows down a call made *inside* it (``slowed``). Requests then really do
overlap inside the transaction, which is what the locks must withstand:
removing a lock makes these tests fail (checked by mutation while writing
them). Passing runs show the races are handled for these interleavings; they
do not prove every possible interleaving safe.
"""

from __future__ import annotations

import os
import threading
import time
import unittest
from contextlib import contextmanager
from datetime import timedelta
from typing import Callable, Iterator
from unittest.mock import patch

import pg_support as pg
from pg_support import OTHER_PASSWORD, PASSWORD, AuthTestConfig, IdentityTestCase, requires_postgres

from sqlalchemy import text

from app.auth import admin as admin_module

THREADS = 6
ROUNDS = 3


class ConcurrencyConfig(AuthTestConfig):
    # Enough connections for every thread to hold one at the same time.
    DB_POOL_SIZE = THREADS + 2
    DB_MAX_OVERFLOW = 4
    DB_POOL_TIMEOUT = 30
    AUTH_LOCKOUT_THRESHOLD = 5
    AUTH_LOCKOUT_MINUTES = 15


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    pg.dispose()


def run_together(calls: list[Callable[[], object]]) -> list[object]:
    """Start every call at the same moment; return results in order (exceptions re-raised)."""
    barrier = threading.Barrier(len(calls))
    results: list[object] = [None] * len(calls)
    errors: list[BaseException] = []

    def worker(index: int, call: Callable[[], object]) -> None:
        try:
            barrier.wait(timeout=30)
            results[index] = call()
        except BaseException as exc:  # noqa: BLE001 -- surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i, call)) for i, call in enumerate(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    if errors:
        raise errors[0]
    return results


@contextmanager
def slowed(target: object, attribute: str, seconds: float = 0.3) -> Iterator[None]:
    """Make ``target.attribute`` take ``seconds`` longer, to hold a critical section open."""
    original = getattr(target, attribute)

    def slow(*args, **kwargs):
        time.sleep(seconds)
        return original(*args, **kwargs)

    with patch.object(target, attribute, slow):
        yield


def wait_for_lock_waiters(count: int, timeout: float = 15.0) -> None:
    """Block until ``count`` backends are queued on a lock (pg_locks is visible to every role)."""
    deadline = time.monotonic() + timeout
    while pg.scalar("SELECT count(*) FROM pg_locks WHERE NOT granted") < count:
        if time.monotonic() > deadline:
            raise AssertionError(f"expected {count} lock waiter(s)")
        time.sleep(0.02)


def deadlocks_detected() -> int:
    """pg_stat_database's deadlock counter for this database (statistics are flushed lazily)."""
    with pg.engine().connect() as connection:
        connection.execute(text("SELECT pg_stat_clear_snapshot()"))
        return connection.execute(
            text("SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()")).scalar()


def audit_count(action: str) -> int:
    return pg.scalar("SELECT count(*) FROM audit_events WHERE action = :a", a=action)


@requires_postgres
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestConcurrentSecurityOperations(IdentityTestCase):
    config = ConcurrencyConfig

    def test_a_reset_link_works_exactly_once_under_concurrent_use(self) -> None:
        from app.auth.accounts import issue_account_token, transaction

        self.user("linkholder@example.com")
        user_id = self.user_id("linkholder@example.com")
        with self.app.app_context(), transaction() as session:
            token = issue_account_token(session, user_id, "password_reset", timedelta(minutes=30))
        candidates = [f"Concurrent-Reset-Phrase-{i}-Orbit" for i in range(THREADS)]
        browsers = [self.browser() for _ in candidates]

        # Hashing the new password happens between finding the link and
        # consuming it, inside the transaction: hold that window open.
        with slowed(self.app.extensions["auth"].passwords, "hash"):
            responses = run_together([
                (lambda b=b, p=p: b.post("/api/auth/password/reset", {"token": token, "password": p}))
                for b, p in zip(browsers, candidates)
            ])

        statuses = [response.status_code for response in responses]
        self.assertEqual(statuses.count(200), 1, statuses)
        self.assertEqual(statuses.count(400), THREADS - 1, statuses)
        for response in responses:
            if response.status_code == 400:
                self.assertEqual(response.get_json()["error"]["code"], "INVALID_TOKEN")
        self.assertEqual(audit_count("auth.password_reset_completed"), 1)
        self.assertEqual(pg.scalar("SELECT count(*) FROM account_tokens WHERE consumed_at IS NULL"), 0)

        winner = candidates[statuses.index(200)]
        with self.app.app_context():
            stored = pg.scalar("SELECT password_hash FROM users WHERE email = 'linkholder@example.com'")
            passwords = self.app.extensions["auth"].passwords
            self.assertTrue(passwords.verify(stored, winner))
            self.assertFalse(any(passwords.verify(stored, p) for p in candidates if p != winner))

    def test_lockout_counts_every_concurrent_failure(self) -> None:
        threshold = ConcurrencyConfig.AUTH_LOCKOUT_THRESHOLD
        self.user("target@example.com")
        attempts = 12
        browsers = [self.browser() for _ in range(attempts)]

        responses = run_together([
            (lambda b=b: b.login("target@example.com", OTHER_PASSWORD)) for b in browsers
        ])

        self.assertTrue(all(response.status_code == 401 for response in responses))
        failed = audit_count("auth.login_failed")
        blocked = audit_count("auth.login_blocked")
        locks = audit_count("auth.account_locked")
        # Every attempt is accounted for, and the atomic counter lost nothing.
        self.assertEqual(failed + blocked, attempts)
        self.assertGreaterEqual(failed, threshold)
        self.assertEqual(locks, failed // threshold)
        self.assertEqual(pg.scalar("SELECT failed_login_count FROM users WHERE email = 'target@example.com'"),
                         failed % threshold)
        self.assertTrue(pg.scalar("SELECT locked_until > now() FROM users WHERE email = 'target@example.com'"))
        # Locked means locked, even for the right password.
        self.assertEqual(self.browser().login("target@example.com", PASSWORD).status_code, 401)

    def test_two_administrators_demoting_each_other_leave_one_standing(self) -> None:
        for round_number in range(ROUNDS):
            with self.subTest(round=round_number):
                pg.truncate_all()
                first = self.user("first@example.com", role="admin")
                second = self.user("second@example.com", role="admin")
                first_id, second_id = self.user_id("first@example.com"), self.user_id("second@example.com")

                # The audit write happens after the last-admin check, inside the transaction.
                with slowed(admin_module.audit, "record"):
                    responses = run_together([
                        lambda: first.put(f"/api/admin/users/{second_id}/role", {"role": "user"}),
                        lambda: second.put(f"/api/admin/users/{first_id}/role", {"role": "user"}),
                    ])

                statuses = sorted(response.status_code for response in responses)
                self.assertEqual(statuses.count(200), 1, statuses)
                self.assertTrue(set(statuses) <= {200, 403, 409}, statuses)
                self.assertEqual(
                    pg.scalar("SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active'"), 1)

    def test_two_administrators_suspending_each_other_leave_one_standing(self) -> None:
        for round_number in range(ROUNDS):
            with self.subTest(round=round_number):
                pg.truncate_all()
                first = self.user("first@example.com", role="admin")
                second = self.user("second@example.com", role="admin")
                first_id, second_id = self.user_id("first@example.com"), self.user_id("second@example.com")

                with slowed(admin_module.audit, "record"):
                    responses = run_together([
                        lambda: first.post(f"/api/admin/users/{second_id}/suspend"),
                        lambda: second.post(f"/api/admin/users/{first_id}/suspend"),
                    ])

                statuses = sorted(response.status_code for response in responses)
                self.assertEqual(statuses.count(200), 1, statuses)
                self.assertTrue(set(statuses) <= {200, 401, 403, 409}, statuses)
                self.assertEqual(
                    pg.scalar("SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active'"), 1)

    def test_a_deadlock_between_two_administrators_is_retried_not_reported_as_an_outage(self) -> None:
        """Force the lock cycle instead of hoping the scheduler produces it.

        A blocker holds first's row. Second (demoting first) queues on it as
        its target; then first (demoting second) locks second's row and queues
        on first's row inside keep_one_admin. When the blocker lets go, second
        gets first's row and needs second's, held by first, which waits for
        first's: PostgreSQL aborts one of them (deadlock_detected).
        """
        first = self.user("first@example.com", role="admin")
        second = self.user("second@example.com", role="admin")
        first_id, second_id = self.user_id("first@example.com"), self.user_id("second@example.com")
        deadlocks_before = deadlocks_detected()
        responses: dict[str, object] = {}

        def demote(name: str, browser, target_id: str) -> None:
            responses[name] = browser.put(f"/api/admin/users/{target_id}/role", {"role": "user"})

        blocker = pg.engine().connect()
        try:
            transaction = blocker.begin()
            blocker.execute(text("SELECT 1 FROM users WHERE id = :id FOR UPDATE"), {"id": first_id})
            by_second = threading.Thread(target=demote, args=("second", second, first_id))
            by_second.start()
            wait_for_lock_waiters(1)
            by_first = threading.Thread(target=demote, args=("first", first, second_id))
            by_first.start()
            wait_for_lock_waiters(2)
            transaction.commit()
        finally:
            blocker.close()
        by_second.join(timeout=60)
        by_first.join(timeout=60)

        statuses = sorted(response.status_code for response in responses.values())
        self.assertEqual(len(statuses), 2)
        self.assertEqual(statuses.count(200), 1, statuses)
        self.assertTrue(set(statuses) <= {200, 403, 409}, statuses)
        self.assertEqual(pg.scalar("SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active'"), 1)
        self.assertEqual(audit_count("user.role_changed"), 1)
        # The scenario really produced a deadlock (otherwise this test proves nothing).
        deadline = time.monotonic() + 10
        while deadlocks_detected() == deadlocks_before and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertGreater(deadlocks_detected(), deadlocks_before)

    def test_concurrent_role_changes_form_one_consistent_audited_sequence(self) -> None:
        self.user("boss@example.com", role="admin")
        self.user("target@example.com")
        target_id = self.user_id("target@example.com")
        sessions = []
        for _ in range(THREADS):
            browser = self.browser()
            self.assertEqual(browser.login("boss@example.com").status_code, 200)
            sessions.append(browser)
        wanted = ["analyst", "admin", "user", "analyst", "admin", "user"][:THREADS]

        with slowed(admin_module.audit, "record", seconds=0.1):
            responses = run_together([
                (lambda b=b, role=role: b.put(f"/api/admin/users/{target_id}/role", {"role": role}))
                for b, role in zip(sessions, wanted)
            ])

        self.assertEqual([response.status_code for response in responses], [200] * THREADS)
        with pg.engine().connect() as connection:
            events = connection.exec_driver_sql(
                "SELECT details FROM audit_events WHERE action = 'user.role_changed' ORDER BY id"
            ).scalars().all()
        previous = "user"
        for details in events:
            # Each change starts from where the previous one ended: no lost update.
            self.assertEqual(details["from"], previous)
            self.assertNotEqual(details["to"], details["from"])
            previous = details["to"]
        self.assertEqual(pg.scalar("SELECT role FROM users WHERE email = 'target@example.com'"), previous)

    def test_a_session_revoked_from_several_places_is_revoked_once(self) -> None:
        self.user("many@example.com")
        target = self.browser()
        self.assertEqual(target.login("many@example.com").status_code, 200)
        target_session = next(item["id"] for item in target.get("/api/account/sessions").get_json()["sessions"]
                              if item["current"])
        others = []
        for _ in range(THREADS - 1):
            browser = self.browser()
            self.assertEqual(browser.login("many@example.com").status_code, 200)
            others.append(browser)

        responses = run_together([
            (lambda b=b: b.delete(f"/api/account/sessions/{target_session}")) for b in others
        ])

        statuses = [response.status_code for response in responses]
        self.assertEqual(statuses.count(200), 1, statuses)
        self.assertEqual(statuses.count(404), len(others) - 1, statuses)
        self.assertEqual(audit_count("account.session_revoked"), 1)
        self.assertEqual(target.get("/api/account").status_code, 401)
        self.assertTrue(all(browser.get("/api/account").status_code == 200 for browser in others))

    def test_a_duplicate_registration_race_creates_one_account_and_no_server_error(self) -> None:
        browsers = [self.browser() for _ in range(THREADS)]

        responses = run_together([
            (lambda b=b: b.register("race@example.com")) for b in browsers
        ])

        statuses = [response.status_code for response in responses]
        self.assertNotIn(500, statuses)
        self.assertEqual(statuses.count(201), 1, statuses)
        self.assertEqual(pg.scalar("SELECT count(*) FROM users WHERE email = 'race@example.com'"), 1)
        losers = {response.get_json()["error"]["code"] for response in responses if response.status_code != 201}
        self.assertEqual(len(losers), 1, losers)  # one answer for every loser, whatever the timing


if __name__ == "__main__":
    unittest.main()
