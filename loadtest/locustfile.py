"""Load scenarios for Phishing Guard (Locust). Run through loadtest/run.sh.

Targets the API container directly (http://api:8000) on an isolated Docker
network, so the numbers describe the application, not nginx's own per-IP
limit. The API trusts exactly one proxy hop (TRUSTED_PROXY_COUNT=1), so each
simulated client sends the X-Forwarded-For header nginx would add, from the
private 10.64.0.0/10 range: every client is counted against its own IP
limit, as real clients behind the proxy are. Nothing here reaches the
internet; the AI provider is tests/fake_ai_provider.py.

LOAD_PROFILE selects the shape (see PROFILES). Every account is created
through registration with a random address under loadtest.invalid.
"""

from __future__ import annotations

import csv
import ipaddress
import itertools
import json
import os
import random
import secrets
import threading
import time
from collections import Counter

from locust import HttpUser, LoadTestShape, between, events, task

SESSION_COOKIES = ("__Host-phishguard_session", "phishguard_session")
MESSAGES = (
    "URGENT: your mailbox is full. Verify your password at http://mail-quota-check.example/login now.",
    "Your parcel could not be delivered. Pay the 1.99 customs fee at http://parcel-fee.example/pay",
    "Hi, the minutes from Tuesday's meeting are attached. See you next week.",
    "Your invoice #4471 is ready. Sign in to the usual portal to view it.",
)
URLS = (
    "http://paypa1-login.example/secure",
    "https://docs.example.org/handbook",
    "http://192.0.2.10/verify-account",
    "https://accounts.example.com.login-check.example/",
)

_network = ipaddress.ip_network("10.64.0.0/10")
# A random starting point per run: the per-IP counters live in PostgreSQL and
# outlast a run, so a run that reused the previous run's addresses within the
# same minute would inherit its spent budgets (seen in CI as stray 429s).
_next_host = itertools.count(1 + secrets.randbelow(_network.num_addresses - 1_000_000))
_lock = threading.RLock()  # re-entered: SaturationUser.on_start -> next_client_ip


def next_client_ip() -> str:
    with _lock:
        return str(_network.network_address + next(_next_host))


# --- per-status accounting and timeline (written to $RESULTS_DIR) -----------
# statuses.json: count per "endpoint status". timeline.csv: one row per
# request (completion time, endpoint, status, milliseconds), from which
# summarize.py measures when a fault was noticed and how long recovery took.
statuses: Counter[str] = Counter()
timeline: list[tuple[float, str, str, float]] = []


@events.request.add_listener
def _count_status(name, response, exception, response_time=0.0, **_kwargs):
    code = "error" if exception and response is None else str(getattr(response, "status_code", 0) or "error")
    statuses[f"{name} {code}"] += 1
    timeline.append((time.time(), name, code, float(response_time or 0.0)))


@events.quitting.add_listener
def _write_statuses(environment, **_kwargs):
    directory = os.environ.get("RESULTS_DIR")
    if directory:
        with open(os.path.join(directory, "statuses.json"), "w", encoding="utf-8") as handle:
            json.dump(dict(sorted(statuses.items())), handle, indent=1)
        with open(os.path.join(directory, "timeline.csv"), "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(("time", "name", "status", "ms"))
            writer.writerows((f"{t:.3f}", n, c, f"{ms:.1f}") for t, n, c, ms in timeline)


def check(response, *expected):
    """200-class and expected statuses pass; 429 passes too (a limit doing its job)."""
    if response.status_code in expected or response.status_code == 429:
        response.success()
    else:
        response.failure(f"HTTP {response.status_code}")


class Client(HttpUser):
    """A browser-like client with its own address; signs in on start when asked."""

    abstract = True
    signs_in = True
    wait_time = between(2, 5)

    def on_start(self) -> None:
        self.ip = next_client_ip()
        self.cookie: str | None = None
        self.csrf: str | None = None
        self.email = f"load-{secrets.token_hex(8)}@loadtest.invalid"
        self.password = f"Load-{secrets.token_urlsafe(12)}-9x!"
        if self.signs_in:
            self.register()

    def headers(self, write: bool = False) -> dict[str, str]:
        headers = {"X-Forwarded-For": self.ip}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if write and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        return headers

    def _adopt_session(self, response) -> None:
        # The session cookie is Secure (production settings) and this hop is
        # plain HTTP inside the test network, so keep it by hand.
        for name in SESSION_COOKIES:
            value = response.cookies.get(name)
            if value:
                self.cookie = f"{name}={value}"
        try:
            self.csrf = response.json().get("csrf_token") or self.csrf
        except ValueError:
            pass

    def register(self) -> None:
        with self.client.post("/api/auth/register", json={"email": self.email, "password": self.password},
                              headers=self.headers(), name="POST /api/auth/register",
                              catch_response=True) as response:
            check(response, 201)
            if response.status_code == 201:
                self._adopt_session(response)

    def sign_in(self) -> None:
        # A browser that still holds a session sends its CSRF token with the sign-in.
        with self.client.post("/api/auth/login", json={"email": self.email, "password": self.password},
                              headers=self.headers(write=True), name="POST /api/auth/login",
                              catch_response=True) as response:
            check(response, 200)
            if response.status_code == 200:
                self._adopt_session(response)


class ProbeUser(Client):
    """An orchestrator's probes: liveness and readiness."""

    weight = 1
    signs_in = False
    wait_time = between(1, 2)

    @task(1)
    def liveness(self) -> None:
        with self.client.get("/health/live", name="GET /health/live", catch_response=True) as response:
            check(response, 200)

    @task(1)
    def readiness(self) -> None:
        with self.client.get("/health/ready", name="GET /health/ready", catch_response=True) as response:
            check(response, 200)


class AnalystUser(Client):
    """A signed-in user analysing messages and links and reading history."""

    weight = 8

    @task(3)
    def analyze(self) -> None:
        if not self.cookie:
            return self.register()
        with self.client.post("/api/analyze", json={"message": random.choice(MESSAGES)},
                              headers=self.headers(write=True), name="POST /api/analyze",
                              catch_response=True) as response:
            check(response, 200)

    @task(3)
    def url_check(self) -> None:
        if not self.cookie:
            return self.register()
        with self.client.post("/api/url-check", json={"url": random.choice(URLS)},
                              headers=self.headers(write=True), name="POST /api/url-check",
                              catch_response=True) as response:
            check(response, 200)

    @task(2)
    def history(self) -> None:
        if not self.cookie:
            return self.register()
        with self.client.get("/api/history?limit=20", headers=self.headers(), name="GET /api/history",
                             catch_response=True) as response:
            check(response, 200)

    @task(1)
    def session(self) -> None:
        with self.client.get("/api/auth/session", headers=self.headers(), name="GET /api/auth/session",
                             catch_response=True) as response:
            check(response, 200)


class SignInUser(Client):
    """Repeated password sign-ins (Argon2id): the most CPU- and memory-hungry request."""

    weight = 1
    wait_time = between(6, 10)  # under the per-IP sign-in limit (AUTH_LOGIN_RATE_LIMIT 10/min)

    @task
    def login(self) -> None:
        self.sign_in()


class SaturationUser(Client):
    """Clients behind ONE address with no pause: the per-IP limit must answer 429.

    Each registers from its own address first (registration has its own,
    stricter limit), then sends every analysis from the shared one.
    """

    weight = 1
    wait_time = between(0, 0)
    shared: dict[str, str] = {}

    def on_start(self) -> None:
        with _lock:
            if not SaturationUser.shared:
                SaturationUser.shared["ip"] = next_client_ip()
        super().on_start()
        self.ip = SaturationUser.shared["ip"]

    @task
    def url_check(self) -> None:
        if not self.cookie:
            return self.register()
        with self.client.post("/api/url-check", json={"url": random.choice(URLS)},
                              headers=self.headers(write=True), name="POST /api/url-check",
                              catch_response=True) as response:
            check(response, 200)


MIXED = [ProbeUser, AnalystUser, SignInUser]
# Each stage: (seconds, users, spawn rate per second, user classes).
PROFILES: dict[str, list[tuple[int, int, float, list]]] = {
    # Short functional check for every push (CI): does everything answer?
    "smoke": [(40, 10, 5, MIXED)],
    # Manual benchmarks (.github/workflows/benchmark.yml).
    "normal": [(180, 20, 2, MIXED)],
    "ramp": [(60, 10, 1, MIXED), (60, 25, 1, MIXED), (60, 50, 1, MIXED), (60, 75, 1, MIXED), (60, 100, 1, MIXED)],
    "spike": [(60, 10, 5, MIXED), (60, 100, 50, MIXED), (60, 10, 50, MIXED)],
    "sustained": [(900, 40, 2, MIXED)],
    # One address, no think time.
    "saturation": [(30, 5, 5, [SaturationUser])],
    # Steady load for the fault scenarios (run.sh FAULT_AT / FAULT_SECONDS).
    "fault": [(100, 15, 5, MIXED)],
}


class ProfileShape(LoadTestShape):
    """Runs the stages of LOAD_PROFILE, then stops."""

    def __init__(self) -> None:
        super().__init__()
        name = os.environ.get("LOAD_PROFILE", "smoke")
        if name not in PROFILES:
            raise SystemExit(f"unknown LOAD_PROFILE {name!r}; one of {', '.join(PROFILES)}")
        self.stages = PROFILES[name]

    def tick(self):
        elapsed = self.get_run_time()
        for seconds, users, rate, classes in self.stages:
            if elapsed < seconds:
                return users, rate, classes
            elapsed -= seconds
        return None
