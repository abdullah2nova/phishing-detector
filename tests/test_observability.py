"""Metrics and logs: what they record, who can read them, and what they must never contain."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import JsonLogFormatter, create_app
from app.auth.policy import public_endpoint
from app.services import threat_classifier
from config import TestingConfig

PROJECT = Path(__file__).resolve().parent.parent
TOKEN = "metrics-token-for-tests-0123456789abcdef"


class MetricsConfig(TestingConfig):
    METRICS_TOKEN = TOKEN
    RATE_LIMIT = 2
    AI_MAX_CALLS_PER_MINUTE = 1


def scrape(client) -> str:
    response = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200, response.status_code
    return response.get_data(as_text=True)


def sample(text: str, name: str, **labels: str) -> float:
    """The value of one sample in the exposition text (0 when absent)."""
    wanted = ",".join(f'{key}="{value}"' for key, value in sorted(labels.items()))
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        series, _, value = line.rpartition(" ")
        metric, _, label_text = series.partition("{")
        found = ",".join(sorted(label_text.rstrip("}").split(","))) if label_text else ""
        if metric == name and found == wanted:
            return float(value)
    return 0.0


class UsageAnthropic:
    class Anthropic:
        def __init__(self, timeout=None, max_retries=None) -> None:
            self.messages = self

        def create(self, **kwargs):
            class Block:
                type = "text"
                text = '{"score": 30, "confidence": "medium", "summary": "ok", "red_flags": []}'

            class Usage:
                input_tokens = 120
                output_tokens = 40

            class Response:
                content = [Block()]
                usage = Usage()

            return Response()


class TestMetricsEndpointAccess(unittest.TestCase):
    def test_disabled_without_a_token(self) -> None:
        client = create_app(TestingConfig).test_client()
        self.assertEqual(client.get("/metrics").status_code, 404)
        self.assertEqual(client.get("/metrics", headers={"Authorization": "Bearer anything"}).status_code, 404)

    def test_requires_the_exact_bearer_token(self) -> None:
        client = create_app(MetricsConfig).test_client()
        for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": TOKEN},
                        {"Authorization": f"Basic {TOKEN}"}, {"Authorization": f"Bearer {TOKEN}x"}):
            with self.subTest(headers=headers):
                self.assertEqual(client.get("/metrics", headers=headers).status_code, 401)
        self.assertEqual(client.get(f"/metrics?token={TOKEN}").status_code, 401)
        response = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.content_type.startswith("text/plain"))
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_short_or_reused_tokens_are_refused_at_startup(self) -> None:
        from config import ProductionConfig

        with self.assertRaises(RuntimeError):
            create_app(type("C", (TestingConfig,), {"METRICS_TOKEN": "too-short"}))
        key = "k" * 8 + "".join(chr(97 + n % 26) for n in range(40))
        reused = type("P", (ProductionConfig,), {"SECRET_KEY": key, "METRICS_TOKEN": key, "HISTORY_BACKEND": "memory",
                                                 "STORE_ANALYSIS_HISTORY": False, "ENABLE_HISTORY_ENDPOINTS": False,
                                                 "DATABASE_URL": None, "AUTH_ENABLED": False})
        with self.assertRaises(RuntimeError) as caught:
            reused.validate()
        self.assertIn("METRICS_TOKEN", str(caught.exception))

    def test_the_bundled_proxy_never_forwards_metrics(self) -> None:
        conf = (PROJECT / "frontend" / "nginx" / "default.conf").read_text(encoding="utf-8")
        locations = re.findall(r"location\s+([^{]+)\{", conf)
        proxied = [loc.strip() for loc in locations if "metrics" in loc]
        self.assertEqual(proxied, [])
        # /metrics is not under /api/ and does not match the health pattern: it falls to the SPA.
        self.assertNotRegex("/metrics", r"^/health(/live|/ready)?$")


class TestWhatIsRecorded(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(MetricsConfig)
        self.client = self.app.test_client()

    def test_requests_rate_limits_and_ai_usage(self) -> None:
        before = scrape(self.client)
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key-not-real"}), \
                patch.object(threat_classifier, "anthropic", UsageAnthropic):
            statuses = [self.client.post("/api/analyze", json={"message": "hello there"}).status_code
                        for _ in range(3)]
            # Another client network: allowed, but this minute's AI budget (1) is spent.
            other = self.client.post("/api/analyze", json={"message": "x"}, environ_base={"REMOTE_ADDR": "192.0.2.9"})
        self.assertEqual(statuses, [200, 200, 429])
        self.assertIn("usage limit", other.get_json()["ai"]["error"])
        after = scrape(self.client)

        def delta(name: str, **labels: str) -> float:
            return sample(after, name, **labels) - sample(before, name, **labels)

        endpoint = "analyze.analyze_message_route"
        self.assertEqual(delta("phishguard_http_requests_total", endpoint=endpoint, method="POST",
                               status_class="2xx"), 3)
        self.assertEqual(delta("phishguard_http_requests_total", endpoint=endpoint, method="POST",
                               status_class="4xx"), 1)
        self.assertEqual(delta("phishguard_http_request_duration_seconds_count", endpoint=endpoint), 4)
        self.assertEqual(delta("phishguard_rate_limit_decisions_total", scope="analysis", outcome="allowed"), 3)
        self.assertEqual(delta("phishguard_rate_limit_decisions_total", scope="analysis", outcome="denied"), 1)
        self.assertEqual(delta("phishguard_ai_calls_total", outcome="ok"), 1)
        self.assertEqual(delta("phishguard_ai_skipped_total", reason="minute"), 2)
        self.assertEqual(delta("phishguard_ai_tokens_total", kind="input"), 120)
        self.assertEqual(delta("phishguard_ai_tokens_total", kind="output"), 40)
        self.assertEqual(delta("phishguard_ai_call_duration_seconds_count"), 1)

    def test_readiness_and_unhandled_exceptions(self) -> None:
        def broken():
            raise RuntimeError("secret detail")

        self.app.add_url_rule("/broken", "broken", public_endpoint(broken))
        before = scrape(self.client)
        self.assertEqual(self.client.get("/health/ready").status_code, 200)
        self.assertEqual(self.client.get("/broken").status_code, 500)
        after = scrape(self.client)
        self.assertEqual(sample(after, "phishguard_readiness_checks_total", result="ready")
                         - sample(before, "phishguard_readiness_checks_total", result="ready"), 1)
        self.assertEqual(sample(after, "phishguard_unhandled_exceptions_total")
                         - sample(before, "phishguard_unhandled_exceptions_total"), 1)
        self.assertNotIn("secret detail", after)

    def test_labels_never_carry_client_supplied_or_personal_values(self) -> None:
        marker = "zq7personal"
        for n in range(30):
            self.client.get(f"/{marker}-{n}?email={marker}@example.com",
                            headers={"X-Request-ID": f"{marker}-request-{n:04d}", "User-Agent": marker},
                            environ_base={"REMOTE_ADDR": f"198.51.100.{n}"})
        self.client.post("/api/url-check", json={"url": f"http://{marker}.example/?token=abc"})
        self.client.get("/api/history", query_string={"q": marker})
        text = scrape(self.client)
        self.assertNotIn(marker, text)
        self.assertNotIn("198.51.100.", text)
        self.assertGreater(sample(text, "phishguard_http_requests_total", endpoint="unmatched", method="GET",
                                  status_class="4xx"), 0)
        # Endpoint labels are route names (the registry is process-wide, so other
        # tests' apps contribute theirs too), never paths or other client input.
        for endpoint in set(re.findall(r'endpoint="([^"]+)"', text)):
            self.assertRegex(endpoint, r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$")
        for endpoint in self.app.view_functions:
            self.assertNotIn("/", endpoint)

    def test_every_metric_is_documented(self) -> None:
        names = set(re.findall(r"^# TYPE (phishguard_\w+) ", scrape(self.client), re.MULTILINE))
        doc = (PROJECT / "docs" / "OBSERVABILITY.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(len(names), 12)
        for name in sorted(names):
            with self.subTest(metric=name):
                self.assertIn(f"`{name}", doc)


class TestLogs(unittest.TestCase):
    def capture(self, client_call) -> list[str]:
        app = create_app(MetricsConfig)
        formatter = JsonLogFormatter()
        with self.assertLogs(app.logger, level="DEBUG") as logs:
            client_call(app.test_client())
        return [formatter.format(record) for record in logs.records]

    def test_secrets_and_content_never_reach_the_logs(self) -> None:
        secret_message = "my bank password is Hunter2-Unique-Value"

        def calls(client) -> None:
            client.post("/api/analyze", json={"message": secret_message},
                        headers={"Authorization": "Bearer leaked-authorization-value",
                                 "Cookie": "phishguard_session=leaked-cookie-value",
                                 "X-CSRF-Token": "leaked-csrf-value"})
            client.post("/api/url-check", json={"url": "https://example.com/reset?token=leaked-query-token"})
            client.get("/metrics", headers={"Authorization": "Bearer leaked-wrong-metrics-token"})

        lines = self.capture(calls)
        joined = "\n".join(lines)
        self.assertIn("request_completed", joined)
        for leaked in ("Hunter2-Unique-Value", "leaked-authorization-value", "leaked-cookie-value",
                       "leaked-csrf-value", "leaked-query-token", "leaked-wrong-metrics-token", TOKEN):
            self.assertNotIn(leaked, joined)

    def test_correlation_ids_cannot_inject_log_content(self) -> None:
        hostile = ('abcdefgh\n{"level": "CRITICAL", "message": "forged"}', 'abcdefgh"}, {"x": "y',
                   "abcdefgh\r\nSet-Cookie: x=y", "a" * 65, "abc", "abcdefgh<script>")
        responses = []

        def calls(client) -> None:
            for value in hostile:
                # Raw WSGI environ: what a lenient server could pass through, unchecked by the test client.
                responses.append(client.get("/health", environ_base={"HTTP_X_REQUEST_ID": value}))

        lines = self.capture(calls)
        for response in responses:
            self.assertRegex(response.headers["X-Request-ID"], r"^[a-f0-9]{32}$")
        for line in lines:
            payload = json.loads(line)  # one well-formed JSON object per line
            self.assertNotIn("\n", line)
            self.assertNotEqual(payload.get("message"), "forged")
            if "request_id" in payload:
                self.assertRegex(payload["request_id"], r"^[A-Za-z0-9_-]{8,64}$")


class TestMultiProcessAggregation(unittest.TestCase):
    """Separate processes (as Gunicorn workers) write samples; one scrape sums them."""

    WORKER = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "from app import create_app; from config import TestingConfig;"
        "C = type('C', (TestingConfig,), {'METRICS_TOKEN': sys.argv[2]});"
        "client = create_app(C).test_client();"
        "[client.post('/api/url-check', json={'url': 'http://a.example/'}) for _ in range(int(sys.argv[3]))];"
        "r = client.get('/metrics', headers={'Authorization': 'Bearer ' + sys.argv[2]});"
        "print(r.get_data(as_text=True))"
    )

    def test_two_workers_counts_are_summed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            env = {**os.environ, "PROMETHEUS_MULTIPROC_DIR": directory, "APP_ENV": "testing"}
            outputs = []
            for count in (3, 4):
                result = subprocess.run([sys.executable, "-c", self.WORKER, str(PROJECT), TOKEN, str(count)],
                                        env=env, capture_output=True, text=True, timeout=120, check=True)
                outputs.append(result.stdout)
            files = sorted(name for name in os.listdir(directory) if name.endswith(".db"))
        labels = {"endpoint": "url_check.url_check_route", "method": "POST", "status_class": "2xx"}
        self.assertEqual(sample(outputs[0], "phishguard_http_requests_total", **labels), 3)
        self.assertEqual(sample(outputs[1], "phishguard_http_requests_total", **labels), 7)
        self.assertTrue(any(name.startswith("counter_") for name in files), files)


class TestDeadWorkerArchive(unittest.TestCase):
    """gunicorn.conf.py folds dead workers' files into archives: nothing lost, nothing piles up."""

    run_worker = TestMultiProcessAggregation.WORKER

    def setUp(self) -> None:
        from test_production_server import load_gunicorn_settings

        self.settings = load_gunicorn_settings()
        self.directory = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.directory, ignore_errors=True))

    def worker(self, count: int) -> int:
        """Run one worker process; return its pid (from the files it left)."""
        before = set(os.listdir(self.directory))
        env = {**os.environ, "PROMETHEUS_MULTIPROC_DIR": self.directory, "APP_ENV": "testing"}
        subprocess.run([sys.executable, "-c", self.run_worker, str(PROJECT), TOKEN, str(count)],
                       env=env, capture_output=True, text=True, timeout=120, check=True)
        new = {name for name in set(os.listdir(self.directory)) - before if name.startswith("counter_")}
        self.assertEqual(len(new), 1, new)
        return int(new.pop()[len("counter_"):-len(".db")])

    def exposition(self) -> str:
        from prometheus_client import CollectorRegistry, generate_latest, multiprocess

        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry, path=self.directory)
        return generate_latest(registry).decode()

    def child_exit(self, pid: int) -> None:
        """What Gunicorn's master does when a worker exits."""
        worker = type("Worker", (), {"pid": pid})()
        server = type("Server", (), {"log": type("Log", (), {"exception": staticmethod(self.fail)})()})()
        with patch.dict(os.environ, {"PROMETHEUS_MULTIPROC_DIR": self.directory}):
            self.settings.child_exit(server, worker)

    def test_archiving_keeps_every_value_and_bounds_the_files(self) -> None:
        from prometheus_client import multiprocess

        requests = {"endpoint": "url_check.url_check_route", "method": "POST", "status_class": "2xx"}
        pids = [self.worker(3), self.worker(4)]
        for pid in pids:
            multiprocess.mark_process_dead(pid, self.directory)  # live gauges go either way
        before = self.exposition()
        for pid in pids:
            self.child_exit(pid)
        # The same exposition line for line (family order follows the order the
        # files are listed in, which differs by platform): every counter and
        # histogram sample survived with its exact value.
        self.assertEqual(sorted(self.exposition().splitlines()), sorted(before.splitlines()))
        self.assertEqual(sample(before, "phishguard_http_requests_total", **requests), 7)
        self.assertEqual(sorted(name for name in os.listdir(self.directory) if name.endswith(".db")),
                         ["counter_archive.db", "histogram_archive.db"])

        # Later workers add to the same two archives.
        for count in (5, 1):
            self.child_exit(self.worker(count))
        after = self.exposition()
        self.assertEqual(sample(after, "phishguard_http_requests_total", **requests), 13)
        self.assertEqual(sample(after, "phishguard_http_request_duration_seconds_count",
                                endpoint="url_check.url_check_route"), 13)
        self.assertEqual(sorted(name for name in os.listdir(self.directory) if name.endswith(".db")),
                         ["counter_archive.db", "histogram_archive.db"])

    def test_on_starting_clears_archives_from_a_previous_run(self) -> None:
        self.child_exit(self.worker(2))
        with patch.dict(os.environ, {"PROMETHEUS_MULTIPROC_DIR": self.directory}):
            self.settings.on_starting(None)
        self.assertEqual([name for name in os.listdir(self.directory) if name.endswith(".db")], [])

    def test_lock_file_name_matches_the_scrape_side(self) -> None:
        from app import observability

        self.assertEqual(self.settings.METRICS_ARCHIVE_LOCK, observability.ARCHIVE_LOCK)

    @unittest.skipIf(os.name == "nt", "flock is POSIX-only; Gunicorn runs only there (exercised in CI)")
    def test_a_scrape_waits_while_the_master_archives(self) -> None:
        import threading
        import time

        from app import observability

        entered = threading.Event()

        def scrape_side() -> None:
            with patch.dict(os.environ, {"PROMETHEUS_MULTIPROC_DIR": self.directory}):
                with observability._archive_lock_shared():
                    entered.set()

        with self.settings._ExclusiveMetricsLock(self.directory):
            thread = threading.Thread(target=scrape_side)
            thread.start()
            time.sleep(0.3)
            self.assertFalse(entered.is_set(), "a scrape read the directory during archiving")
        thread.join(5)
        self.assertTrue(entered.is_set())


if __name__ == "__main__":
    unittest.main()
