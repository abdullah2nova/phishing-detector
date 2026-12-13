"""loadtest/summarize.py decides whether a load run passed: prove each invariant trips."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "loadtest" / "summarize.py"
STATS_HEADER = ("Type,Name,Request Count,Failure Count,Median Response Time,Average Response Time,"
                "Min Response Time,Max Response Time,Average Content Size,Requests/s,Failures/s,"
                "50%,66%,75%,80%,90%,95%,98%,99%,99.9%,99.99%,100%")


class SummaryInvariants(unittest.TestCase):
    def run_summary(self, *, profile="smoke", fault="none", statuses=None, ai_before=0, ai_after=4,
                    fake_before=0, fake_after=4, budget=30, max_ms=900, unhandled=0, duration=40):
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory)
            row = f",Aggregated,100,0,50,60,5,{max_ms},100,2.5,0,50,60,70,80,90,120,150,200,{max_ms},{max_ms},{max_ms}"
            (results / "locust_stats.csv").write_text(f"{STATS_HEADER}\n{row}\n", encoding="utf-8")
            (results / "statuses.json").write_text(json.dumps(statuses or {"POST /api/analyze 200": 100}))
            (results / "metrics-before.txt").write_text(
                f'phishguard_ai_calls_total{{outcome="ok"}} {ai_before}\n'
                "phishguard_unhandled_exceptions_total 0\n")
            (results / "metrics-after.txt").write_text(
                f'phishguard_ai_calls_total{{outcome="ok"}} {ai_after}\n'
                f"phishguard_unhandled_exceptions_total {unhandled}\n")
            start = 1_800_000_000 - 1_800_000_000 % 60 + 5
            (results / "run.json").write_text(json.dumps({
                "profile": profile, "fault": fault, "start": start, "end": start + duration, "locust_exit": 0,
                "fake_ai_before": fake_before, "fake_ai_after": fake_after, "ai_max_calls_per_minute": budget,
                "fault_at": 20, "fault_seconds": 30}))
            completed = subprocess.run([sys.executable, str(SCRIPT), str(results)], capture_output=True,
                                       text=True, timeout=30, env={"PATH": ""})
            summary = json.loads((results / "summary.json").read_text())
            return completed.returncode, summary["problems"]

    def test_clean_run_passes(self) -> None:
        self.assertEqual(self.run_summary(), (0, []))

    def test_uncontrolled_server_errors_fail(self) -> None:
        for code in ("500", "502", "error"):
            with self.subTest(code=code):
                status, problems = self.run_summary(statuses={"POST /api/analyze 200": 90,
                                                              f"POST /api/analyze {code}": 1})
                self.assertEqual(status, 1)
                self.assertIn("uncontrolled failures", problems[0])

    def test_503_is_only_acceptable_with_an_injected_fault(self) -> None:
        statuses = {"POST /api/analyze 200": 90, "POST /api/analyze 503": 10}
        self.assertEqual(self.run_summary(statuses=statuses)[0], 1)
        self.assertEqual(self.run_summary(statuses=statuses, profile="fault", fault="db-partition"), (0, []))

    def test_unhandled_exceptions_fail(self) -> None:
        status, problems = self.run_summary(unhandled=1)
        self.assertEqual(status, 1)
        self.assertIn("unhandled", problems[0])

    def test_ai_calls_that_missed_the_fake_provider_fail(self) -> None:
        # The API made 5 AI calls, the fake provider saw 4: one went elsewhere.
        status, problems = self.run_summary(ai_after=5, fake_after=4)
        self.assertEqual(status, 1)
        self.assertIn("fake provider received 4", problems[0])

    def test_ai_calls_over_the_minute_budget_fail(self) -> None:
        # 40 s starting 5 s into a minute stays inside one window: at most 30 calls.
        self.assertEqual(self.run_summary(ai_after=30, fake_after=30)[0], 0)
        status, problems = self.run_summary(ai_after=31, fake_after=31)
        self.assertEqual(status, 1)
        self.assertIn("exceed 30/min", problems[0])

    def test_saturation_without_429_fails(self) -> None:
        status, problems = self.run_summary(profile="saturation")
        self.assertEqual(status, 1)
        self.assertIn("no 429", problems[0])
        ok = self.run_summary(profile="saturation", statuses={"POST /api/url-check 200": 60,
                                                              "POST /api/url-check 429": 400})
        self.assertEqual(ok, (0, []))

    def test_requests_slower_than_the_bound_fail(self) -> None:
        status, problems = self.run_summary(max_ms=36_000)
        self.assertEqual(status, 1)
        self.assertIn("slowest request", problems[0])


class FaultTimeline(unittest.TestCase):
    """Detection and recovery times come from the per-request timeline."""

    def load(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("summarize_under_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_detection_and_recovery_times(self) -> None:
        summarize = self.load()
        on, off = 1_000.0, 1_030.0
        timeline = [(990.0, "POST /api/analyze", "200", 50.0),
                    (1_004.0, "POST /api/analyze", "200", 60.0),
                    (1_006.5, "POST /api/analyze", "503", 9_000.0),   # first client to notice
                    (1_020.0, "GET /health/ready", "503", 10.0),
                    (1_031.0, "GET /health/live", "200", 2.0),       # liveness never needs the database
                    (1_033.0, "POST /api/url-check", "503", 4_000.0),  # last failure, 3 s after the fault
                    (1_034.0, "GET /health/ready", "200", 15.0),
                    (1_035.5, "POST /api/analyze", "200", 80.0)]
        effects = summarize.fault_effects(timeline, on, off)
        self.assertEqual(effects["first_error_after_s"], 6.5)
        self.assertEqual(effects["errors"], 3)
        self.assertEqual(effects["errors_stopped_after_fault_end_s"], 3.0)
        self.assertEqual(effects["ready_again_after_fault_end_s"], 4.0)
        self.assertEqual(effects["first_success_after_fault_end_s"], 4.0)
        self.assertEqual(effects["requests_during_fault"], 3)
        self.assertEqual(effects["slowest_during_fault_ms"], 9_000)

    def test_a_fault_nobody_noticed(self) -> None:
        effects = self.load().fault_effects([(1_010.0, "GET /health/ready", "200", 5.0)], 1_000.0, 1_030.0)
        self.assertIsNone(effects["first_error_after_s"])
        self.assertEqual(effects["errors_stopped_after_fault_end_s"], 0.0)

    def test_per_minute_breakdown(self) -> None:
        rows = [(100.0 + i, "GET /health/live", "200", float(i)) for i in range(60)]
        rows += [(170.0, "POST /api/analyze", "500", 900.0)]
        minutes = self.load().minute_breakdown(rows, 100.0)
        self.assertEqual([(m["minute"], m["requests"], m["errors"]) for m in minutes], [(0, 60, 0), (1, 1, 1)])
        self.assertEqual(minutes[1]["p95_ms"], 900)


if __name__ == "__main__":
    unittest.main()
