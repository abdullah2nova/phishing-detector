"""The synthetic demo dataset, GET /api/samples, and the rule evaluation on it."""

from __future__ import annotations

import ipaddress
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import JsonLogFormatter, create_app
from app.demo import KINDS, LABELS, LANGUAGES, demo_samples, load_dataset
from app.services.url_analyzer import extract_urls
from config import TestingConfig

SAMPLES = load_dataset()["samples"]
# Links a legitimate sample may contain: an official site or the reserved example domain.
LEGITIMATE_HOSTS = frozenset({"www.absher.sa", "example.com"})
TEST_NET_1 = ipaddress.ip_network("192.0.2.0/24")  # RFC 5737, never routed


def _host(url: str) -> str:
    return (urlsplit(url if "://" in url else f"http://{url}").hostname or "").casefold()


class TestDatasetShape(unittest.TestCase):
    def test_metadata(self) -> None:
        dataset = load_dataset()
        self.assertIs(dataset["synthetic"], True)
        self.assertIn("written for PhishGuard", dataset["notice"])
        self.assertTrue(dataset["version"])

    def test_every_sample_is_complete_and_unique(self) -> None:
        ids = [sample["id"] for sample in SAMPLES]
        self.assertEqual(len(ids), len(set(ids)))
        for sample in SAMPLES:
            with self.subTest(sample=sample["id"]):
                self.assertIn(sample["kind"], KINDS)
                self.assertIn(sample["label"], LABELS)
                self.assertIn(sample["language"], LANGUAGES)
                self.assertIsInstance(sample["demo"], bool)
                self.assertTrue(sample["title"]["en"] and sample["title"]["ar"])
                self.assertTrue(sample["text"].strip())

    def test_the_demo_covers_the_required_scenarios(self) -> None:
        demo = [sample for sample in SAMPLES if sample["demo"]]
        covered = {(sample["kind"], sample["label"], sample["language"]) for sample in demo}
        for required in (("message", "phishing", "ar-msa"), ("message", "phishing", "ar-gulf"),
                         ("message", "phishing", "mixed"), ("message", "phishing", "arabizi"),
                         ("message", "phishing", "en"), ("message", "legitimate", "ar-msa"),
                         ("url", "phishing", "none"), ("url", "legitimate", "none")):
            self.assertIn(required, covered)
        scenarios = {sample["scenario"] for sample in SAMPLES}
        for scenario in ("account_suspension", "otp_theft", "fake_delivery", "government_impersonation",
                         "bank_impersonation", "prize_scam", "job_scam", "payment_request", "otp_notice"):
            self.assertIn(scenario, scenarios)


    def test_the_guided_demo_steps_name_served_samples(self) -> None:
        """frontend/src/components/demo/demoSteps.ts walks through these samples."""
        steps_file = Path(__file__).resolve().parent.parent / "frontend" / "src" / "components" / "demo" / "demoSteps.ts"
        steps = re.findall(r"sampleId: '([^']+)',\s*kind: '(message|url)'", steps_file.read_text(encoding="utf-8"))
        self.assertEqual(len(steps), 5)
        served = {sample["id"]: sample for sample in demo_samples()}
        for sample_id, kind in steps:
            with self.subTest(sample_id=sample_id):
                self.assertIn(sample_id, served)
                self.assertEqual(served[sample_id]["kind"], kind)
        labels = {served[sample_id]["label"] for sample_id, _ in steps}
        self.assertTrue({"phishing", "legitimate"} <= labels)


class TestDatasetSafety(unittest.TestCase):
    """No live malicious links, personal data or credentials in the synthetic set."""

    def test_suspicious_links_use_reserved_names_only(self) -> None:
        for sample in SAMPLES:
            urls = [sample["text"]] if sample["kind"] == "url" else extract_urls(sample["text"])
            for url in urls:
                host = _host(url)
                with self.subTest(sample=sample["id"], host=host):
                    if sample["label"] == "legitimate":
                        self.assertIn(host, LEGITIMATE_HOSTS)
                        continue
                    try:
                        self.assertIn(ipaddress.ip_address(host), TEST_NET_1)
                    except ValueError:
                        self.assertTrue(host.endswith(".example"), host)

    def test_no_phone_numbers_emails_or_account_numbers(self) -> None:
        patterns = {
            "phone": re.compile(r"(?:\+|00)\d{6,}|\b05\d{8}\b|\b\d{9,}\b"),
            "email": re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
            "iban": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"),
        }
        for sample in SAMPLES:
            for name, pattern in patterns.items():
                with self.subTest(sample=sample["id"], kind=name):
                    self.assertIsNone(pattern.search(sample["text"]))


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestRuleEvaluation(unittest.TestCase):
    """Regression floors for docs/ARABIC_DETECTION.md: the measured numbers on this set.

    Raise them when the rules improve; a change that lowers them must say why.
    """

    def test_measured_results_do_not_regress(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
        from evaluate_rules import evaluate

        report = evaluate()
        for system in ("message_rules", "full"):
            overall = report["systems"][system]["all"]
            with self.subTest(system=system):
                self.assertEqual(overall["phishing"], 34)
                self.assertEqual(overall["legitimate"], 24)
                self.assertGreaterEqual(overall["flagged"], 33)
                self.assertGreaterEqual(overall["high"], 18)
                self.assertLessEqual(overall["false_positives"], 5)


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestSamplesEndpoint(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()

    def test_returns_only_the_demo_samples(self) -> None:
        response = self.client.get("/api/samples")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIs(data["dataset"]["synthetic"], True)
        self.assertEqual(data["samples"], demo_samples())
        self.assertEqual({sample["id"] for sample in data["samples"]},
                         {sample["id"] for sample in SAMPLES if sample["demo"]})
        self.assertNotIn("demo", data["samples"][0])
        self.assertIn("no-store", response.headers["Cache-Control"])

    def test_only_get_is_allowed(self) -> None:
        self.assertEqual(self.client.post("/api/samples", json={}).status_code, 405)

    def test_every_demo_sample_analyses_through_the_normal_endpoints(self) -> None:
        for sample in demo_samples():
            with self.subTest(sample=sample["id"]):
                if sample["kind"] == "message":
                    response = self.client.post("/api/analyze", json={"message": sample["text"]})
                else:
                    response = self.client.post("/api/url-check", json={"url": sample["text"]})
                self.assertEqual(response.status_code, 200, response.get_json())
                data = response.get_json()
                self.assertFalse(data["assessment"]["confirmed_malicious"])

    def test_sample_text_gets_no_rate_limit_exemption(self) -> None:
        class Limited(TestingConfig):
            RATE_LIMIT = 2

        client = create_app(Limited).test_client()
        text = demo_samples()[0]["text"]
        statuses = [client.post("/api/analyze", json={"message": text}).status_code for _ in range(3)]
        self.assertEqual(statuses, [200, 200, 429])

    def test_arabic_sample_content_never_reaches_the_logs(self) -> None:
        sample = next(sample for sample in demo_samples() if sample["id"] == "msg-ar-gulf-otp-theft")
        formatter = JsonLogFormatter()
        with self.assertLogs(self.app.logger, level="DEBUG") as logs:
            self.client.post("/api/analyze", json={"message": sample["text"]})
        joined = "\n".join(formatter.format(record) for record in logs.records)
        self.assertIn("request_completed", joined)
        for fragment in ("عطني الكود", "خدمة العملاء", "احتيال"):
            self.assertNotIn(fragment, joined)


if __name__ == "__main__":
    unittest.main()
