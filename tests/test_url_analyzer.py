"""Tests for app.services.url_analyzer.

Comprehensive test suite covering:
  - URL extraction (scheme-based and bare domains)
  - Typosquatting detection
  - Brand impersonation detection
  - Suspicious signal scoring (IP, length, hyphens, keywords, encoding, etc.)
  - Edge cases and input validation

Run with: python -m unittest discover -s tests
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.url_analyzer import (
    analyze_url,
    detect_typosquatting,
    extract_urls,
    has_suspicious_encoding,
)
from app.services.url_intelligence import UrlAnalysisEngine


class TestExtractUrls(unittest.TestCase):
    def test_dedupes_exact_repeats(self) -> None:
        message = "Click https://example.com/path now! Again: https://example.com/path"
        urls = extract_urls(message)
        self.assertEqual(urls, ["https://example.com/path"])

    def test_catches_bare_domains(self) -> None:
        message = "Go to paypal-secure-login.tk to verify your account."
        urls = extract_urls(message)
        self.assertTrue(any("paypal-secure-login.tk" in url for url in urls))

    def test_does_not_double_count_scheme_and_bare_match(self) -> None:
        message = "Visit https://paypal-verify.com/login to continue."
        urls = extract_urls(message)
        self.assertEqual(urls, ["https://paypal-verify.com/login"])

    def test_no_urls_in_plain_text(self) -> None:
        self.assertEqual(extract_urls("Let's meet for coffee tomorrow."), [])

    def test_catches_multiple_distinct_urls(self) -> None:
        message = "Visit https://example.com and https://other.com for more info."
        urls = extract_urls(message)
        self.assertEqual(len(urls), 2)
        self.assertIn("https://example.com", urls)
        self.assertIn("https://other.com", urls)

    def test_strips_trailing_punctuation(self) -> None:
        message = "Click https://example.com."
        urls = extract_urls(message)
        self.assertEqual(urls, ["https://example.com"])

    def test_catches_www_prefix(self) -> None:
        message = "Visit www.example.com for details"
        urls = extract_urls(message)
        self.assertEqual(urls, ["www.example.com"])

    def test_catches_bare_domain_with_path(self) -> None:
        message = "Go to amazon.com/orders to check status"
        urls = extract_urls(message)
        self.assertTrue(any("amazon.com" in url for url in urls))

    def test_ignores_malformed_bare_domains(self) -> None:
        message = "This is example-without-tld.notreal and not caught"
        urls = extract_urls(message)
        # notreal is not in the recognized TLD list, so should not be caught
        self.assertEqual(urls, [])

    def test_bare_domain_edge_cases_keep_the_original_regex_semantics(self) -> None:
        # The bare-domain scanner replaced a backtracking regex. These cases are
        # where a careless rewrite would differ; a differential run of the old
        # regex against the scanner on 650 000 random strings found no difference.
        cases = {
            "visit paypal.com-login now": ["paypal.com"],  # a hyphen ends the TLD
            "go to -paypal.tk": ["paypal.tk"],  # a match may start after a hyphen
            "x_paypal.tk": [],  # no word boundary before "paypal"
            "x_y.paypal.tk": ["paypal.tk"],  # ...so the match starts at the next label
            "a.com.b": ["a.com"],  # up to the last known TLD
            "a.com.b.net/path?q=1, ok": ["a.com.b.net/path?q=1"],
            "a.com..b.net": ["a.com", "b.net"],
            "evil.tk/redirect/paypal.com": ["evil.tk/redirect/paypal.com"],  # a path is consumed
            "paypal.tk_x": [],  # no word boundary after the TLD
            "(paypal-verify.tk)": ["paypal-verify.tk"],
            "PayPal.COM": ["PayPal.COM"],
            "-.com": [],
            "a" * 64 + ".com": [],  # a label is at most 63 characters
            "a" * 63 + ".com": ["a" * 63 + ".com"],
            "see https://x.co and y.io": ["https://x.co", "y.io"],
        }
        for message, expected in cases.items():
            with self.subTest(message=message[:40]):
                self.assertEqual(extract_urls(message), expected)

    def test_scheme_urls_come_before_bare_domains(self) -> None:
        self.assertEqual(extract_urls("first.com then https://second.com"), ["https://second.com", "first.com"])

    def test_returns_at_most_the_first_hundred_urls(self) -> None:
        from app.services.url_analyzer import MAX_URLS_PER_MESSAGE

        message = " ".join(f"https://site{index}.com" for index in range(MAX_URLS_PER_MESSAGE + 50))
        urls = extract_urls(message)
        self.assertEqual(len(urls), MAX_URLS_PER_MESSAGE)
        self.assertEqual(urls[0], "https://site0.com")
        self.assertEqual(urls[-1], f"https://site{MAX_URLS_PER_MESSAGE - 1}.com")


class TestAdversarialInputCost(unittest.TestCase):
    """A single request must not pin a worker. Before the fix, the first two inputs
    took about 12 s at 10 000 characters (quadratic), and one long URL spent
    seconds computing edit distances it then discarded."""

    # Generous: the fixed code takes well under a second here, even on a slow runner;
    # the old code took tens of seconds on these sizes.
    LIMIT_SECONDS = 5.0
    SIZE = 20_000

    def _assert_fast(self, message: str) -> None:
        import time

        from app.services.threat_classifier import classify_message

        started = time.perf_counter()
        classify_message(message)
        self.assertLess(time.perf_counter() - started, self.LIMIT_SECONDS)

    def test_many_dotted_labels(self) -> None:
        self._assert_fast("http://" + "a." * (self.SIZE // 2))

    def test_many_numeric_labels(self) -> None:
        self._assert_fast(".".join(["1"] * (self.SIZE // 2)))

    def test_hyphenated_labels(self) -> None:
        self._assert_fast("a-" * (self.SIZE // 2) + ".com")

    def test_one_very_long_url(self) -> None:
        self._assert_fast("http://" + "a" * self.SIZE)

    def test_typosquatting_skips_hostnames_that_cannot_be_close(self) -> None:
        from app.services import brand_intelligence, url_analyzer

        long_host = "a" * 50_000 + ".com"
        for module, function_name in ((url_analyzer, "_levenshtein_distance"),
                                      (brand_intelligence, "levenshtein_distance")):
            with self.subTest(module=module.__name__):
                original = getattr(module, function_name)
                calls: list[int] = []

                def counting(left: str, right: str, _original=original) -> int:
                    calls.append(1)
                    return _original(left, right)

                setattr(module, function_name, counting)
                try:
                    self.assertIsNone(module.detect_typosquatting(long_host))
                finally:
                    setattr(module, function_name, original)
                self.assertEqual(calls, [])


class TestAnalyzeUrl(unittest.TestCase):
    def test_flags_ip_address_ipv4(self) -> None:
        result = analyze_url("http://192.168.1.10/login")
        self.assertIn(result["level"], {"MEDIUM", "HIGH"})
        self.assertTrue(any("IP address" in reason for reason in result["reasons"]))

    def test_flags_ip_address_loopback(self) -> None:
        result = analyze_url("http://127.0.0.1/admin")
        self.assertTrue(any("IP address" in reason for reason in result["reasons"]))

    def test_does_not_flag_official_brand_domain(self) -> None:
        result = analyze_url("https://www.amazon.com/orders")
        self.assertFalse(any("imitate" in r or "typosquat" in r.lower() for r in result["reasons"]))

    def test_does_not_flag_brand_substring_in_unrelated_domain(self) -> None:
        result = UrlAnalysisEngine().analyze("https://notpaypal.example.com")
        self.assertFalse(any("Paypal" in reason for reason in result.reasons))

    def test_flags_hyphen_heavy_domain(self) -> None:
        result = analyze_url("http://secure-login-update-account.example-site.com/verify")
        self.assertTrue(any("hyphens" in reason for reason in result["reasons"]))

    def test_scores_long_urls(self) -> None:
        long_url = "http://example.com/" + "a" * 100
        result = analyze_url(long_url)
        self.assertTrue(any("long" in reason.lower() for reason in result["reasons"]))

    def test_scores_suspicious_keywords_in_url(self) -> None:
        result = analyze_url("https://example.com/verify-login")
        self.assertTrue(any("suspicious terms" in reason for reason in result["reasons"]))

    def test_detects_single_hyphen_not_flagged(self) -> None:
        result = analyze_url("http://my-site.com/page")
        # 1 hyphen should not trigger the "many hyphens" flag
        self.assertFalse(any("hyphens" in reason for reason in result["reasons"]))

    def test_detects_two_hyphens_not_flagged(self) -> None:
        result = analyze_url("http://my-secure-site.com/page")
        # 2 hyphens should not trigger the flag (threshold is 3+)
        self.assertFalse(any("hyphens" in reason for reason in result["reasons"]))

    def test_returns_score_0_to_100(self) -> None:
        result = analyze_url("https://amazon.com")
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)

    def test_includes_hostname_in_result(self) -> None:
        result = analyze_url("https://example.com/path")
        self.assertEqual(result["hostname"], "example.com")

    def test_normalizes_hostname_case(self) -> None:
        result = analyze_url("https://EXAMPLE.COM/path")
        self.assertEqual(result["hostname"], "example.com")

    def test_handles_url_without_scheme(self) -> None:
        # The analyzer should still work if no scheme is provided
        result = analyze_url("example.com/path")
        self.assertEqual(result["hostname"], "example.com")


class TestDetectTyposquatting(unittest.TestCase):
    def test_flags_near_miss(self) -> None:
        result = detect_typosquatting("arnazon.com")
        self.assertIsNotNone(result)
        brand, _distance = result
        self.assertEqual(brand, "amazon")

    def test_ignores_official_domain(self) -> None:
        self.assertIsNone(detect_typosquatting("amazon.com"))

    def test_ignores_unrelated_domain(self) -> None:
        self.assertIsNone(detect_typosquatting("wikipedia.org"))

    def test_detects_paypal_typosquat(self) -> None:
        result = detect_typosquatting("paypa1.com")  # lowercase L -> 1
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "paypal")

    def test_detects_apple_typosquat(self) -> None:
        result = detect_typosquatting("aple.com")
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "apple")

    def test_ignores_very_different_domain(self) -> None:
        # Should not flag domains that are too different
        self.assertIsNone(detect_typosquatting("verydifferent.com"))

    def test_returns_edit_distance(self) -> None:
        result = detect_typosquatting("arnazon.com")
        self.assertIsNotNone(result)
        brand, distance = result
        self.assertIsInstance(distance, int)
        self.assertGreater(distance, 0)
        self.assertLessEqual(distance, 2)


class TestSuspiciousEncoding(unittest.TestCase):
    def test_detects_punycode(self) -> None:
        # xn-- is the punycode prefix
        self.assertTrue(has_suspicious_encoding("xn--example.com"))

    def test_detects_punycode_in_subdomain(self) -> None:
        self.assertTrue(has_suspicious_encoding("subdomain.xn--example.com"))

    def test_ignores_normal_domains(self) -> None:
        self.assertFalse(has_suspicious_encoding("example.com"))
        self.assertFalse(has_suspicious_encoding("sub.example.com"))


if __name__ == "__main__":
    unittest.main()
