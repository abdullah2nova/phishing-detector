"""URL extraction around Arabic text, Gulf brand domains and multi-part suffixes.

Every URL here uses a reserved name (.example) or is only analysed offline:
the URL engine never resolves or fetches anything.
"""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.brand_intelligence import detect_brand_impersonation, detect_typosquatting, registrable_domain
from app.services.threat_classifier import URL_ENGINE
from app.services.url_analyzer import extract_urls


class TestExtractionAroundArabicText(unittest.TestCase):
    def test_url_glued_to_arabic_text_before_it(self) -> None:
        self.assertEqual(extract_urls("اضغط هناhttps://absher-update.example/login"), ["https://absher-update.example/login"])

    def test_path_stops_at_arabic_text_and_punctuation(self) -> None:
        self.assertEqual(
            extract_urls("الرابط https://pay.example/login،ثم ادخل الرمز"), ["https://pay.example/login"]
        )
        self.assertEqual(extract_urls("هل فتحت https://pay.example/a؟"), ["https://pay.example/a"])
        self.assertEqual(extract_urls("https://pay.example/loginللتحديث"), ["https://pay.example/login"])
        self.assertEqual(extract_urls("«www.pay.example/x»"), ["www.pay.example/x"])

    def test_bare_domain_glued_to_arabic_text(self) -> None:
        self.assertEqual(extract_urls("ادخلabsher-sa.com للتحديث"), ["absher-sa.com"])
        self.assertEqual(extract_urls("الموقع aramex-track.top،"), ["aramex-track.top"])

    def test_internationalized_host_is_kept(self) -> None:
        self.assertEqual(extract_urls("https://مثال.السعودية/path"), ["https://مثال.السعودية/path"])

    def test_latin_word_before_scheme_still_blocks_a_match(self) -> None:
        self.assertEqual(extract_urls("xhttps://pay.example"), [])

    def test_extraction_stays_fast_on_long_arabic_input(self) -> None:
        started = time.perf_counter()
        extract_urls("https://a.example/" + "ب" * 50_000 + " " + "ادخل" * 10_000)
        self.assertLess(time.perf_counter() - started, 5.0)


class TestRegistrableDomain(unittest.TestCase):
    def test_multi_part_suffixes(self) -> None:
        self.assertEqual(registrable_domain("www.stc.com.sa"), "stc.com.sa")
        self.assertEqual(registrable_domain("login.amazon.co.uk"), "amazon.co.uk")
        self.assertEqual(registrable_domain("a.b.example.com"), "example.com")
        self.assertEqual(registrable_domain("com.sa"), "com.sa")


class TestGulfBrands(unittest.TestCase):
    def test_official_domains_are_not_flagged(self) -> None:
        for url in ("https://www.absher.sa/", "https://stc.com.sa", "https://www.aramex.com/track",
                    "https://alrajhibank.com.sa", "https://amazon.co.uk"):
            with self.subTest(url=url):
                finding = URL_ENGINE.analyze(url)
                self.assertEqual(finding.score, 0, [signal.type for signal in finding.signals])

    def test_lookalikes_are_flagged(self) -> None:
        self.assertEqual(detect_brand_impersonation("absher-update.example"), "absher")
        self.assertEqual(detect_brand_impersonation("alrajhibank-sa.com"), "alrajhibank")
        self.assertEqual(detect_typosquatting("absherr.sa"), ("absher", 1))
        self.assertEqual(detect_typosquatting("amazom.co.uk"), ("amazon", 1))

    def test_lookalike_findings_are_never_classified_safe(self) -> None:
        finding = URL_ENGINE.analyze("https://absher-update.example/login")
        self.assertIn(finding.classification, ("SUSPICIOUS", "PHISHING"))
        self.assertEqual(finding.analysis_version, "url-rules-v4")


if __name__ == "__main__":
    unittest.main()
