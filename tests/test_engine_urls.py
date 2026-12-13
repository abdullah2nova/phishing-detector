"""Layer D: static URL inspection (app/engine/urls.py) and its API form.

All hosts are synthetic: reserved example domains, documentation IP ranges
(RFC 5737) or names built only to exercise a rule. Nothing is fetched.
"""

from __future__ import annotations

import socket
import time
import unittest
from unittest import mock

from app.engine.catalog import TEXT
from app.engine.urls import (
    RULES,
    edit_distance,
    inspect_url,
    parse_legacy_ipv4,
    skeleton,
    unicode_hostname,
)
from app.services.url_intelligence import ANALYSIS_VERSION, UrlAnalysisEngine

ENGINE = UrlAnalysisEngine()


def codes(url: str) -> set[str]:
    return {item.code for item in inspect_url(url).evidence}


class TestRuleTable(unittest.TestCase):
    def test_every_rule_has_text(self) -> None:
        self.assertEqual(set(RULES) - set(TEXT), set())

    def test_version(self) -> None:
        self.assertEqual(ANALYSIS_VERSION, "url-rules-v4")
        self.assertEqual(ENGINE.analyze("https://example.com").analysis_version, "url-rules-v4")


class TestOfficialDestinations(unittest.TestCase):
    def test_official_domains_score_zero(self) -> None:
        for url in ("https://www.absher.sa/", "https://www.paypal.com/signin", "https://login.microsoftonline.com/",
                    "https://www.amazon.sa/orders", "https://my.gov.sa/", "https://www.gov.uk/"):
            with self.subTest(url=url):
                finding = ENGINE.analyze(url)
                self.assertLess(finding.score, 20, [(s.type, s.weight) for s in finding.signals])
                self.assertEqual(finding.brand_relation["status"], "official")

    def test_unfamiliar_domain_alone_is_not_flagged(self) -> None:
        for url in ("https://example.com", "https://bakery-riyadh.example/menu", "https://münchen.de",
                    "https://مثال.السعودية/path", "http://mobile.de", "https://notpaypal.example.com"):
            with self.subTest(url=url):
                finding = ENGINE.analyze(url)
                self.assertEqual(finding.score, 0, [(s.type, s.weight) for s in finding.signals])
                self.assertEqual(finding.classification, "UNKNOWN")

    def test_https_is_context_not_proof(self) -> None:
        finding = ENGINE.analyze("https://paypal-account-check.example/")
        transport = [s for s in finding.signals if s.type == "transport_scheme"]
        self.assertEqual([s.weight for s in transport], [0])
        self.assertGreaterEqual(finding.score, 50)


class TestBrandImitation(unittest.TestCase):
    def assert_imitates(self, url: str, brand: str, code: str, technique: str) -> None:
        inspection = inspect_url(url)
        self.assertEqual(inspection.brand.status, "imitation", url)
        self.assertEqual(inspection.brand.brand.id, brand, url)  # type: ignore[union-attr]
        self.assertEqual(inspection.brand.technique, technique, url)
        self.assertIn(code, codes(url))

    def test_brand_in_front_of_another_domain(self) -> None:
        self.assert_imitates("http://absher.sa.account-update.example/", "absher", "brand_in_subdomain", "subdomain")
        self.assert_imitates("https://paypal.secure-check.example/", "paypal", "brand_in_subdomain", "subdomain")

    def test_combosquatting(self) -> None:
        self.assert_imitates("https://paypal-secure-login.example/", "paypal", "brand_in_domain", "combosquat")
        self.assert_imitates("http://absherupdate.com", "absher", "brand_in_domain", "combosquat")
        self.assert_imitates("https://alrajhibank-sa.com/", "alrajhibank", "brand_in_domain", "combosquat")

    def test_lookalike_spellings(self) -> None:
        self.assert_imitates("http://paypa1.com", "paypal", "lookalike_domain", "character_substitution")
        self.assert_imitates("http://arnazon.com", "amazon", "lookalike_domain", "character_substitution")
        self.assert_imitates("https://amazom.co.uk", "amazon", "lookalike_domain", "typo")
        self.assert_imitates("https://absherr.sa", "absher", "lookalike_domain", "typo")

    def test_brand_under_another_ending(self) -> None:
        self.assert_imitates("https://absher.com/", "absher", "brand_other_suffix", "other_suffix")
        item = next(i for i in inspect_url("https://absher.com/").evidence if i.code == "brand_other_suffix")
        self.assertEqual(item.reliability, "medium")

    def test_homograph(self) -> None:
        url = "https://pаypal.com/login"  # Cyrillic a
        self.assert_imitates(url, "paypal", "homograph_brand", "homograph")
        self.assertTrue({"mixed_script_hostname", "unicode_confusable"} <= codes(url))
        finding = ENGINE.analyze(url)
        self.assertEqual(finding.classification, "PHISHING")
        self.assertGreaterEqual(finding.score, 80)

    def test_whole_cyrillic_punycode_homograph(self) -> None:
        url = "https://xn--80ak6aa92e.com"  # Cyrillic letters reading "apple"
        self.assertEqual(skeleton(unicode_hostname("xn--80ak6aa92e.com")), "apple.com")
        self.assert_imitates(url, "apple", "homograph_brand", "homograph")
        self.assertIn("punycode_hostname", codes(url))

    def test_accented_letters(self) -> None:
        self.assert_imitates("https://páypal.com", "paypal", "homograph_brand", "homograph")

    def test_brand_in_path_is_weak(self) -> None:
        finding = ENGINE.analyze("https://my-site.github.io/paypal")
        self.assertIn("brand_in_path", {s.type for s in finding.signals})
        self.assertLess(finding.score, 20)

    def test_common_words_are_not_lookalikes(self) -> None:
        for url in ("https://cloud.example", "https://career.example", "https://apply.example", "https://phase.example"):
            with self.subTest(url=url):
                self.assertEqual(inspect_url(url).brand.status, "none")

    def test_one_finding_per_destination(self) -> None:
        """Several brand checks on one host count once."""
        scored = inspect_url("https://pаypal-login.example").scored
        brand_groups = [key for key in {inspect_url("https://pаypal-login.example").evidence[i].key
                                        for i in scored.counted} if key.startswith("brand_destination:")]
        self.assertLessEqual(len(brand_groups), 1)


class TestHostTricks(unittest.TestCase):
    def test_userinfo_deception(self) -> None:
        url = "http://login.microsoftonline.com@203.0.113.7/"
        found = codes(url)
        self.assertIn("userinfo_deception", found)
        self.assertIn("ip_host", found)
        finding = ENGINE.analyze(url)
        self.assertEqual(finding.hostname, "203.0.113.7")
        self.assertEqual(finding.classification, "PHISHING")

    def test_plain_credentials(self) -> None:
        found = codes("https://user:secret@files.example/")
        self.assertIn("embedded_credentials", found)
        self.assertNotIn("userinfo_deception", found)
        evidence = [i.evidence for i in inspect_url("https://user:secret@files.example/").evidence]
        self.assertFalse(any("secret" in text for text in evidence), "passwords are never echoed")

    def test_legacy_ipv4_forms(self) -> None:
        self.assertEqual(str(parse_legacy_ipv4("3232235777")), "192.168.1.1")
        self.assertEqual(str(parse_legacy_ipv4("0xc0a80101")), "192.168.1.1")
        self.assertEqual(str(parse_legacy_ipv4("0300.0250.1.1")), "192.168.1.1")
        self.assertEqual(str(parse_legacy_ipv4("127.1")), "127.0.0.1")
        for value in ("example", "1.2.3.4.5", "256.1.1.1", "09.1.1.1", "", "1..1"):
            with self.subTest(value=value):
                self.assertIsNone(parse_legacy_ipv4(value))

    def test_disguised_ip_hosts(self) -> None:
        for url in ("http://3232235777/", "http://0x7f.1/", "http://0300.0250.1.1/login"):
            with self.subTest(url=url):
                inspection = inspect_url(url)
                self.assertEqual(inspection.host_type, "obfuscated_ipv4")
                self.assertIn("obfuscated_ip_host", codes(url))
                self.assertIn("internal_address_host", codes(url))

    def test_internal_names(self) -> None:
        self.assertIn("internal_address_host", codes("http://localhost:8080/admin"))
        self.assertIn("internal_address_host", codes("http://printer.local/"))

    def test_ip_variants_count_once(self) -> None:
        inspection = inspect_url("http://192.168.1.10/")
        scored = inspection.scored
        self.assertEqual(len([i for i in scored.counted if inspection.evidence[i].key == "host_address"]), 1)

    def test_dangerous_schemes(self) -> None:
        for url in ("javascript:alert(1)", "data:text/html,hello", "vbscript:msgbox(1)"):
            with self.subTest(url=url):
                self.assertIn("dangerous_scheme", codes(url))

    def test_unusual_port(self) -> None:
        self.assertIn("unusual_port", codes("https://shop.example:8443/"))
        self.assertNotIn("unusual_port", codes("https://shop.example:443/"))


class TestPathAndEncoding(unittest.TestCase):
    def test_executable_download(self) -> None:
        for url in ("http://files.example/app.apk", "https://dl.example/setup.EXE", "https://x.example/a/update.ps1"):
            with self.subTest(url=url):
                self.assertIn("executable_download", codes(url))
        self.assertNotIn("executable_download", codes("https://x.example/report.pdf"))

    def test_double_encoding(self) -> None:
        self.assertIn("double_encoding", codes("http://x.example/%252F%252Fevil"))
        self.assertNotIn("double_encoding", codes("http://x.example/a%20b"))

    def test_encoded_hostname(self) -> None:
        self.assertIn("encoded_hostname", codes("http://pay%70al.example/"))

    def test_backslash(self) -> None:
        self.assertIn("backslash_in_url", codes("http://trusted.example\\@evil.example/"))

    def test_shortener_is_weak_alone(self) -> None:
        finding = ENGINE.analyze("https://bit.ly/abc123")
        self.assertIn("shortened_url", {s.type for s in finding.signals})
        self.assertEqual(finding.classification, "UNKNOWN")

    def test_embedded_redirect_is_inspected(self) -> None:
        url = "https://www.google.com/url?q=https://paypal-verify.example/login"
        inspection = inspect_url(url)
        self.assertEqual([nested.url for nested in inspection.embedded], ["https://paypal-verify.example/login"])
        self.assertIn("embedded_redirect", codes(url))
        self.assertEqual(inspection.brand.status, "imitation")
        self.assertTrue(inspection.brand.via_redirect)
        # The trusted site in front no longer lowers the score.
        self.assertGreaterEqual(inspection.scored.score, 50)

    def test_encoded_redirect(self) -> None:
        inspection = inspect_url("https://r.example/go?to=https%3A%2F%2Fabsher-sa.example%2Flogin")
        self.assertEqual(len(inspection.embedded), 1)
        self.assertEqual(inspection.brand.brand.id, "absher")  # type: ignore[union-attr]

    def test_random_looking_label_is_weak(self) -> None:
        inspection = inspect_url("https://xkqzvbnrtplw.example/")
        self.assertIn("random_looking_domain", codes("https://xkqzvbnrtplw.example/"))
        self.assertLess(inspection.scored.score, 20)


class TestFindingShape(unittest.TestCase):
    def test_domain_parts_and_brand_relation_in_output(self) -> None:
        data = ENGINE.analyze("https://login.paypal.com.secure-check.example.co.uk/x").to_dict()
        self.assertEqual(data["domain"]["registrable_domain"], "example.co.uk")
        self.assertEqual(data["domain"]["public_suffix"], "co.uk")
        self.assertEqual(data["domain"]["subdomains"], ["login", "paypal", "com", "secure-check"])
        self.assertEqual(data["domain"]["scheme"], "https")
        self.assertEqual(data["brand_relation"]["brand"], "paypal")
        self.assertEqual(data["brand_relation"]["status"], "imitation")
        for key in ("url", "hostname", "score", "level", "reasons", "signals", "classification", "confidence",
                    "features", "explanation", "recommendation", "analysis_version", "embedded_urls"):
            self.assertIn(key, data)

    def test_levels_stay_in_the_stored_bands(self) -> None:
        for url in ("https://pаypal.com/login", "https://example.com", "http://192.168.1.10/login"):
            with self.subTest(url=url):
                finding = ENGINE.analyze(url)
                self.assertIn(finding.level, ("LOW", "MEDIUM", "HIGH"))
                self.assertIn(finding.classification, ("PHISHING", "SUSPICIOUS", "UNKNOWN"))
                self.assertIn(finding.confidence, ("unknown", "low", "medium", "high"))
                for signal in finding.signals:
                    self.assertIn(signal.severity, ("INFO", "LOW", "MEDIUM", "HIGH"))

    def test_weights_do_not_double_count(self) -> None:
        finding = ENGINE.analyze("https://www.google.com/url?q=https://paypal-verify.example/login")
        terms = [s for s in finding.signals if s.type == "credential_or_payment_terms"]
        self.assertEqual(sum(1 for s in terms if s.weight > 0), 1)

    def test_deterministic(self) -> None:
        url = "http://login.microsoftonline.com@203.0.113.7/verify?next=https://absher-sa.example"
        self.assertEqual(ENGINE.analyze(url).to_dict(), ENGINE.analyze(url).to_dict())


class TestSafety(unittest.TestCase):
    def test_no_network_access(self) -> None:
        def refuse(*args: object, **kwargs: object) -> None:
            raise AssertionError("the URL engine must not touch the network")

        with mock.patch.object(socket, "getaddrinfo", refuse), mock.patch.object(socket, "create_connection", refuse), \
                mock.patch.object(socket.socket, "connect", refuse):
            for url in ("https://paypal-login.example", "http://3232235777/", "https://bit.ly/x",
                        "https://www.google.com/url?q=https://evil.example"):
                ENGINE.analyze(url)

    def test_hostile_inputs_are_bounded(self) -> None:
        for url in ("http://" + "a." * 10_000, "http://" + "a-" * 10_000 + ".com", "http://" + "a" * 50_000 + ".com",
                    "https://x.example/?" + "u=https://a.example&" * 2_000, "http://" + "%25" * 10_000,
                    "http://xn--" + "a" * 5_000 + ".com", "http://" + "а" * 5_000 + ".com"):
            with self.subTest(length=len(url)):
                started = time.perf_counter()
                finding = ENGINE.analyze(url)
                self.assertLess(time.perf_counter() - started, 2.0)
                self.assertLessEqual(finding.score, 100)

    def test_edit_distance(self) -> None:
        self.assertEqual(edit_distance("paypal", "paypal", 1), 0)
        self.assertEqual(edit_distance("paypla", "paypal", 1), 1)  # one swap
        self.assertEqual(edit_distance("amazom", "amazon", 1), 1)
        self.assertEqual(edit_distance("abc", "xyzxyz", 2), 3)


if __name__ == "__main__":
    unittest.main()
