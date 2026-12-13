"""Public Suffix List lookups and the brand dataset."""

import json
import unittest

from app.engine.brands import DATA_FILE, catalog
from app.engine.psl import PublicSuffixList, default_list, split_hostname
from app.engine.text import analyze_text


class TestPublicSuffixList(unittest.TestCase):
    def test_snapshot_is_loaded(self) -> None:
        psl = default_list()
        self.assertTrue(psl.version)
        self.assertGreater(len(psl.rules), 5000)

    def test_registrable_domains(self) -> None:
        cases = {
            "www.stc.com.sa": ("stc.com.sa", "com.sa", "www"),
            "login.amazon.co.uk": ("amazon.co.uk", "co.uk", "login"),
            "a.b.example.com": ("example.com", "com", "a.b"),
            "absher.sa.account-update.example": ("account-update.example", "example", "absher.sa"),
            "my.service.gov.sa": ("service.gov.sa", "gov.sa", "my"),
            "shop.example.ae": ("example.ae", "ae", "shop"),
        }
        for host, (registrable, suffix, subdomain) in cases.items():
            with self.subTest(host=host):
                parts = split_hostname(host)
                self.assertEqual(parts.registrable_domain, registrable)
                self.assertEqual(parts.public_suffix, suffix)
                self.assertEqual(parts.subdomain, subdomain)

    def test_a_public_suffix_has_no_registrable_domain(self) -> None:
        self.assertIsNone(split_hostname("com.sa").registrable_domain)
        self.assertIsNone(split_hostname("github.io").registrable_domain)

    def test_shared_hosting_platforms_come_from_the_private_section(self) -> None:
        parts = split_hostname("evil-login.github.io")
        self.assertEqual(parts.registrable_domain, "evil-login.github.io")
        self.assertEqual(parts.section, "private")
        self.assertEqual(split_hostname("www.example.com").section, "icann")

    def test_wildcard_and_exception_rules(self) -> None:
        psl = PublicSuffixList("// ===BEGIN ICANN DOMAINS===\nck\n*.ck\n!www.ck\n")
        self.assertEqual(psl.split("a.b.ck").registrable_domain, "a.b.ck")
        self.assertEqual(psl.split("www.ck").registrable_domain, "www.ck")
        self.assertEqual(psl.split("foo.www.ck").registrable_domain, "www.ck")

    def test_unlisted_top_level_domain_uses_the_implicit_rule(self) -> None:
        parts = split_hostname("bank-secure-update.example")
        self.assertEqual((parts.registrable_domain, parts.section), ("bank-secure-update.example", "unlisted"))

    def test_internationalized_suffixes_and_ip_addresses(self) -> None:
        parts = split_hostname("موقع.السعودية")
        self.assertTrue(parts.registrable_domain and parts.registrable_domain.startswith("xn--"))
        self.assertTrue(split_hostname("203.0.113.7").is_ip)
        self.assertIsNone(split_hostname("203.0.113.7").registrable_domain)


class TestBrandCatalog(unittest.TestCase):
    def test_dataset_is_versioned_and_consistent(self) -> None:
        data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
        self.assertTrue(data["version"])
        self.assertTrue(data["review_note"])
        ids = [brand["id"] for brand in data["brands"]]
        self.assertEqual(len(ids), len(set(ids)))
        for brand in data["brands"]:
            for domain in brand["official_domains"]:
                with self.subTest(domain=domain):
                    parts = split_hostname(domain)
                    # An official domain is a registrable domain (or a public suffix such as gov.uk).
                    self.assertIn(domain, (parts.registrable_domain, parts.public_suffix))

    def test_official_domains_and_subdomains(self) -> None:
        brands = catalog()
        self.assertEqual(brands.official_brand_for("www.absher.sa").id, "absher")
        self.assertEqual(brands.official_brand_for("alrajhibank.com.sa").id, "alrajhibank")
        self.assertIsNone(brands.official_brand_for("absher.sa.account-update.example"))
        self.assertIsNone(brands.official_brand_for("notabsher.sa"))

    def test_government_hosts(self) -> None:
        brands = catalog()
        for host in ("www.moi.gov.sa", "absher.sa", "www.irs.gov", "www.gov.uk"):
            self.assertTrue(brands.is_government_host(host), host)
        for host in ("moi-fines.example", "gov-sa.example.com", "absher.sa.update.example"):
            self.assertFalse(brands.is_government_host(host), host)

    def test_mentions_in_messages(self) -> None:
        brands = catalog()

        def mentioned(text: str) -> list[str]:
            analysis = analyze_text(text)
            return [mention.brand.id for mention in brands.find_mentions(
                analysis.text, analysis.original, analysis.normalized.original_span, analysis.url_spans)]

        self.assertEqual(mentioned("تم إيقاف حسابك في مصرف الراجحي"), ["alrajhibank"])
        self.assertEqual(mentioned("Your UPS parcel and Apple ID"), ["ups", "apple"])
        self.assertEqual(mentioned("ups and downs, an apple a day"), [])
        self.assertEqual(mentioned("ابشر يالغالي، أبشر بالخير"), [])  # an everyday reply, not the platform
        self.assertEqual(mentioned("حدث بياناتك عبر أبشر"), ["absher"])
        self.assertEqual(mentioned("visit https://www.paypal.com now"), [])  # URLs are the URL layer's job


if __name__ == "__main__":
    unittest.main()
