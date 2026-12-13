"""Layers E and F: correlation and the explainable assessment, end to end.

Synthetic messages only: reserved example domains, documentation IP ranges,
invented names and numbers. None is taken from the evaluation dataset.
"""

from __future__ import annotations

import os
import time
import unittest
from unittest.mock import patch

from app.engine.assessment import assess

FLAGGED = ("MEDIUM", "HIGH", "CRITICAL")


def codes(result) -> set[str]:
    return {item["code"] for item in result.evidence_list()}


class TestScenarios(unittest.TestCase):
    def test_a_bank_otp_and_an_unrelated_domain(self) -> None:
        result = assess("مصرف الراجحي: تم إيقاف بطاقتك. أرسل رمز التحقق عبر الرابط https://card-unlock.example/otp")
        self.assertEqual(result.level, "CRITICAL")
        found = codes(result)
        self.assertTrue({"credential_request", "impersonated_request", "brand_link_mismatch"} <= found, found)
        self.assertIn("credentials", result.goals())
        link = result.url_list()[0]
        self.assertEqual(link["consistency"], "differs_from_claimed_sender")
        self.assertEqual(link["registrable_domain"], "card-unlock.example")

    def test_a_with_a_domain_imitating_the_bank(self) -> None:
        result = assess("Al Rajhi Bank: confirm the OTP we sent at https://alrajhi-secure.example/verify")
        self.assertIn("brand_link_imitation", codes(result))
        self.assertEqual(result.url_list()[0]["consistency"], "imitates_claimed_sender")

    def test_b_delivery_payment_and_suspicious_link(self) -> None:
        result = assess("Your parcel is held at the depot. Pay the 2.30 USD redelivery fee today: "
                        "https://parcel-release.example/pay")
        self.assertIn(result.level, ("HIGH", "CRITICAL"))
        self.assertIn("delivery_fee_lure", codes(result))
        self.assertIn("do_not_pay", [item["code"] for item in result.to_dict()["recommendations"]])

    def test_c_government_fine_and_non_official_domain(self) -> None:
        result = assess("إدارة المرور: عليك غرامة غير مسددة بقيمة 300 ريال. سددها خلال يومين عبر https://traffic-pay.example")
        found = codes(result)
        self.assertTrue({"government_fine_lure", "government_link_mismatch"} <= found, found)
        self.assertIn(result.level, ("HIGH", "CRITICAL"))

    def test_c_government_link_on_a_government_domain(self) -> None:
        result = assess("وزارة الداخلية: يمكنك الاطلاع على المخالفات عبر https://www.moi.gov.sa")
        self.assertNotIn("government_link_mismatch", codes(result))
        self.assertEqual(result.url_list()[0]["consistency"], "matches_claimed_sender")

    def test_d_awareness_message_is_not_flagged(self) -> None:
        for text in (
            "Security reminder: scammers often ask you to confirm your password or send a verification code. "
            "Never share codes and do not open links in unexpected messages.",
            "تنبيه توعوي: المحتالون يطلبون منك تحديث بياناتك أو إرسال رمز التحقق. لا تشارك الرمز مع أي شخص ولا تضغط على الروابط المجهولة.",
        ):
            with self.subTest(text=text):
                result = assess(text)
                self.assertNotIn(result.level, FLAGGED, result.evidence_list())
                self.assertIn("awareness_context", codes(result))
                self.assertTrue(result.understanding()["awareness_content"])

    def test_e_mixed_official_and_suspicious_links(self) -> None:
        result = assess("PayPal: view your receipt at https://www.paypal.com/activity or restore access at "
                        "https://paypal-restore.example/login")
        urls = {item["registrable_domain"]: item for item in result.url_list()}
        self.assertEqual(urls["paypal.com"]["consistency"], "matches_claimed_sender")
        self.assertEqual(urls["paypal-restore.example"]["consistency"], "imitates_claimed_sender")
        self.assertIn("mixed_link_destinations", codes(result))
        self.assertIn(result.level, ("HIGH", "CRITICAL"))

    def test_official_link_does_not_cancel_a_request_for_secrets(self) -> None:
        result = assess("STC: send us the verification code you received to keep your line active. https://www.stc.com.sa")
        self.assertIn(result.level, FLAGGED)
        self.assertNotIn("links_match_sender", codes(result))

    def test_genuine_notification_with_official_link(self) -> None:
        result = assess("STC: your bill of 120 SAR is ready. You can view and pay it at https://www.stc.com.sa")
        self.assertEqual(result.level, "LOW")
        self.assertIn(result.state, ("no_clear_indicators", "weak_indicators"))

    def test_wrong_number_code(self) -> None:
        result = assess("Hi, I sent my login code to your number by mistake, can you send it to me please?")
        self.assertIn("wrong_number_code", codes(result))

    def test_family_transfer(self) -> None:
        result = assess("يمه هذا رقمي الجديد، حولي لي 1500 ريال ضروري ولا تقولين لأحد")
        self.assertIn("family_transfer", codes(result))
        self.assertIn("verify_person", [item["code"] for item in result.to_dict()["recommendations"]])

    def test_deceptive_link_text(self) -> None:
        result = assess('Review your statement: <a href="https://statement-view.example/x">www.alrajhibank.com.sa</a>')
        self.assertIn("deceptive_link_text", codes(result))

    def test_contradiction(self) -> None:
        result = assess("Never share your PIN with anyone. To finish, reply with your PIN.")
        self.assertIn("contradictory_instructions", codes(result))
        self.assertIn(result.level, FLAGGED)


class TestStatesAndHonesty(unittest.TestCase):
    def test_low_score_is_not_called_safe(self) -> None:
        result = assess("See you at the meeting tomorrow at ten.")
        data = result.to_dict()
        self.assertEqual(data["state"], "no_clear_indicators")
        statement = data["statement"]["en"]
        self.assertIn("No clear phishing indicators were identified in the available content.", statement)
        self.assertIn("does not establish that it is safe", statement)
        self.assertFalse(data["confirmed_malicious"])
        self.assertNotEqual(data["confidence"]["level"], "high")

    def test_insufficient_content(self) -> None:
        for text in ("ok", "؟", "12345"):
            with self.subTest(text=text):
                data = assess(text).to_dict()
                self.assertEqual(data["state"], "insufficient_content")
                self.assertEqual([item["code"] for item in data["recommendations"]], ["insufficient_content"])

    def test_unsupported_language(self) -> None:
        data = assess("这是一个测试消息，请明天回复。").to_dict()
        self.assertEqual(data["state"], "insufficient_content")
        self.assertIn("language_not_supported", data["limitations"])

    def test_confidence_is_separate_from_risk(self) -> None:
        strong = assess("Al Rajhi Bank: your account is locked. Send the OTP now at https://alrajhi-help.example")
        weak = assess("URGENT reply today please")
        self.assertEqual(strong.confidence.level, "high")
        self.assertNotEqual(weak.confidence.level, "high")

    def test_output_shape(self) -> None:
        data = assess("Your Aramex parcel is on hold, pay the 9 SAR fee: https://aramex-fee.example").to_dict()
        for key in ("engine", "method", "network_lookups", "uses_ai", "versions", "score", "level", "state",
                    "statement", "confidence", "language", "display_language", "understanding", "category_scores",
                    "evidence", "urls", "recommendations", "limitations", "input"):
            self.assertIn(key, data)
        self.assertFalse(data["network_lookups"])
        self.assertFalse(data["uses_ai"])
        evidence = data["evidence"][0]
        for key in ("code", "category", "severity", "evidence", "contribution", "title", "description",
                    "title_ar", "description_ar"):
            self.assertIn(key, evidence)
        url = data["urls"][0]
        for key in ("url", "hostname", "registrable_domain", "scheme", "subdomains", "public_suffix",
                    "unicode_hostname", "brand_relation", "consistency", "indicators"):
            self.assertIn(key, url)
        for recommendation in data["recommendations"]:
            self.assertTrue(recommendation["en"] and recommendation["ar"])

    def test_display_language_follows_the_message(self) -> None:
        self.assertEqual(assess("أرسل الرمز الآن").display_language, "ar")
        self.assertEqual(assess("Send the code now").display_language, "en")
        self.assertEqual(assess("3teni el code bsor3a").display_language, "ar")

    def test_deterministic(self) -> None:
        text = "منصة أبشر: حدّث بياناتك خلال 24 ساعة https://absher-update.example/login"
        self.assertEqual(assess(text).to_dict(), assess(text).to_dict())


class TestHostileInput(unittest.TestCase):
    def test_unicode_tricks(self) -> None:
        hidden = "Ver\u200bify your pass\u200bword at https://pаypal.com/login"
        result = assess(hidden)
        self.assertIn(result.level, ("HIGH", "CRITICAL"))
        self.assertIn("homograph_brand", codes(result))
        bidi = assess("Open \u202eknil.example\u202c to restore your account")
        self.assertIn("text_bidi_control", codes(bidi))

    def test_malformed_and_large_input(self) -> None:
        samples = ["", " ", "\x00\x01\x02", "http://", "https://[::1", "%" * 5000, "ا" * 50_000,
                   ("send the code " + "https://a.example/? ") * 200, "\ud800".encode("utf-8", "surrogatepass").decode("utf-8", "replace")]
        for text in samples:
            with self.subTest(length=len(text)):
                started = time.perf_counter()
                data = assess(text).to_dict()
                self.assertLess(time.perf_counter() - started, 5.0)
                self.assertLessEqual(data["score"], 100)


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestApiIntegration(unittest.TestCase):
    def test_classify_message_carries_the_assessment(self) -> None:
        from app.services.threat_classifier import classify_message

        result = classify_message("نفاذ: أدخل رمز التحقق في https://nafath-login.example لتأكيد هويتك")
        data = result.to_dict()
        intelligence = data["intelligence"]
        self.assertEqual(data["overall_score"], intelligence["score"])
        self.assertEqual(data["overall_level"], "HIGH" if intelligence["level"] == "CRITICAL" else intelligence["level"])
        self.assertEqual(data["analysis"]["version"], "message-intel-v4")
        self.assertEqual(data["assessment"]["basis"], "indicators")
        self.assertEqual(len(data["urls"]), 1)
        self.assertEqual(data["urls"][0]["analysis_version"], "url-rules-v4")
        self.assertEqual(data["urls"][0]["brand_relation"]["brand"], "nafath")

    def test_api_route(self) -> None:
        from app import create_app

        app = create_app()
        app.config["TESTING"] = True
        response = app.test_client().post("/api/analyze", json={"message": "Your code is 4821. Never share it."})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["overall_level"], "LOW")
        self.assertEqual(data["intelligence"]["state"], "no_clear_indicators")


if __name__ == "__main__":
    unittest.main()
