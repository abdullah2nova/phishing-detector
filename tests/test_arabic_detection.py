"""Arabic, Gulf-dialect, Arabizi and mixed-language detection in the message rules.

All messages here are synthetic, written for these tests.
"""

from __future__ import annotations

import os
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.phishing_analyzer import (
    PATTERN_CATEGORIES,
    RECOMMENDATIONS,
    analyze_behavior_patterns,
    analyze_message,
    detect_language,
    normalize_text,
)

ZWSP = chr(0x200B)
TATWEEL = chr(0x0640)
KASRA = chr(0x0650)


def categories(message: str) -> set[str]:
    return {str(category["code"]) for category in analyze_behavior_patterns(message)["categories"]}  # type: ignore[union-attr]


class TestNormalization(unittest.TestCase):
    def test_diacritics_and_tatweel_are_ignored(self) -> None:
        self.assertEqual(normalize_text(f"ع{TATWEEL}{TATWEEL}اج{KASRA}ل"), "عاجل")

    def test_letter_variants_are_unified(self) -> None:
        self.assertEqual(normalize_text("أإآ"), "ااا")
        self.assertEqual(normalize_text("مستشفى"), "مستشفي")
        self.assertEqual(normalize_text("رسالة"), "رساله")

    def test_arabic_indic_digits_become_ascii(self) -> None:
        self.assertEqual(normalize_text("خلال ٢٤ ساعة"), "خلال 24 ساعه")

    def test_invisible_characters_cannot_split_a_term(self) -> None:
        _, matches = analyze_message(f"Send your pass{ZWSP}word")
        self.assertIn("password", matches)
        _, matches = analyze_message(f"أرسل كلمة {ZWSP}المرور")
        self.assertIn("كلمة المرور", matches)

    def test_fullwidth_latin_is_folded(self) -> None:
        _, matches = analyze_message("ｐａｓｓｗｏｒｄ")
        self.assertIn("password", matches)

    def test_typographic_apostrophe(self) -> None:
        self.assertIn("prize_or_job_lure", categories("Congratulations, you’ve won"))


class TestArabicCategories(unittest.TestCase):
    def test_modern_standard_arabic_account_suspension(self) -> None:
        found = categories("عزيزي العميل، تم تعليق حسابك. يرجى تحديث بياناتك فوراً عبر الرابط التالي")
        self.assertTrue({"urgency", "fear", "action_request"} <= found, found)

    def test_gulf_dialect_otp_theft(self) -> None:
        found = categories("هلا، وصلك كود على جوالك بالغلط، عطني الكود الحين ضروري")
        self.assertTrue({"urgency", "credentials"} <= found, found)

    def test_attached_prefixes_and_suffixes(self) -> None:
        # و + ب + ال before the term; the pronoun suffix ك after it.
        self.assertIn("financial", categories("وبالرسوم المطلوبة"))
        self.assertIn("credentials", categories("أرسل لنا رمز التحققك"))
        self.assertIn("fear", categories("لتجنب الغرامات"))

    def test_ta_marbuta_forms(self) -> None:
        # Plural in ات and the construct form in ت before a pronoun suffix.
        self.assertIn("fear", categories("عليك مخالفات"))
        self.assertIn("financial", categories("هذه فاتورتك"))
        # The construct form needs a suffix: a bare "فاتورت" is not a word.
        self.assertNotIn("financial", categories("فاتورت"))

    def test_a_longer_word_containing_a_term_does_not_match(self) -> None:
        # "دفع" (payment) must not match inside an unrelated longer word.
        self.assertNotIn("financial", categories("المدفعية"))

    def test_impersonation_of_government_and_delivery(self) -> None:
        self.assertIn("impersonation", categories("البريد السعودي: شحنتك معلقة"))
        self.assertIn("impersonation", categories("رسالة من منصة أبشر"))

    def test_prize_lure(self) -> None:
        self.assertIn("prize_or_job_lure", categories("مبروك! فزت بجائزة نقدية"))

    def test_mixed_arabic_english(self) -> None:
        result = analyze_behavior_patterns("Your حساب has been suspended، please verify your كلمة المرور")
        found = {str(category["code"]) for category in result["categories"]}  # type: ignore[union-attr]
        self.assertTrue({"fear", "credentials", "action_request"} <= found, found)
        self.assertEqual(result["language"], "mixed")

    def test_arabizi(self) -> None:
        result = analyze_behavior_patterns("mabrook fozt b jayza, 3ajel ersel el code")
        found = {str(category["code"]) for category in result["categories"]}  # type: ignore[union-attr]
        self.assertTrue({"prize_or_job_lure", "urgency", "credentials"} <= found, found)
        self.assertEqual(result["language"], "arabizi")


class TestArabicFalsePositives(unittest.TestCase):
    def test_everyday_gulf_reply_is_not_impersonation(self) -> None:
        # "أبشر" alone is an everyday reply ("consider it done"), not the platform.
        self.assertEqual(categories("أبشر، بكلمك بعد الصلاة"), set())

    def test_a_comment_is_not_an_account_suspension(self) -> None:
        # "تعليق" also means "comment".
        self.assertEqual(categories("أضاف أحمد تعليقاً على صورتك"), set())

    def test_greeting_has_no_indicators(self) -> None:
        result = analyze_behavior_patterns("السلام عليكم، نشوفك بكرة على العشاء إن شاء الله")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["signals"], {})

    def test_impersonation_alone_stays_low(self) -> None:
        # A real courier notice names the courier too; that alone is weak evidence.
        result = analyze_behavior_patterns("أرامكس: سيتم توصيل طلبك غداً")
        self.assertEqual(result["score"], 10)
        self.assertEqual(result["level"], "LOW")


class TestLanguage(unittest.TestCase):
    def test_scripts(self) -> None:
        self.assertEqual(detect_language("مرحبا بك"), "ar")
        self.assertEqual(detect_language("Hello there"), "en")
        self.assertEqual(detect_language("Hello مرحبا"), "mixed")
        self.assertEqual(detect_language("12345 !!!"), "unknown")
        self.assertEqual(detect_language(""), "unknown")

    def test_url_letters_do_not_count(self) -> None:
        self.assertEqual(detect_language("حدث بياناتك https://bank-update.example/login/account"), "ar")
        self.assertEqual(detect_language("حدث بياناتك secure-login.example"), "ar")


class TestCategoryDefinitions(unittest.TestCase):
    def test_codes_and_names_are_unique(self) -> None:
        codes = [category.code for category in PATTERN_CATEGORIES]
        names = [category.name for category in PATTERN_CATEGORIES]
        self.assertEqual(len(codes), len(set(codes)))
        self.assertEqual(len(names), len(set(names)))

    def test_stored_category_names_fit_the_indicator_code_column(self) -> None:
        from app.db.models import MAX_CODE_LENGTH

        for category in PATTERN_CATEGORIES:
            self.assertLessEqual(len(category.name), MAX_CODE_LENGTH)

    def test_every_term_can_match_itself(self) -> None:
        for category in PATTERN_CATEGORIES:
            for term in category.terms:
                with self.subTest(term=term):
                    self.assertIn(term, analyze_behavior_patterns(term)["signals"].get(category.name, []))  # type: ignore[union-attr]


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestResultContract(unittest.TestCase):
    def test_message_result_fields(self) -> None:
        from app.services.threat_classifier import classify_message

        data = classify_message("تم تعليق حسابك، أرسل رمز التحقق فوراً").to_dict()
        self.assertEqual(data["language"], "ar")
        self.assertEqual(data["analysis"]["version"], "message-rules-v3")
        codes = {category["code"] for category in data["patterns"]["categories"]}
        self.assertTrue({"fear", "credentials", "urgency"} <= codes, codes)
        self.assertEqual(data["recommendations"], [RECOMMENDATIONS[code] for code in data["recommendation_codes"]])
        self.assertIn("pause_on_threats", data["recommendation_codes"])
        assessment = data["assessment"]
        self.assertEqual(assessment["basis"], "indicators")
        self.assertFalse(assessment["confirmed_malicious"])
        self.assertEqual(assessment["statement_code"], "indicators_not_proof")
        # No AI layer here, so no confidence is claimed.
        self.assertIsNone(assessment["confidence"])
        self.assertIsNone(assessment["confidence_source"])

    def test_no_indicators_is_not_a_safety_claim(self) -> None:
        from app.services.threat_classifier import classify_message

        data = classify_message("See you at dinner tomorrow.").to_dict()
        self.assertEqual(data["overall_level"], "LOW")
        self.assertEqual(data["assessment"]["basis"], "no_indicators")
        self.assertEqual(data["assessment"]["statement_code"], "no_indicators_not_proof_of_safety")
        self.assertNotIn("safe.", data["assessment"]["statement"].replace("is safe.", ""))
        self.assertFalse(data["assessment"]["confirmed_malicious"])

    @patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key"})
    def test_confidence_comes_only_from_the_ai_model(self) -> None:
        from app.services import threat_classifier

        class Block:
            type = "text"
            text = '{"score": 70, "confidence": "medium", "summary": "s", "red_flags": []}'

        class Response:
            content = [Block()]
            usage = None

        class Client:
            def __init__(self, timeout=None, max_retries=None) -> None:
                self.messages = self

            def create(self, **kwargs):
                return Response()

        class Provider:
            Anthropic = Client

        with patch.object(threat_classifier, "anthropic", Provider):
            data = threat_classifier.classify_message("hello").to_dict()
        self.assertEqual(data["assessment"]["confidence"], "medium")
        self.assertEqual(data["assessment"]["confidence_source"], "ai_model")
        self.assertFalse(data["assessment"]["confirmed_malicious"])

    def test_url_results_state_their_basis(self) -> None:
        from app.models.analysis_result import UrlScanResult, new_id, now_iso
        from app.services.threat_classifier import URL_ENGINE

        data = UrlScanResult(id=new_id(), created_at=now_iso(), finding=URL_ENGINE.analyze("http://192.0.2.7/login")).to_dict()
        self.assertEqual(data["confidence_basis"], "deterministic_signals")
        self.assertEqual(data["assessment"]["basis"], "indicators")
        self.assertFalse(data["assessment"]["confirmed_malicious"])
        self.assertIsNone(data["assessment"]["confidence"])


class TestAdversarialArabicInputCost(unittest.TestCase):
    """The fixed code takes well under a second on these; a regex per term with
    optional clitic prefixes took several seconds on a 100 000-character message."""

    LIMIT_SECONDS = 5.0
    SIZE = 100_000

    def _assert_fast(self, message: str) -> None:
        started = time.perf_counter()
        analyze_behavior_patterns(message[: self.SIZE])
        analyze_message(message[: self.SIZE])
        self.assertLess(time.perf_counter() - started, self.LIMIT_SECONDS)

    def test_repeated_term_without_boundaries(self) -> None:
        self._assert_fast("بنك" * (self.SIZE // 3 + 1))

    def test_one_long_arabic_word(self) -> None:
        self._assert_fast("ب" * self.SIZE)

    def test_many_short_tokens(self) -> None:
        self._assert_fast("a " * (self.SIZE // 2))

    def test_dense_phishing_text(self) -> None:
        self._assert_fast("عاجل تم تعليق حسابك اضغط على الرابط " * 3000)


if __name__ == "__main__":
    unittest.main()
