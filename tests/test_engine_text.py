"""Layer A of the detection engine: normalisation, language, entities, obfuscation."""

import time
import unittest

from app.engine.matcher import compile_term, find_spans
from app.engine.normalize import Normalized, fold
from app.engine.text import analyze_text


class TestNormalization(unittest.TestCase):
    def test_arabic_variants_fold_together(self) -> None:
        self.assertEqual(fold("عـــاجِل"), fold("عاجل"))
        self.assertEqual(fold("إيقاف"), fold("ايقاف"))
        self.assertEqual(fold("غرامة"), fold("غرامه"))
        self.assertEqual(fold("مستشفى"), fold("مستشفي"))
        self.assertEqual(fold("ﻻ تشارك"), "لا تشارك")  # lam-alef presentation form

    def test_digits_case_width_and_accents(self) -> None:
        self.assertEqual(fold("٤٥٦ ۷"), "456 7")
        self.assertEqual(fold("ＰＡＹ"), "pay")
        self.assertEqual(fold("pàsswörd"), "password")

    def test_letter_runs_collapse_but_double_letters_stay(self) -> None:
        self.assertEqual(fold("URGEEEENT"), "urgent")
        self.assertEqual(fold("account free"), "account free")
        self.assertEqual(fold("عاااااجل"), fold("عاجل"))
        self.assertEqual(fold("10000"), "10000")  # digits are never collapsed

    def test_invisible_characters_are_removed_for_matching(self) -> None:
        self.assertEqual(fold("pass\u200bword"), "password")

    def test_every_folded_character_maps_back_to_the_original(self) -> None:
        original = "أرسِل رمز التحقق"
        normalized = Normalized.of(original)
        start = normalized.text.index("رمز")
        span = normalized.original_span(start, start + 3)
        self.assertEqual(original[span[0]:span[1]], "رمز")


class TestMatcher(unittest.TestCase):
    def test_arabic_terms_match_with_clitics(self) -> None:
        text = fold("وبالحساب البنكي وحسابك وبطاقتك")
        self.assertTrue(find_spans(text, compile_term("حساب")))
        self.assertTrue(find_spans(text, compile_term("بطاقة")))

    def test_english_terms_match_whole_words_only(self) -> None:
        self.assertFalse(find_spans(fold("passwords? no, passwordless"), compile_term("password")))
        self.assertTrue(find_spans(fold("your password."), compile_term("password")))


class TestLanguage(unittest.TestCase):
    def test_languages(self) -> None:
        cases = {
            "عميلنا العزيز، تم إيقاف حسابك": "ar",
            "Your account has been suspended, please verify": "en",
            "salam, ana mn el bank, 3teni el code elly wesalak": "arabizi",
            "عزيزي العميل your account is suspended وسيتم إيقافه today": "mixed",
            "123 456 !!!": "unknown",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(analyze_text(text).language.code, expected)

    def test_letters_inside_urls_do_not_decide_the_language(self) -> None:
        profile = analyze_text("تم إيقاف حسابك https://secure-account-update-verification.example/login").language
        self.assertEqual(profile.code, "ar")

    def test_dialect_hints(self) -> None:
        self.assertIn("gulf", analyze_text("هلا، عطني الكود اللي وصلك عشان ما ينقفل حسابك").language.varieties)
        self.assertIn("egyptian", analyze_text("عايز الكود دلوقتي عشان الحساب").language.varieties)
        self.assertIn("msa", analyze_text("عزيزي العميل، يرجى تحديث بياناتك").language.varieties)


class TestEntities(unittest.TestCase):
    def test_entities_are_found_with_their_original_text(self) -> None:
        analysis = analyze_text(
            "Call +966 55 123 4567, pay ١٢٫٥ ريال or 12.50 SAR, code 482913. "
            "IBAN SA03 8000 0000 6080 1016 7519, card 4111 1111 1111 1111, mail help@bank.example"
        )
        kinds = {entity.kind: entity.text for entity in analysis.entities}
        self.assertEqual(kinds["phone"], "+966 55 123 4567")
        self.assertEqual(kinds["amount"], "12.50 SAR")
        self.assertEqual(kinds["numeric_code"], "482913")
        self.assertEqual(kinds["iban"], "SA03 8000 0000 6080 1016 7519")
        self.assertEqual(kinds["card_number"], "4111 1111 1111 1111")
        self.assertEqual(kinds["email"], "help@bank.example")

    def test_arabic_indic_digits_are_numbers(self) -> None:
        analysis = analyze_text("رمز التحقق ٤٨٢١ ادفع ٥٠ ريال")
        self.assertEqual([entity.kind for entity in analysis.entities], ["numeric_code", "amount"])
        self.assertEqual(analysis.entities[0].value, "4821")

    def test_a_number_failing_the_card_checksum_is_not_a_card(self) -> None:
        analysis = analyze_text("order 4111 1111 1111 1112")
        self.assertNotIn("card_number", [entity.kind for entity in analysis.entities])

    def test_urls_are_masked_out_of_the_folded_text(self) -> None:
        analysis = analyze_text("Update now: https://login-verify.example/password")
        self.assertNotIn("password", analysis.text)
        self.assertEqual(analysis.urls, ("https://login-verify.example/password",))


class TestObfuscation(unittest.TestCase):
    def codes(self, text: str) -> dict[str, str]:
        return {item.code: item.decoded for item in analyze_text(text).obfuscation}

    def test_leetspeak_is_decoded_for_sensitive_words_only(self) -> None:
        self.assertEqual(self.codes("send your p@ssw0rd")["leetspeak"], "password")
        decoded = [item.decoded for item in analyze_text("verify your paypa1 acc0unt").obfuscation]
        self.assertEqual(decoded, ["paypal", "account"])
        self.assertEqual(self.codes("covid19 b2b 3ajel 7abibi"), {})
        self.assertIn("password", analyze_text("send your p@ssw0rd").text)

    def test_spaced_letters(self) -> None:
        self.assertEqual(self.codes("enter your p a s s w o r d")["spaced_letters"], "password")
        self.assertEqual(self.codes("a b c d e"), {})

    def test_lookalike_letters_inside_words(self) -> None:
        analysis = analyze_text("Your аccount is lоcked")
        self.assertEqual([item.decoded for item in analysis.obfuscation], ["account", "locked"])
        self.assertIn("account", analysis.text)

    def test_invisible_and_bidi_controls(self) -> None:
        codes = self.codes("pass\u200bword invoice\u202efdp.exe")
        self.assertIn("invisible_characters", codes)
        self.assertIn("bidi_control", codes)

    def test_urls_are_left_to_the_url_layer(self) -> None:
        self.assertEqual(self.codes("Review https://pаypal.com/signin."), {})


class TestSentences(unittest.TestCase):
    def test_sentences_split_on_arabic_and_latin_punctuation_but_not_in_urls(self) -> None:
        analysis = analyze_text("تم إيقاف حسابك. حدث بياناتك؟ visit https://a.example/x.y now! done")
        self.assertEqual(len(analysis.sentences), 4)

    def test_repeated_sentences_are_counted_once(self) -> None:
        analysis = analyze_text("Pay now. Pay now. Pay now. Thanks")
        self.assertEqual(analysis.repeated_sentences, 2)


class TestBoundedWork(unittest.TestCase):
    def test_long_adversarial_input_is_analysed_quickly(self) -> None:
        inputs = [
            "a" * 100_000,
            "p@ss " * 20_000,
            "a b " * 25_000,
            "ع" * 100_000,
            "1" * 100_000,
            "\u200b" * 100_000,
            "x.y " * 25_000,
        ]
        for text in inputs:
            started = time.perf_counter()
            analyze_text(text)
            self.assertLess(time.perf_counter() - started, 5.0, text[:10])


if __name__ == "__main__":
    unittest.main()
