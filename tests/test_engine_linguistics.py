"""Layers B and C: requests, protective advice, claims and techniques.

Every message here is synthetic and written for this test; none comes from
the evaluation dataset (app/demo/dataset.json), so these also check the
rules on text they were not tuned on.
"""

from __future__ import annotations

import time
import unittest

from app.engine.linguistics import analyze_language
from app.engine.text import analyze_text


def read(text: str):
    return analyze_language(analyze_text(text))


def request_codes(text: str) -> set[str]:
    return {request.code for request in read(text).requests}


def evidence_codes(text: str) -> set[str]:
    return {item.code for item in read(text).evidence}


class TestRequestsNeedAnObject(unittest.TestCase):
    def test_verify_alone_is_not_a_request(self) -> None:
        for text in ("Please verify your email address to finish signing up.",
                     "We will update you when the parcel arrives.",
                     "يرجى تأكيد حضورك للاجتماع غداً",
                     "Thanks, confirmed for Tuesday."):
            with self.subTest(text=text):
                self.assertEqual(request_codes(text) & {"credential_request", "personal_data_request"}, set())

    def test_a_code_alone_is_not_a_request(self) -> None:
        for text in ("Your verification code is 552901.", "رمز التحقق الخاص بك 552901", "Use code SPRING10 at checkout."):
            with self.subTest(text=text):
                self.assertNotIn("credential_request", request_codes(text))

    def test_asking_for_a_code_or_password(self) -> None:
        cases = {
            "Send me the code you just received.": "otp",
            "Please reply with your PIN to keep the card active.": "password",
            "عطني الكود اللي جاك الحين": "otp",
            "دز لي الرمز بسرعة": "otp",
            "أرسل لنا كلمة المرور لإعادة تفعيل الحساب": "password",
            "اكتب رقم البطاقة وتاريخ الانتهاء في الصفحة": "card",
            "please send الرمز now": "otp",
            "3tini el code law sama7t": "otp",
            "Enter your card number and CVV below.": "card",
            "زودنا برقم الهوية لإكمال الطلب": "identity",
        }
        for text, obj in cases.items():
            with self.subTest(text=text):
                found = [r for r in read(text).requests if r.code == "credential_request"]
                self.assertTrue(found, text)
                self.assertEqual(found[0].detail, obj)

    def test_personal_data(self) -> None:
        self.assertIn("personal_data_request", request_codes("حدّث بياناتك لتجنب إيقاف الخدمة"))
        self.assertIn("personal_data_request", request_codes("Confirm your personal details to continue."))


class TestNegationAndReports(unittest.TestCase):
    def test_protective_advice_is_not_a_request(self) -> None:
        for text in ("Your code is 4821. Do not share it with anyone.",
                     "We will never ask for your password.",
                     "لا تشارك رمز التحقق مع أي شخص",
                     "ولن نطلب منك كلمة المرور أبداً",
                     "Never give your card details over the phone."):
            with self.subTest(text=text):
                result = read(text)
                self.assertEqual([r.code for r in result.requests if r.code == "credential_request"], [])
                self.assertTrue(result.protective, text)
                self.assertIn("protective_advice", {item.code for item in result.evidence})

    def test_a_condition_is_still_a_request(self) -> None:
        for text in ("If you do not update your details today, your account will be closed.",
                     "إذا لا تحدث بياناتك سيتم إيقاف حسابك"):
            with self.subTest(text=text):
                self.assertIn("personal_data_request", request_codes(text))

    def test_completed_actions_are_notifications(self) -> None:
        for text in ("تم تحديث بياناتك بنجاح", "Your details were updated successfully.", "تم الدفع بنجاح"):
            with self.subTest(text=text):
                self.assertEqual(request_codes(text) & {"personal_data_request", "payment_request"}, set())

    def test_contradiction(self) -> None:
        codes = evidence_codes("Never share your code with anyone. Reply with the code now to confirm.")
        self.assertIn("contradictory_instructions", codes)
        self.assertNotIn("protective_advice", codes)

    def test_awareness_message(self) -> None:
        for text in ("Beware of scam messages. Never share your verification code and do not click links "
                     "in unexpected messages.",
                     "احذر من الرسائل الاحتيالية، لا تشارك رمز التحقق مع أي شخص ولا تضغط على الروابط المجهولة."):
            with self.subTest(text=text):
                result = read(text)
                codes = {item.code for item in result.evidence}
                self.assertIn("awareness_context", codes)
                self.assertNotIn("credential_request", codes)
                self.assertNotIn("link_action_request", codes)


class TestMoneyRequests(unittest.TestCase):
    def test_payment_needs_context(self) -> None:
        self.assertIn("payment_request", request_codes("Pay the $2.50 customs fee to release your parcel."))
        self.assertIn("payment_request", request_codes("سدد رسوم الشحن 9 ريال"))
        self.assertNotIn("payment_request", request_codes("I'll pay you back on Friday."))

    def test_transfer_to_a_person(self) -> None:
        self.assertIn("money_transfer_request", request_codes("يمه حولي لي 500 ريال ضروري"))
        self.assertIn("money_transfer_request", request_codes("Can you transfer 800 dollars to this IBAN SA0380000000608010167519 today?"))
        self.assertNotIn("money_transfer_request", request_codes("نتكلم حول الموضوع بكرة"))

    def test_gift_cards(self) -> None:
        self.assertIn("gift_card_request", request_codes("Buy four Google Play cards and send me the numbers."))
        self.assertIn("gift_card_request", request_codes("اشتري بطاقات هدايا ايتونز بقيمة 500"))

    def test_remote_access(self) -> None:
        self.assertIn("remote_access_request", evidence_codes("Your computer is infected. Install AnyDesk so our technician can fix it."))


class TestTechniques(unittest.TestCase):
    def test_deadline_with_arabic_digits(self) -> None:
        result = read("سيتم إيقاف الخدمة خلال ٢٤ ساعة")
        self.assertTrue(result.deadlines)
        self.assertIn("deadline", {item.code for item in result.evidence})

    def test_family_emergency_and_secrecy(self) -> None:
        codes = evidence_codes("Mum it's me, this is my new number. I'm in trouble, transfer 300 pounds now and don't tell anyone.")
        self.assertTrue({"family_emergency", "new_number_claim", "secrecy_request", "money_transfer_request"} <= codes, codes)

    def test_wrong_recipient_pretext(self) -> None:
        codes = evidence_codes("Sorry, I sent a code to your phone by mistake, can you send it to me?")
        self.assertTrue({"wrong_recipient_pretext", "credential_request"} <= codes, codes)

    def test_job_lure(self) -> None:
        self.assertIn("job_or_investment_lure", evidence_codes("Remote job offer: earn up to 400 dollars per day, small registration fee"))

    def test_ordinary_messages_have_no_findings(self) -> None:
        for text in ("See you at dinner tomorrow, don't be late!",
                     "عيد مبارك وكل عام وأنتم بخير",
                     "The meeting moved to 3 PM, the agenda is attached.",
                     "تم شحن طلبك وسيصل يوم الخميس",
                     "Yalla, ashofak bacher inshallah"):
            with self.subTest(text=text):
                risky = [item for item in read(text).evidence if item.polarity == "risk" and item.effective > 0]
                self.assertEqual(risky, [], text)


class TestClaims(unittest.TestCase):
    def test_sender_brand(self) -> None:
        claims = read("البنك الأهلي: تم إيقاف بطاقتك مؤقتاً").claims
        self.assertEqual(claims[0].brand.id, "snb")  # type: ignore[union-attr]
        self.assertTrue(claims[0].as_sender)

    def test_word_inside_another_term_is_not_a_claim(self) -> None:
        """"المرور" (traffic department) inside "كلمة المرور" (password)."""
        self.assertEqual([c.kind for c in read("غيّر كلمة المرور كل ثلاثة أشهر").claims], [])

    def test_channel_brand_is_not_a_sender(self) -> None:
        result = read("Contact us on WhatsApp for support.")
        self.assertEqual(result.sender_brands(), [])


class TestBounds(unittest.TestCase):
    def test_large_input(self) -> None:
        text = ("ارسل الرمز فوراً send the code now " * 3000)[:100_000]
        started = time.perf_counter()
        result = read(text)
        self.assertLess(time.perf_counter() - started, 5.0)
        self.assertLessEqual(len(result.hits), 2000)


if __name__ == "__main__":
    unittest.main()
