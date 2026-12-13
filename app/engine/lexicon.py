"""Concept lexicon for the linguistic layer: Arabic (MSA, Gulf and other
varieties, Arabizi) and English, grouped by meaning.

Terms are matched as whole words on folded text (app/engine/matcher.py):
hamza and alef forms, ta marbuta, alef maqsura, diacritics, tatweel and
case are folded, Arabic conjunction/preposition/article prefixes and
pronoun suffixes are accepted, so "ارسله" and "وأرسلها" match "ارسل".

A concept is only a building block. No single term flags a message: the
linguistic layer looks for combinations (an action applied to a sensitive
object, a fee attached to a delivery problem, a reward that asks for data)
and the correlation layer weighs them against the links and the claimed
sender. Coverage is broad but not complete; nothing here claims to cover
every dialect or phrasing.
"""

from __future__ import annotations

LEXICON_VERSION = "2026-12-14.1"

# ---------------------------------------------------------------------------
# Actions the sender asks for. Kind "action": subject to negation checks.
# ---------------------------------------------------------------------------

ACTIONS: dict[str, tuple[str, ...]] = {
    # Give information to the sender.
    "send": (
        "ارسل", "أرسل", "ارسلي", "ارسلوا", "أرسلوا", "ترسل", "ترسلي", "ترسله", "ترسلها", "إرسال", "ارسال",
        "ابعث", "ابعثي", "ابعت", "ابعتلي", "تبعث", "تبعثه", "دز", "دزه", "دزها", "تدز", "تدزه",
        "عطني", "عطيني", "اعطني", "أعطني", "اعطيني", "تعطيني", "تعطينا", "عطنا", "اعطنا", "أعطنا",
        "زودني", "زودنا", "زوده", "زوديه", "تزويد", "بتزويد", "تزويده", "تزويدنا", "زودونا",
        "شارك", "شاركي", "شاركنا", "تشارك", "تشاركه", "تشاركها", "مشاركة",
        "قول لي", "قل لي", "قولي", "اقرأ لي",
        "رد", "ردي", "الرد", "رد علينا",
        "send", "send me", "send us", "send it", "share", "give", "give me", "give us", "tell me", "tell us",
        "provide", "reply", "reply with", "respond with", "text back", "forward", "read me", "read out",
        "ersel", "ersli", "arsel", "ersal", "3teni", "3tini", "a3teni", "a3tini", "3tny", "ab3at", "ab3atli",
        "dez", "dezli", "sharek", "gooli", "ghooli",
    ),
    # Type information somewhere (usually a page behind a link).
    "enter": (
        "ادخل", "أدخل", "ادخلي", "إدخال", "ادخال", "بإدخال", "اكتب", "اكتبي", "عبي", "عبئ", "تعبئة",
        "سجل دخول", "سجل الدخول", "تسجيل الدخول",
        "enter", "input", "type in", "fill in", "fill out", "submit", "log in", "login", "sign in",
        "edkhal", "dakhel", "ektob",
    ),
    # Open a link or page.
    "open_link": (
        "اضغط", "اضغطي", "انقر", "انقري", "افتح", "افتحي", "اتبع", "تابع الرابط", "زر الرابط", "ادخل على",
        "ادخل الرابط", "ادخلي على", "عبر الرابط", "من خلال الرابط", "الرابط التالي", "على الرابط",
        "click", "tap", "open", "visit", "follow", "go to", "click here", "tap here", "follow the link",
        "review", "check", "see", "view", "راجع", "شاهد", "تصفح",
        "claim", "claim your", "claim now", "redeem", "لاستلام", "استلم", "استلمي", "استلام",
        "edghat", "edgha6", "efta7",
    ),
    # Re-confirm an account or data.
    "verify": (
        "حدث", "حدثي", "حدثت", "تحدث بياناتك", "تحديث", "بتحديث", "لتحديث", "حدثوا", "أكد", "اكد", "أكدي", "تأكيد", "بتأكيد", "لتأكيد",
        "وثق", "توثيق", "لتوثيق", "فعل", "فعلي", "تفعيل", "لتفعيل", "بتفعيل", "تحقق", "التحقق من",
        "استكمال", "لاستكمال", "اكمال", "لإكمال",
        "verify", "confirm", "update", "validate", "reactivate", "re-activate", "unlock", "restore",
        "authenticate", "re-verify", "reconfirm",
        "7adeth", "7adith", "7adis", "akked", "fa3el",
    ),
    # Pay money.
    "pay": (
        "ادفع", "ادفعي", "إدفع", "دفع", "بالدفع", "للدفع", "سدد", "سددي", "للسداد", "السداد", "تسديد",
        "بسداد", "اشحن رصيد",
        "pay", "pay now", "make a payment", "settle", "settle the", "deposit",
        "edfa3", "edfa",
    ),
    # Move money to someone.
    "transfer": (
        "حول", "حولي", "حولوا", "تحول", "تحويل", "حوالة", "حواله", "حول لي", "حولي لي", "ارسل لي مبلغ",
        "transfer", "wire", "send money", "send me money", "send the money", "transfer the",
        "7awel", "7awwel", "7awelli", "hawel",
    ),
    # Buy something on the sender's behalf.
    "buy": ("اشتري", "اشتر", "شراء", "تشتري", "buy", "purchase", "pick up", "get me", "eshtari"),
    # Get in touch through a channel the sender chooses.
    "contact": (
        "اتصل", "اتصلي", "اتصل بنا", "كلمني", "كلمنا", "تواصل", "تواصلي", "تواصل معنا", "راسلنا", "راسلني",
        "call", "call us", "call me", "contact", "contact us", "text me", "message me", "whatsapp me",
        "kalemni", "ettasel",
    ),
    # Install software.
    "install": (
        "حمل", "حملي", "حمل التطبيق", "نزل", "نزلي", "نزل التطبيق", "ثبت", "ثبتي", "تحميل", "تثبيت", "نزّل",
        "download", "install", "download the app", "install the app",
    ),
    # Asking verbs (used to read "we will never ask you for ...").
    "ask": ("يطلب", "نطلب", "تطلب", "يطلبه", "يطلبها", "يطلبون", "نسأل", "يسأل", "ask", "asks", "request", "ask you", "ask for"),
}

# ---------------------------------------------------------------------------
# Objects: what the action applies to
# ---------------------------------------------------------------------------

OBJECTS: dict[str, tuple[str, ...]] = {
    "otp": (
        "رمز التحقق", "رمز التفعيل", "رمز الدخول", "رمز التأكيد", "الرمز", "رمز", "كود", "الكود", "كود التفعيل",
        "كود التحقق", "الرمز المرسل", "رمز سري مؤقت", "كلمة المرور المؤقتة", "رمز لمرة واحدة",
        "otp", "one-time code", "one time code", "one-time password", "one time password", "verification code",
        "security code", "confirmation code", "login code", "access code", "code", "codes", "the code",
        "el code", "elcode", "el kod", "ramz", "el ramz",
    ),
    "password": (
        "كلمة المرور", "كلمة السر", "الرقم السري", "رقمك السري", "الباسورد", "باسورد", "الرمز السري",
        "رمز المرور", "بيانات الدخول",
        "password", "passcode", "pin", "pin code", "login details", "credentials", "username and password",
        "sign-in details", "basswordak", "password-ak",
    ),
    "card": (
        "رقم البطاقة", "بيانات البطاقة", "البطاقة الائتمانية", "بطاقة الائتمان", "بطاقتك الائتمانية",
        "بطاقة مدى", "رمز cvv", "الرقم الخلفي", "الأرقام الثلاثة", "تاريخ الانتهاء", "تاريخ انتهاء البطاقة",
        "card number", "card details", "credit card", "debit card", "cvv", "cvc", "expiry date",
        "expiration date", "card information", "card info", "your card", "بطاقتك", "bayanat el bitaqa",
    ),
    "bank_account": (
        "رقم الحساب", "بيانات الحساب", "الآيبان", "ايبان", "الايبان", "رقم الآيبان", "بياناتك البنكية",
        "البيانات البنكية", "حسابك البنكي", "رقم حسابك",
        "account number", "iban", "bank details", "banking details", "routing number", "sort code",
        "bank account details",
    ),
    "identity": (
        "رقم الهوية", "الهوية الوطنية", "رقم الإقامة", "صورة الهوية", "رقم السجل المدني", "رقم الجواز",
        "تاريخ الميلاد",
        "national id", "id number", "social security", "social security number", "ssn", "passport number",
        "date of birth", "id card", "photo of your id",
    ),
    "personal_data": (
        "بياناتك", "بياناتكم", "معلوماتك", "المعلومات الشخصية", "بياناتك الشخصية", "هويتك", "معلومات حسابك",
        "بيانات حسابك",
        "personal information", "personal details", "your details", "your information", "your data",
        "your identity", "account information", "account details", "billing information", "billing details",
        "bayanatak", "bayanatik", "ma3lomatak",
    ),
    "gift_card": (
        "بطاقات هدايا", "بطاقة هدية", "بطاقات شحن", "بطاقات ايتونز", "بطاقات جوجل بلاي", "بطاقات ستيم",
        "gift card", "gift cards", "itunes cards", "itunes card", "google play cards", "google play card",
        "steam cards", "amazon gift card", "prepaid cards",
    ),
    "remote_tool": ("anydesk", "teamviewer", "quick support", "quicksupport", "rustdesk", "ultraviewer"),
}

# ---------------------------------------------------------------------------
# Context and social-engineering cues
# ---------------------------------------------------------------------------

CUES: dict[str, tuple[str, ...]] = {
    "account": (
        "حسابك", "حسابكم", "الحساب", "حساب", "حسابك المصرفي", "حسابك البنكي",
        "account", "your account", "accounts", "7esabak", "hesabak", "7sabak",
    ),
    "link": (
        "الرابط", "رابط", "الرابط التالي", "الرابط أدناه", "الموقع", "link", "the link", "this link", "below",
        "rabet", "el rabet", "link-",
    ),
    "threat": (
        "معلق", "تم تعليق", "سيتم تعليق", "تعليق حسابك", "تعليق الحساب", "إيقاف", "ايقاف", "سيتم إيقاف", "موقوف", "إغلاق", "اغلاق", "بينقفل",
        "ينقفل", "سيتم إغلاق", "قفل", "حظر", "الحظر", "تجميد", "مجمد", "إلغاء", "الغاء", "بيتسكر", "يتسكر",
        "سيتم حذف", "حذف حسابك", "انتهت صلاحية", "منتهي الصلاحية", "تعطيل", "سيتم تعطيل",
        "suspended", "suspend", "suspension", "locked", "will be locked", "has been closed", "will be closed", "blocked",
        "frozen", "freeze", "deactivated", "disabled", "terminated", "has been deleted", "will be deleted", "restricted",
        "expired", "will expire", "permanently",
        "eqaf", "e9af", "yet3allaq", "yt3l2", "yetsaker", "yetsakar", "yenqefel", "yen9efel",
    ),
    "legal": (
        "إجراء قانوني", "اجراء قانوني", "الإجراءات القانونية", "الاجراءات القانونية", "قضية", "المحكمة",
        "النيابة", "القبض", "مذكرة اعتقال", "بلاغ ضدك", "مساءلة قانونية",
        "legal action", "lawsuit", "arrest", "warrant", "court", "prosecution", "criminal",
    ),
    "urgency": (
        "فورا", "فوراً", "حالا", "عاجل", "عاجلة", "بسرعة", "سريعا", "ضروري", "على طول", "قبل فوات الأوان",
        "آخر فرصة", "اخر فرصة", "آخر تنبيه", "تنبيه أخير", "آخر مهلة", "بأسرع وقت", "في أقرب وقت",
        "urgent", "urgently", "immediately", "asap", "right away", "final notice", "last chance",
        "last warning", "act now", "without delay", "expires today", "time sensitive",
        "fawran", "bsor3a", "b sor3a", "3ajel", "daroori", "darori", "3la tool",
    ),
    "authority_role": (
        "خدمة العملاء", "الدعم الفني", "موظف البنك", "موظف بنك", "إدارة البنك", "من البنك", "المدير", "مديرك",
        "الإدارة", "الموارد البشرية", "فريق الأمن", "قسم الاحتيال", "إدارة الاحتيال", "المدير التنفيذي",
        "customer service", "customer support", "support team", "technical support", "tech support",
        "help desk", "helpdesk", "it department", "it support", "security team", "fraud department",
        "fraud team", "ceo", "your manager", "your boss", "hr department", "the bank", "your bank",
        "khidmat el 3omala",
    ),
    "government": (
        "وزارة", "الوزارة", "الجوازات", "المرور", "النيابة", "الأمن العام", "الشرطة", "البلدية", "هيئة",
        "الهيئة", "الحكومة", "حكومي", "الجمارك", "الضريبة", "ضريبة", "المحكمة",
        "ministry", "government", "police", "tax office", "tax authority", "customs authority",
        "department of", "embassy", "federal", "revenue service",
    ),
    "fine": (
        "مخالفة", "مخالفات", "غرامة", "مخالفة مرورية",
        "fine", "fines", "penalty", "violation", "traffic ticket",
        "mukhalafa", "gharama",
    ),
    # Money said to be owed (a fine, a fee or a bill).
    "unpaid": (
        "غير مسددة", "غير مدفوعة", "متأخرات", "مستحقات",
        "overdue", "unpaid", "outstanding balance", "outstanding amount", "past due",
    ),
    "fee": (
        "رسوم", "رسم", "مبلغ رمزي", "رسوم التوصيل", "رسوم الجمارك", "رسوم التسجيل", "رسوم الشحن",
        "رسوم إعادة التوصيل", "رسوم فتح الملف", "رسوم إدارية", "رسوم رمزية",
        "fee", "fees", "small fee", "customs fee", "redelivery fee", "delivery fee", "shipping fee",
        "registration fee", "processing fee", "handling fee", "release fee", "activation fee",
        "rosoom", "rusoom",
    ),
    "delivery": (
        "شحنة", "شحنتك", "الشحنة", "طرد", "الطرد", "طردك", "توصيل", "التوصيل", "المستودع", "الجمارك",
        "تتبع الشحنة", "للمرسل", "المندوب",
        "package", "parcel", "shipment", "delivery", "courier", "redelivery", "customs", "tracking",
        "warehouse", "shipping",
        "sh7na", "shohna", "6ard",
    ),
    "delivery_problem": (
        "لم نتمكن من توصيل", "تعذر توصيل", "تعذر التوصيل", "موقوفة", "موقوفه", "معلقة", "عدم اكتمال العنوان",
        "العنوان غير مكتمل", "فشل التوصيل", "ترجع للمرسل", "ستعاد للمرسل", "إعادة التوصيل",
        "could not be delivered", "couldn't be delivered", "unable to deliver", "delivery failed",
        "failed delivery", "on hold", "incomplete address", "held at", "returned to sender",
        "delivery attempt", "missed delivery",
    ),
    "reward": (
        "مبروك", "تهانينا", "تهانيا", "فزت", "ربحت", "كسبت", "الفائز", "فائز", "جائزة", "جائزه", "جوائز",
        "هدية", "مكافأة", "مكافاة", "مبلغ مسترد", "مسترد", "استرداد", "كاش باك", "تم اختيارك", "بالسحب",
        "congratulations", "congrats", "you won", "you have won", "you've won", "winner", "prize",
        "reward", "refund", "cashback", "bonus", "you have been selected", "you've been selected",
        "mabrook", "mabrouk", "fozt", "fuzt", "jayza", "jaeza", "ksbt", "kasabt",
    ),
    "job": (
        "عمل من المنزل", "العمل من المنزل", "شغل من البيت", "عرض وظيفي", "مطلوب موظفين", "دخل يومي",
        "فرصة عمل", "وظيفة عن بعد", "دوام جزئي", "اربح",
        "work from home", "job offer", "hiring", "earn up to", "per day", "daily income", "part-time job",
        "remote job", "easy money", "earn money",
        "shoghl mn el bait",
    ),
    "investment": (
        "استثمار", "أرباح مضمونة", "ارباح مضمونة", "عائد مضمون", "عوائد مضمونة", "تداول", "عملات رقمية",
        "بيتكوين", "ضاعف", "مضاعفة", "محفظة استثمارية",
        "investment", "guaranteed returns", "guaranteed profit", "crypto", "bitcoin", "trading", "forex",
        "double your money", "high returns",
    ),
    "secrecy": (
        "لا تخبر أحد", "لا تخبر احد", "لا تقول لأحد", "لا تقول لاحد", "لا تقول لأي أحد", "لا تعلم أحد",
        "بيني وبينك", "خليها بيننا", "خلها بيننا", "بسرية", "سري للغاية", "لا تبلغ",
        "keep this confidential", "keep it confidential", "keep this between us", "between us",
        "don't tell anyone", "do not tell anyone", "keep it quiet", "keep this quiet", "confidential",
        "ma t9ool l a7ad", "la tgool l a7ad",
    ),
    "isolation": (
        "ما اقدر اكلمك", "ما أقدر أكلمك", "لا تتصل", "ما اقدر ارد", "لا تتصل بالبنك", "لا تراجع الفرع",
        "can't talk", "cannot talk", "can't call", "don't call", "do not call the bank", "in a meeting",
        "ma agdar akalmak", "ma a8dar akalmak",
    ),
    "channel_switch": (
        "رقمي الجديد", "هذا رقمي الجديد", "غيرت رقمي", "على الواتساب", "عبر الواتساب", "على التليجرام",
        "واتساب", "تيليجرام", "تليجرام",
        "my new number", "this is my new number", "new phone", "on whatsapp", "on telegram", "via whatsapp",
        "via telegram", "on signal",
        "ra8mi el jdeed", "rgmi el jdeed",
    ),
    "family": (
        "خوي", "أخوي", "اخوي", "يمه", "يمة", "يبه", "أمي", "ابوي", "ولدك", "ابنك", "بنتك", "يا أمي",
        "mom", "mum", "dad", "it's me", "your son", "your daughter", "akhooy", "khooy", "akhoy", "yumma",
    ),
    "distress": (
        "مشكلة", "ورطة", "محتاج", "ساعدني", "ضايق", "مستعجل", "طارئ", "حادث",
        "in trouble", "help me", "emergency", "stuck", "accident",
        "mushkila", "moshkla", "7aja daroori",
    ),
    "wrong_pretext": (
        "بالغلط", "بالخطأ", "بالخطا", "غلط", "انرسل لك", "وصلك بالغلط",
        "by mistake", "by accident", "wrong number", "accidentally", "sent to you by mistake",
        "bel ghalat", "bl ghalat", "b el ghalat",
    ),
    "tech_support": (
        "جهازك مصاب", "فيروس", "فايروس", "تم اختراق", "اختراق", "جهازك مخترق",
        "virus", "infected", "malware", "hacked", "compromised", "remote access",
    ),
    "subscription": (
        "اشتراكك", "الاشتراك", "تجديد الاشتراك", "فشل الدفع", "تعذر الدفع", "رفض الدفع",
        "subscription", "membership", "renew", "renewal", "payment failed", "payment declined",
        "billing problem", "payment issue", "unable to process your payment",
    ),
    "login_alert": (
        "محاولة دخول", "محاولة تسجيل دخول", "دخول غير مصرح", "غير مصرح", "نشاط مشبوه", "نشاط غير معتاد",
        "عملية احتيال", "عملية مشبوهة", "جهاز جديد",
        "unauthorized", "unauthorised", "unusual activity", "suspicious activity", "sign-in attempt",
        "login attempt", "new device", "unusual sign-in", "unrecognized device",
    ),
    "procedure_bypass": (
        "بدون مراجعة", "بدون الذهاب", "لا داعي لمراجعة", "خارج التطبيق", "بدون علم", "تجاوز",
        "skip the", "bypass", "no need to verify", "outside the app", "don't go through",
    ),
    # Advice about scams: what an awareness or a genuine notification says.
    "awareness": (
        "احذر", "احذروا", "احذري", "تحذير", "توعية", "توعوي", "رسائل احتيالية", "الرسائل الاحتيالية",
        "الاحتيال", "احتيال", "احتيالية", "النصب", "رسائل مشبوهة", "الروابط المشبوهة", "التصيد",
        "المحتال", "المحتالون", "المحتالين", "محتالين", "محتالون", "النصابين", "النصابون",
        "beware", "be careful", "be aware", "scam", "scams", "scammer", "scammers", "phishing", "fraud",
        "fraudster", "fraudsters", "criminals", "con artists",
        "fraudulent", "awareness", "stay safe", "report suspicious", "suspicious messages", "fake messages",
    ),
    "official_channel": (
        "القنوات الرسمية", "التطبيق الرسمي", "الموقع الرسمي", "في التطبيق", "عبر التطبيق", "تطبيق البنك",
        "official app", "official website", "official channels", "in the app", "through the app",
        "the store's app", "our app",
    ),
}

# Sensitive things a sender should never ask for over a message.
SENSITIVE_OBJECTS = frozenset(("otp", "password", "card", "bank_account", "identity"))

# Words that, just before an action, mean it is forbidden or not asked for.
NEGATORS = (
    "لا", "لن", "اياك", "عدم", "ابدا", "ممنوع", "يمنع", "never", "not", "don't", "dont", "do not",
    "won't", "will not", "will never", "no one", "nobody", "doesn't", "does not",
)
# Words that turn a following negation into a condition ("if you do not update").
CONDITIONALS = ("اذا", "لو", "وإلا", "والا", "if", "unless", "otherwise", "itha", "eza", "law")

# "within 24 hours", "خلال 48 ساعة", "in 2 days" (folded text: digits are Western).
DEADLINE_PATTERN = (
    r"(?:خلال|في غضون|قبل|بعد|within|in the next|in|before|khilal)\s{0,3}\d{1,3}\s{0,3}"
    r"(?:ساعه|ساعات|دقيقه|دقائق|دقايق|يوم|ايام|hours?|hrs?|minutes?|mins?|days?|sa3a|sa3at)"
    r"|(?:خلال|في غضون|within|khilal)\s{0,3}(?:ساعه|يوم|ساعتين|يومين|an hour|a day|one hour)"
)
# "Scammers ask you to ...": an action after these, in a sentence about scams,
# is described, not requested.
REPORTING_VERBS = (
    "ask you to", "asks you to", "asking you to", "asked you to", "ask you for", "request you to",
    "tell you to", "tells you to", "urge you to", "pressure you to", "try to get you to", "want you to",
    "يطلب منك", "يطلبون منك", "تطلب منك", "يطالبك", "تطالبك", "يطلبون", "تطلب",
)

# Words just before an action that report it as already done ("تم تحديث بياناتك").
COMPLETED = ("تم", "was", "were", "has been", "have been", "had been", "successfully", "already", "بنجاح")
