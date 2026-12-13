"""The fixed text of every evidence code, in English and Arabic.

Results carry the code, this text and the exact evidence. The text is fixed:
dynamic parts (a domain, a brand, the matched words) are never put in it,
they travel in the evidence field, shown as received.

URL-signal titles and descriptions also reach the interface through the
older ``signals`` list, where the frontend translates them
(frontend/src/i18n/backendText.ts and ar.ts; tests/test_frontend_translations.py
checks both lists, and that the Arabic here matches ar.ts). Where an earlier
engine version had a signal with the same meaning, its English text is kept,
so stored history and translations stay valid.
"""

from __future__ import annotations

# code -> (title, description)
TEXT: dict[str, tuple[str, str]] = {
    # ------------------------------------------------------------- URL layer
    "tls_not_proof": (
        "Transport scheme observed",
        "HTTPS protects transport but does not establish that a destination is trustworthy.",
    ),
    "no_tls": (
        "Transport scheme observed",
        "The URL does not use HTTPS.",
    ),
    "dangerous_scheme": (
        "Script or embedded-page link",
        "The link runs code or carries a page inside itself (javascript:, data:, vbscript: or file:) instead of pointing to a website.",
    ),
    "unusual_scheme": (
        "Unusual link type",
        "The link uses a scheme other than http or https.",
    ),
    "ip_host": (
        "Direct IP-address host",
        "Direct IP URLs can conceal the organization that controls the destination.",
    ),
    "internal_address_host": (
        "Link to a private or local network address",
        "The link points to a private, local or reserved address, which no genuine public service sends. The engine never connects to it.",
    ),
    "obfuscated_ip_host": (
        "Disguised IP address",
        "The host is an IP address written in decimal, hexadecimal, octal or shortened form, a trick that hides where the link goes.",
    ),
    "userinfo_deception": (
        "Misleading address before the @",
        "A browser ignores everything before the @ in a link. Here that part looks like a trusted address while the real destination comes after it.",
    ),
    "embedded_credentials": (
        "Embedded URL credentials",
        "Credentials before a hostname can obscure the actual destination.",
    ),
    "unusual_port": (
        "Unusual network port",
        "A nonstandard port can make a destination less recognizable.",
    ),
    "punycode_hostname": (
        "Punycode hostname",
        "Punycode can represent internationalized domains and is sometimes abused for visual imitation.",
    ),
    "unicode_hostname": (
        "Unicode hostname present",
        "The hostname contains non-ASCII characters; this is not malicious on its own.",
    ),
    "mixed_script_hostname": (
        "Mixed alphabets in the domain",
        "One label of the domain mixes letters from different alphabets, such as Latin and Cyrillic, which is how look-alike domains are built.",
    ),
    "unicode_confusable": (
        "Potentially confusable Unicode characters",
        "The hostname includes Unicode characters that may visually resemble ASCII letters.",
    ),
    "homograph_brand": (
        "Look-alike characters imitate a brand",
        "Read with its look-alike characters as Latin letters, the domain spells a listed organisation's name, but it is not one of that organisation's official domains.",
    ),
    "brand_in_subdomain": (
        "Brand placed in front of another domain",
        "A listed organisation's name or domain appears at the start of the address, but the domain that actually receives the visit is a different one.",
    ),
    "brand_in_domain": (
        "Possible brand impersonation",
        "A known brand name appears in a hostname outside its configured official domains.",
    ),
    "lookalike_domain": (
        "Possible typosquatting",
        "The registrable hostname is a close edit-distance match to a configured official domain.",
    ),
    "brand_other_suffix": (
        "Brand name under an unlisted domain ending",
        "The domain is a listed organisation's name under a different ending. Organisations do own such domains, but this one is not in the official list.",
    ),
    "brand_in_path": (
        "Brand name in the link path",
        "A listed organisation's name or domain appears in the path of a link to an unrelated domain.",
    ),
    "official_brand_domain": (
        "Official domain of a listed organisation",
        "The link goes to a domain listed as official for this organisation. That does not make every page or request on it genuine.",
    ),
    "government_domain": (
        "Government domain ending",
        "The domain is under an ending reserved for government bodies (such as gov.sa). That does not make every page or request on it genuine.",
    ),
    "shared_hosting": (
        "Site on a shared hosting platform",
        "The domain is a subdomain of a platform where anyone can publish a site, so the name says little about who runs it.",
    ),
    "url_shortener": (
        "URL shortener",
        "The final destination is hidden behind a URL shortener; no redirect was followed.",
    ),
    "sensitive_terms_in_url": (
        "Credential or payment terms in URL",
        "These terms can occur in phishing URLs but are not conclusive by themselves.",
    ),
    "executable_download": (
        "Link to an app or program file",
        "The link points to an installable file (such as .apk or .exe). Messages that push installs outside official app stores are a common way to spread malware.",
    ),
    "double_encoding": (
        "Double-encoded characters",
        "Characters in the link are percent-encoded twice, which hides its real structure from people and filters.",
    ),
    "encoded_hostname": (
        "Encoded characters in the domain",
        "The domain itself contains percent-encoded characters, which hides what it really says.",
    ),
    "encoded_separators": (
        "Encoded URL separators",
        "Repeated encoded separators can obscure URL boundaries during manual inspection.",
    ),
    "excessive_percent_encoding": (
        "Excessive percent encoding",
        "Heavy encoding can obscure otherwise visible URL content.",
    ),
    "embedded_redirect": (
        "Link that forwards to another address",
        "A parameter of the link holds a second, complete address, a common way to pass through a trusted site to an untrusted destination. The second address was inspected too.",
    ),
    "long_url": (
        "Unusually long URL",
        "Long URLs can make the effective destination harder to inspect.",
    ),
    "many_hyphens": (
        "Hyphen-heavy hostname",
        "Heavy hyphenation is sometimes used to imitate or obscure brand domains.",
    ),
    "deep_subdomains": (
        "Deep subdomain chain",
        "Deep subdomains can make the registrable destination less obvious.",
    ),
    "numeric_host": (
        "Numeric hostname representation",
        "An unusual numeric hostname can make the actual destination harder to recognize.",
    ),
    "excessive_special_characters": (
        "Many special characters",
        "An unusually complex URL can be harder to review safely.",
    ),
    "random_looking_domain": (
        "Random-looking domain name",
        "The domain name looks machine-generated (long, with few vowels or many digits). This is a weak, statistical hint only.",
    ),
    "backslash_in_url": (
        "Backslashes in the link",
        "Backslashes are read as slashes by some browsers but not by people, which can disguise where a link goes.",
    ),
    # -------------------------------------------------------- message layers
    "credential_request": (
        "Asks for a code, password or card details",
        "The message asks you to send or type a one-time code, password, or card, bank or identity details. Banks and authorities do not ask for these by message.",
    ),
    "personal_data_request": (
        "Asks you to confirm or update personal data",
        "The message asks you to confirm, update or send your personal or account details.",
    ),
    "payment_request": (
        "Asks for a payment",
        "The message asks you to pay a fee, fine or bill. This is common in genuine messages too; it matters together with the other findings.",
    ),
    "money_transfer_request": (
        "Asks you to transfer money",
        "The message asks you to transfer money to an account or a person.",
    ),
    "gift_card_request": (
        "Asks you to buy gift cards",
        "Requests to buy gift or prepaid cards and send their codes are a common way to take money that cannot be traced or recovered.",
    ),
    "install_request": (
        "Asks you to install an app",
        "The message asks you to download or install an application.",
    ),
    "remote_access_request": (
        "Asks you to install a remote-access tool",
        "Remote-access tools (such as AnyDesk or TeamViewer) let someone else control your device; scammers use them to empty bank accounts.",
    ),
    "link_action_request": (
        "Directs you to a link",
        "The message asks you to open a link or act on the page it points to.",
    ),
    "contact_request": (
        "Asks you to get in touch on another channel",
        "The message asks you to call or write on a channel it chooses.",
    ),
    "urgency": (
        "Urgent wording",
        "Words such as \"immediately\" or \"urgent\" push you to act before checking.",
    ),
    "deadline": (
        "A short deadline",
        "A deadline such as \"within 24 hours\" adds time pressure.",
    ),
    "threat_of_loss": (
        "Threat of losing access",
        "The message warns that an account, card or service will be suspended, blocked or closed.",
    ),
    "legal_threat": (
        "Threat of legal consequences",
        "The message threatens legal action, a court case or arrest.",
    ),
    "reward_lure": (
        "Unexpected prize or refund",
        "The message announces a prize, reward or refund you did not expect.",
    ),
    "job_or_investment_lure": (
        "Job or investment offer",
        "The message offers easy income, a remote job or guaranteed returns.",
    ),
    "secrecy_request": (
        "Asks you to keep it secret",
        "Being told not to tell anyone keeps you from checking with others.",
    ),
    "isolation": (
        "Avoids normal contact",
        "The sender says they cannot talk, or tells you not to contact the bank, so the request cannot be checked.",
    ),
    "channel_switch": (
        "Moves the conversation to another app",
        "The message asks to continue on another app or channel.",
    ),
    "new_number_claim": (
        "Claims a new phone number",
        "\"This is my new number\" is how impersonators of relatives and colleagues explain an unknown number.",
    ),
    "wrong_recipient_pretext": (
        "Says something was sent by mistake",
        "A code or payment \"sent to you by mistake\" is a pretext to make you send it on.",
    ),
    "family_emergency": (
        "Relative or friend in urgent need",
        "The sender presents as a relative or friend in trouble.",
    ),
    "tech_support_scare": (
        "Device or security scare",
        "The message claims your device is infected or hacked.",
    ),
    "procedure_bypass": (
        "Asks you to skip normal checks",
        "The message asks you to bypass the usual steps or channels.",
    ),
    "security_alert_pretext": (
        "Security alert",
        "The message reports suspicious activity or a sign-in attempt. Genuine alerts exist; on its own this is context.",
    ),
    "authority_claim": (
        "Speaks as an authority",
        "The message presents itself as customer service, a manager, IT support or a government body.",
    ),
    "protective_advice": (
        "Protective advice",
        "The message tells you not to share codes or details, as genuine notifications do.",
    ),
    "awareness_context": (
        "Security awareness content",
        "The message warns about scams and asks for nothing in return.",
    ),
    "official_channel_reference": (
        "Points to the official app or channels",
        "The message sends you to the organisation's official app or channels instead of a link.",
    ),
    "contradictory_instructions": (
        "Contradictory instructions",
        "The message tells you not to share something and then asks you for it.",
    ),
    "text_bidi_control": (
        "Hidden text-direction characters",
        "Invisible characters reverse the reading order of part of the text, a way to disguise words or links.",
    ),
    "text_invisible_characters": (
        "Invisible characters inside words",
        "Zero-width characters split words so that filters do not recognise them.",
    ),
    "text_mixed_script_word": (
        "Look-alike letters from another alphabet",
        "A word mixes look-alike letters from different alphabets, a way to disguise it.",
    ),
    "text_leetspeak": (
        "Digits or symbols replacing letters",
        "A sensitive word is written with digits or symbols in place of letters (such as \"passw0rd\").",
    ),
    "text_spaced_letters": (
        "Spaced-out letters",
        "A word is written with spaces or dots between its letters, a way to avoid filters.",
    ),
    # ----------------------------------------------------- correlation layer
    "brand_link_mismatch": (
        "Link does not belong to the organisation named",
        "The message speaks for a listed organisation, but a link goes to a domain that is not one of its official domains.",
    ),
    "brand_link_imitation": (
        "Link imitates the organisation named",
        "The message speaks for a listed organisation and links to a domain built to look like it.",
    ),
    "government_link_mismatch": (
        "Government claim with a non-government link",
        "The message speaks as a government body, but its link is neither under a government domain ending nor a listed official domain.",
    ),
    "impersonated_request": (
        "Request for secrets in an organisation's name",
        "The message speaks for an organisation or authority and asks for codes, passwords or card details, which they do not ask for by message.",
    ),
    "delivery_fee_lure": (
        "Delivery problem with a fee to pay",
        "A failed or held delivery paired with a fee to pay through the message is a common parcel scam.",
    ),
    "government_fine_lure": (
        "Fine or legal threat settled through the message",
        "An unpaid fine or legal action to be settled through a link or payment in the message is a common impersonation of government services.",
    ),
    "prize_lure": (
        "Prize that requires data, a fee or a link",
        "A prize or refund you must claim by paying, entering details or opening a link is a classic advance-fee or data-theft lure.",
    ),
    "job_fee_lure": (
        "Job or investment that requires paying first",
        "Offers of income that require a fee or a transfer first are advance-fee fraud.",
    ),
    "wrong_number_code": (
        "\"Sent by mistake\" code request",
        "Asking you to forward a code that arrived \"by mistake\" is how accounts such as WhatsApp are taken over.",
    ),
    "family_transfer": (
        "Urgent money request from a \"relative\"",
        "A relative or friend, often on a new number, asking for money urgently is a common impersonation scam.",
    ),
    "pressure_to_act": (
        "Pressure attached to a request",
        "Threats or deadlines are attached to a request to act, which leaves little time to check.",
    ),
    "security_alert_request": (
        "Security alert used to ask for data",
        "A warning about suspicious activity is followed by a request for codes or details, the reverse of what a genuine alert asks.",
    ),
    "tech_support_lure": (
        "Fake technical support",
        "A device or security scare followed by a request to install software, call or pay is a technical-support scam.",
    ),
    "deceptive_link_text": (
        "Link text shows a different address",
        "The visible text of a link shows one address while the link goes to another domain.",
    ),
    "mixed_link_destinations": (
        "Official and unofficial links together",
        "Links to an organisation's official site sit next to a link elsewhere, which can lend the other link credibility.",
    ),
    "links_match_sender": (
        "Links go to official domains",
        "Every link goes to an official domain of the organisation the message speaks for, or to a government domain.",
    ),
}

# code -> (title, description) in Arabic
TEXT_AR: dict[str, tuple[str, str]] = {
    # ------------------------------------------------------------- URL layer
    "tls_not_proof": (
        "بروتوكول النقل المستخدم",
        "يحمي HTTPS النقل لكنه لا يثبت أن الوجهة جديرة بالثقة.",
    ),
    "no_tls": (
        "بروتوكول النقل المستخدم",
        "الرابط لا يستخدم HTTPS.",
    ),
    "dangerous_scheme": (
        "رابط برمجي أو صفحة مضمَّنة",
        "الرابط يشغّل شيفرة أو يحمل صفحة داخله (javascript: أو data: أو vbscript: أو file:) بدل أن يشير إلى موقع.",
    ),
    "unusual_scheme": (
        "نوع رابط غير معتاد",
        "يستخدم الرابط بروتوكولًا غير http أو https.",
    ),
    "ip_host": (
        "مضيف بعنوان IP مباشر",
        "الروابط ذات عناوين IP المباشرة قد تُخفي الجهة التي تتحكم في الوجهة.",
    ),
    "internal_address_host": (
        "رابط إلى عنوان شبكة خاص أو محلي",
        "يشير الرابط إلى عنوان خاص أو محلي أو محجوز، ولا ترسل أي خدمة عامة حقيقية مثل هذا الرابط. المحرك لا يتصل به أبدًا.",
    ),
    "obfuscated_ip_host": (
        "عنوان IP مُموَّه",
        "المضيف عنوان IP مكتوب بصيغة عشرية أو ست عشرية أو ثمانية أو مختصرة، وهي حيلة تُخفي وجهة الرابط.",
    ),
    "userinfo_deception": (
        "عنوان مضلِّل قبل الرمز @",
        "يتجاهل المتصفح كل ما يسبق الرمز @ في الرابط. هنا يبدو ذلك الجزء عنوانًا موثوقًا بينما الوجهة الحقيقية تأتي بعده.",
    ),
    "embedded_credentials": (
        "بيانات دخول مضمّنة في الرابط",
        "بيانات الدخول قبل اسم المضيف قد تُخفي الوجهة الفعلية.",
    ),
    "unusual_port": (
        "منفذ شبكة غير معتاد",
        "المنفذ غير القياسي قد يجعل الوجهة أصعب تمييزًا.",
    ),
    "punycode_hostname": (
        "اسم مضيف بترميز Punycode",
        "يمثّل Punycode النطاقات الدولية، ويُساء استخدامه أحيانًا للتقليد البصري.",
    ),
    "unicode_hostname": (
        "اسم مضيف بمحارف Unicode",
        "يحتوي اسم المضيف على محارف غير ASCII؛ وهذا ليس خبيثًا بحد ذاته.",
    ),
    "mixed_script_hostname": (
        "حروف من أبجديات مختلفة في النطاق",
        "أحد أجزاء النطاق يخلط حروفًا من أبجديات مختلفة، مثل اللاتينية والسيريلية، وهكذا تُبنى النطاقات المقلِّدة.",
    ),
    "unicode_confusable": (
        "محارف Unicode قد تُلتبس",
        "يتضمن اسم المضيف محارف Unicode قد تشبه بصريًا حروف ASCII.",
    ),
    "homograph_brand": (
        "حروف متشابهة تقلّد جهة معروفة",
        "عند قراءة حروفه المتشابهة كحروف لاتينية يكتب النطاق اسم جهة مُدرجة، لكنه ليس من نطاقاتها الرسمية.",
    ),
    "brand_in_subdomain": (
        "اسم جهة موضوع أمام نطاق آخر",
        "يظهر اسم جهة مُدرجة أو نطاقها في بداية العنوان، لكن النطاق الذي تصل إليه الزيارة فعليًا نطاق مختلف.",
    ),
    "brand_in_domain": (
        "احتمال انتحال علامة تجارية",
        "يظهر اسم علامة تجارية معروفة في اسم مضيف خارج نطاقاتها الرسمية المُعرَّفة.",
    ),
    "lookalike_domain": (
        "احتمال تقليد النطاق بأخطاء الكتابة",
        "اسم المضيف المسجَّل قريب جدًا في الكتابة من نطاق رسمي مُعرَّف.",
    ),
    "brand_other_suffix": (
        "اسم جهة تحت امتداد نطاق غير مُدرج",
        "النطاق هو اسم جهة مُدرجة تحت امتداد مختلف. قد تملك الجهات مثل هذه النطاقات، لكن هذا النطاق ليس في القائمة الرسمية.",
    ),
    "brand_in_path": (
        "اسم جهة في مسار الرابط",
        "يظهر اسم جهة مُدرجة أو نطاقها في مسار رابط يتجه إلى نطاق لا علاقة له بها.",
    ),
    "official_brand_domain": (
        "نطاق رسمي لجهة مُدرجة",
        "يتجه الرابط إلى نطاق مُدرج كنطاق رسمي لهذه الجهة. هذا لا يجعل كل صفحة أو طلب عليه حقيقيًا.",
    ),
    "government_domain": (
        "امتداد نطاق حكومي",
        "النطاق تحت امتداد مخصص للجهات الحكومية (مثل gov.sa). هذا لا يجعل كل صفحة أو طلب عليه حقيقيًا.",
    ),
    "shared_hosting": (
        "موقع على منصة استضافة مشتركة",
        "النطاق نطاق فرعي لمنصة يستطيع أي شخص أن ينشر عليها موقعًا، لذا لا يدل الاسم كثيرًا على من يديره.",
    ),
    "url_shortener": (
        "خدمة اختصار روابط",
        "الوجهة النهائية مخفية خلف خدمة اختصار روابط؛ ولم تُتّبع أي إعادة توجيه.",
    ),
    "sensitive_terms_in_url": (
        "مصطلحات دخول أو دفع في الرابط",
        "قد ترد هذه المصطلحات في روابط التصيّد لكنها ليست حاسمة بمفردها.",
    ),
    "executable_download": (
        "رابط إلى تطبيق أو ملف برنامج",
        "يشير الرابط إلى ملف قابل للتثبيت (مثل .apk أو .exe). الرسائل التي تدفع إلى التثبيت خارج المتاجر الرسمية طريقة شائعة لنشر البرمجيات الخبيثة.",
    ),
    "double_encoding": (
        "محارف مُرمَّزة مرتين",
        "بعض محارف الرابط مُرمَّزة ترميزًا مئويًا مرتين، مما يُخفي بنيته الحقيقية عن الأشخاص وعن أنظمة التصفية.",
    ),
    "encoded_hostname": (
        "محارف مُرمَّزة في النطاق",
        "يحتوي النطاق نفسه على محارف مُرمَّزة ترميزًا مئويًا، مما يُخفي حقيقة ما يكتبه.",
    ),
    "encoded_separators": (
        "فواصل رابط مرمّزة",
        "الفواصل المرمّزة المتكررة قد تُخفي حدود الرابط أثناء الفحص اليدوي.",
    ),
    "excessive_percent_encoding": (
        "ترميز مئوي مفرط",
        "الترميز الكثيف قد يُخفي محتوى الرابط الذي يكون ظاهرًا عادةً.",
    ),
    "embedded_redirect": (
        "رابط يُحوِّل إلى عنوان آخر",
        "يحمل أحد معاملات الرابط عنوانًا ثانيًا كاملًا، وهي طريقة شائعة للعبور من موقع موثوق إلى وجهة غير موثوقة. فُحص العنوان الثاني أيضًا.",
    ),
    "long_url": (
        "رابط طويل على نحو غير معتاد",
        "الروابط الطويلة قد تُصعّب فحص الوجهة الفعلية.",
    ),
    "many_hyphens": (
        "اسم مضيف كثير الشرطات",
        "تُستخدم الشرطات الكثيرة أحيانًا لتقليد نطاقات العلامات التجارية أو إخفائها.",
    ),
    "deep_subdomains": (
        "سلسلة نطاقات فرعية عميقة",
        "النطاقات الفرعية العميقة قد تجعل النطاق المسجَّل أقل وضوحًا.",
    ),
    "numeric_host": (
        "تمثيل رقمي لاسم المضيف",
        "اسم المضيف الرقمي غير المعتاد قد يُصعّب التعرف على الوجهة الفعلية.",
    ),
    "excessive_special_characters": (
        "محارف خاصة كثيرة",
        "الرابط المعقّد على نحو غير معتاد قد تصعب مراجعته بأمان.",
    ),
    "random_looking_domain": (
        "اسم نطاق يبدو عشوائيًا",
        "يبدو اسم النطاق مولَّدًا آليًا (طويل، بحروف علة قليلة أو أرقام كثيرة). هذا مؤشر إحصائي ضعيف فقط.",
    ),
    "backslash_in_url": (
        "شرطات مائلة عكسية في الرابط",
        "تقرأ بعض المتصفحات الشرطة المائلة العكسية كشرطة عادية بينما لا يقرؤها الناس كذلك، مما قد يُخفي وجهة الرابط.",
    ),
    # -------------------------------------------------------- message layers
    "credential_request": (
        "يطلب رمزًا أو كلمة مرور أو بيانات بطاقة",
        "تطلب الرسالة إرسال أو كتابة رمز تحقق أو كلمة مرور أو بيانات بطاقة أو حساب بنكي أو هوية. البنوك والجهات الرسمية لا تطلب ذلك عبر الرسائل.",
    ),
    "personal_data_request": (
        "يطلب تأكيد بياناتك أو تحديثها",
        "تطلب الرسالة تأكيد بياناتك الشخصية أو بيانات حسابك أو تحديثها أو إرسالها.",
    ),
    "payment_request": (
        "يطلب دفع مبلغ",
        "تطلب الرسالة دفع رسوم أو مخالفة أو فاتورة. هذا شائع في الرسائل الحقيقية أيضًا، وتتحدد أهميته مع النتائج الأخرى.",
    ),
    "money_transfer_request": (
        "يطلب تحويل أموال",
        "تطلب الرسالة تحويل مبلغ إلى حساب أو إلى شخص.",
    ),
    "gift_card_request": (
        "يطلب شراء بطاقات هدايا",
        "طلب شراء بطاقات هدايا أو بطاقات مسبقة الدفع وإرسال أرقامها طريقة شائعة لأخذ أموال لا يمكن تتبعها أو استردادها.",
    ),
    "install_request": (
        "يطلب تثبيت تطبيق",
        "تطلب الرسالة تنزيل تطبيق أو تثبيته.",
    ),
    "remote_access_request": (
        "يطلب تثبيت أداة تحكم عن بعد",
        "أدوات التحكم عن بعد (مثل AnyDesk أو TeamViewer) تتيح لشخص آخر التحكم في جهازك، ويستخدمها المحتالون لسحب الأموال من الحسابات.",
    ),
    "link_action_request": (
        "يوجّهك إلى رابط",
        "تطلب الرسالة فتح رابط أو تنفيذ إجراء في الصفحة التي يشير إليها.",
    ),
    "contact_request": (
        "يطلب التواصل عبر قناة أخرى",
        "تطلب الرسالة الاتصال أو المراسلة عبر قناة تحددها هي.",
    ),
    "urgency": (
        "صياغة مستعجلة",
        "كلمات مثل «فورًا» أو «عاجل» تدفعك إلى التصرف قبل التحقق.",
    ),
    "deadline": (
        "مهلة قصيرة",
        "مهلة مثل «خلال 24 ساعة» تضيف ضغطًا زمنيًا.",
    ),
    "threat_of_loss": (
        "تهديد بفقدان الخدمة",
        "تحذّر الرسالة من تعليق حساب أو بطاقة أو خدمة أو حظرها أو إغلاقها.",
    ),
    "legal_threat": (
        "تهديد بعواقب قانونية",
        "تهدّد الرسالة بإجراء قانوني أو قضية أو قبض.",
    ),
    "reward_lure": (
        "جائزة أو مبلغ مسترد غير متوقع",
        "تعلن الرسالة عن جائزة أو مكافأة أو مبلغ مسترد لم تكن تتوقعه.",
    ),
    "job_or_investment_lure": (
        "عرض عمل أو استثمار",
        "تعرض الرسالة دخلًا سهلًا أو عملًا عن بعد أو أرباحًا مضمونة.",
    ),
    "secrecy_request": (
        "يطلب السرية",
        "طلب عدم إخبار أحد يمنعك من التحقق مع الآخرين.",
    ),
    "isolation": (
        "يتجنّب التواصل المعتاد",
        "يقول المرسل إنه لا يستطيع التحدث أو يطلب عدم التواصل مع البنك، فلا يمكن التحقق من الطلب.",
    ),
    "channel_switch": (
        "ينقل المحادثة إلى تطبيق آخر",
        "تطلب الرسالة متابعة الحديث عبر تطبيق أو قناة أخرى.",
    ),
    "new_number_claim": (
        "يدّعي رقمًا جديدًا",
        "عبارة «هذا رقمي الجديد» هي ما يبرر به منتحلو صفة الأقارب والزملاء رقمًا غير معروف.",
    ),
    "wrong_recipient_pretext": (
        "يدّعي إرسال شيء بالخطأ",
        "ادعاء أن رمزًا أو مبلغًا «أُرسل إليك بالخطأ» حجة لدفعك إلى إعادة إرساله.",
    ),
    "family_emergency": (
        "قريب أو صديق في حاجة عاجلة",
        "يقدّم المرسل نفسه على أنه قريب أو صديق في ورطة.",
    ),
    "tech_support_scare": (
        "تخويف بشأن الجهاز أو الأمان",
        "تدّعي الرسالة أن جهازك مصاب أو مخترق.",
    ),
    "procedure_bypass": (
        "يطلب تجاوز الإجراءات المعتادة",
        "تطلب الرسالة تجاوز الخطوات أو القنوات المعتادة.",
    ),
    "security_alert_pretext": (
        "تنبيه أمني",
        "تبلغ الرسالة عن نشاط مشبوه أو محاولة دخول. التنبيهات الحقيقية موجودة، وهذا وحده مجرد سياق.",
    ),
    "authority_claim": (
        "يتحدث بصفة جهة مسؤولة",
        "تقدّم الرسالة نفسها على أنها خدمة عملاء أو مدير أو دعم فني أو جهة حكومية.",
    ),
    "protective_advice": (
        "نصيحة وقائية",
        "تنصحك الرسالة بعدم مشاركة الرموز أو البيانات، كما تفعل الإشعارات الحقيقية.",
    ),
    "awareness_context": (
        "محتوى توعوي أمني",
        "تحذّر الرسالة من الاحتيال ولا تطلب منك شيئًا.",
    ),
    "official_channel_reference": (
        "يحيلك إلى التطبيق أو القنوات الرسمية",
        "تحيلك الرسالة إلى تطبيق الجهة أو قنواتها الرسمية بدل رابط.",
    ),
    "contradictory_instructions": (
        "تعليمات متناقضة",
        "تحذّرك الرسالة من مشاركة شيء ثم تطلبه منك.",
    ),
    "text_bidi_control": (
        "محارف خفية لتغيير اتجاه النص",
        "محارف غير مرئية تعكس ترتيب قراءة جزء من النص، وهي طريقة لتمويه الكلمات أو الروابط.",
    ),
    "text_invisible_characters": (
        "محارف غير مرئية داخل الكلمات",
        "محارف بلا عرض تقسم الكلمات حتى لا تتعرف عليها أنظمة التصفية.",
    ),
    "text_mixed_script_word": (
        "حروف متشابهة من أبجدية أخرى",
        "كلمة تخلط حروفًا متشابهة الشكل من أبجديات مختلفة لتمويهها.",
    ),
    "text_leetspeak": (
        "أرقام أو رموز بدل الحروف",
        "كلمة حساسة مكتوبة بأرقام أو رموز بدل بعض حروفها (مثل «passw0rd»).",
    ),
    "text_spaced_letters": (
        "حروف متباعدة",
        "كلمة مكتوبة بمسافات أو نقاط بين حروفها لتفادي أنظمة التصفية.",
    ),
    # ----------------------------------------------------- correlation layer
    "brand_link_mismatch": (
        "الرابط لا يتبع الجهة المذكورة",
        "تتحدث الرسالة باسم جهة مُدرجة، لكن أحد الروابط يتجه إلى نطاق ليس من نطاقاتها الرسمية.",
    ),
    "brand_link_imitation": (
        "الرابط يقلّد الجهة المذكورة",
        "تتحدث الرسالة باسم جهة مُدرجة وتضع رابطًا لنطاق مصمم ليشبه نطاقها.",
    ),
    "government_link_mismatch": (
        "ادعاء حكومي برابط غير حكومي",
        "تتحدث الرسالة بصفة جهة حكومية، لكن رابطها ليس تحت امتداد حكومي ولا ضمن النطاقات الرسمية المُدرجة.",
    ),
    "impersonated_request": (
        "طلب بيانات سرية باسم جهة",
        "تتحدث الرسالة باسم جهة أو سلطة وتطلب رموزًا أو كلمات مرور أو بيانات بطاقة، وهو ما لا تطلبه هذه الجهات عبر الرسائل.",
    ),
    "delivery_fee_lure": (
        "مشكلة توصيل مع رسوم للدفع",
        "تعذر توصيل شحنة أو احتجازها مع رسوم تُدفع عبر الرسالة أسلوب شائع في احتيال الطرود.",
    ),
    "government_fine_lure": (
        "مخالفة أو تهديد قانوني يُسدَّد عبر الرسالة",
        "مخالفة غير مسددة أو إجراء قانوني يُسدَّد عبر رابط أو دفعة في الرسالة أسلوب شائع لانتحال الخدمات الحكومية.",
    ),
    "prize_lure": (
        "جائزة تتطلب بيانات أو رسومًا أو رابطًا",
        "جائزة أو مبلغ مسترد يُستلم بدفع رسوم أو إدخال بيانات أو فتح رابط أسلوب تقليدي للاحتيال أو سرقة البيانات.",
    ),
    "job_fee_lure": (
        "عمل أو استثمار يتطلب الدفع أولًا",
        "عروض الدخل التي تشترط دفع رسوم أو تحويل مبلغ أولًا احتيال بالدفع المسبق.",
    ),
    "wrong_number_code": (
        "طلب رمز «وصل بالخطأ»",
        "طلب إعادة إرسال رمز «وصلك بالخطأ» هو طريقة الاستيلاء على الحسابات مثل واتساب.",
    ),
    "family_transfer": (
        "طلب مال عاجل من «قريب»",
        "قريب أو صديق، غالبًا برقم جديد، يطلب مالًا بشكل عاجل أسلوب انتحال شائع.",
    ),
    "pressure_to_act": (
        "ضغط مرتبط بطلب",
        "ترتبط تهديدات أو مهل زمنية بطلب للتصرف، مما لا يترك وقتًا للتحقق.",
    ),
    "security_alert_request": (
        "تنبيه أمني يُستخدم لطلب البيانات",
        "يتبع التحذيرَ من نشاط مشبوه طلبُ رموز أو بيانات، وهو عكس ما يطلبه التنبيه الحقيقي.",
    ),
    "tech_support_lure": (
        "دعم فني مزيف",
        "تخويف بشأن الجهاز أو الأمان يتبعه طلب تثبيت برنامج أو اتصال أو دفع هو احتيال الدعم الفني.",
    ),
    "deceptive_link_text": (
        "نص الرابط يُظهر عنوانًا مختلفًا",
        "يُظهر النص المرئي للرابط عنوانًا بينما يتجه الرابط فعليًا إلى نطاق آخر.",
    ),
    "mixed_link_destinations": (
        "روابط رسمية وغير رسمية معًا",
        "تجاور روابطُ الموقع الرسمي لجهةٍ رابطًا إلى وجهة أخرى، مما قد يمنح الرابط الآخر مصداقية.",
    ),
    "links_match_sender": (
        "الروابط تتجه إلى نطاقات رسمية",
        "كل الروابط تتجه إلى نطاقات رسمية للجهة التي تتحدث الرسالة باسمها، أو إلى نطاقات حكومية.",
    ),
}

# Practical next steps: code -> (English, Arabic)
RECOMMENDATIONS: dict[str, tuple[str, str]] = {
    # ------------------------------------------------------- recommendations
    "never_share_secrets": (
        "Do not send or type codes, passwords or card details. No bank or authority asks for them by message or phone.",
        "لا ترسل ولا تكتب أي رمز أو كلمة مرور أو بيانات بطاقة. لا يطلبها أي بنك أو جهة رسمية عبر الرسائل أو الهاتف.",
    ),
    "avoid_link": (
        "Do not open the link. Reach the organisation by typing its address yourself or through its official app.",
        "لا تفتح الرابط. ادخل إلى موقع الجهة بكتابة عنوانه بنفسك أو عبر تطبيقها الرسمي.",
    ),
    "verify_official_channel": (
        "Check the claim with the organisation through its official app, website or the number on your card, not the contact details in the message.",
        "تحقق من الادعاء مع الجهة عبر تطبيقها أو موقعها الرسمي أو الرقم المدوّن على بطاقتك، لا عبر بيانات التواصل الواردة في الرسالة.",
    ),
    "do_not_pay": (
        "Do not pay fees or fines through this message. Check for any real fee or fine in the official app or website.",
        "لا تدفع أي رسوم أو مخالفات عبر هذه الرسالة. تحقق من وجود أي رسوم أو مخالفات فعلية في التطبيق أو الموقع الرسمي.",
    ),
    "verify_person": (
        "Before sending money, call the person on the number you already have for them.",
        "قبل تحويل أي مبلغ، اتصل بالشخص على رقمه المعروف لديك.",
    ),
    "no_gift_cards": (
        "Do not buy gift cards or send their codes for anyone who asks by message.",
        "لا تشترِ بطاقات هدايا ولا ترسل أرقامها لأي شخص يطلبها عبر رسالة.",
    ),
    "no_remote_access": (
        "Do not install apps or remote-access tools at someone's request.",
        "لا تثبّت تطبيقات أو أدوات تحكم عن بعد بناءً على طلب أحد.",
    ),
    "if_already_acted": (
        "If you already shared details or paid, contact your bank immediately and change the affected passwords.",
        "إذا شاركت بياناتك أو دفعت بالفعل، فتواصل مع بنكك فورًا وغيّر كلمات المرور المتأثرة.",
    ),
    "report_message": (
        "Report the message to the organisation it claims to come from, then delete it.",
        "أبلغ الجهة التي تدّعي الرسالة أنها منها، ثم احذف الرسالة.",
    ),
    "stay_cautious": (
        "Stay cautious with unexpected requests for money or information, even when no indicator is found.",
        "ابقَ حذرًا من أي طلبات غير متوقعة للمال أو المعلومات، حتى عندما لا تُرصد مؤشرات.",
    ),
    "insufficient_content": (
        "There is too little content to assess. If you do not know the sender, verify them through a channel you trust.",
        "المحتوى قليل جدًا لتقييمه. إذا كنت لا تعرف المرسل فتحقق منه عبر قناة تثق بها.",
    ),
}

# What the assessment can and cannot say: state -> (English, Arabic)
STATEMENTS: dict[str, tuple[str, str]] = {
    # ------------------------------------------------------------ statements
    "indicators_found": (
        "Phishing indicators were found. They are risk indicators from local rules, not confirmation that the message is malicious.",
        "رُصدت مؤشرات تصيّد. هي مؤشرات خطورة من قواعد محلية، وليست تأكيدًا أن الرسالة خبيثة.",
    ),
    "weak_indicators": (
        "Only weak indicators were found; they also appear in legitimate messages. This does not establish that the message is safe.",
        "رُصدت مؤشرات ضعيفة فقط، وهي تظهر في الرسائل الحقيقية أيضًا. هذا لا يثبت أن الرسالة آمنة.",
    ),
    "no_clear_indicators": (
        "No clear phishing indicators were identified in the available content. This does not establish that it is safe.",
        "لم تُرصد مؤشرات تصيّد واضحة في المحتوى المتاح. هذا لا يثبت أنها آمنة.",
    ),
    "insufficient_content": (
        "There is not enough content for a meaningful assessment.",
        "لا يوجد محتوى كافٍ لتقييم ذي معنى.",
    ),
}

# What the sender appears to want: goal -> (English, Arabic)
GOALS: dict[str, tuple[str, str]] = {
    # ----------------------------------------------------------------- goals
    "credentials": (
        "Get a one-time code, password, or card or bank details",
        "الحصول على رمز تحقق أو كلمة مرور أو بيانات بطاقة أو حساب بنكي",
    ),
    "personal_data": (
        "Get your personal or account details",
        "الحصول على بياناتك الشخصية أو بيانات حسابك",
    ),
    "gift_cards": (
        "Get gift-card codes",
        "الحصول على أرقام بطاقات هدايا",
    ),
    "money_transfer": (
        "Get a money transfer",
        "الحصول على تحويل مالي",
    ),
    "payment": (
        "Get a payment",
        "الحصول على دفعة مالية",
    ),
    "remote_access": (
        "Get remote control of your device",
        "التحكم في جهازك عن بعد",
    ),
    "install": (
        "Get an app installed on your device",
        "تثبيت تطبيق على جهازك",
    ),
    "visit_link": (
        "Get you to open a link",
        "دفعك إلى فتح رابط",
    ),
    "contact": (
        "Get you to contact them on another channel",
        "دفعك إلى التواصل عبر قناة أخرى",
    ),
    "none": (
        "No request to act was identified",
        "لم يُرصد طلب لاتخاذ إجراء",
    ),
}


def title(code: str) -> str:
    return TEXT[code][0]


def description(code: str) -> str:
    return TEXT[code][1]


def localized(code: str) -> dict[str, str]:
    """Title and description of a code in both languages."""
    title_en, description_en = TEXT[code]
    title_ar, description_ar = TEXT_AR[code]
    return {"title": title_en, "description": description_en, "title_ar": title_ar, "description_ar": description_ar}


def pair(table: dict[str, tuple[str, str]], code: str) -> dict[str, str]:
    english, arabic = table[code]
    return {"code": code, "en": english, "ar": arabic}


def all_text(codes: set[str] | None = None) -> set[str]:
    """English titles and descriptions (of ``codes``, or of every code)."""
    return {text for code, texts in TEXT.items() if codes is None or code in codes for text in texts}
