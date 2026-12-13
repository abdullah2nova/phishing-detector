/**
 * Fixtures shaped exactly like real backend responses (captured from the
 * Flask test client against app/models/analysis_result.py serializers).
 * They exist only for tests and are never imported by application code.
 */
import type { MessageAnalysis, StatsResponse, UrlFinding, UrlScan } from '../types/api'

export const urlFinding: UrlFinding = {
  url: 'http://paypa1.com/login',
  original_url: 'http://paypa1.com/login',
  normalized_url: 'http://paypa1.com/login',
  hostname: 'paypa1.com',
  score: 45,
  level: 'MEDIUM',
  reasons: ['Contains suspicious terms: login.'],
  classification: 'SUSPICIOUS',
  confidence: 'medium',
  signals: [
    {
      type: 'transport_scheme',
      severity: 'INFO',
      weight: 0,
      confidence: 'high',
      title: 'Transport scheme observed',
      description: 'The URL does not use HTTPS.',
      evidence: 'http',
      source: 'local_heuristic',
    },
    {
      type: 'typosquatting',
      severity: 'HIGH',
      weight: 35,
      confidence: 'high',
      title: 'Possible typosquatting',
      description: 'The registrable hostname is a close edit-distance match to a configured official domain.',
      evidence: '1 edit(s) from paypal official domain',
      source: 'local_heuristic',
    },
  ],
  features: {
    total_length: 23,
    hostname_length: 10,
    path_length: 6,
    query_length: 0,
    fragment_length: 0,
    subdomain_depth: 0,
    path_segments: 1,
    query_parameters: 0,
    special_characters: 1,
    separator_count: 5,
    digit_count: 1,
    hyphen_count: 0,
    dot_count: 1,
    percent_encoded_sequences: 0,
    encoded_separators: 0,
    tld: 'com',
    ip_address_type: null,
    is_shortened_url: false,
    suspicious_terms: ['login'],
  },
  explanation: 'The URL contains indicators that warrant caution: possible typosquatting.',
  recommendation: 'Proceed cautiously and verify the registrable domain independently before interacting with the site.',
  analysis_version: 'url-rules-v2',
}

export const urlScan: UrlScan = {
  ...urlFinding,
  type: 'url',
  id: 'b'.repeat(32),
  created_at: '2026-12-10T10:00:00+00:00',
}

export const messageAnalysis: MessageAnalysis = {
  type: 'message',
  id: 'a'.repeat(32),
  created_at: '2026-12-10T09:00:00+00:00',
  message: 'URGENT: verify your password at http://paypa1.com/login now',
  overall_score: 65,
  overall_level: 'HIGH',
  keyword: { score: 65, matches: ['password', 'verify', 'urgent', 'login'] },
  urls: [urlFinding],
  patterns: {
    score: 60,
    signals: { 'Urgency tactics': ['urgent'], 'Credential requests': ['password', 'login'] },
    explanation: 'It pressures the reader to act quickly.',
  },
  ai: null,
  recommendations: ['Do not click suspicious links.'],
  analysis: { version: 'message-rules-v2', engine: 'rule-based heuristic risk analysis' },
}

export const lowRiskMessage: MessageAnalysis = {
  ...messageAnalysis,
  id: 'c'.repeat(32),
  message: 'Lunch at noon?',
  overall_score: 0,
  overall_level: 'LOW',
  keyword: { score: 0, matches: [] },
  urls: [],
  patterns: { score: 0, signals: {}, explanation: 'No common phishing tone or social-engineering patterns were detected.' },
}

export function statsFixture(overrides: Partial<StatsResponse> = {}): StatsResponse {
  return {
    total_analyzed: 7,
    by_level: { HIGH: 3, MEDIUM: 1, LOW: 3 },
    average_score: 41.4,
    by_type: {
      message: { total: 5, by_level: { LOW: 2, MEDIUM: 1, HIGH: 2 }, average_score: 40 },
      url: { total: 2, by_level: { LOW: 1, MEDIUM: 0, HIGH: 1 }, average_score: 45 },
    },
    timeline: {
      days: 2,
      timezone: 'UTC',
      series: [
        { date: '2026-12-09', total: 2, by_level: { LOW: 1, MEDIUM: 0, HIGH: 1 }, by_type: { message: 2, url: 0 } },
        { date: '2026-12-10', total: 5, by_level: { LOW: 2, MEDIUM: 1, HIGH: 2 }, by_type: { message: 3, url: 2 } },
      ],
    },
    message_patterns: [{ category: 'Urgency tactics', count: 4 }],
    url_signals: [{ type: 'typosquatting', title: 'Possible typosquatting', count: 2 }],
    url_classifications: { PHISHING: 1, SUSPICIOUS: 1, UNKNOWN: 1 },
    urls_analyzed: 3,
    storage: { backend: 'memory', persistent: false, max_items: 1000 },
    ...overrides,
  }
}

/**
 * Captured from POST /api/analyze (memory backend, message-intel-v4) for a
 * synthetic message; the link uses the reserved example.com domain. Only the
 * id and timestamps were fixed afterwards.
 */
export const intelligenceMessage: MessageAnalysis = {
  "ai": null,
  "analysis": {
    "engine": "rule-based heuristic risk analysis",
    "version": "message-intel-v4"
  },
  "assessment": {
    "basis": "indicators",
    "confidence": null,
    "confidence_source": null,
    "confirmed_malicious": false,
    "statement": "These findings are risk indicators, not confirmation that it is malicious. PhishGuard has no threat-intelligence source that can confirm a message or link is malicious.",
    "statement_code": "indicators_not_proof"
  },
  "created_at": "2026-12-14T09:00:00+00:00",
  "id": "dddddddddddddddddddddddddddddddd",
  "intelligence": {
    "category_scores": {
      "brand_impersonation": 89,
      "credential_harvesting": 64,
      "social_engineering": 40
    },
    "confidence": {
      "basis": "deterministic_evidence",
      "factors": [
        "strong_evidence",
        "message_and_links_agree"
      ],
      "level": "high",
      "score": 95
    },
    "confirmed_malicious": false,
    "display_language": "en",
    "engine": "intel-v1",
    "evidence": [
      {
        "category": "brand_impersonation",
        "code": "brand_link_imitation",
        "contribution": 8,
        "counted": true,
        "description": "The message speaks for a listed organisation and links to a domain built to look like it.",
        "description_ar": "تتحدث الرسالة باسم جهة مُدرجة وتضع رابطًا لنطاق مصمم ليشبه نطاقها.",
        "evidence": "Al Rajhi Bank → example.com",
        "layer": "correlation",
        "polarity": "risk",
        "reliability": "high",
        "severity": "critical",
        "title": "Link imitates the organisation named",
        "title_ar": "الرابط يقلّد الجهة المذكورة",
        "url": "http://alrajhi-verify.example.com/secure"
      },
      {
        "category": "credential_harvesting",
        "code": "credential_request",
        "contribution": 3,
        "counted": true,
        "description": "The message asks you to send or type a one-time code, password, or card, bank or identity details. Banks and authorities do not ask for these by message.",
        "description_ar": "تطلب الرسالة إرسال أو كتابة رمز تحقق أو كلمة مرور أو بيانات بطاقة أو حساب بنكي أو هوية. البنوك والجهات الرسمية لا تطلب ذلك عبر الرسائل.",
        "evidence": "Verify now and send the OTP",
        "layer": "linguistic",
        "polarity": "risk",
        "reliability": "high",
        "severity": "high",
        "title": "Asks for a code, password or card details",
        "title_ar": "يطلب رمزًا أو كلمة مرور أو بيانات بطاقة",
        "url": null
      },
      {
        "category": "brand_impersonation",
        "code": "impersonated_request",
        "contribution": 3,
        "counted": true,
        "description": "The message speaks for an organisation or authority and asks for codes, passwords or card details, which they do not ask for by message.",
        "description_ar": "تتحدث الرسالة باسم جهة أو سلطة وتطلب رموزًا أو كلمات مرور أو بيانات بطاقة، وهو ما لا تطلبه هذه الجهات عبر الرسائل.",
        "evidence": "Al Rajhi Bank … Verify now and send the OTP",
        "layer": "correlation",
        "polarity": "risk",
        "reliability": "high",
        "severity": "high",
        "title": "Request for secrets in an organisation's name",
        "title_ar": "طلب بيانات سرية باسم جهة",
        "url": null
      },
      {
        "category": "social_engineering",
        "code": "pressure_to_act",
        "contribution": 1,
        "counted": true,
        "description": "Threats or deadlines are attached to a request to act, which leaves little time to check.",
        "description_ar": "ترتبط تهديدات أو مهل زمنية بطلب للتصرف، مما لا يترك وقتًا للتحقق.",
        "evidence": "suspended … Verify now and send the OTP",
        "layer": "correlation",
        "polarity": "risk",
        "reliability": "high",
        "severity": "medium",
        "title": "Pressure attached to a request",
        "title_ar": "ضغط مرتبط بطلب",
        "url": null
      },
      {
        "category": "social_engineering",
        "code": "threat_of_loss",
        "contribution": 1,
        "counted": true,
        "description": "The message warns that an account, card or service will be suspended, blocked or closed.",
        "description_ar": "تحذّر الرسالة من تعليق حساب أو بطاقة أو خدمة أو حظرها أو إغلاقها.",
        "evidence": "suspended",
        "layer": "linguistic",
        "polarity": "risk",
        "reliability": "high",
        "severity": "low",
        "title": "Threat of losing access",
        "title_ar": "تهديد بفقدان الخدمة",
        "url": null
      },
      {
        "category": "credential_harvesting",
        "code": "sensitive_terms_in_url",
        "contribution": 1,
        "counted": true,
        "description": "These terms can occur in phishing URLs but are not conclusive by themselves.",
        "description_ar": "قد ترد هذه المصطلحات في روابط التصيّد لكنها ليست حاسمة بمفردها.",
        "evidence": "verify, secure",
        "layer": "url",
        "polarity": "risk",
        "reliability": "high",
        "severity": "low",
        "title": "Credential or payment terms in URL",
        "title_ar": "مصطلحات دخول أو دفع في الرابط",
        "url": "http://alrajhi-verify.example.com/secure"
      },
      {
        "category": "brand_impersonation",
        "code": "brand_in_subdomain",
        "contribution": 0,
        "counted": false,
        "description": "A listed organisation's name or domain appears at the start of the address, but the domain that actually receives the visit is a different one.",
        "description_ar": "يظهر اسم جهة مُدرجة أو نطاقها في بداية العنوان، لكن النطاق الذي تصل إليه الزيارة فعليًا نطاق مختلف.",
        "evidence": "alrajhi in alrajhi-verify.example.com",
        "layer": "url",
        "polarity": "risk",
        "reliability": "high",
        "severity": "high",
        "title": "Brand placed in front of another domain",
        "title_ar": "اسم جهة موضوع أمام نطاق آخر",
        "url": "http://alrajhi-verify.example.com/secure"
      }
    ],
    "input": {
      "characters": 129,
      "entities": {
        "url": 1
      },
      "repeated_sentences": 0,
      "sentences": 2,
      "urls": 1,
      "words": 17
    },
    "language": {
      "code": "en",
      "latin_language": "en",
      "shares": {
        "arabic": 0.0,
        "latin": 1.0
      },
      "varieties": [],
      "variety_markers": {}
    },
    "level": "CRITICAL",
    "limitations": [
      "no_reputation_data",
      "links_not_visited"
    ],
    "method": "deterministic_local_rules",
    "network_lookups": false,
    "recommendations": [
      {
        "ar": "لا ترسل ولا تكتب أي رمز أو كلمة مرور أو بيانات بطاقة. لا يطلبها أي بنك أو جهة رسمية عبر الرسائل أو الهاتف.",
        "code": "never_share_secrets",
        "en": "Do not send or type codes, passwords or card details. No bank or authority asks for them by message or phone."
      },
      {
        "ar": "لا تفتح الرابط. ادخل إلى موقع الجهة بكتابة عنوانه بنفسك أو عبر تطبيقها الرسمي.",
        "code": "avoid_link",
        "en": "Do not open the link. Reach the organisation by typing its address yourself or through its official app."
      },
      {
        "ar": "تحقق من الادعاء مع الجهة عبر تطبيقها أو موقعها الرسمي أو الرقم المدوّن على بطاقتك، لا عبر بيانات التواصل الواردة في الرسالة.",
        "code": "verify_official_channel",
        "en": "Check the claim with the organisation through its official app, website or the number on your card, not the contact details in the message."
      },
      {
        "ar": "إذا شاركت بياناتك أو دفعت بالفعل، فتواصل مع بنكك فورًا وغيّر كلمات المرور المتأثرة.",
        "code": "if_already_acted",
        "en": "If you already shared details or paid, contact your bank immediately and change the affected passwords."
      },
      {
        "ar": "أبلغ الجهة التي تدّعي الرسالة أنها منها، ثم احذف الرسالة.",
        "code": "report_message",
        "en": "Report the message to the organisation it claims to come from, then delete it."
      }
    ],
    "score": 98,
    "state": "indicators_found",
    "statement": {
      "ar": "رُصدت مؤشرات تصيّد. هي مؤشرات خطورة من قواعد محلية، وليست تأكيدًا أن الرسالة خبيثة.",
      "code": "indicators_found",
      "en": "Phishing indicators were found. They are risk indicators from local rules, not confirmation that the message is malicious."
    },
    "understanding": {
      "awareness_content": false,
      "claims": [
        {
          "as_sender": true,
          "brand": "alrajhibank",
          "brand_name": "Al Rajhi Bank",
          "brand_name_ar": "الراجحي",
          "category": "bank",
          "kind": "brand",
          "text": "Al Rajhi Bank"
        }
      ],
      "goals": [
        {
          "ar": "الحصول على رمز تحقق أو كلمة مرور أو بيانات بطاقة أو حساب بنكي",
          "code": "credentials",
          "en": "Get a one-time code, password, or card or bank details"
        }
      ],
      "protective_advice": false,
      "requested_actions": [
        {
          "code": "credential_request",
          "description": "The message asks you to send or type a one-time code, password, or card, bank or identity details. Banks and authorities do not ask for these by message.",
          "description_ar": "تطلب الرسالة إرسال أو كتابة رمز تحقق أو كلمة مرور أو بيانات بطاقة أو حساب بنكي أو هوية. البنوك والجهات الرسمية لا تطلب ذلك عبر الرسائل.",
          "object": "otp",
          "text": "Verify now and send the OTP",
          "title": "Asks for a code, password or card details",
          "title_ar": "يطلب رمزًا أو كلمة مرور أو بيانات بطاقة"
        },
        {
          "code": "credential_request",
          "description": "The message asks you to send or type a one-time code, password, or card, bank or identity details. Banks and authorities do not ask for these by message.",
          "description_ar": "تطلب الرسالة إرسال أو كتابة رمز تحقق أو كلمة مرور أو بيانات بطاقة أو حساب بنكي أو هوية. البنوك والجهات الرسمية لا تطلب ذلك عبر الرسائل.",
          "object": "otp",
          "text": "send the OTP",
          "title": "Asks for a code, password or card details",
          "title_ar": "يطلب رمزًا أو كلمة مرور أو بيانات بطاقة"
        }
      ],
      "techniques": [
        {
          "code": "threat_of_loss",
          "description": "The message warns that an account, card or service will be suspended, blocked or closed.",
          "description_ar": "تحذّر الرسالة من تعليق حساب أو بطاقة أو خدمة أو حظرها أو إغلاقها.",
          "text": "suspended",
          "title": "Threat of losing access",
          "title_ar": "تهديد بفقدان الخدمة"
        }
      ]
    },
    "urls": [
      {
        "brand_relation": {
          "brand": "alrajhibank",
          "brand_name": "Al Rajhi Bank",
          "brand_name_ar": "الراجحي",
          "official_domains": [
            "alrajhibank.com.sa"
          ],
          "status": "imitation",
          "technique": "subdomain",
          "via_redirect": false
        },
        "consistency": "imitates_claimed_sender",
        "embedded_urls": [],
        "host_type": "domain",
        "hostname": "alrajhi-verify.example.com",
        "indicators": [
          {
            "code": "brand_in_subdomain",
            "description": "A listed organisation's name or domain appears at the start of the address, but the domain that actually receives the visit is a different one.",
            "description_ar": "يظهر اسم جهة مُدرجة أو نطاقها في بداية العنوان، لكن النطاق الذي تصل إليه الزيارة فعليًا نطاق مختلف.",
            "evidence": "alrajhi in alrajhi-verify.example.com",
            "severity": "high",
            "title": "Brand placed in front of another domain",
            "title_ar": "اسم جهة موضوع أمام نطاق آخر"
          },
          {
            "code": "sensitive_terms_in_url",
            "description": "These terms can occur in phishing URLs but are not conclusive by themselves.",
            "description_ar": "قد ترد هذه المصطلحات في روابط التصيّد لكنها ليست حاسمة بمفردها.",
            "evidence": "verify, secure",
            "severity": "low",
            "title": "Credential or payment terms in URL",
            "title_ar": "مصطلحات دخول أو دفع في الرابط"
          }
        ],
        "level": "HIGH",
        "port": null,
        "public_suffix": "com",
        "registrable_domain": "example.com",
        "scheme": "http",
        "score": 64,
        "subdomain": "alrajhi-verify",
        "subdomains": [
          "alrajhi-verify"
        ],
        "suffix_section": "icann",
        "unicode_hostname": "alrajhi-verify.example.com",
        "url": "http://alrajhi-verify.example.com/secure"
      }
    ],
    "uses_ai": false,
    "versions": {
      "brand_dataset": "2026-12-14.2",
      "engine": "intel-v1",
      "lexicon": "2026-12-14.1",
      "public_suffix_list": "2026-12-12_19-33-27_UTC"
    }
  },
  "keyword": {
    "matches": [
      "verify",
      "bank",
      "account",
      "otp"
    ],
    "score": 65
  },
  "language": "en",
  "message": "Al Rajhi Bank: your account will be suspended today. Verify now and send the OTP code at http://alrajhi-verify.example.com/secure",
  "overall_level": "HIGH",
  "overall_score": 98,
  "patterns": {
    "categories": [
      {
        "code": "fear",
        "explanation": "It uses fear or account consequences to influence behavior.",
        "name": "Fear tactics",
        "terms": [
          "suspended"
        ],
        "weight": 20
      },
      {
        "code": "credentials",
        "explanation": "It asks for information that could enable account takeover.",
        "name": "Credential requests",
        "terms": [
          "otp"
        ],
        "weight": 20
      },
      {
        "code": "financial",
        "explanation": "It references money or financial accounts.",
        "name": "Financial requests",
        "terms": [
          "bank"
        ],
        "weight": 20
      },
      {
        "code": "action_request",
        "explanation": "It directs the reader toward an action that benefits the sender.",
        "name": "Social engineering indicators",
        "terms": [
          "send",
          "verify"
        ],
        "weight": 20
      },
      {
        "code": "impersonation",
        "explanation": "It names a bank, government service or delivery company. Impersonation messages rely on trusted names; naming one is not proof the message came from it.",
        "name": "Impersonation indicators",
        "terms": [
          "al rajhi",
          "alrajhi"
        ],
        "weight": 10
      }
    ],
    "explanation": "It uses fear or account consequences to influence behavior. It asks for information that could enable account takeover. It references money or financial accounts. It directs the reader toward an action that benefits the sender. It names a bank, government service or delivery company. Impersonation messages rely on trusted names; naming one is not proof the message came from it.",
    "score": 90,
    "signals": {
      "Credential requests": [
        "otp"
      ],
      "Fear tactics": [
        "suspended"
      ],
      "Financial requests": [
        "bank"
      ],
      "Impersonation indicators": [
        "al rajhi",
        "alrajhi"
      ],
      "Social engineering indicators": [
        "send",
        "verify"
      ]
    }
  },
  "recommendation_codes": [
    "avoid_suspicious_links",
    "verify_sender_independently",
    "never_share_codes",
    "contact_official_channel",
    "type_official_address",
    "pause_on_threats",
    "confirm_payment_by_phone",
    "check_entity_official_app"
  ],
  "recommendations": [
    "Do not click suspicious links.",
    "Verify the sender independently using a trusted channel — not by replying to the message.",
    "Never share passwords, passcodes, or one-time codes.",
    "Contact the official organization directly through its known website or app.",
    "Open the official website by typing its address yourself instead of using the message link.",
    "Pause before reacting to threats of suspension, fraud, or account closure.",
    "Confirm any payment or transfer request by phone, using a number you already know is correct.",
    "If the message claims to come from a bank, government service or courier, check your account in that organization's official app instead."
  ],
  "type": "message",
  "urls": [
    {
      "analysis_version": "url-rules-v4",
      "brand_relation": {
        "brand": "alrajhibank",
        "brand_name": "Al Rajhi Bank",
        "brand_name_ar": "الراجحي",
        "official_domains": [
          "alrajhibank.com.sa"
        ],
        "status": "imitation",
        "technique": "subdomain",
        "via_redirect": false
      },
      "classification": "PHISHING",
      "confidence": "medium",
      "confidence_basis": "deterministic_signals",
      "domain": {
        "host_type": "domain",
        "hostname": "alrajhi-verify.example.com",
        "port": null,
        "public_suffix": "com",
        "registrable_domain": "example.com",
        "scheme": "http",
        "subdomain": "alrajhi-verify",
        "subdomains": [
          "alrajhi-verify"
        ],
        "suffix_section": "icann",
        "unicode_hostname": "alrajhi-verify.example.com"
      },
      "embedded_urls": [],
      "explanation": "Multiple phishing indicators were detected: brand placed in front of another domain, credential or payment terms in url.",
      "features": {
        "digit_count": 0,
        "dot_count": 2,
        "encoded_separators": 0,
        "fragment_length": 0,
        "hostname_length": 26,
        "hyphen_count": 1,
        "ip_address_type": null,
        "is_shortened_url": false,
        "path_length": 7,
        "path_segments": 1,
        "percent_encoded_sequences": 0,
        "query_length": 0,
        "query_parameters": 0,
        "separator_count": 7,
        "special_characters": 1,
        "subdomain_depth": 1,
        "suspicious_terms": [
          "verify",
          "secure"
        ],
        "tld": "com",
        "total_length": 40
      },
      "hostname": "alrajhi-verify.example.com",
      "level": "HIGH",
      "normalized_url": "http://alrajhi-verify.example.com/secure",
      "original_url": "http://alrajhi-verify.example.com/secure",
      "reasons": [
        "Brand placed in front of another domain",
        "Credential or payment terms in URL"
      ],
      "recommendation": "Do not open the link or enter credentials. Verify the organization through a trusted channel.",
      "score": 64,
      "signals": [
        {
          "confidence": "high",
          "description": "The URL does not use HTTPS.",
          "evidence": "http",
          "severity": "INFO",
          "source": "local_heuristic",
          "title": "Transport scheme observed",
          "type": "transport_scheme",
          "weight": 0
        },
        {
          "confidence": "high",
          "description": "A listed organisation's name or domain appears at the start of the address, but the domain that actually receives the visit is a different one.",
          "evidence": "alrajhi in alrajhi-verify.example.com",
          "severity": "HIGH",
          "source": "local_heuristic",
          "title": "Brand placed in front of another domain",
          "type": "brand_in_subdomain",
          "weight": 55
        },
        {
          "confidence": "high",
          "description": "These terms can occur in phishing URLs but are not conclusive by themselves.",
          "evidence": "verify, secure",
          "severity": "LOW",
          "source": "local_heuristic",
          "title": "Credential or payment terms in URL",
          "type": "credential_or_payment_terms",
          "weight": 20
        }
      ],
      "url": "http://alrajhi-verify.example.com/secure"
    }
  ]
}
