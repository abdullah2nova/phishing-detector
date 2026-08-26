# PhishGuard: Explainable Phishing URL Detection

A production-oriented Flask backend for phishing and social-engineering detection using layered rule-based heuristics and optional AI-powered semantic analysis.

## Problem

Phishing attacks continue to be a leading cause of data breaches and credential theft. While email filters catch the most obvious cases, sophisticated attacks rely on social engineering—urgency, fear, impersonation, and false authority—that automated filters alone cannot detect. Users need practical, understandable guidance when evaluating suspicious messages.

## Solution

PhishGuard implements a three-layer detection system:

1. **Keyword Analysis** – Detects high-risk terms (passwords, financial requests, urgency language)
2. **URL Analysis** – Scores URLs based on explainable signals (IP addresses, typosquatting, impersonation)
3. **Pattern Recognition** – Categorizes social-engineering tactics (urgency, fear, credential requests)
4. **Optional AI Layer** – Semantic analysis via Claude API for context-aware assessment (optional, gracefully disabled)

Every score includes detailed reasoning, making verdicts transparent and auditable.

## Features

- ✅ **Explainable Detection** – Every score includes specific, human-readable reasons
- ✅ **Layered Analysis** – Keyword, URL, pattern, and optional AI layers
- ✅ **Brand Protection** – Detects brand impersonation and typosquatting
- ✅ **Punycode Detection** – Identifies homograph attacks via internationalized domains
- ✅ **Typosquatting** – Edit-distance matching against known brands
- ✅ **Optional AI** – Calls Claude Haiku 4.5 when API key is configured; works perfectly without it
- ✅ **RESTful API** – JSON-based message and URL analysis endpoints
- ✅ **History Tracking** – Maintains analysis history (in-memory; ready for database swap)
- ✅ **Production-Ready Architecture** – Clean separation of concerns, error handling, type hints

## How It Works

### Analysis Pipeline

```
Message Input
    ↓
┌───────────────────────────┬───────────────────────────┬──────────────────────┬──────────────────────┐
│ Keyword Scoring           │ URL Analysis              │ Pattern Recognition  │ AI Analysis (Opt.)   │
├───────────────────────────┼───────────────────────────┼──────────────────────┼──────────────────────┤
│ • password                │ • IP address detection    │ • Urgency tactics    │ • Semantic reading   │
│ • verify/urgent           │ • Long URL detection      │ • Fear tactics       │ • Context awareness  │
│ • bank/payment            │ • Excessive hyphens       │ • Credential reqs    │ • Confidence score   │
│ • credential keywords     │ • Suspicious keywords     │ • Financial requests │ • Red flag summary   │
│                           │ • Punycode encoding       │ • SE indicators      │                      │
│                           │ • Brand impersonation     │                      │                      │
│                           │ • Typosquatting           │                      │                      │
└───────────────────────────┴───────────────────────────┴──────────────────────┴──────────────────────┘
                                        ↓
                              Maximum Score Across Layers
                                        ↓
                          Overall Risk Level (LOW/MEDIUM/HIGH)
                                        ↓
                        Actionable Recommendations for User
```

## Detection Signals

### URL Signals

| Signal | Score Impact | Reason |
|--------|--------------|--------|
| IP address hostname | +30 | Hosts using IPs instead of domains are highly suspicious |
| URL length > 100 chars | +15 | Long URLs can obscure the true destination |
| 3+ hyphens in domain | +15 | Excessive hyphens are a typosquatting red flag |
| Punycode (xn--) | +25 | Internationalized domains often abuse homograph attacks |
| Suspicious keywords | +10-30 | Terms like "verify", "login", "secure" in phishing URLs |
| Brand impersonation | +35 | Brand name in non-official domain (e.g., "paypal-secure.tk") |
| Typosquatting (≤2 edits) | +35 | Domain within 2 character edits of legitimate brand |

### Message Signals

| Category | Impact | Examples |
|----------|--------|----------|
| Urgency tactics | High | "immediately", "within 24 hours", "final warning" |
| Fear tactics | High | "suspended", "locked", "fraud detected", "legal action" |
| Credential requests | Very High | "password", "verify identity", "one-time code" |
| Financial requests | Very High | "wire transfer", "payment", "gift card", "account number" |
| Social engineering | High | "click here", "reply now", "keep confidential" |

## Scoring Approach

**Overall Score Calculation:**
```
overall_score = max(keyword_score, url_score, pattern_score, ai_score)
```

Taking the maximum ensures any single suspicious signal surfaces to the user.

**Risk Levels:**
- **LOW** (0-19): No significant red flags
- **MEDIUM** (20-49): Some concerning signals; verify before acting
- **HIGH** (50+): Multiple or severe signals; treat as highly suspicious

Each score is accompanied by specific reasons, not just a number.

## Project Structure

```
phishguard_api/
├── app/                          # Application package
│   ├── __init__.py               # Flask app factory, error handlers
│   ├── routes/                   # HTTP layer (request/response only)
│   │   ├── analyze_routes.py     # POST /api/analyze
│   │   ├── url_routes.py         # POST /api/url-check
│   │   ├── history_routes.py     # GET /api/history
│   │   ├── stats_routes.py       # GET /api/stats
│   │   └── index_routes.py       # GET / (status page)
│   ├── services/                 # Business logic
│   │   ├── url_analyzer.py       # URL extraction & scoring
│   │   ├── phishing_analyzer.py  # Message-level analysis
│   │   ├── threat_classifier.py  # Orchestrator + AI integration
│   │   └── history_service.py    # Persistence layer (swappable)
│   ├── models/                   # Data models
│   │   └── analysis_result.py    # Dataclasses for JSON responses
│   └── utils/
│       ├── errors.py             # Exception hierarchy
│       ├── scoring.py            # Risk level mapping
│       └── validators.py         # Input validation
├── tests/                        # Comprehensive test suite (pytest)
│   ├── test_url_analyzer.py
│   ├── test_phishing_analyzer.py
│   ├── test_threat_classifier.py
│   └── test_routes.py
├── config.py                     # Environment config
├── run.py                        # Entry point
├── requirements.txt              # Dependencies
├── .gitignore                    # VCS exclusions
└── README.md                     # This file
```

**Architecture Principles:**
- **Layered separation**: Routes only handle HTTP; services contain logic; models only shape data
- **Testability**: All analysis is pure functions (no side effects)
- **Database-ready**: History service behind an interface; easy to swap for real database
- **AI-optional**: Gracefully degrades when API key is not set

## Installation

**Requirements:** Python 3.9+

```bash
# Clone repository
git clone https://github.com/yourusername/phishguard_api.git
cd phishguard_api

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# On Windows:
.venv\Scripts\activate
# On macOS/Linux:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Run the Server

```bash
python run.py
```

Server starts at `http://localhost:5000`

### API Endpoints

#### POST /api/analyze
Analyze a message for phishing/social-engineering risk.

**Request:**
```json
{
  "message": "URGENT: Verify your PayPal account to avoid suspension. Click here: http://paypal-secure-verify.tk/login"
}
```

**Response:**
```json
{
  "id": "abc123def456...",
  "created_at": "2025-08-26T10:22:10.629Z",
  "overall_score": 85,
  "overall_level": "HIGH",
  "keyword": {
    "score": 45,
    "matches": ["urgent", "verify", "account"]
  },
  "urls": [
    {
      "url": "http://paypal-secure-verify.tk/login",
      "hostname": "paypal-secure-verify.tk",
      "score": 70,
      "level": "HIGH",
      "reasons": [
        "May imitate the Paypal brand without using its official domain.",
        "Domain is 1 character edit(s) away from Paypal's official domain — possible typosquatting.",
        "Contains suspicious terms: verify, login."
      ]
    }
  ],
  "patterns": {
    "score": 40,
    "signals": {
      "Urgency tactics": ["urgent"],
      "Credential requests": ["verify"]
    },
    "explanation": "It pressures the reader to act quickly. It asks for information that could enable account takeover."
  },
  "ai": null,
  "recommendations": [
    "Do not click suspicious links.",
    "Verify the sender independently using a trusted channel — not by replying to the message.",
    "Never share passwords, passcodes, or one-time codes.",
    "Contact the official organization directly through its known website or app.",
    "Open the official website by typing its address yourself instead of using the message link.",
    "Pause before reacting to threats of suspension, fraud, or account closure."
  ]
}
```

#### POST /api/url-check
Analyze a single URL.

**Request:**
```json
{
  "url": "http://amazon-verify.com/orders"
}
```

**Response:**
```json
{
  "url": "http://amazon-verify.com/orders",
  "hostname": "amazon-verify.com",
  "score": 50,
  "level": "HIGH",
  "reasons": [
    "Contains suspicious terms: verify.",
    "May imitate the Amazon brand without using its official domain."
  ]
}
```

#### GET /api/history?limit=50
Retrieve recent analysis results (newest first).

**Response:**
```json
[
  {
    "id": "...",
    "created_at": "...",
    "message": "...",
    "overall_score": ...,
    "overall_level": "...",
    ...
  }
]
```

#### GET /api/stats
Get aggregate statistics.

**Response:**
```json
{
  "total_analyzed": 1453,
  "by_level": {
    "LOW": 812,
    "MEDIUM": 456,
    "HIGH": 185
  },
  "average_score": 28.5
}
```

### Enable AI Analysis (Optional)

The system works fully without AI. To enable Claude semantic analysis:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
python run.py
```

When configured, the `ai` field in responses will contain Claude's analysis instead of `null`.

## Testing

Run the full test suite:

```bash
# Using unittest (included)
python -m unittest discover -s tests -v

# Using pytest (if installed)
pytest tests/ -v

# With coverage
pytest tests/ --cov=app --cov-report=html
```

**Test Coverage:**
- ✅ URL extraction (scheme-based and bare domains)
- ✅ URL scoring (IP addresses, length, hyphens, keywords, encoding, impersonation, typosquatting)
- ✅ Keyword detection with word boundaries
- ✅ Behavior pattern categorization
- ✅ Recommendations generation
- ✅ AI layer degradation (when key not set)
- ✅ Overall score logic (max of layers)
- ✅ HTTP routes (error handling, JSON shape, persistence)
- ✅ Edge cases (empty messages, malformed URLs, etc.)

Current: **28 tests, 100% pass rate**

## Example Results

### Legitimate Email

```
Message: "Hi, your monthly invoice is ready. Log in to your Acme account at acme.com/invoices"

Score: 12 (LOW)
Level: LOW
Reason: "Verify" found in URL; no other suspicious signals.
Recommendation: No significant red flags detected.
```

### Phishing Email

```
Message: "URGENT!!!1 Your Amazon account has been COMPROMISED. CLICK HERE NOW to verify: http://192.168.1.1/login"

Score: 85 (HIGH)
Level: HIGH
Reasons:
  - Urgency language (URGENT)
  - Fear language (COMPROMISED)
  - Credential request (verify)
  - Suspicious URL (IP address, credential keywords)

Recommendations:
  - Do not click the link
  - Contact Amazon directly via official channels
  - Check account directly at amazon.com
  - Never share credentials via link in email
```

## Limitations

⚠️ **This is a heuristic screening tool, not a guarantee.**

- **Keyword-based**: Cannot understand nuance or context. Legitimate marketing emails may trigger false positives.
- **English-focused**: Keywords and patterns optimized for English; performance degrades for other languages.
- **No ML training**: Uses hand-crafted rules, not statistical models. Will miss novel attack techniques.
- **Limited TLD knowledge**: Bare domain detection recognizes ~40 common TLDs, not the complete public suffix list (use `tldextract` in production).
- **Simple domain extraction**: Last-two-labels heuristic; doesn't handle multi-part suffixes like `.co.uk`.
- **No sender verification**: Cannot verify DKIM, SPF, DMARC, or other authentication.
- **Cannot defeat all tricks**: Won't catch encoded payloads, image-based content, or sophisticated social engineering.

**Recommended Use:**
- As a first-pass screening aid
- To educate users about phishing signals
- Alongside email authentication (SPF, DKIM, DMARC)
- With user education and security awareness training
- Never as a replacement for human judgment or official verification

## Future Improvements

- [ ] **Sender Verification**: Validate SPF, DKIM, DMARC headers
- [ ] **Database Integration**: Swap in-memory history for SQLAlchemy + PostgreSQL
- [ ] **Caching**: Redis caching for repeated URLs
- [ ] **Admin Dashboard**: UI for reviewing/marking analyses
- [ ] **Batch Analysis**: Analyze multiple messages in one request
- [ ] **Webhook Notifications**: Alert on HIGH-risk findings
- [ ] **Custom Brand Lists**: Allow per-organization brand domains
- [ ] **Multi-language Support**: Expand keyword lists and patterns
- [ ] **Feedback Loop**: Learn from analyst verdicts to tune weights
- [ ] **Browser Extension**: Analyze links before clicking
- [ ] **Public Suffix List**: Integrate `tldextract` for better domain handling

## Technologies Used

- **Python 3.9+** – Core language
- **Flask 3.1** – Web framework
- **Anthropic Claude API** – Optional AI analysis (Haiku 4.5)
- **pytest** – Testing framework
- **stdlib only** – Core analysis (no external dependencies for URL/keyword analysis)

## Security Considerations

- ✅ No API keys or secrets committed to repository (configured via environment variables)
- ✅ .gitignore excludes virtual environment, caches, and environment files
- ✅ URL parsing uses standard library `urllib.parse` with safe fallbacks
- ✅ Input validation on all route endpoints
- ✅ Comprehensive error handling with consistent JSON responses
- ✅ No SQL injection risk (not using SQL or ORM until database is added)
- ✅ All analysis is read-only; no state mutations

## Contributing

This is a portfolio project. If you're interested in using or extending it:

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## License

MIT License – see LICENSE file

## Author

Created as a Computer Science portfolio project demonstrating:
- Clean code and architecture
- Test-driven development
- Explainability in security systems
- Production-oriented Python development


