# Arabic, Gulf-dialect and Arabizi detection

This page describes what the message rules (`message-rules-v3`) do with Arabic text and how well they do it on the one labelled set that exists: a small synthetic set written for this project. It is not a claim of real-world accuracy or of full dialect coverage.

## 1. What the rules do

Code: `app/services/phishing_analyzer.py`. Tests: `tests/test_arabic_detection.py`, `tests/test_arabic_urls.py`.

**Normalisation (matching only; the stored message is never changed).**
- Unicode NFKC, which also folds Arabic presentation forms and full-width Latin.
- Invisible characters removed: zero-width, bidi controls, soft hyphen.
- Arabic diacritics and tatweel removed.
- Letter variants unified: أ إ آ ٱ → ا, ى → ي, ة → ه, ؤ → و, ئ → ي, Persian ک/ی.
- Arabic-Indic digits mapped to ASCII.
- Whitespace collapsed and text case-folded.

**Matching.** A term matches as a whole word. An Arabic term may also carry:
- attached prefixes: و ف, then ب ل ك, then ال, or لل;
- pronoun or plural suffixes;
- the ta-marbuta plural (غرامة → غرامات) and construct form before a suffix (فاتورة → فاتورتك).

Matching is a substring scan with boundary checks, linear in the message length. A 100 000-character adversarial message takes under half a second.

**Categories.** Each has English, Modern Standard Arabic, Gulf-dialect and Arabizi terms. The pattern score is the sum of the weights of the active categories, capped at 100.

| Code | Name in results | Weight |
|---|---|---|
| `urgency` | Urgency tactics | 20 |
| `fear` | Fear tactics | 20 |
| `credentials` | Credential requests | 20 |
| `financial` | Financial requests | 20 |
| `action_request` | Social engineering indicators | 20 |
| `prize_or_job_lure` | Prize or job lures | 20 |
| `impersonation` | Impersonation indicators | 10 |

Impersonation is weighted lower because a genuine notice names its organisation too. On its own it leaves a message LOW.

**Ambiguous words are listed only inside unambiguous phrases:**
- أبشر is an everyday Gulf reply ("consider it done"), so only phrases such as "منصة أبشر" count.
- تعليق also means "comment", so only account phrases such as "تعليق حسابك" count.
- الحين ("now") is too common in Gulf speech to count as urgency.

**Language.** Each result carries `language`:
- `ar`, `en` or `mixed`, from the share of Arabic and Latin letters outside URLs;
- `arabizi` for Latin-script text in which an Arabizi term matched;
- `unknown` when there are no letters.

**URLs in Arabic text** (`app/services/url_analyzer.py`):
- A link glued to the Arabic word before it is still extracted.
- A path stops at Arabic letters and Arabic punctuation (، ؛ ؟ ۔ « »).
- Internationalised hosts keep their Arabic labels.

**Saudi and Gulf brands** (`app/services/brand_intelligence.py`):
- The brand list adds Absher, Aramex, SMSA, STC, Al Rajhi Bank and Emirates NBD.
- Registrable domains honour a reviewed list of second-level suffixes (`.com.sa`, `.gov.sa`, Gulf `com.`/`gov.`, `.co.uk`).

## 2. Measurement

**Dataset:** `app/demo/dataset.json`, version `2026-12-13.1`.
- 58 labelled messages:
  - 34 written as phishing: 11 Modern Standard Arabic, 8 Gulf, 4 Arabizi, 4 mixed Arabic/English, 7 English.
  - 24 written as legitimate, including deliberate look-alikes: genuine one-time-code, bill, salary and courier notices.
- 7 URLs, which the evaluation does not score.

**Command:** `python scripts/evaluate_rules.py --baseline-ref 953d4f4`, run on 2026-12-13.
- `953d4f4` is the last commit with `message-rules-v2`, the English-only rules.
- "Flagged" means MEDIUM or HIGH.
- The AI layer is off, so the run is deterministic.
- "Message rules" covers the keyword and pattern layers only. Adding the offline URL engine ("full") gave identical numbers on this set.

| Group | v2 phishing flagged | v3 phishing flagged | v3 of which HIGH | v2 legitimate flagged | v3 legitimate flagged |
|---|---|---|---|---|---|
| All | 11 / 34 | 33 / 34 | 18 | 1 / 24 | 5 / 24 |
| Modern Standard Arabic | 2 / 11 | 11 / 11 | 8 | 0 / 9 | 3 / 9 |
| Gulf dialect | 1 / 8 | 7 / 8 | 5 | 0 / 5 | 1 / 5 |
| Arabizi | 1 / 4 | 4 / 4 | 2 | 0 / 2 | 0 / 2 |
| Mixed Arabic/English | 2 / 4 | 4 / 4 | 2 | 0 / 2 | 0 / 2 |
| English | 5 / 7 | 7 / 7 | 1 | 1 / 6 | 1 / 6 |

**Missed:** `msg-ar-gulf-otp-wrong-number`, "تراه انرسل لك رمز بالغلط… ممكن ترسله لي؟". It asks for the code with a conjugated verb (ترسله) and no listed phrase.

**False positives (v3):**
- both genuine one-time-code notices (Arabic and English): a "never share this code" notice still names the code;
- the salary-deposit notice (رصيد) and the monthly-bill notice (فاتورة): financial words;
- a Gulf dinner invitation containing "لا تتأخر" ("don't be late"), an urgency phrase.

These were not tuned away: any message that asks for money or a code uses the same words, and the result says so.

`tests/test_demo_dataset.py` fails if the results drop below these numbers (33 flagged, 18 HIGH, at most 5 false positives).

## 3. How to read these numbers

- **The set is small and self-authored.** The same author wrote the lexicons and the messages, after the lexicons. The detection rate is therefore optimistic; on real messages it will be lower, and false positives may be higher.
- **No public labelled Arabic SMS-phishing set was used.** None was available to this project under a licence that allows it. A real benchmark needs one, or consented and anonymised real reports.
- **What the comparison does show:** the English-only rules saw almost nothing in Arabic, Gulf, Arabizi or mixed text (6 of 27 non-English phishing messages), and the new rules recognise those tactics on this set.

## 4. Limitations

- Lexicons are hand-written. Dialects other than Gulf (Levantine, Egyptian, Maghrebi) are covered only where they share words with Modern Standard Arabic or the Gulf terms.
- Arabizi spelling varies widely; only the listed spellings match.
- Morphology is approximated (clitics, ta-marbuta forms). Verb conjugations and broken plurals match only when listed.
- The rules see words, not intent. A legitimate message that uses the same words is flagged, and a scam written without them is missed.
- Every finding is an indicator. Results carry `assessment.confirmed_malicious: false`, and a result without indicators says it does not establish safety.
