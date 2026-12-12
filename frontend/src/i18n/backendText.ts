/**
 * Fixed English text the backend sends that the interface translates: URL
 * signal titles and descriptions (app/services/url_intelligence.py), storage
 * names, and common server messages. Anything not listed is shown as sent.
 * tests/test_frontend_translations.py fails when a backend signal title or
 * description is missing here; src/test/i18n.test.ts fails when one of these
 * has no Arabic entry.
 */
export const URL_SIGNAL_TEXT: readonly string[] = [
  'Transport scheme observed',
  'HTTPS protects transport but does not establish that a destination is trustworthy.',
  'The URL does not use HTTPS.',
  'Direct IP-address host',
  'Direct IP URLs can conceal the organization that controls the destination.',
  'Unusually long URL',
  'Long URLs can make the effective destination harder to inspect.',
  'Hyphen-heavy hostname',
  'Heavy hyphenation is sometimes used to imitate or obscure brand domains.',
  'Credential or payment terms in URL',
  'These terms can occur in phishing URLs but are not conclusive by themselves.',
  'Punycode hostname',
  'Punycode can represent internationalized domains and is sometimes abused for visual imitation.',
  'Unicode hostname present',
  'The hostname contains non-ASCII characters; this is not malicious on its own.',
  'Embedded URL credentials',
  'Credentials before a hostname can obscure the actual destination.',
  'Numeric hostname representation',
  'An unusual numeric hostname can make the actual destination harder to recognize.',
  'Encoded URL separators',
  'Repeated encoded separators can obscure URL boundaries during manual inspection.',
  'Deep subdomain chain',
  'Deep subdomains can make the registrable destination less obvious.',
  'URL shortener',
  'The final destination is hidden behind a URL shortener; no redirect was followed.',
  'Unusual network port',
  'A nonstandard port can make a destination less recognizable.',
  'Many special characters',
  'An unusually complex URL can be harder to review safely.',
  'Possible brand impersonation',
  'A known brand name appears in a hostname outside its configured official domains.',
  'Potentially confusable Unicode characters',
  'The hostname includes Unicode characters that may visually resemble ASCII letters.',
  'Excessive percent encoding',
  'Heavy encoding can obscure otherwise visible URL content.',
  'Possible typosquatting',
  'The registrable hostname is a close edit-distance match to a configured official domain.',
]

export const BACKEND_TEXT: readonly string[] = [
  ...URL_SIGNAL_TEXT,
  // Storage backends named in /api/stats.
  'memory',
  'postgresql',
  // Analysis engine and confidence values.
  'rule-based heuristic risk analysis',
  'low',
  'medium',
  'high',
  'unknown',
  // Why the optional AI layer produced no verdict (app/services/threat_classifier.py).
  "AI analysis was skipped: the service's AI usage limit has been reached.",
  'AI analysis was skipped: the AI usage limit could not be checked.',
  'AI analysis is temporarily unavailable.',
  'Could not parse the AI response.',
  // Server messages a user can meet from the analysis forms.
  'Request body must be a valid JSON object.',
  "Field 'url' must not contain whitespace or control characters.",
  "Field 'url' must use the http or https scheme.",
  "Field 'url' must include a hostname.",
  "Field 'url' must not include embedded credentials.",
  "Field 'url' is malformed.",
  "Field 'url' must use a valid port.",
  'Too many requests. Please try again later.',
  'Internal server error.',
]
