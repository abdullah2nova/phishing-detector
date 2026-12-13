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
