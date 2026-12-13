/**
 * Types for the Flask API, derived from the backend serializers:
 *   app/models/analysis_result.py  (AnalysisResult, UrlScanResult, UrlFinding, ThreatSignal, AIFinding)
 *   app/services/history_service.py (stats)
 *   app/__init__.py                (error envelope)
 *
 * Keep these in sync with those files; they are the single source of truth.
 */

import type { HistoryScope } from './auth'

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH'
export const RISK_LEVELS: readonly RiskLevel[] = ['LOW', 'MEDIUM', 'HIGH']

export type RecordType = 'message' | 'url'

export type UrlClassification = 'PHISHING' | 'SUSPICIOUS' | 'UNKNOWN'
export type SignalSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH'
export type EvidenceConfidence = 'unknown' | 'low' | 'medium' | 'high'

export interface ThreatSignal {
  type: string
  severity: SignalSeverity
  /** Contribution to the 0-100 score. 0 means informational only. */
  weight: number
  confidence: EvidenceConfidence
  title: string
  description: string
  evidence: string
  source: string
}

export interface UrlFeatures {
  total_length: number
  hostname_length: number
  path_length: number
  query_length: number
  fragment_length: number
  subdomain_depth: number
  path_segments: number
  query_parameters: number
  special_characters: number
  separator_count: number
  digit_count: number
  hyphen_count: number
  dot_count: number
  percent_encoded_sequences: number
  encoded_separators: number
  tld: string | null
  ip_address_type: string | null
  is_shortened_url: boolean
  suspicious_terms: string[]
}

/** UrlFinding.to_dict(): used for standalone scans and for links inside messages. */
export interface UrlFinding {
  url: string
  original_url: string
  normalized_url: string | null
  hostname: string
  score: number
  level: RiskLevel
  reasons: string[]
  classification: UrlClassification
  confidence: EvidenceConfidence
  signals: ThreatSignal[]
  features: UrlFeatures
  explanation: string
  recommendation: string
  analysis_version: string
  /** url-rules-v3 and later: confidence counts deterministic signals; it is not a model probability. */
  confidence_basis?: 'deterministic_signals'
  /** url-rules-v4 and later: the address split by the Public Suffix List. */
  domain?: UrlDomain
  /** url-rules-v4 and later: how the destination relates to a listed organisation. */
  brand_relation?: BrandRelation
  /** url-rules-v4 and later: addresses carried inside this one (open redirects), inspected too. */
  embedded_urls?: string[]
}

export interface UrlDomain {
  hostname: string
  public_suffix: string
  registrable_domain: string | null
  subdomain: string
  suffix_section: string
  unicode_hostname: string
  host_type: 'domain' | 'ipv4' | 'ipv6' | 'obfuscated_ipv4' | 'internal_name' | 'none'
  scheme: string
  subdomains: string[]
  port: number | null
}

export interface BrandRelation {
  /** official: a listed official or government domain; imitation: built to look like one; none. */
  status: 'official' | 'imitation' | 'none'
  brand: string | null
  brand_name: string | null
  brand_name_ar: string | null
  official_domains: string[]
  technique: string | null
  via_redirect: boolean
}

/** A fixed text from the engine, in both languages (app/engine/catalog.py). */
export interface Bilingual {
  code: string
  en: string
  ar: string
}

/** Title and description of an engine code in both languages. */
export interface LocalizedText {
  title: string
  description: string
  title_ar: string
  description_ar: string
}

export type IntelLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type IntelSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export interface IntelEvidence extends LocalizedText {
  code: string
  category: string
  severity: IntelSeverity
  layer: string
  polarity: 'risk' | 'mitigating'
  reliability: 'low' | 'medium' | 'high'
  /** The exact text or URL part the finding rests on (untrusted; shown as text). */
  evidence: string
  url: string | null
  counted: boolean
  /** Points the score would lose without this finding (negative for mitigating ones). */
  contribution: number
}

export interface IntelUrl extends UrlDomain {
  url: string
  score: number
  level: IntelLevel
  brand_relation: BrandRelation
  consistency:
    | 'official'
    | 'matches_claimed_sender'
    | 'differs_from_claimed_sender'
    | 'imitates_claimed_sender'
    | 'not_government'
    | 'no_claim'
  embedded_urls: string[]
  indicators: (LocalizedText & { code: string; severity: IntelSeverity; evidence: string })[]
}

export interface IntelClaim {
  kind: 'brand' | 'authority' | 'government'
  text: string
  brand: string | null
  brand_name: string | null
  brand_name_ar: string | null
  category: string | null
  as_sender: boolean
}

/**
 * The deterministic engine's assessment (message-intel-v4 and later): local
 * rules only, no network lookups, no AI. A low score is never a statement of
 * safety: `state` and `statement` say what the evidence supports.
 */
export interface Intelligence {
  engine: string
  method: 'deterministic_local_rules'
  network_lookups: false
  uses_ai: false
  versions: Record<string, string>
  score: number
  level: IntelLevel
  state: 'indicators_found' | 'weak_indicators' | 'no_clear_indicators' | 'insufficient_content'
  statement: Bilingual
  confirmed_malicious: false
  confidence: { level: 'low' | 'medium' | 'high'; score: number; factors: string[]; basis: 'deterministic_evidence' }
  language: { code: MessageLanguage; shares: Record<string, number>; latin_language: string | null; varieties: string[]; variety_markers?: Record<string, string[]> }
  display_language: 'ar' | 'en'
  understanding: {
    goals: Bilingual[]
    requested_actions: (LocalizedText & { code: string; text: string; object: string })[]
    techniques: (LocalizedText & { code: string; text: string })[]
    claims: IntelClaim[]
    protective_advice: boolean
    awareness_content: boolean
  }
  category_scores: Record<string, number>
  evidence: IntelEvidence[]
  urls: IntelUrl[]
  recommendations: Bilingual[]
  limitations: string[]
  input: { characters: number; words: number; sentences: number; urls: number; repeated_sentences: number; entities?: Record<string, number> }
}

/**
 * What a verdict rests on (message-rules-v3 / url-rules-v3 and later).
 * Every finding is an indicator: `confirmed_malicious` is always false, and
 * "no_indicators" is never a statement of safety.
 */
export interface Assessment {
  basis: 'indicators' | 'no_indicators'
  confirmed_malicious: false
  statement_code: 'indicators_not_proof' | 'no_indicators_not_proof_of_safety'
  statement: string
  /** Only the AI model supplies a confidence; the rule layers have none. */
  confidence: 'low' | 'medium' | 'high' | null
  confidence_source: 'ai_model' | null
}

export type MessageLanguage = 'ar' | 'en' | 'mixed' | 'arabizi' | 'unknown'

export interface PatternCategory {
  code: string
  name: string
  weight: number
  terms: string[]
  explanation: string
}

export interface AiFinding {
  score: number
  level: RiskLevel
  confidence: 'low' | 'medium' | 'high'
  summary: string
  red_flags: string[]
  /** Set when the AI layer was configured but failed; other fields are then placeholders. */
  error: string | null
}

/** POST /api/analyze response and message entries in /api/history. */
export interface MessageAnalysis {
  type: 'message'
  id: string
  created_at: string
  message: string
  overall_score: number
  overall_level: RiskLevel
  keyword: {
    /** Raw sum of keyword weights; can exceed 100 (overall_score is capped). */
    score: number
    matches: string[]
  }
  urls: UrlFinding[]
  patterns: {
    score: number
    signals: Record<string, string[]>
    explanation: string
    /** message-rules-v3 and later. */
    categories?: PatternCategory[]
  }
  /** null when the optional AI layer is not configured on the server. */
  ai: AiFinding | null
  recommendations: string[]
  /** message-rules-v3 and later; absent from records stored by earlier versions. */
  language?: MessageLanguage
  recommendation_codes?: string[]
  assessment?: Assessment
  analysis: {
    version: string
    engine: string
  }
  /** message-intel-v4 and later; absent from records stored by earlier versions. */
  intelligence?: Intelligence | null
}

/** POST /api/url-check response and url entries in /api/history. */
export interface UrlScan extends UrlFinding {
  type: 'url'
  id: string
  created_at: string
  assessment?: Assessment
}

/** GET /api/samples: synthetic texts for the guided demo (app/demo/dataset.json). */
export interface DemoSample {
  id: string
  kind: 'message' | 'url'
  /** What the text was written to represent. Never a detection result. */
  label: 'phishing' | 'suspicious' | 'legitimate'
  scenario: string
  language: 'ar-msa' | 'ar-gulf' | 'arabizi' | 'mixed' | 'en' | 'none'
  title: { en: string; ar: string }
  text: string
}

export interface SamplesResponse {
  dataset: { name: string; version: string; synthetic: true; notice: string }
  samples: DemoSample[]
}

export type HistoryRecord = MessageAnalysis | UrlScan

export interface HistoryResponse {
  count: number
  total: number
  offset: number
  limit: number
  results: HistoryRecord[]
}

export interface HistoryQuery {
  limit?: number
  offset?: number
  type?: RecordType
  levels?: RiskLevel[]
  q?: string
  /** With sign-in enabled: whose records (wider scopes need history:read_all). */
  scope?: HistoryScope
}

export interface TypeBreakdown {
  total: number
  by_level: Record<RiskLevel, number>
  average_score: number
}

export interface TimelineDay {
  /** UTC calendar date, YYYY-MM-DD. */
  date: string
  total: number
  by_level: Record<RiskLevel, number>
  by_type: Record<RecordType, number>
}

export interface StatsResponse {
  total_analyzed: number
  /** Only levels that occurred are present. */
  by_level: Partial<Record<RiskLevel, number>>
  average_score: number
  by_type: Record<RecordType, TypeBreakdown>
  timeline: {
    days: number
    timezone: 'UTC'
    series: TimelineDay[]
  }
  message_patterns: { category: string; count: number }[]
  url_signals: { type: string; title: string; count: number }[]
  url_classifications: Record<UrlClassification, number>
  urls_analyzed: number
  storage: {
    backend: string
    persistent: boolean
    /** Item cap of the in-memory store; null when the backend has no cap (PostgreSQL). */
    max_items: number | null
    /** Operator retention policy in days; null or absent means records are kept until purged. */
    retention_days?: number | null
  }
}

export interface HealthResponse {
  status: 'ok'
}

/** Error envelope produced by every handled backend error. */
export interface ApiErrorBody {
  error: {
    message: string
    type: string
    code: string
  }
  meta?: {
    request_id?: string | null
  }
}
