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
