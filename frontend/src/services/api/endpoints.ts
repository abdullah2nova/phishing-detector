import type {
  HealthResponse,
  HistoryQuery,
  HistoryResponse,
  MessageAnalysis,
  SamplesResponse,
  StatsResponse,
  UrlScan,
} from '../../types/api'
import type { StatsScope } from '../../types/auth'
import { apiRequest } from './client'

/**
 * Message analysis may call the optional AI layer, whose server-side timeout
 * defaults to 10 s, so the client allows more headroom than for other calls.
 */
const ANALYZE_TIMEOUT_MS = 30_000

export function analyzeMessage(message: string, signal?: AbortSignal): Promise<MessageAnalysis> {
  return apiRequest<MessageAnalysis>('/api/analyze', {
    method: 'POST',
    body: { message },
    signal,
    timeoutMs: ANALYZE_TIMEOUT_MS,
  })
}

export function checkUrl(url: string, signal?: AbortSignal): Promise<UrlScan> {
  return apiRequest<UrlScan>('/api/url-check', { method: 'POST', body: { url }, signal })
}

export function getHistory(query: HistoryQuery = {}, signal?: AbortSignal): Promise<HistoryResponse> {
  return apiRequest<HistoryResponse>('/api/history', {
    signal,
    query: {
      limit: query.limit,
      offset: query.offset,
      type: query.type,
      level: query.levels && query.levels.length > 0 ? query.levels.join(',') : undefined,
      q: query.q?.trim() || undefined,
      // "mine" is the server default; only wider views are spelled out.
      scope: query.scope && query.scope !== 'mine' ? query.scope : undefined,
    },
  })
}

export function getStats(days?: number, signal?: AbortSignal, scope: StatsScope = 'mine'): Promise<StatsResponse> {
  return apiRequest<StatsResponse>('/api/stats', { signal, query: { days, scope: scope === 'mine' ? undefined : scope } })
}

export function getSamples(signal?: AbortSignal): Promise<SamplesResponse> {
  return apiRequest<SamplesResponse>('/api/samples', { signal })
}

export function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return apiRequest<HealthResponse>('/health', { signal, timeoutMs: 5_000 })
}
