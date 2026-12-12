import { ApiError, fallbackMessageForStatus, isApiErrorBody } from './errors'
import { msg } from '../../i18n/i18n'

export const DEFAULT_TIMEOUT_MS = 15_000

/**
 * Resolve the API origin from build-time configuration.
 *
 * Empty (the default) means same-origin: in development Vite proxies /api and
 * /health to Flask. Only absolute http(s) origins are accepted, so a
 * misconfigured value cannot turn requests into e.g. `javascript:` URLs.
 */
export function resolveApiBaseUrl(raw: string | undefined): string {
  const value = (raw ?? '').trim()
  if (!value) return ''
  try {
    const parsed = new URL(value)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return ''
    return parsed.origin + parsed.pathname.replace(/\/+$/, '')
  } catch {
    return ''
  }
}

export const API_BASE_URL = resolveApiBaseUrl(import.meta.env.VITE_API_BASE_URL)

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

export interface RequestOptions {
  method?: HttpMethod
  body?: unknown
  query?: Record<string, string | number | undefined>
  signal?: AbortSignal
  timeoutMs?: number
  /** Per-request override; normally the session transport decides. */
  credentials?: RequestCredentials
}

/**
 * How requests carry the sign-in session.
 *
 * In the local workspace the API is stateless, so cookies stay off. Once the
 * server reports that sign-in is enabled, requests include the same-origin
 * session cookie (HttpOnly: this code never sees it) and unsafe methods carry
 * the CSRF token. That token lives in this module's memory only, never in
 * localStorage; a page reload simply fetches a fresh one.
 */
interface SessionTransport {
  credentials: RequestCredentials
  csrfToken: string | null
}

const LOCAL_TRANSPORT: SessionTransport = { credentials: 'omit', csrfToken: null }
let transport: SessionTransport = { ...LOCAL_TRANSPORT }

export function configureSessionTransport(changes: Partial<SessionTransport>): void {
  transport = { ...transport, ...changes }
}

export function resetSessionTransport(): void {
  transport = { ...LOCAL_TRANSPORT }
}

/** Error codes that mean "your idea of the session is out of date". */
export const SESSION_ERROR_CODES = ['AUTH_REQUIRED', 'CSRF_FAILED', 'FORBIDDEN'] as const
type SessionErrorListener = (error: ApiError) => void
const sessionErrorListeners = new Set<SessionErrorListener>()

/** Subscribe to session-related API failures (expired session, stale CSRF token, lost permission). */
export function onSessionError(listener: SessionErrorListener): () => void {
  sessionErrorListeners.add(listener)
  return () => sessionErrorListeners.delete(listener)
}

const UNSAFE_METHODS: ReadonlySet<HttpMethod> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

function buildUrl(path: string, query?: RequestOptions['query']): string {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== undefined && value !== '') params.set(key, String(value))
  }
  const search = params.toString()
  return `${API_BASE_URL}${path}${search ? `?${search}` : ''}`
}

function newRequestId(): string {
  // Matches the backend's accepted pattern ^[A-Za-z0-9_-]{8,64}$.
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID().replace(/-/g, '')
  }
  return `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 12)}`
}

/**
 * Perform one JSON request against the PhishGuard API.
 *
 * Every failure is converted to an ApiError. Cookies are sent only when the
 * server runs with sign-in enabled (see SessionTransport above).
 */
export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, query, signal, timeoutMs = DEFAULT_TIMEOUT_MS } = options
  const credentials = options.credentials ?? transport.credentials
  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, timeoutMs)
  const forwardAbort = () => controller.abort()
  if (signal?.aborted) controller.abort()
  signal?.addEventListener('abort', forwardAbort, { once: true })

  const requestId = newRequestId()
  const headers: Record<string, string> = { Accept: 'application/json', 'X-Request-ID': requestId }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (transport.csrfToken && credentials !== 'omit' && UNSAFE_METHODS.has(method)) {
    headers['X-CSRF-Token'] = transport.csrfToken
  }

  let response: Response
  try {
    response = await fetch(buildUrl(path, query), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
      credentials,
      cache: 'no-store',
      redirect: 'error',
    })
  } catch {
    if (timedOut) {
      throw new ApiError('timeout', msg('The server did not respond in time.'), { requestId })
    }
    if (controller.signal.aborted) {
      throw new ApiError('aborted', msg('The request was cancelled.'), { requestId })
    }
    throw new ApiError('network', msg('Cannot reach the PhishGuard API. Check that the backend is running.'), {
      requestId,
    })
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', forwardAbort)
  }

  const responseRequestId = response.headers.get('X-Request-ID') ?? requestId
  let payload: unknown = null
  const isJson = (response.headers.get('Content-Type') ?? '').includes('application/json')
  if (isJson) {
    try {
      payload = await response.json()
    } catch {
      payload = null
    }
  }

  if (!response.ok) {
    if (isApiErrorBody(payload)) {
      const error = new ApiError('http', payload.error.message, {
        status: response.status,
        code: payload.error.code,
        requestId: payload.meta?.request_id ?? responseRequestId,
      })
      if (credentials !== 'omit' && (SESSION_ERROR_CODES as readonly string[]).includes(error.code ?? '')) {
        sessionErrorListeners.forEach((listener) => listener(error))
      }
      throw error
    }
    throw new ApiError('http', fallbackMessageForStatus(response.status), {
      status: response.status,
      requestId: responseRequestId,
    })
  }

  if (typeof payload !== 'object' || payload === null) {
    throw new ApiError('invalid_response', msg('The server returned an unexpected response.'), {
      status: response.status,
      requestId: responseRequestId,
    })
  }
  return payload as T
}
