import type { ApiErrorBody } from '../../types/api'

export type ApiErrorKind =
  /** The server answered with a non-2xx status. */
  | 'http'
  /** The request never reached the server (offline, DNS, CORS, server down). */
  | 'network'
  /** No response within the client timeout. */
  | 'timeout'
  /** Cancelled by the caller (navigation, newer request). Not shown to users. */
  | 'aborted'
  /** The server answered 2xx but the body was not the expected JSON. */
  | 'invalid_response'

/**
 * A normalized, user-presentable API failure.
 *
 * `message` is always safe to show: it is either the backend's own
 * user-facing message (the Flask error handlers never include internals) or
 * a fixed client-side string. Raw exception text is never surfaced.
 */
export class ApiError extends Error {
  readonly kind: ApiErrorKind
  readonly status: number | null
  readonly code: string | null
  readonly requestId: string | null

  constructor(
    kind: ApiErrorKind,
    message: string,
    options: { status?: number | null; code?: string | null; requestId?: string | null } = {},
  ) {
    super(message)
    this.name = 'ApiError'
    this.kind = kind
    this.status = options.status ?? null
    this.code = options.code ?? null
    this.requestId = options.requestId ?? null
  }

  /** True when a history/stats endpoint is switched off by server configuration. */
  get isFeatureDisabled(): boolean {
    return this.kind === 'http' && this.status === 404
  }

  get isRetryable(): boolean {
    return (
      this.kind === 'network' ||
      this.kind === 'timeout' ||
      (this.kind === 'http' && (this.status === 429 || (this.status ?? 0) >= 500))
    )
  }
}

export function isApiErrorBody(value: unknown): value is ApiErrorBody {
  if (typeof value !== 'object' || value === null) return false
  const error = (value as { error?: unknown }).error
  return (
    typeof error === 'object' &&
    error !== null &&
    typeof (error as { message?: unknown }).message === 'string' &&
    typeof (error as { code?: unknown }).code === 'string'
  )
}

const STATUS_FALLBACK_MESSAGES: Record<number, string> = {
  400: 'The request was rejected as invalid.',
  401: 'Sign in to continue.',
  403: "You don't have permission to do that.",
  404: 'This endpoint is not available on the server.',
  413: 'The submitted content is too large.',
  429: 'Too many requests. Please wait a moment and try again.',
  500: 'The server encountered an internal error.',
  502: 'A service the analyzer depends on is unavailable.',
  503: 'The service is temporarily unavailable.',
}

export function fallbackMessageForStatus(status: number): string {
  return STATUS_FALLBACK_MESSAGES[status] ?? `The server responded with status ${status}.`
}

export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error
  return new ApiError('network', 'An unexpected client error occurred.')
}
