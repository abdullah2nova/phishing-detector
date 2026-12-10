import { afterEach, describe, expect, it, vi } from 'vitest'
import { apiRequest, resolveApiBaseUrl } from '../services/api/client'
import { ApiError } from '../services/api/errors'
import { errorResponse, jsonResponse, mockApi } from './http'

/** Narrow a rejection to ApiError; a resolved request fails the assertions that follow. */
const asApiError = (caught: unknown) => caught as ApiError

afterEach(() => {
  vi.useRealTimers()
})

describe('resolveApiBaseUrl', () => {
  it('accepts only absolute http(s) origins', () => {
    expect(resolveApiBaseUrl(undefined)).toBe('')
    expect(resolveApiBaseUrl('  ')).toBe('')
    expect(resolveApiBaseUrl('https://api.example.com/')).toBe('https://api.example.com')
    expect(resolveApiBaseUrl('javascript:alert(1)')).toBe('')
    expect(resolveApiBaseUrl('not a url')).toBe('')
  })
})

describe('apiRequest', () => {
  it('sends JSON without credentials and with a valid request ID', async () => {
    const fetchMock = mockApi({ '/api/url-check': () => jsonResponse({ ok: true }) })
    await apiRequest('/api/url-check', { method: 'POST', body: { url: 'example.com' } })
    const [, init] = fetchMock.mock.calls[0]
    expect(init?.credentials).toBe('omit')
    expect(init?.body).toBe('{"url":"example.com"}')
    const headers = init?.headers as Record<string, string>
    expect(headers['Content-Type']).toBe('application/json')
    expect(headers['X-Request-ID']).toMatch(/^[A-Za-z0-9_-]{8,64}$/)
  })

  it('maps the backend error envelope to an ApiError', async () => {
    mockApi({ '/api/analyze': () => errorResponse(400, 'INVALID_INPUT', "Field 'message' is required.", 'req-abc-123') })
    const error = await apiRequest<never>('/api/analyze', { method: 'POST', body: {} }).catch(asApiError)
    expect(error).toBeInstanceOf(ApiError)
    expect(error).toMatchObject({ kind: 'http', status: 400, code: 'INVALID_INPUT', requestId: 'req-abc-123' })
    expect(error.message).toBe("Field 'message' is required.")
  })

  it('uses a fixed message when an error body is not the expected envelope', async () => {
    mockApi({ '/api/stats': () => new Response('<html>stack trace</html>', { status: 500 }) })
    const error = await apiRequest<never>('/api/stats').catch(asApiError)
    expect(error).toMatchObject({ kind: 'http', status: 500 })
    expect(error.message).not.toContain('stack trace')
  })

  it('flags disabled history endpoints', async () => {
    mockApi({ '/api/history': () => errorResponse(404, 'NOT_FOUND', 'Not found.') })
    const error = await apiRequest<never>('/api/history').catch(asApiError)
    expect(error.isFeatureDisabled).toBe(true)
  })

  it('reports network failures without leaking exception details', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch: secret internals')))
    const error = await apiRequest<never>('/api/stats').catch(asApiError)
    expect(error).toMatchObject({ kind: 'network' })
    expect(error.message).not.toContain('internals')
  })

  it('times out slow requests', async () => {
    vi.useFakeTimers()
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_input: RequestInfo | URL, init?: RequestInit) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))
          }),
      ),
    )
    const pending = apiRequest<never>('/api/stats', { timeoutMs: 1000 }).catch(asApiError)
    await vi.advanceTimersByTimeAsync(1001)
    expect(await pending).toMatchObject({ kind: 'timeout' })
  })

  it('treats a caller abort as cancellation, not an error to display', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_input: RequestInfo | URL, init?: RequestInit) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))
          }),
      ),
    )
    const controller = new AbortController()
    const pending = apiRequest<never>('/api/stats', { signal: controller.signal }).catch(asApiError)
    controller.abort()
    expect(await pending).toMatchObject({ kind: 'aborted' })
  })

  it('rejects non-JSON success responses', async () => {
    mockApi({ '/api/stats': () => new Response('ok', { status: 200, headers: { 'Content-Type': 'text/plain' } }) })
    expect(await apiRequest<never>('/api/stats').catch(asApiError)).toMatchObject({ kind: 'invalid_response' })
  })
})
