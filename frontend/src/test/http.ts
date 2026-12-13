import { vi } from 'vitest'

type Handler = (url: URL, init: RequestInit | undefined) => Response | Promise<Response>

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

export function errorResponse(status: number, code: string, message: string, requestId = 'req-test-0001'): Response {
  return jsonResponse({ error: { message, type: 'ValidationError', code }, meta: { request_id: requestId } }, status)
}

/** GET /api/auth/session as a server without accounts answers it. */
export const LOCAL_SESSION = { auth_enabled: false, authenticated: false }

/** GET /api/samples with one sample of each kind (tests override it when they need more). */
export const SAMPLES_RESPONSE = {
  dataset: { name: 'Test samples', version: 'test', synthetic: true, notice: 'Synthetic test samples.' },
  samples: [
    {
      id: 'msg-test-phish',
      kind: 'message',
      label: 'phishing',
      scenario: 'account_suspension',
      language: 'ar-msa',
      title: { en: 'Test phishing sample', ar: 'عينة احتيال تجريبية' },
      text: 'تم تعليق حسابك، حدث بياناتك فوراً',
    },
    {
      id: 'url-test',
      kind: 'url',
      label: 'phishing',
      scenario: 'government_impersonation',
      language: 'none',
      title: { en: 'Test URL sample', ar: 'رابط تجريبي' },
      text: 'https://absher-update.example/login',
    },
  ],
}

const DEFAULT_ROUTES: Record<string, Handler> = {
  '/health': () => jsonResponse({ status: 'ok' }),
  '/api/auth/session': () => jsonResponse(LOCAL_SESSION),
  '/api/samples': () => jsonResponse(SAMPLES_RESPONSE),
}

/**
 * Install a fake fetch routed by pathname. Unrouted paths fail loudly so a
 * test never silently depends on an unexpected request. /health is always ok
 * and the session endpoint reports the local workspace unless a test overrides it.
 */
export function mockApi(routes: Record<string, Handler>) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input.toString(), 'http://localhost')
    const handler = routes[url.pathname] ?? DEFAULT_ROUTES[url.pathname]
    if (!handler) throw new Error(`Unexpected request to ${url.pathname}`)
    return handler(url, init)
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}
