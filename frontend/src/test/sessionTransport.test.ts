import { describe, expect, it, vi } from 'vitest'
import { getSession } from '../services/api/auth'
import { apiRequest, configureSessionTransport, onSessionError } from '../services/api/client'
import { ApiError } from '../services/api/errors'
import { CSRF_TOKEN, headersOf } from './authFixtures'
import { errorResponse, jsonResponse, mockApi } from './http'

const ok = () => jsonResponse({ ok: true })

describe('session transport', () => {
  it('sends no cookies and no CSRF header until the server reports sign-in mode', async () => {
    const fetchMock = mockApi({ '/api/analyze': ok })
    await apiRequest('/api/analyze', { method: 'POST', body: { message: 'x' } })
    const [, init] = fetchMock.mock.calls[0]
    expect(init?.credentials).toBe('omit')
    expect(headersOf(init)['X-CSRF-Token']).toBeUndefined()
  })

  it('asks for the session with same-origin cookies, whatever the mode', async () => {
    const fetchMock = mockApi({})
    await getSession()
    expect(fetchMock.mock.calls[0][1]?.credentials).toBe('same-origin')
  })

  it('attaches the CSRF token to unsafe methods only', async () => {
    configureSessionTransport({ credentials: 'same-origin', csrfToken: CSRF_TOKEN })
    const fetchMock = mockApi({ '/api/thing': ok })
    for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const) {
      await apiRequest('/api/thing', { method })
    }
    const sent = fetchMock.mock.calls.map(([, init]) => [init?.method, init?.credentials, headersOf(init)['X-CSRF-Token']])
    expect(sent).toEqual([
      ['GET', 'same-origin', undefined],
      ['POST', 'same-origin', CSRF_TOKEN],
      ['PUT', 'same-origin', CSRF_TOKEN],
      ['PATCH', 'same-origin', CSRF_TOKEN],
      ['DELETE', 'same-origin', CSRF_TOKEN],
    ])
  })

  it('keeps the CSRF token out of web storage', async () => {
    configureSessionTransport({ credentials: 'same-origin', csrfToken: CSRF_TOKEN })
    mockApi({ '/api/thing': ok })
    await apiRequest('/api/thing', { method: 'POST', body: {} })
    const stored = [window.localStorage, window.sessionStorage].flatMap((storage) =>
      Object.keys(storage).map((key) => `${key}=${storage.getItem(key)}`),
    )
    expect(stored.join('\n')).not.toContain(CSRF_TOKEN)
  })

  it('reports expired sessions to listeners, but not wrong passwords', async () => {
    configureSessionTransport({ credentials: 'same-origin', csrfToken: CSRF_TOKEN })
    const listener = vi.fn()
    const unsubscribe = onSessionError(listener)
    mockApi({
      '/api/history': () => errorResponse(401, 'AUTH_REQUIRED', 'Sign in to continue.'),
      '/api/auth/login': () => errorResponse(401, 'INVALID_CREDENTIALS', 'Email or password is incorrect.'),
    })
    await apiRequest('/api/auth/login', { method: 'POST', body: {} }).catch(() => undefined)
    expect(listener).not.toHaveBeenCalled()
    await apiRequest('/api/history').catch(() => undefined)
    expect(listener).toHaveBeenCalledTimes(1)
    expect(listener.mock.calls[0][0]).toBeInstanceOf(ApiError)
    expect(listener.mock.calls[0][0]).toMatchObject({ status: 401, code: 'AUTH_REQUIRED' })
    unsubscribe()
  })

  it('stays quiet in the local workspace, where there is no session to lose', async () => {
    const listener = vi.fn()
    const unsubscribe = onSessionError(listener)
    mockApi({ '/api/history': () => errorResponse(401, 'AUTH_REQUIRED', 'Sign in to continue.') })
    await apiRequest('/api/history').catch(() => undefined)
    expect(listener).not.toHaveBeenCalled()
    unsubscribe()
  })
})
