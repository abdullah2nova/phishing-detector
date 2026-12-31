import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { getSession, login, logout, register as registerAccount, type RegistrationInput } from '../services/api/auth'
import { configureSessionTransport, onSessionError, resetSessionTransport } from '../services/api/client'
import { toApiError } from '../services/api/errors'
import type { Permission, SessionResponse, SessionTiming, SignedInResponse, UserProfile } from '../types/auth'
import { useApiStatus } from './apiStatus'
import { AuthContext, INITIAL_AUTH_STATE, type AuthState, type RegistrationOutcome } from './auth'

const LOCAL_MODE: SessionResponse = { auth_enabled: false, authenticated: false }

/**
 * Knows whether this server has accounts, and if so who is signed in.
 *
 * The session itself is an HttpOnly cookie the browser handles; this provider
 * only mirrors what GET /api/auth/session says and keeps the CSRF token in
 * memory. Whenever the API disagrees with that picture (expired session,
 * stale token, lost permission) it simply asks the server again.
 */
export function AuthProvider({ children, initialState }: { children: ReactNode; initialState?: Partial<AuthState> }) {
  const [state, setState] = useState<AuthState>(() => ({ ...INITIAL_AUTH_STATE, ...initialState }))
  const { state: apiState } = useApiStatus()
  // Each refresh takes a ticket; only the newest answer is applied.
  const latestRefresh = useRef(0)

  const adoptSignedIn = useCallback((response: SignedInResponse) => {
    configureSessionTransport({ credentials: 'same-origin', csrfToken: response.csrf_token })
    setState((current) => ({
      status: 'signed-in',
      config: current.config,
      user: response.user,
      session: response.session,
      endedReason: null,
    }))
  }, [])

  const adoptSession = useCallback((response: SessionResponse) => {
    if (!response.auth_enabled) {
      resetSessionTransport()
      setState({ ...INITIAL_AUTH_STATE, status: 'local' })
      return
    }
    const config = {
      registration_open: response.registration_open,
      email_enabled: response.email_enabled,
      require_email_verification: response.require_email_verification,
      password_min_length: response.password_min_length,
      ...(response.soc_enabled ? { soc_enabled: true } : {}),
    }
    if (response.authenticated && response.user && response.csrf_token) {
      configureSessionTransport({ credentials: 'same-origin', csrfToken: response.csrf_token })
      setState({ status: 'signed-in', config, user: response.user, session: response.session ?? null, endedReason: null })
      return
    }
    configureSessionTransport({ credentials: 'same-origin', csrfToken: null })
    setState((current) => ({
      status: 'signed-out',
      config,
      user: null,
      session: null,
      endedReason: current.endedReason,
    }))
  }, [])

  const refresh = useCallback(
    (signal?: AbortSignal): Promise<void> => {
      const ticket = ++latestRefresh.current
      return getSession(signal).then(
        (response) => {
          if (ticket === latestRefresh.current) adoptSession(response)
        },
        (error: unknown) => {
          const apiError = toApiError(error)
          if (apiError.kind === 'aborted' || ticket !== latestRefresh.current) return
          // An API from before accounts existed has no session endpoint at all.
          if (apiError.status === 404) {
            adoptSession(LOCAL_MODE)
            return
          }
          // Keep a known session through a network blip; only an unknown one becomes "unavailable".
          setState((current) =>
            current.status === 'loading' || current.status === 'unavailable'
              ? { ...current, status: 'unavailable' }
              : current,
          )
        },
      )
    },
    [adoptSession],
  )

  useEffect(() => {
    const controller = new AbortController()
    void refresh(controller.signal)
    return () => controller.abort()
  }, [refresh])

  // Couldn't ask earlier? Ask again as soon as the health check sees the API.
  useEffect(() => {
    if (state.status === 'unavailable' && apiState === 'online') void refresh()
  }, [state.status, apiState, refresh])

  useEffect(
    () =>
      onSessionError((error) => {
        if (error.code === 'AUTH_REQUIRED') {
          configureSessionTransport({ csrfToken: null })
          setState((current) =>
            current.status === 'signed-in'
              ? { ...current, status: 'signed-out', user: null, session: null, endedReason: 'expired' }
              : current,
          )
        }
        // In every case the server knows better than we do; ask it.
        void refresh()
      }),
    [refresh],
  )

  const signIn = useCallback(
    async (email: string, password: string, signal?: AbortSignal) => {
      const response = await login(email, password, signal)
      adoptSignedIn(response)
      return response.user
    },
    [adoptSignedIn],
  )

  const register = useCallback(
    async (input: RegistrationInput, signal?: AbortSignal): Promise<RegistrationOutcome> => {
      const response = await registerAccount(input, signal)
      if ('authenticated' in response) {
        adoptSignedIn(response)
        return { signedIn: true }
      }
      return { signedIn: false, message: response.message }
    },
    [adoptSignedIn],
  )

  const signOut = useCallback(async () => {
    try {
      await logout()
    } catch (error) {
      // Don't pretend: if the server didn't confirm, re-read the real state and say so.
      void refresh()
      throw toApiError(error)
    }
    configureSessionTransport({ csrfToken: null })
    setState((current) => ({ ...current, status: 'signed-out', user: null, session: null, endedReason: 'logout' }))
  }, [refresh])

  const sessionRotated = useCallback((csrfToken: string, session: SessionTiming) => {
    configureSessionTransport({ csrfToken })
    setState((current) => ({ ...current, session: { ...current.session, ...session } }))
  }, [])

  const sessionEnded = useCallback(() => {
    configureSessionTransport({ csrfToken: null })
    setState((current) => ({ ...current, status: 'signed-out', user: null, session: null, endedReason: 'logout' }))
  }, [])

  const setUser = useCallback((user: UserProfile) => {
    setState((current) => (current.status === 'signed-in' ? { ...current, user } : current))
  }, [])

  const value = useMemo(
    () => ({
      ...state,
      refresh: () => refresh(),
      signIn,
      register,
      signOut,
      sessionRotated,
      sessionEnded,
      setUser,
      can: (permission: Permission) => state.status === 'signed-in' && Boolean(state.user?.permissions.includes(permission)),
    }),
    [state, refresh, signIn, register, signOut, sessionRotated, sessionEnded, setUser],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
