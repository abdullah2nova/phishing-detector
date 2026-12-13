import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { getSamples } from '../services/api/endpoints'
import { toApiError, type ApiError } from '../services/api/errors'
import type { SamplesResponse } from '../types/api'
import { useAuth, type AuthStatus } from './auth'
import { SamplesContext } from './samples'

interface LoadState {
  status: 'idle' | 'loading' | 'ready' | 'error'
  data: SamplesResponse | null
  error: ApiError | null
}

const IDLE: LoadState = { status: 'idle', data: null, error: null }

export function SamplesProvider({ children }: { children: ReactNode }) {
  const { status: authStatus } = useAuth()
  // What was loaded, and for which sign-in state. The endpoint needs a session
  // when accounts are on, so a load made for another state counts as not loaded.
  const [loaded, setLoaded] = useState<LoadState & { auth: AuthStatus | null }>({ ...IDLE, auth: null })
  const state: LoadState = loaded.auth === authStatus ? loaded : IDLE
  const requestRef = useRef<{ controller: AbortController; auth: AuthStatus } | null>(null)

  useEffect(() => {
    // A request made for a previous sign-in state is no longer wanted. (A
    // consumer's effect can start the new state's request before this runs,
    // so only a request for another state is cancelled.)
    if (requestRef.current && requestRef.current.auth !== authStatus) requestRef.current.controller.abort()
  }, [authStatus])

  useEffect(() => () => requestRef.current?.controller.abort(), [])

  const load = useCallback(() => {
    if (authStatus === 'loading' || authStatus === 'signed-out') return
    requestRef.current?.controller.abort()
    const controller = new AbortController()
    requestRef.current = { controller, auth: authStatus }
    setLoaded({ status: 'loading', data: null, error: null, auth: authStatus })
    getSamples(controller.signal).then(
      (data) => setLoaded({ status: 'ready', data, error: null, auth: authStatus }),
      (error: unknown) => {
        const apiError = toApiError(error)
        if (apiError.kind === 'aborted') return
        setLoaded({ status: 'error', data: null, error: apiError, auth: authStatus })
      },
    )
  }, [authStatus])

  const byText = useMemo(
    () => new Map((state.data?.samples ?? []).map((sample) => [sample.text.trim(), sample] as const)),
    [state.data],
  )
  const sampleFor = useCallback((text: string) => byText.get(text.trim()), [byText])

  const value = useMemo(
    () => ({ status: state.status, data: state.data, error: state.error, load, sampleFor }),
    [state.status, state.data, state.error, load, sampleFor],
  )
  return <SamplesContext.Provider value={value}>{children}</SamplesContext.Provider>
}
