import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { getHealth } from '../services/api/endpoints'
import { toApiError } from '../services/api/errors'
import { ApiStatusContext, type ApiConnectionState } from './apiStatus'
import { usePreferences } from './preferences'

interface HealthState {
  state: ApiConnectionState
  lastCheckedAt: string | null
  lastError: string | null
}

/** Polls GET /health and shares the backend connection state app-wide. */
export function ApiStatusProvider({ children }: { children: ReactNode }) {
  const { preferences } = usePreferences()
  const [health, setHealth] = useState<HealthState>({ state: 'checking', lastCheckedAt: null, lastError: null })
  const controllerRef = useRef<AbortController | null>(null)

  const runCheck = useCallback(() => {
    controllerRef.current?.abort()
    const controller = new AbortController()
    controllerRef.current = controller
    getHealth(controller.signal).then(
      (response) => {
        const online = response.status === 'ok'
        setHealth({
          state: online ? 'online' : 'offline',
          lastCheckedAt: new Date().toISOString(),
          lastError: online ? null : 'The health endpoint returned an unexpected status.',
        })
      },
      (error: unknown) => {
        const apiError = toApiError(error)
        if (apiError.kind === 'aborted') return
        setHealth({ state: 'offline', lastCheckedAt: new Date().toISOString(), lastError: apiError.message })
      },
    )
  }, [])

  const check = useCallback(() => {
    setHealth((current) => ({ ...current, state: 'checking' }))
    runCheck()
  }, [runCheck])

  useEffect(() => {
    runCheck()
    const seconds = preferences.healthCheckSec
    const interval =
      seconds > 0
        ? window.setInterval(() => {
            if (document.visibilityState === 'visible') runCheck()
          }, seconds * 1000)
        : undefined
    return () => {
      if (interval !== undefined) window.clearInterval(interval)
      controllerRef.current?.abort()
    }
  }, [runCheck, preferences.healthCheckSec])

  const value = useMemo(() => ({ ...health, check }), [health, check])
  return <ApiStatusContext.Provider value={value}>{children}</ApiStatusContext.Provider>
}
