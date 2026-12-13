import { createContext, useContext } from 'react'

export type ApiConnectionState = 'checking' | 'online' | 'offline'

export interface ApiStatusValue {
  state: ApiConnectionState
  /** ISO timestamp of the last completed check. */
  lastCheckedAt: string | null
  /** User-safe reason for the last failure. */
  lastError: string | null
  check: () => void
}

export const ApiStatusContext = createContext<ApiStatusValue>({
  state: 'checking',
  lastCheckedAt: null,
  lastError: null,
  check: () => undefined,
})

export function useApiStatus(): ApiStatusValue {
  return useContext(ApiStatusContext)
}
