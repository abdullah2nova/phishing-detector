import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, toApiError } from '../services/api/errors'

interface QueryState<T> {
  key: string | null
  data: T | undefined
  error: ApiError | undefined
}

export interface ApiQuery<T> {
  /** Most recent successful data. May belong to a previous key while reloading. */
  data: T | undefined
  /** Error for the current key only. */
  error: ApiError | undefined
  /** A request for the current key is in flight. */
  isLoading: boolean
  /** Re-run the current request. */
  reload: () => void
}

/**
 * Fetch data for `key`, re-fetching whenever the key changes.
 *
 * `key` must uniquely describe the request (e.g. serialized filters); pass
 * null to skip fetching. In-flight requests are aborted when the key changes
 * or the component unmounts, so stale responses never overwrite fresh ones.
 */
export function useApiQuery<T>(
  key: string | null,
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: { refreshIntervalMs?: number } = {},
): ApiQuery<T> {
  const { refreshIntervalMs = 0 } = options
  const [reloadToken, setReloadToken] = useState(0)
  const [state, setState] = useState<QueryState<T>>({ key: null, data: undefined, error: undefined })
  const fetcherRef = useRef(fetcher)

  useEffect(() => {
    fetcherRef.current = fetcher
  })

  const requestKey = key === null ? null : `${key}#${reloadToken}`

  useEffect(() => {
    if (requestKey === null) return
    const controller = new AbortController()
    fetcherRef.current(controller.signal).then(
      (data) => setState({ key: requestKey, data, error: undefined }),
      (error: unknown) => {
        const apiError = toApiError(error)
        if (apiError.kind === 'aborted') return
        setState((previous) => ({ key: requestKey, data: previous.data, error: apiError }))
      },
    )
    return () => controller.abort()
  }, [requestKey])

  const reload = useCallback(() => setReloadToken((token) => token + 1), [])

  useEffect(() => {
    if (key === null || refreshIntervalMs <= 0) return
    const interval = window.setInterval(() => {
      if (document.visibilityState === 'visible') reload()
    }, refreshIntervalMs)
    return () => window.clearInterval(interval)
  }, [key, refreshIntervalMs, reload])

  const isCurrent = state.key === requestKey
  return {
    data: state.data,
    error: isCurrent ? state.error : undefined,
    isLoading: requestKey !== null && !isCurrent,
    reload,
  }
}
