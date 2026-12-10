import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, toApiError } from '../services/api/errors'

export type MutationStatus = 'idle' | 'pending' | 'success' | 'error'

export interface ApiMutation<TInput, TResult> {
  status: MutationStatus
  data: TResult | undefined
  error: ApiError | undefined
  run: (input: TInput) => Promise<void>
  reset: () => void
}

/**
 * Run a user-triggered request (e.g. "Analyze"). A new run cancels the
 * previous one, and unmounting cancels any request still in flight.
 */
export function useApiMutation<TInput, TResult>(
  action: (input: TInput, signal: AbortSignal) => Promise<TResult>,
): ApiMutation<TInput, TResult> {
  const [status, setStatus] = useState<MutationStatus>('idle')
  const [data, setData] = useState<TResult | undefined>(undefined)
  const [error, setError] = useState<ApiError | undefined>(undefined)
  const controllerRef = useRef<AbortController | null>(null)
  const actionRef = useRef(action)

  useEffect(() => {
    actionRef.current = action
  })

  useEffect(() => () => controllerRef.current?.abort(), [])

  const run = useCallback(async (input: TInput) => {
    controllerRef.current?.abort()
    const controller = new AbortController()
    controllerRef.current = controller
    setStatus('pending')
    setError(undefined)
    try {
      const result = await actionRef.current(input, controller.signal)
      if (controller.signal.aborted) return
      setData(result)
      setStatus('success')
    } catch (caught) {
      const apiError = toApiError(caught)
      if (apiError.kind === 'aborted') return
      setError(apiError)
      setStatus('error')
    }
  }, [])

  const reset = useCallback(() => {
    controllerRef.current?.abort()
    setStatus('idle')
    setData(undefined)
    setError(undefined)
  }, [])

  return { status, data, error, run, reset }
}
