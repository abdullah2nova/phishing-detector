import { createContext, useContext, useEffect } from 'react'
import type { ApiError } from '../services/api/errors'
import type { DemoSample, SamplesResponse } from '../types/api'

/**
 * The synthetic demo samples (GET /api/samples), loaded once per session on
 * first use. They are only text: analysing one goes through the normal
 * analysis endpoints. `sampleFor` recognises a sample's exact text, so
 * history can mark records that came from the demo set.
 */
export interface SamplesState {
  status: 'idle' | 'loading' | 'ready' | 'error'
  data: SamplesResponse | null
  error: ApiError | null
  load: () => void
  sampleFor: (text: string) => DemoSample | undefined
}

export const SamplesContext = createContext<SamplesState>({
  status: 'idle',
  data: null,
  error: null,
  load: () => undefined,
  sampleFor: () => undefined,
})

/** The samples, requested on first use. */
export function useSamples(): SamplesState {
  const samples = useContext(SamplesContext)
  const { status, load } = samples
  useEffect(() => {
    if (status === 'idle') load()
  }, [status, load])
  return samples
}
