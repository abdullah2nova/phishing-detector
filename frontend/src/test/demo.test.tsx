import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { DEMO_STEPS } from '../components/demo/demoSteps'
import type { DemoSample } from '../types/api'
import { messageAnalysis, urlScan } from './fixtures'
import { errorResponse, jsonResponse, mockApi } from './http'
import { renderApp } from './render'

/** One synthetic sample per demo step, as GET /api/samples would serve them. */
const DEMO_SAMPLES: DemoSample[] = DEMO_STEPS.map((step, index) => ({
  id: step.sampleId,
  kind: step.kind,
  label: index === 2 || index === 4 ? 'legitimate' : 'phishing',
  scenario: 'test',
  language: step.kind === 'url' ? 'none' : 'ar-msa',
  title: { en: `Sample ${index + 1}`, ar: `عينة ${index + 1}` },
  text: step.kind === 'url' ? 'https://portal.example/login' : `نص اصطناعي ${index + 1}`,
}))

const samplesRoute = () =>
  jsonResponse({
    dataset: { name: 'Test', version: 'test', synthetic: true, notice: 'Synthetic.' },
    samples: DEMO_SAMPLES,
  })

describe('guided demo', () => {
  it('is reachable from the navigation and says results are live', async () => {
    mockApi({ '/api/samples': samplesRoute, '/api/stats': () => jsonResponse({}), '/api/history': () => jsonResponse({}) })
    renderApp('/demo')
    const nav = screen.getByRole('navigation', { name: 'Main navigation' })
    expect(within(nav).getByRole('link', { name: 'Guided demo' })).toHaveAttribute('aria-current', 'page')
    expect(await screen.findByText('Live results from synthetic samples.')).toBeInTheDocument()
    const steps = screen.getByRole('navigation', { name: 'Demo steps' })
    expect(within(steps).getAllByRole('button')).toHaveLength(DEMO_STEPS.length)
  })

  it('runs each step through the real endpoints and keeps the label apart from the result', async () => {
    const fetchMock = mockApi({
      '/api/samples': samplesRoute,
      '/api/analyze': () => jsonResponse(messageAnalysis),
      '/api/url-check': () => jsonResponse(urlScan),
    })
    renderApp('/demo')
    expect(await screen.findByText('Step 1 of 5: A suspicious Arabic message')).toBeInTheDocument()
    expect(screen.getByText('(the label, not a result)')).toBeInTheDocument()
    // Nothing is analyzed until the user runs a step.
    expect(fetchMock.mock.calls.some(([input]) => String(input).includes('/api/analyze'))).toBe(false)
    expect(screen.getByText('Run this step to see the live result and its explanation.')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: 'Run this step' }))
    expect(await screen.findByText('Live result')).toBeInTheDocument()
    const analyzeCall = fetchMock.mock.calls.find(([input]) => String(input).includes('/api/analyze'))
    expect(JSON.parse(String(analyzeCall?.[1]?.body))).toEqual({ message: DEMO_SAMPLES[0].text })
    expect(screen.getByRole('button', { name: 'Run again' })).toBeInTheDocument()

    // The URL step uses the URL endpoint.
    await userEvent.click(screen.getByRole('button', { name: /A suspicious URL/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Run this step' }))
    await screen.findByText('Live result')
    const urlCall = fetchMock.mock.calls.find(([input]) => String(input).includes('/api/url-check'))
    expect(JSON.parse(String(urlCall?.[1]?.body))).toEqual({ url: DEMO_SAMPLES[3].text })
  })

  it('shows a failed step with a retry instead of a result', async () => {
    mockApi({
      '/api/samples': samplesRoute,
      '/api/analyze': () => errorResponse(429, 'RATE_LIMITED', 'Too many requests. Please try again later.'),
    })
    renderApp('/demo')
    await userEvent.click(await screen.findByRole('button', { name: 'Run this step' }))
    expect(await screen.findByText('Analysis failed')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
    expect(screen.queryByText('Live result')).not.toBeInTheDocument()
  })

  it('explains when the samples cannot be loaded', async () => {
    mockApi({ '/api/samples': () => errorResponse(503, 'UNAVAILABLE', 'Service unavailable.') })
    renderApp('/demo')
    expect(await screen.findByText('Could not load the demo samples')).toBeInTheDocument()
  })

  it('reports a step whose sample the server does not serve', async () => {
    mockApi({
      '/api/samples': () =>
        jsonResponse({
          dataset: { name: 'Test', version: 'test', synthetic: true, notice: 'Synthetic.' },
          samples: DEMO_SAMPLES.slice(1),
        }),
    })
    renderApp('/demo')
    await waitFor(() =>
      expect(screen.getByText('This step’s sample is not served by this backend, so it cannot be run.')).toBeInTheDocument(),
    )
    expect(screen.queryByRole('button', { name: 'Run this step' })).not.toBeInTheDocument()
  })
})
