import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { errorResponse, jsonResponse, mockApi } from './http'
import { messageAnalysis, statsFixture, urlScan } from './fixtures'
import { renderApp } from './render'

const emptyHistory = { count: 0, total: 0, offset: 0, limit: 25, results: [] }

describe('navigation', () => {
  it('renders the shell with every primary section', async () => {
    mockApi({ '/api/stats': () => jsonResponse(statsFixture()), '/api/history': () => jsonResponse(emptyHistory) })
    renderApp('/')
    const nav = screen.getByRole('navigation', { name: 'Main navigation' })
    for (const label of ['Dashboard', 'Message Analyzer', 'URL Scanner', 'Analysis History', 'Threat Reports', 'Settings']) {
      expect(within(nav).getByRole('link', { name: label })).toBeInTheDocument()
    }
    expect(within(nav).getByRole('link', { name: 'Dashboard' })).toHaveAttribute('aria-current', 'page')
    expect(await screen.findAllByText('API connected')).not.toHaveLength(0)
  })
})

describe('Dashboard', () => {
  it('shows backend statistics', async () => {
    mockApi({ '/api/stats': () => jsonResponse(statsFixture()), '/api/history': () => jsonResponse(emptyHistory) })
    renderApp('/')
    const total = await screen.findByText('Total analyses')
    expect(within(total.closest('.stat') as HTMLElement).getByText('7')).toBeInTheDocument()
    expect(screen.getByText('5 messages · 2 URL scans')).toBeInTheDocument()
    expect(screen.getByText(/resets when the API server restarts/)).toBeInTheDocument()
  })

  it('describes persistent database storage without an item cap', async () => {
    const storage = { backend: 'postgresql', persistent: true, max_items: null, retention_days: null }
    mockApi({
      '/api/stats': () => jsonResponse(statsFixture({ storage })),
      '/api/history': () => jsonResponse(emptyHistory),
    })
    renderApp('/')
    expect(await screen.findByText(/analyses in the backend's postgresql store\./)).toBeInTheDocument()
    expect(screen.queryByText(/resets when the API server restarts/)).not.toBeInTheDocument()
    expect(screen.queryByText(/most recent/)).not.toBeInTheDocument()
  })

  it('explains when history endpoints are disabled', async () => {
    mockApi({
      '/api/stats': () => errorResponse(404, 'NOT_FOUND', 'Not found.'),
      '/api/history': () => errorResponse(404, 'NOT_FOUND', 'Not found.'),
    })
    renderApp('/')
    expect(await screen.findByText('History is disabled on this server')).toBeInTheDocument()
  })
})

describe('Message Analyzer', () => {
  it('validates before calling the API', async () => {
    const fetchMock = mockApi({})
    renderApp('/analyze')
    await userEvent.click(screen.getByRole('button', { name: 'Analyze message' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Paste the message')
    expect(fetchMock.mock.calls.some(([input]) => String(input).includes('/api/analyze'))).toBe(false)
  })

  it('submits the message and renders the real response', async () => {
    const fetchMock = mockApi({ '/api/analyze': () => jsonResponse(messageAnalysis) })
    renderApp('/analyze')
    await userEvent.type(screen.getByLabelText('Message content'), 'verify your password')
    await userEvent.click(screen.getByRole('button', { name: 'Analyze message' }))
    expect(await screen.findByText('Credential requests')).toBeInTheDocument()
    expect(screen.getAllByText('High risk').length).toBeGreaterThan(0)
    const call = fetchMock.mock.calls.find(([input]) => String(input).includes('/api/analyze'))
    expect(call?.[1]?.body).toBe(JSON.stringify({ message: 'verify your password' }))
  })

  it('shows server errors with a request ID', async () => {
    mockApi({ '/api/analyze': () => errorResponse(429, 'RATE_LIMITED', 'Too many requests.', 'req-limit-42') })
    renderApp('/analyze')
    await userEvent.type(screen.getByLabelText('Message content'), 'hello')
    await userEvent.click(screen.getByRole('button', { name: 'Analyze message' }))
    expect(await screen.findByText('Too many requests.')).toBeInTheDocument()
    expect(screen.getByText('req-limit-42')).toBeInTheDocument()
  })
})

describe('URL Scanner', () => {
  it('blocks dangerous schemes client-side', async () => {
    mockApi({ '/api/history': () => jsonResponse(emptyHistory) })
    renderApp('/scan')
    await userEvent.type(screen.getByLabelText('URL or hostname'), 'javascript:alert(1)')
    await userEvent.click(screen.getByRole('button', { name: 'Scan URL' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Only http and https')
  })

  it('renders the scan result', async () => {
    mockApi({
      '/api/url-check': () => jsonResponse(urlScan),
      '/api/history': () => jsonResponse(emptyHistory),
    })
    renderApp('/scan')
    await userEvent.type(screen.getByLabelText('URL or hostname'), 'paypa1.com/login')
    await userEvent.click(screen.getByRole('button', { name: 'Scan URL' }))
    expect(await screen.findByText('Possible typosquatting')).toBeInTheDocument()
    expect(screen.getByText('Suspicious')).toBeInTheDocument()
  })
})

describe('Analysis History', () => {
  it('sends filters to the API and shows record details', async () => {
    const fetchMock = mockApi({
      '/api/history': () => jsonResponse({ count: 2, total: 2, offset: 0, limit: 25, results: [urlScan, messageAnalysis] }),
    })
    renderApp('/history?type=url&level=HIGH,MEDIUM')
    const table = await screen.findByRole('table', { name: 'Analysis history' })
    const requested = fetchMock.mock.calls.map(([input]) => new URL(String(input), 'http://localhost')).find((url) => url.pathname === '/api/history')
    expect(requested?.searchParams.get('type')).toBe('url')
    expect(requested?.searchParams.get('level')).toBe('MEDIUM,HIGH')

    await userEvent.click(within(table).getByText(/URGENT: verify your password/))
    expect(await screen.findByText('Submitted message')).toBeInTheDocument()
  })

  it('shows an empty state when nothing has been recorded', async () => {
    mockApi({ '/api/history': () => jsonResponse(emptyHistory) })
    renderApp('/history')
    expect(await screen.findByText('No analyses recorded yet')).toBeInTheDocument()
  })
})

describe('Threat Reports', () => {
  it('builds charts from the stats payload', async () => {
    mockApi({ '/api/stats': () => jsonResponse(statsFixture()) })
    renderApp('/reports')
    expect(await screen.findByRole('list', { name: 'Messages per social-engineering tactic' })).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'URL findings per indicator' })).toHaveTextContent('Possible typosquatting')
  })
})

describe('Settings', () => {
  it('persists real preferences', async () => {
    mockApi({ '/api/stats': () => jsonResponse(statsFixture()) })
    renderApp('/settings')
    await userEvent.click(screen.getByRole('radio', { name: 'UTC' }))
    await waitFor(() =>
      expect(JSON.parse(window.localStorage.getItem('phishguard.preferences.v1') ?? '{}').timeDisplay).toBe('utc'),
    )
    expect(await screen.findByText(/In memory — cleared on restart/)).toBeInTheDocument()
  })

  it('describes database retention instead of an item cap', async () => {
    const storage = { backend: 'postgresql', persistent: true, max_items: null, retention_days: 90 }
    mockApi({ '/api/stats': () => jsonResponse(statsFixture({ storage })) })
    renderApp('/settings')
    expect(await screen.findByText(/Persistent · kept 90 days by retention policy · 7 stored now/)).toBeInTheDocument()
  })
})
