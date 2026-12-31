import { screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import userEvent from '@testing-library/user-event'
import { reportCsv, type SocReport } from '../utils/socReport'
import type { Role } from '../types/auth'
import { profile, signedInSession } from './authFixtures'
import { jsonResponse, mockApi } from './http'
import { renderApp } from './render'

const report: SocReport = {
  scope: 'mine', days: 30, generated_at: '2026-12-30T10:00:00Z',
  total: 3, status_counts: { open: 1, in_review: 1, closed: 1 },
  risk_counts: { HIGH: 1, MEDIUM: 1, LOW: 1 }, high_active: 1,
  resolution_counts: { phishing: 1, benign: 0, inconclusive: 0 },
  review_monitor: {
    matrix: {
      HIGH: { phishing: 1, benign: 0, inconclusive: 0 },
      MEDIUM: { phishing: 0, benign: 0, inconclusive: 0 },
      LOW: { phishing: 0, benign: 0, inconclusive: 0 },
    },
    conclusive: 1, contrast_flags: 0, medium_conclusive: 0,
  },
  claimed_sample: 2, closed_sample: 1, mean_claim_seconds: 90, mean_close_seconds: 180,
}

describe('SOC incident console', () => {
  it('does not contact the incident API or show navigation when disabled', async () => {
    const requests = mockApi({ '/api/auth/session': () => signedInSession(profile('user')) })
    renderApp('/incidents', { status: 'loading' })
    expect(await screen.findByText('SOC workflow is not enabled')).toBeInTheDocument()
    const nav = screen.getByRole('navigation', { name: 'Main navigation' })
    expect(within(nav).queryByRole('link', { name: 'Security Incidents' })).not.toBeInTheDocument()
    expect(requests.mock.calls.some(([input]) => String(input).includes('/api/incidents'))).toBe(false)
  })

  it.each<[Role, string[]]>([
    ['user', ['mine']],
    ['analyst', ['mine', 'queue', 'assigned']],
    ['admin', ['mine', 'queue', 'assigned', 'all']],
  ])('renders only the permitted scopes for %s', async (role, scopes) => {
    mockApi({
      '/api/auth/session': () => signedInSession(profile(role), { soc_enabled: true }),
      '/api/incidents': () => jsonResponse({ results: [], has_more: false }),
      '/api/incidents/report': () => jsonResponse(report),
    })
    renderApp('/incidents', { status: 'loading' })
    expect(await screen.findByRole('heading', { name: 'Security Incidents' })).toBeInTheDocument()
    const scope = screen.getByRole('combobox', { name: /Incident scope/ })
    expect(within(scope).getAllByRole('option').map(option => (option as HTMLOptionElement).value)).toEqual(scopes)
    expect(await screen.findByText('No incidents in this view')).toBeInTheDocument()
  })

  it('loads the report and updates priority, risk and period queries', async () => {
    const requests = mockApi({
      '/api/auth/session': () => signedInSession(profile('analyst'), { soc_enabled: true }),
      '/api/incidents': () => jsonResponse({ results: [], has_more: false }),
      '/api/incidents/report': url => jsonResponse({ ...report, days: Number(url.searchParams.get('days')) }),
    })
    renderApp('/incidents', { status: 'loading' })
    expect(await screen.findByRole('heading', { name: 'SOC performance report' })).toBeInTheDocument()
    expect(await screen.findByRole('heading', { name: 'Detector risk vs human review' })).toBeInTheDocument()
    expect(await screen.findByText('1.5', { selector: 'strong' })).toBeInTheDocument()
    const user = userEvent.setup()
    await user.selectOptions(screen.getByRole('combobox', { name: /Risk level/ }), 'HIGH')
    await user.selectOptions(screen.getByRole('combobox', { name: /Sort incidents/ }), 'updated')
    await user.selectOptions(screen.getByRole('combobox', { name: /Report period/ }), '7')
    const urls = requests.mock.calls.map(([input]) => new URL(String(input), 'http://localhost'))
    expect(urls.some(url => url.pathname === '/api/incidents' && url.searchParams.get('risk') === 'HIGH' &&
      url.searchParams.get('order') === 'updated')).toBe(true)
    expect(urls.some(url => url.pathname === '/api/incidents/report' && url.searchParams.get('days') === '7')).toBe(true)
  })

  it('exports aggregate CSV fields and represents missing timing as empty, not zero', () => {
    const csv = reportCsv({ ...report, mean_close_seconds: null, closed_sample: 0 })
    expect(csv).toContain('"schema","soc_report_v2"')
    expect(csv).toContain('"review_high_phishing","1"')
    expect(csv).toContain('"review_contrast_flags","0"')
    expect(csv).toContain('"scope","mine"')
    expect(csv).toContain('"mean_first_claim_seconds","90"')
    expect(csv).toContain('"mean_close_seconds",""')
    expect(csv).not.toContain('analysis_id')
    expect(csv).not.toContain('actor_id')
    expect(reportCsv({ ...report, generated_at: '=1+1' })).toContain('"generated_at","\'=1+1"')
  })
})
