import { screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { Role } from '../types/auth'
import { profile, signedInSession } from './authFixtures'
import { jsonResponse, mockApi } from './http'
import { renderApp } from './render'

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
    })
    renderApp('/incidents', { status: 'loading' })
    expect(await screen.findByRole('heading', { name: 'Security Incidents' })).toBeInTheDocument()
    const scope = screen.getByRole('combobox', { name: /Incident scope/ })
    expect(within(scope).getAllByRole('option').map(option => (option as HTMLOptionElement).value)).toEqual(scopes)
    expect(await screen.findByText('No incidents in this view')).toBeInTheDocument()
  })
})
