import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type { Role, UserProfile } from '../types/auth'
import { CSRF_TOKEN, adminUser, headersOf, profile, signedInSession, signedOutSession } from './authFixtures'
import { statsFixture, urlScan } from './fixtures'
import { errorResponse, jsonResponse, mockApi } from './http'
import { renderApp } from './render'

const emptyHistory = { count: 0, total: 0, offset: 0, limit: 25, results: [] }
const CHECKING = { status: 'loading' } as const
const NEW_CSRF = 'b'.repeat(64)

type Handler = Parameters<typeof mockApi>[0][string]

/** A signed-in console for `user`, plus whatever routes the test adds. */
function signedInAs(user: UserProfile, routes: Record<string, Handler> = {}) {
  return mockApi({
    '/api/auth/session': () => signedInSession(user),
    '/api/stats': () => jsonResponse(statsFixture()),
    '/api/history': () => jsonResponse(emptyHistory),
    ...routes,
  })
}

function callsTo(fetchMock: ReturnType<typeof mockApi>, pathname: string) {
  return fetchMock.mock.calls
    .map(([input, init]) => ({ url: new URL(String(input), 'http://localhost'), init }))
    .filter(({ url }) => url.pathname === pathname)
}

function bodyOf(init: RequestInit | undefined): unknown {
  return JSON.parse(String(init?.body))
}

describe('role-based navigation', () => {
  it.each<[Role, boolean]>([
    ['user', false],
    ['analyst', false],
    ['admin', true],
  ])('%s sees administration links: %s', async (role, visible) => {
    signedInAs(profile(role))
    renderApp('/', CHECKING)
    const nav = await screen.findByRole('navigation', { name: 'Main navigation' })
    await screen.findByText(`${role}@example.com`)
    expect(within(nav).queryByRole('link', { name: 'User Management' }) !== null).toBe(visible)
    expect(within(nav).queryByRole('link', { name: 'Audit Log' }) !== null).toBe(visible)
  })

  it('shows a refusal instead of calling the admin API for a non-admin', async () => {
    const fetchMock = signedInAs(profile('analyst'))
    renderApp('/admin/users', CHECKING)
    expect(await screen.findByText("You don't have access to this page")).toBeInTheDocument()
    expect(screen.getByText(/Your role is Analyst/)).toBeInTheDocument()
    expect(fetchMock.mock.calls.some(([input]) => String(input).includes('/api/admin/'))).toBe(false)
  })

  it('offers organization-wide reports to analysts only', async () => {
    const analyst = signedInAs(profile('analyst'))
    renderApp('/reports', CHECKING)
    await userEvent.click(await screen.findByRole('radio', { name: 'Organization' }))
    await waitFor(() => expect(callsTo(analyst, '/api/stats').at(-1)?.url.searchParams.get('scope')).toBe('all'))
  })

  it('keeps ordinary users on their own reports', async () => {
    const fetchMock = signedInAs(profile('user'))
    renderApp('/reports', CHECKING)
    expect(await screen.findByText('Trends and recurring tactics in your own analyses.')).toBeInTheDocument()
    expect(screen.queryByRole('radiogroup', { name: 'Report scope' })).not.toBeInTheDocument()
    expect(callsTo(fetchMock, '/api/stats').every(({ url }) => !url.searchParams.has('scope'))).toBe(true)
  })

  it("lets administrators open everyone's history, and says it is audited", async () => {
    const fetchMock = signedInAs(profile('admin'), {
      '/api/history': () => jsonResponse({ count: 1, total: 1, offset: 0, limit: 25, results: [urlScan] }),
    })
    renderApp('/history', CHECKING)
    await userEvent.click(await screen.findByRole('radio', { name: 'All users' }))
    await waitFor(() => expect(callsTo(fetchMock, '/api/history').at(-1)?.url.searchParams.get('scope')).toBe('all'))
    expect(screen.getByText(/recorded in the audit log/)).toBeInTheDocument()
  })

  it('shows ordinary users only their own history', async () => {
    signedInAs(profile('user'))
    renderApp('/history', CHECKING)
    expect(await screen.findByText(/Only your own analyses are listed/)).toBeInTheDocument()
    expect(screen.queryByRole('radiogroup', { name: 'Whose records' })).not.toBeInTheDocument()
  })
})

describe('own account', () => {
  it('updates the display name with the CSRF token attached', async () => {
    const user = profile()
    const fetchMock = signedInAs(user, {
      '/api/account': () => jsonResponse({ user: { ...user, display_name: 'Layla' } }),
    })
    renderApp('/account', CHECKING)
    const input = await screen.findByLabelText('Display name')
    await userEvent.type(input, 'Layla')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))

    expect(await screen.findByText('Profile saved.')).toBeInTheDocument()
    const [call] = callsTo(fetchMock, '/api/account')
    expect(call.init?.method).toBe('PATCH')
    expect(bodyOf(call.init)).toEqual({ display_name: 'Layla' })
    expect(headersOf(call.init)['X-CSRF-Token']).toBe(CSRF_TOKEN)
    // The sidebar follows the saved name.
    expect(within(screen.getByRole('complementary', { name: 'Primary' })).getByText('Layla')).toBeInTheDocument()
  })

  it('lists permissions from the server, not from the role name', async () => {
    const user = profile('user')
    signedInAs(user)
    renderApp('/account', CHECKING)
    const list = await screen.findByRole('list', { name: 'Permissions' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(user.permissions.length)
    for (const permission of user.permissions) {
      expect(within(list).getByText(permission, { selector: 'code' })).toBeInTheDocument()
    }
    expect(list).not.toHaveTextContent('incident:triage')
    expect(list).not.toHaveTextContent('users:manage')
  })

  it('changes the password and adopts the rotated session', async () => {
    const fetchMock = signedInAs(profile(), {
      '/api/account/password': () =>
        jsonResponse({
          status: 'password_changed',
          message: 'Password changed. Your other sessions were signed out.',
          csrf_token: NEW_CSRF,
          session: { expires_at: '2026-12-11T21:00:00+00:00' },
        }),
      '/api/auth/logout': () => jsonResponse({ authenticated: false }),
    })
    renderApp('/account/security', CHECKING)
    await userEvent.type(await screen.findByLabelText('Current password'), 'Old-Password-Value-1')
    await userEvent.type(screen.getByLabelText('New password'), 'Quiet-Harbor-Signal-1907')
    await userEvent.type(screen.getByLabelText('Confirm new password'), 'Quiet-Harbor-Signal-1907')
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }))

    expect(await screen.findByText('Password changed. Your other sessions were signed out.')).toBeInTheDocument()
    expect(bodyOf(callsTo(fetchMock, '/api/account/password')[0].init)).toEqual({
      current_password: 'Old-Password-Value-1',
      new_password: 'Quiet-Harbor-Signal-1907',
    })
    expect(screen.getByLabelText('Current password')).toHaveValue('')

    // The next unsafe request carries the new token, not the retired one.
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() => expect(callsTo(fetchMock, '/api/auth/logout')).toHaveLength(1))
    expect(headersOf(callsTo(fetchMock, '/api/auth/logout')[0].init)['X-CSRF-Token']).toBe(NEW_CSRF)
  })

  it('pins a wrong current password to its field', async () => {
    signedInAs(profile(), {
      '/api/account/password': () => errorResponse(400, 'INVALID_CURRENT_PASSWORD', 'Your current password is incorrect.'),
    })
    renderApp('/account/security', CHECKING)
    await userEvent.type(await screen.findByLabelText('Current password'), 'not my password')
    await userEvent.type(screen.getByLabelText('New password'), 'Quiet-Harbor-Signal-1907')
    await userEvent.type(screen.getByLabelText('Confirm new password'), 'Quiet-Harbor-Signal-1907')
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }))
    expect(await screen.findByText('Your current password is incorrect.')).toBeInTheDocument()
    expect(screen.getByLabelText('Current password')).toHaveAttribute('aria-invalid', 'true')
  })

  it('lists sessions and signs the others out', async () => {
    const sessions = [
      {
        id: '22222222-2222-4222-8222-222222222222',
        created_at: '2026-12-10T08:00:00+00:00',
        last_seen_at: '2026-12-10T09:00:00+00:00',
        expires_at: '2026-12-10T20:00:00+00:00',
        ip_address: '203.0.113.7',
        user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0',
        current: true,
      },
      {
        id: '33333333-3333-4333-8333-333333333333',
        created_at: '2026-12-09T08:00:00+00:00',
        last_seen_at: '2026-12-09T09:00:00+00:00',
        expires_at: '2026-12-09T20:00:00+00:00',
        ip_address: '198.51.100.4',
        user_agent: '<img src=x onerror=alert(1)> curl/8.9.1',
        current: false,
      },
    ]
    const fetchMock = signedInAs(profile(), {
      '/api/account/sessions': () => jsonResponse({ sessions }),
      '/api/account/sessions/revoke-others': () => jsonResponse({ revoked: 1 }),
    })
    const { container } = renderApp('/account/sessions', CHECKING)
    const table = await screen.findByRole('table', { name: 'Active sessions' })
    expect(within(table).getByText('Firefox on Windows')).toBeInTheDocument()
    expect(within(table).getByText('This session')).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()

    await userEvent.click(screen.getByRole('button', { name: 'Sign out other sessions' }))
    expect(await screen.findByText('Signed out 1 other session.')).toBeInTheDocument()
    expect(callsTo(fetchMock, '/api/account/sessions/revoke-others')[0].init?.method).toBe('POST')
  })

  it('treats signing out the current session as signing out', async () => {
    const current = {
      id: '22222222-2222-4222-8222-222222222222',
      created_at: '2026-12-10T08:00:00+00:00',
      last_seen_at: '2026-12-10T09:00:00+00:00',
      expires_at: '2026-12-10T20:00:00+00:00',
      ip_address: null,
      user_agent: null,
      current: true,
    }
    let signedIn = true
    mockApi({
      '/api/auth/session': () => (signedIn ? signedInSession(profile()) : signedOutSession()),
      '/api/account/sessions': () => jsonResponse({ sessions: [current] }),
      [`/api/account/sessions/${current.id}`]: () => {
        signedIn = false
        return jsonResponse({ revoked: 1, signed_out: true })
      },
    })
    renderApp('/account/sessions', CHECKING)
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out this session' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  })
})

describe('user management', () => {
  const layla = adminUser()

  function adminConsole(routes: Record<string, Handler> = {}) {
    return signedInAs(profile('admin'), {
      '/api/admin/users': () => jsonResponse({ count: 1, total: 1, offset: 0, limit: 25, results: [layla] }),
      [`/api/admin/users/${layla.id}`]: () => jsonResponse({ user: layla }),
      ...routes,
    })
  }

  async function openLayla() {
    const table = await screen.findByRole('table', { name: 'User accounts' })
    await userEvent.click(within(table).getByText('Layla Haddad'))
    return screen.findByRole('region', { name: 'Account actions' })
  }

  it('changes a role only after confirmation', async () => {
    const fetchMock = adminConsole({
      [`/api/admin/users/${layla.id}/role`]: () => jsonResponse({ user: { ...layla, role: 'analyst' } }),
    })
    renderApp('/admin/users', CHECKING)
    const actions = await openLayla()

    await userEvent.selectOptions(within(actions).getByLabelText('Role'), 'analyst')
    await userEvent.click(within(actions).getByRole('button', { name: 'Change role' }))
    expect(callsTo(fetchMock, `/api/admin/users/${layla.id}/role`)).toHaveLength(0)
    expect(within(actions).getByText(/Make Layla Haddad an Analyst\?/)).toBeInTheDocument()

    await userEvent.click(within(actions).getByRole('button', { name: 'Change role' }))
    expect(await within(actions).findByText('Role changed to Analyst.')).toBeInTheDocument()
    const [call] = callsTo(fetchMock, `/api/admin/users/${layla.id}/role`)
    expect(call.init?.method).toBe('PUT')
    expect(bodyOf(call.init)).toEqual({ role: 'analyst' })
    expect(headersOf(call.init)['X-CSRF-Token']).toBe(CSRF_TOKEN)
  })

  it("suspends after confirmation and shows the server's refusal when it says no", async () => {
    adminConsole({
      [`/api/admin/users/${layla.id}/suspend`]: () => errorResponse(409, 'CONFLICT', 'At least one active administrator must remain.'),
    })
    renderApp('/admin/users', CHECKING)
    const actions = await openLayla()
    await userEvent.click(within(actions).getByRole('button', { name: 'Suspend account' }))
    await userEvent.click(within(actions).getByRole('button', { name: 'Suspend' }))
    expect(await within(actions).findByRole('alert')).toHaveTextContent('At least one active administrator must remain.')
  })

  it('offers to unlock an account only while it is locked out', async () => {
    const locked = { ...layla, locked: true }
    const fetchMock = signedInAs(profile('admin'), {
      '/api/admin/users': () => jsonResponse({ count: 1, total: 1, offset: 0, limit: 25, results: [locked] }),
      [`/api/admin/users/${layla.id}`]: () => jsonResponse({ user: locked }),
      [`/api/admin/users/${layla.id}/reactivate`]: () => jsonResponse({ user: layla }),
    })
    renderApp('/admin/users', CHECKING)
    const actions = await openLayla()
    await userEvent.click(within(actions).getByRole('button', { name: 'Unlock sign-in' }))
    expect(await within(actions).findByText(/Sign-in unlocked\./)).toBeInTheDocument()
    const [call] = callsTo(fetchMock, `/api/admin/users/${layla.id}/reactivate`)
    expect(call.init?.method).toBe('POST')
    expect(headersOf(call.init)['X-CSRF-Token']).toBe(CSRF_TOKEN)
  })

  it("doesn't offer an unlock for an account that isn't locked", async () => {
    adminConsole()
    renderApp('/admin/users', CHECKING)
    const actions = await openLayla()
    expect(within(actions).getByRole('button', { name: 'Suspend account' })).toBeInTheDocument()
    expect(within(actions).queryByRole('button', { name: 'Unlock sign-in' })).not.toBeInTheDocument()
  })

  it("doesn't offer self-administration", async () => {
    const me = profile('admin')
    const self = adminUser({ id: me.id, email: me.email, display_name: null, role: 'admin' })
    signedInAs(me, {
      '/api/admin/users': () => jsonResponse({ count: 1, total: 1, offset: 0, limit: 25, results: [self] }),
      [`/api/admin/users/${me.id}`]: () => jsonResponse({ user: self }),
    })
    renderApp('/admin/users', CHECKING)
    const table = await screen.findByRole('table', { name: 'User accounts' })
    await userEvent.click(within(table).getByText(me.email))
    expect(await screen.findByText(/This is your account/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Suspend account' })).not.toBeInTheDocument()
  })
})

describe('audit log', () => {
  it('renders event details as text and filters by event', async () => {
    const event = {
      id: 7,
      occurred_at: '2026-12-10T09:00:00+00:00',
      action: 'user.role_changed',
      actor: { id: '00000000-0000-4000-8000-000000000003', email: 'admin@example.com' },
      target: { id: '11111111-1111-4111-8111-111111111111', email: 'layla@example.com' },
      request_id: 'req-audit-0001',
      ip_address: '203.0.113.7',
      details: { from: 'user', to: '<img src=x onerror=alert(1)>', via: 'api' },
    }
    const fetchMock = signedInAs(profile('admin'), {
      '/api/admin/audit': () => jsonResponse({ count: 1, total: 1, offset: 0, limit: 50, results: [event] }),
    })
    const { container } = renderApp('/admin/audit', CHECKING)
    const table = await screen.findByRole('table', { name: 'Audit events' })
    expect(within(table).getByText('user.role_changed')).toBeInTheDocument()
    expect(within(table).getByText('<img src=x onerror=alert(1)>')).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()

    await userEvent.selectOptions(screen.getByLabelText('Event'), 'auth.login_failed')
    await waitFor(() =>
      expect(callsTo(fetchMock, '/api/admin/audit').at(-1)?.url.searchParams.get('action')).toBe('auth.login_failed'),
    )
  })
})

describe('access control settings', () => {
  it('lets administrators close registration', async () => {
    const fetchMock = signedInAs(profile('admin'), {
      '/api/admin/settings': (_url, init) =>
        jsonResponse({ settings: { registration_open: init?.method !== 'PATCH' } }),
    })
    renderApp('/settings', CHECKING)
    await userEvent.click(await screen.findByRole('radio', { name: 'Closed' }))
    await waitFor(() => expect(callsTo(fetchMock, '/api/admin/settings').some(({ init }) => init?.method === 'PATCH')).toBe(true))
    const patch = callsTo(fetchMock, '/api/admin/settings').find(({ init }) => init?.method === 'PATCH')
    expect(bodyOf(patch?.init)).toEqual({ registration_open: false })
    expect(await screen.findByRole('radio', { name: 'Closed' })).toHaveAttribute('aria-checked', 'true')
  })

  it('is not shown to anyone else', async () => {
    signedInAs(profile('analyst'))
    renderApp('/settings', CHECKING)
    expect(await screen.findByText('Enabled — accounts with server-side sessions')).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Access control' })).not.toBeInTheDocument()
  })
})
