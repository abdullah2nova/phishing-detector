import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useLocation } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import { AppRoutes } from '../app/App'
import {
  CSRF_TOKEN,
  LINK_TOKEN,
  headersOf,
  profile,
  signedInResponse,
  signedInSession,
  signedOutSession,
} from './authFixtures'
import { statsFixture } from './fixtures'
import { errorResponse, jsonResponse, mockApi } from './http'
import { renderApp, renderWithProviders } from './render'

const emptyHistory = { count: 0, total: 0, offset: 0, limit: 25, results: [] }
const CHECKING = { status: 'loading' } as const
const PASSWORD = 'Tangerine-Orbit-Lantern-58'

/** Console data endpoints, for whichever page a test lands on. */
const consoleRoutes = {
  '/api/stats': () => jsonResponse(statsFixture()),
  '/api/history': () => jsonResponse(emptyHistory),
}

function requestsTo(fetchMock: ReturnType<typeof mockApi>, pathname: string) {
  return fetchMock.mock.calls.filter(([input]) => new URL(String(input), 'http://localhost').pathname === pathname)
}

function LocationProbe() {
  const location = useLocation()
  return <output data-testid="location">{`${location.pathname}${location.hash}`}</output>
}

async function signInAs(email: string, password = PASSWORD) {
  await userEvent.type(await screen.findByLabelText('Email'), email)
  await userEvent.type(screen.getByLabelText('Password'), password)
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
}

describe('sign-in', () => {
  it('sends signed-out visitors to sign in, then back to the page they asked for', async () => {
    const user = profile('user', { display_name: 'Layla Haddad' })
    let signedIn = false
    const fetchMock = mockApi({
      ...consoleRoutes,
      '/api/auth/session': () => (signedIn ? signedInSession(user) : signedOutSession()),
      '/api/auth/login': () => {
        signedIn = true
        return signedInResponse(user)
      },
    })
    renderApp('/history', CHECKING)

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    await signInAs('Layla@Example.com ')

    expect(await screen.findByRole('heading', { name: 'Analysis History' })).toBeInTheDocument()
    expect(screen.getByText('Layla Haddad')).toBeInTheDocument()
    const [, login] = requestsTo(fetchMock, '/api/auth/login')[0]
    expect(JSON.parse(String(login?.body))).toEqual({ email: 'Layla@Example.com', password: PASSWORD })
    // Once signed in, data requests carry the session cookie.
    await waitFor(() => {
      const [, history] = requestsTo(fetchMock, '/api/history').at(-1) ?? []
      expect(history?.credentials).toBe('same-origin')
    })
  })

  it("shows the server's generic message when credentials are wrong", async () => {
    mockApi({
      '/api/auth/session': () => signedOutSession(),
      '/api/auth/login': () => errorResponse(401, 'INVALID_CREDENTIALS', 'Email or password is incorrect.'),
    })
    renderApp('/login', CHECKING)
    await signInAs('nobody@example.com', 'wrong password here')
    expect(await screen.findByRole('alert')).toHaveTextContent('Email or password is incorrect.')
    expect(screen.getByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  })

  it('checks the form before calling the API', async () => {
    const fetchMock = mockApi({ '/api/auth/session': () => signedOutSession() })
    renderApp('/login', CHECKING)
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in' }))
    expect(screen.getByText('Enter your email address.')).toBeInTheDocument()
    expect(screen.getByText('Enter your password.')).toBeInTheDocument()
    expect(requestsTo(fetchMock, '/api/auth/login')).toHaveLength(0)
  })

  it('redirects to the dashboard when the server has no accounts', async () => {
    mockApi(consoleRoutes)
    renderApp('/login', CHECKING)
    expect(await screen.findByRole('heading', { name: 'Security overview' })).toBeInTheDocument()
    expect(screen.getByText('Local workspace')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'User Management' })).not.toBeInTheDocument()
  })

  it('offers a retry when the session check cannot reach the API', async () => {
    mockApi({
      '/api/auth/session': () => {
        throw new TypeError('Failed to fetch')
      },
    })
    renderApp('/login', CHECKING)
    expect(await screen.findByRole('heading', { name: "Can't reach Phishing Guard" })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })
})

describe('sessions', () => {
  it('signs out on the server, sending the CSRF token', async () => {
    let signedIn = true
    const fetchMock = mockApi({
      ...consoleRoutes,
      '/api/auth/session': () => (signedIn ? signedInSession(profile()) : signedOutSession()),
      '/api/auth/logout': () => {
        signedIn = false
        return jsonResponse({ authenticated: false })
      },
    })
    renderApp('/', CHECKING)
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }))

    expect(await screen.findByText("You've signed out.")).toBeInTheDocument()
    const [, logout] = requestsTo(fetchMock, '/api/auth/logout')[0]
    expect(logout?.method).toBe('POST')
    expect(headersOf(logout)['X-CSRF-Token']).toBe(CSRF_TOKEN)
  })

  it('returns to sign-in when the server says the session has ended', async () => {
    let signedIn = true
    mockApi({
      '/api/stats': () => jsonResponse(statsFixture()),
      '/api/auth/session': () => (signedIn ? signedInSession(profile()) : signedOutSession()),
      '/api/history': () => {
        signedIn = false
        return errorResponse(401, 'AUTH_REQUIRED', 'Sign in to continue.')
      },
    })
    renderApp('/history', CHECKING)
    expect(await screen.findByText('Your session ended. Sign in again to continue.')).toBeInTheDocument()
  })
})

describe('registration', () => {
  async function fillRegistration(password = PASSWORD, confirmation = password) {
    await userEvent.type(await screen.findByLabelText('Display name'), 'ليلى حداد')
    await userEvent.type(screen.getByLabelText('Email'), 'layla@example.com')
    await userEvent.type(screen.getByLabelText('Password'), password)
    await userEvent.type(screen.getByLabelText('Confirm password'), confirmation)
    await userEvent.click(screen.getByRole('button', { name: 'Create account' }))
  }

  it('catches short and mismatched passwords before calling the API', async () => {
    const fetchMock = mockApi({ '/api/auth/session': () => signedOutSession() })
    renderApp('/register', CHECKING)
    await fillRegistration('short', 'different')
    expect(screen.getByText('Use at least 12 characters.')).toBeInTheDocument()
    expect(screen.getByText("The passwords don't match.")).toBeInTheDocument()
    expect(requestsTo(fetchMock, '/api/auth/register')).toHaveLength(0)
  })

  it('signs straight in when the server creates the session, and never asks for a role', async () => {
    const user = profile('user', { email: 'layla@example.com', display_name: 'ليلى حداد' })
    const fetchMock = mockApi({
      ...consoleRoutes,
      '/api/auth/session': () => signedOutSession(),
      '/api/auth/register': () => signedInResponse(user, CSRF_TOKEN, 201),
    })
    renderApp('/register', CHECKING)
    await fillRegistration()

    expect(await screen.findByRole('heading', { name: 'Security overview' })).toBeInTheDocument()
    const [, init] = requestsTo(fetchMock, '/api/auth/register')[0]
    expect(Object.keys(JSON.parse(String(init?.body))).sort()).toEqual(['display_name', 'email', 'password'])
  })

  it('gives the same "check your inbox" answer when email confirmation is in use', async () => {
    mockApi({
      '/api/auth/session': () => signedOutSession({ email_enabled: true }),
      '/api/auth/register': () =>
        jsonResponse({ status: 'check_email', message: "Check your inbox. If this address can be registered, we've emailed the next step." }, 202),
    })
    renderApp('/register', CHECKING)
    await fillRegistration()
    expect(await screen.findByRole('heading', { name: 'Check your inbox' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('If this address can be registered')
  })

  it('explains when registration is closed', async () => {
    mockApi({ '/api/auth/session': () => signedOutSession({ registration_open: false }) })
    renderApp('/register', CHECKING)
    expect(await screen.findByRole('heading', { name: 'Registration is closed' })).toBeInTheDocument()
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument()
  })
})

describe('password recovery', () => {
  it('says plainly that no email can be sent when no provider is configured', async () => {
    const fetchMock = mockApi({ '/api/auth/session': () => signedOutSession({ email_enabled: false }) })
    renderApp('/forgot-password', CHECKING)
    expect(await screen.findByText(/reset links can't be sent/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Send reset link' })).not.toBeInTheDocument()
    expect(requestsTo(fetchMock, '/api/auth/password/forgot')).toHaveLength(0)
  })

  it('answers every reset request the same way', async () => {
    const fetchMock = mockApi({
      '/api/auth/session': () => signedOutSession({ email_enabled: true }),
      '/api/auth/password/forgot': () =>
        jsonResponse({ status: 'check_email', message: 'If an account exists for that address, a reset link is on its way.' }, 202),
    })
    renderApp('/forgot-password', CHECKING)
    await userEvent.type(await screen.findByLabelText('Email'), 'someone@example.com')
    await userEvent.click(screen.getByRole('button', { name: 'Send reset link' }))
    expect(await screen.findByText(/If an account exists for that address/)).toBeInTheDocument()
    expect(JSON.parse(String(requestsTo(fetchMock, '/api/auth/password/forgot')[0][1]?.body))).toEqual({
      email: 'someone@example.com',
    })
  })

  it('takes the token from the link fragment, clears it from the address bar, and resets', async () => {
    const fetchMock = mockApi({
      '/api/auth/session': () => signedOutSession(),
      '/api/auth/password/reset': () =>
        jsonResponse({ status: 'password_reset', message: 'Your password was updated and every session was signed out.' }),
    })
    renderWithProviders(
      <>
        <AppRoutes />
        <LocationProbe />
      </>,
      `/reset-password#token=${LINK_TOKEN}`,
      CHECKING,
    )
    await userEvent.type(await screen.findByLabelText('New password'), PASSWORD)
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/reset-password$/)
    await userEvent.type(screen.getByLabelText('Confirm new password'), PASSWORD)
    await userEvent.click(screen.getByRole('button', { name: 'Save new password' }))

    expect(await screen.findByRole('heading', { name: 'Password updated' })).toBeInTheDocument()
    expect(JSON.parse(String(requestsTo(fetchMock, '/api/auth/password/reset')[0][1]?.body))).toEqual({
      token: LINK_TOKEN,
      password: PASSWORD,
    })
  })

  it('reports a used or expired link without hiding the form', async () => {
    mockApi({
      '/api/auth/session': () => signedOutSession(),
      '/api/auth/password/reset': () => errorResponse(400, 'INVALID_TOKEN', 'This link is invalid or has expired.'),
    })
    renderApp(`/reset-password#token=${LINK_TOKEN}`, CHECKING)
    await userEvent.type(await screen.findByLabelText('New password'), PASSWORD)
    await userEvent.type(screen.getByLabelText('Confirm new password'), PASSWORD)
    await userEvent.click(screen.getByRole('button', { name: 'Save new password' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('This link is invalid or has expired.')
    expect(screen.getByRole('link', { name: 'Request a new link' })).toBeInTheDocument()
  })

  it('refuses to show a form for a link without a token', async () => {
    mockApi({ '/api/auth/session': () => signedOutSession() })
    renderApp('/reset-password', CHECKING)
    expect(await screen.findByRole('heading', { name: 'This reset link is incomplete' })).toBeInTheDocument()
  })
})

describe('email confirmation', () => {
  it('confirms only after a click, so link scanners cannot spend the token', async () => {
    const fetchMock = mockApi({
      '/api/auth/session': () => signedOutSession({ email_enabled: true }),
      '/api/auth/email/verify': () => jsonResponse({ status: 'verified', message: 'Email address confirmed.' }),
    })
    renderApp(`/verify-email#token=${LINK_TOKEN}`, CHECKING)
    const confirm = await screen.findByRole('button', { name: 'Confirm email' })
    expect(requestsTo(fetchMock, '/api/auth/email/verify')).toHaveLength(0)

    await userEvent.click(confirm)
    expect(await screen.findByRole('heading', { name: 'Email confirmed' })).toBeInTheDocument()
    expect(JSON.parse(String(requestsTo(fetchMock, '/api/auth/email/verify')[0][1]?.body))).toEqual({ token: LINK_TOKEN })
  })

  it('offers a fresh link when there is no token', async () => {
    mockApi({ '/api/auth/session': () => signedOutSession({ email_enabled: true }) })
    renderApp('/verify-email', CHECKING)
    const form = (await screen.findByRole('button', { name: 'Send a new link' })).closest('form') as HTMLElement
    expect(within(form).getByLabelText('Email')).toBeInTheDocument()
  })
})
