import { render } from '@testing-library/react'
import type { ReactElement } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { ApiStatusProvider } from '../app/ApiStatusProvider'
import { AppRoutes } from '../app/App'
import type { AuthState } from '../app/auth'
import { AuthProvider } from '../app/AuthProvider'
import { PreferencesProvider } from '../app/PreferencesProvider'
import { SamplesProvider } from '../app/SamplesProvider'

/**
 * Most tests exercise the local workspace, so the auth state starts there
 * (matching mockApi's default session answer). Tests of sign-in pass
 * `{ status: 'loading' }` to go through the real session check instead.
 */
const LOCAL_AUTH: Partial<AuthState> = { status: 'local' }

export function renderWithProviders(ui: ReactElement, route = '/', auth: Partial<AuthState> = LOCAL_AUTH) {
  return render(
    <PreferencesProvider>
      <ApiStatusProvider>
        <AuthProvider initialState={auth}>
          <SamplesProvider>
            <MemoryRouter initialEntries={[route]}>{ui}</MemoryRouter>
          </SamplesProvider>
        </AuthProvider>
      </ApiStatusProvider>
    </PreferencesProvider>,
  )
}

export function renderApp(route = '/', auth?: Partial<AuthState>) {
  return renderWithProviders(<AppRoutes />, route, auth)
}
