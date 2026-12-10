import { render } from '@testing-library/react'
import type { ReactElement } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { ApiStatusProvider } from '../app/ApiStatusProvider'
import { AppRoutes } from '../app/App'
import { PreferencesProvider } from '../app/PreferencesProvider'

export function renderWithProviders(ui: ReactElement, route = '/') {
  return render(
    <PreferencesProvider>
      <ApiStatusProvider>
        <MemoryRouter initialEntries={[route]}>{ui}</MemoryRouter>
      </ApiStatusProvider>
    </PreferencesProvider>,
  )
}

export function renderApp(route = '/') {
  return renderWithProviders(<AppRoutes />, route)
}
