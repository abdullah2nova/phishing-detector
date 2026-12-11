import type { ReactNode } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { ForbiddenState, SignInDisabledState } from '../components/auth/AccessStates'
import { SessionCheckScreen } from '../components/layout/AuthLayout'
import type { Permission } from '../types/auth'
import { safeReturnPath } from '../utils/access'
import { accountsEnabled, useAuth } from './auth'

/*
 * Route guards decide what the console renders. They are a convenience, not
 * the control: every API endpoint enforces the same rules on the server.
 */

/** The console itself: signed-in users, or anyone in the local workspace. */
export function RequireSession() {
  const auth = useAuth()
  const location = useLocation()
  if (auth.status === 'loading') return <SessionCheckScreen />
  if (auth.status === 'signed-out') {
    // After an explicit sign-out the next person starts fresh at the dashboard.
    const state = auth.endedReason === 'logout' ? undefined : { from: `${location.pathname}${location.search}` }
    return <Navigate to="/login" replace state={state} />
  }
  return <Outlet />
}

/** Sign-in and registration: already signed in means there is nothing to do here. */
export function GuestOnly({ children }: { children: ReactNode }) {
  const auth = useAuth()
  const location = useLocation()
  if (auth.status === 'signed-in') {
    const from = (location.state as { from?: unknown } | null)?.from
    return <Navigate to={safeReturnPath(from)} replace />
  }
  return children
}

/** Pages about your own account exist only when the server has accounts. */
export function RequireAccounts() {
  const { status } = useAuth()
  return accountsEnabled(status) ? <Outlet /> : <SignInDisabledState />
}

export function RequirePermission({ permission, children }: { permission: Permission; children: ReactNode }) {
  const auth = useAuth()
  if (!accountsEnabled(auth.status)) return <SignInDisabledState />
  return auth.can(permission) ? children : <ForbiddenState />
}
