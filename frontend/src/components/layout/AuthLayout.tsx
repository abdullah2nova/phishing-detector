import { useEffect, useRef } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { API_BASE_URL } from '../../services/api/client'
import { AuthPanel } from '../auth/AuthPanel'
import { Button } from '../ui/Button'
import { Notice } from '../ui/Notice'
import { LoadingState } from '../ui/StateViews'
import { Brand } from './Brand'

const TITLES: Record<string, string> = {
  '/login': 'Sign in',
  '/register': 'Create account',
  '/forgot-password': 'Forgot password',
  '/reset-password': 'Choose a new password',
  '/verify-email': 'Confirm email',
}

/** Session cookies are same-origin; a console pointed elsewhere can't sign in. */
function apiIsCrossOrigin(): boolean {
  if (!API_BASE_URL) return false
  try {
    return new URL(API_BASE_URL).origin !== window.location.origin
  } catch {
    return false
  }
}

/** Frame for the signed-out pages: brand, one panel, nothing else. */
export function AuthLayout() {
  const auth = useAuth()
  const location = useLocation()
  const mainRef = useRef<HTMLElement>(null)

  useEffect(() => {
    const title = TITLES[location.pathname]
    document.title = title ? `${title} · Phishing Guard` : 'Phishing Guard'
    mainRef.current?.focus({ preventScroll: true })
  }, [location.pathname])

  // No accounts on this server: there is nothing to sign in to.
  if (auth.status === 'local') return <Navigate to="/" replace />

  return (
    <div className="auth-layout">
      <main id="main-content" className="auth-layout__main" ref={mainRef} tabIndex={-1}>
        <Brand />
        {auth.status === 'loading' ? (
          <LoadingState label="Checking your session…" />
        ) : auth.status === 'unavailable' ? (
          <AuthPanel title="Can't reach Phishing Guard" description="The API did not answer the session check.">
            <Button variant="primary" icon="refresh" onClick={() => void auth.refresh()}>
              Try again
            </Button>
          </AuthPanel>
        ) : (
          <>
            {apiIsCrossOrigin() && (
              <Notice tone="warning">
                This console calls an API on another origin. Sign-in cookies only work when the console and the API
                are served from the same origin.
              </Notice>
            )}
            <Outlet />
          </>
        )}
      </main>
      <footer className="auth-layout__footer">Server-side sessions · HttpOnly cookie · CSRF-protected</footer>
    </div>
  )
}

/** Shown while the first session check is in flight. */
export function SessionCheckScreen() {
  return (
    <div className="auth-layout">
      <main className="auth-layout__main">
        <Brand />
        <LoadingState label="Checking your session…" />
      </main>
    </div>
  )
}
