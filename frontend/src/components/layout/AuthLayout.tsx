import { useEffect, useRef } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { msg, useI18n } from '../../i18n/i18n'
import { API_BASE_URL } from '../../services/api/client'
import { AuthPanel } from '../auth/AuthPanel'
import { Button } from '../ui/Button'
import { Notice } from '../ui/Notice'
import { LoadingState } from '../ui/StateViews'
import { Brand } from './Brand'

const TITLES: Record<string, string> = {
  '/login': msg('Sign in'),
  '/register': msg('Create account'),
  '/forgot-password': msg('Forgot password'),
  '/reset-password': msg('Choose a new password'),
  '/verify-email': msg('Confirm email'),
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
  const { t } = useI18n()

  useEffect(() => {
    mainRef.current?.focus({ preventScroll: true })
  }, [location.pathname])

  useEffect(() => {
    const title = TITLES[location.pathname]
    document.title = title ? `${t(title)} · Phishing Guard` : 'Phishing Guard'
  }, [location.pathname, t])

  // No accounts on this server: there is nothing to sign in to.
  if (auth.status === 'local') return <Navigate to="/" replace />

  return (
    <div className="auth-layout">
      <main id="main-content" className="auth-layout__main" ref={mainRef} tabIndex={-1}>
        <Brand />
        {auth.status === 'loading' ? (
          <LoadingState label={t('Checking your session…')} />
        ) : auth.status === 'unavailable' ? (
          <AuthPanel title={t("Can't reach Phishing Guard")} description={t('The API did not answer the session check.')}>
            <Button variant="primary" icon="refresh" onClick={() => void auth.refresh()}>
              {t('Try again')}
            </Button>
          </AuthPanel>
        ) : (
          <>
            {apiIsCrossOrigin() && (
              <Notice tone="warning">
                {t(
                  'This console calls an API on another origin. Sign-in cookies only work when the console and the API are served from the same origin.',
                )}
              </Notice>
            )}
            <Outlet />
          </>
        )}
      </main>
      <footer className="auth-layout__footer">{t('Server-side sessions · HttpOnly cookie · CSRF-protected')}</footer>
    </div>
  )
}

/** Shown while the first session check is in flight. */
export function SessionCheckScreen() {
  const { t } = useI18n()
  return (
    <div className="auth-layout">
      <main className="auth-layout__main">
        <Brand />
        <LoadingState label={t('Checking your session…')} />
      </main>
    </div>
  )
}
