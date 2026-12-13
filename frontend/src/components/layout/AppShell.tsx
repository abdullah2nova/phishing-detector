import { useEffect, useRef, useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { useI18n } from '../../i18n/i18n'
import { Button } from '../ui/Button'
import { ApiStatusIndicator } from './ApiStatusIndicator'
import { Brand } from './Brand'
import { pageTitle } from './navigation'
import { Sidebar } from './Sidebar'

export function AppShell() {
  const [drawerOpen, setDrawerOpen] = useState(false)
  const location = useLocation()
  const mainRef = useRef<HTMLElement>(null)
  const { t } = useI18n()

  // Announce route changes: move focus to the content.
  useEffect(() => {
    mainRef.current?.focus({ preventScroll: true })
    window.scrollTo({ top: 0 })
  }, [location.pathname])

  // The document title follows the page and the interface language.
  useEffect(() => {
    const title = pageTitle(location.pathname)
    document.title = title ? `${t(title)} · Phishing Guard` : 'Phishing Guard'
  }, [location.pathname, t])

  useEffect(() => {
    if (!drawerOpen) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setDrawerOpen(false)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [drawerOpen])

  return (
    <div className="shell">
      <a className="skip-link" href="#main-content">
        {t('Skip to content')}
      </a>
      <Sidebar open={drawerOpen} onNavigate={() => setDrawerOpen(false)} />
      {drawerOpen && (
        <button className="sidebar-backdrop" aria-label={t('Close navigation')} onClick={() => setDrawerOpen(false)} />
      )}
      <div className="main">
        <header className="topbar">
          <Button
            variant="ghost"
            className="btn--icon"
            icon="menu"
            aria-label={t('Open navigation')}
            aria-controls="sidebar"
            aria-expanded={drawerOpen}
            onClick={() => setDrawerOpen(true)}
          />
          <Brand />
          <div className="topbar__status">
            <ApiStatusIndicator compact />
          </div>
        </header>
        <main id="main-content" className="content" ref={mainRef} tabIndex={-1}>
          <Outlet />
        </main>
      </div>
    </div>
  )
}
