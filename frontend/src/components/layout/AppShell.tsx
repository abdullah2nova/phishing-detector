import { useEffect, useRef, useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { Button } from '../ui/Button'
import { ApiStatusIndicator } from './ApiStatusIndicator'
import { Brand } from './Brand'
import { NAV_ITEMS } from './navigation'
import { Sidebar } from './Sidebar'

export function AppShell() {
  const [drawerOpen, setDrawerOpen] = useState(false)
  const location = useLocation()
  const mainRef = useRef<HTMLElement>(null)

  // Announce route changes: update the title and move focus to the content.
  useEffect(() => {
    const item = NAV_ITEMS.find((nav) =>
      nav.to === '/' ? location.pathname === '/' : location.pathname.startsWith(nav.to),
    )
    document.title = item ? `${item.label} · Phishing Guard` : 'Phishing Guard'
    mainRef.current?.focus({ preventScroll: true })
    window.scrollTo({ top: 0 })
  }, [location.pathname])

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
        Skip to content
      </a>
      <Sidebar open={drawerOpen} onNavigate={() => setDrawerOpen(false)} />
      {drawerOpen && (
        <button className="sidebar-backdrop" aria-label="Close navigation" onClick={() => setDrawerOpen(false)} />
      )}
      <div className="main">
        <header className="topbar">
          <Button
            variant="ghost"
            className="btn--icon"
            icon="menu"
            aria-label="Open navigation"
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
