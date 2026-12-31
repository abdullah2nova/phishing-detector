import { NavLink } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { useI18n } from '../../i18n/i18n'
import { Icon } from '../ui/Icon'
import { AccountCard, LocalWorkspaceCard } from './AccountCard'
import { ApiStatusIndicator } from './ApiStatusIndicator'
import { Brand } from './Brand'
import { NAV_ITEMS, NAV_SECTIONS } from './navigation'

interface SidebarProps {
  open: boolean
  onNavigate: () => void
}

export function Sidebar({ open, onNavigate }: SidebarProps) {
  const auth = useAuth()
  const { t } = useI18n()
  // Hiding a link is cosmetic; the admin API refuses non-admins regardless.
  const visible = NAV_ITEMS.filter((item) => (!item.permission || auth.can(item.permission)) && (!item.requiresSoc || auth.config?.soc_enabled))

  return (
    <aside id="sidebar" className={`sidebar${open ? ' sidebar--open' : ''}`} aria-label={t('Primary')}>
      <Brand />
      <nav className="nav" aria-label={t('Main navigation')}>
        {NAV_SECTIONS.map((section) => {
          const items = visible.filter((item) => item.section === section)
          if (items.length === 0) return null
          return (
            <div key={section} className="nav">
              <p className="nav__section">{t(section)}</p>
              {items.map((item) => (
                <NavLink key={item.to} to={item.to} end={item.to === '/'} className="nav__link" onClick={onNavigate}>
                  <Icon name={item.icon} size={17} />
                  {t(item.label)}
                </NavLink>
              ))}
            </div>
          )
        })}
      </nav>
      <div className="sidebar__footer">
        <ApiStatusIndicator />
        {auth.status === 'signed-in' && auth.user ? (
          <AccountCard user={auth.user} onNavigate={onNavigate} />
        ) : auth.status === 'local' ? (
          <LocalWorkspaceCard />
        ) : (
          <div className="workspace-card">
            <div>
              <p className="workspace-card__title">{t('Sign-in status unknown')}</p>
              <p className="workspace-card__meta">{t('Waiting for the API to answer')}</p>
            </div>
          </div>
        )}
      </div>
    </aside>
  )
}
