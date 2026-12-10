import { NavLink } from 'react-router-dom'
import { Icon } from '../ui/Icon'
import { ApiStatusIndicator } from './ApiStatusIndicator'
import { Brand } from './Brand'
import { NAV_ITEMS } from './navigation'

interface SidebarProps {
  open: boolean
  onNavigate: () => void
}

const SECTIONS = ['Monitor', 'Investigate', 'System'] as const

export function Sidebar({ open, onNavigate }: SidebarProps) {
  return (
    <aside id="sidebar" className={`sidebar${open ? ' sidebar--open' : ''}`} aria-label="Primary">
      <Brand />
      <nav className="nav" aria-label="Main navigation">
        {SECTIONS.map((section) => (
          <div key={section} className="nav">
            <p className="nav__section">{section}</p>
            {NAV_ITEMS.filter((item) => item.section === section).map((item) => (
              <NavLink key={item.to} to={item.to} end={item.to === '/'} className="nav__link" onClick={onNavigate}>
                <Icon name={item.icon} size={17} />
                {item.label}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      <div className="sidebar__footer">
        <ApiStatusIndicator />
        <div className="workspace-card">
          <span className="workspace-card__avatar" aria-hidden="true">
            <Icon name="user" size={15} />
          </span>
          <div>
            <p className="workspace-card__title">Local workspace</p>
            <p className="workspace-card__meta">No sign-in · single analyst</p>
          </div>
        </div>
      </div>
    </aside>
  )
}
