import type { Permission } from '../../types/auth'
import type { IconName } from '../ui/Icon'

export interface NavItem {
  to: string
  label: string
  icon: IconName
  section: 'Monitor' | 'Investigate' | 'Administration' | 'System'
  /** Shown only to signed-in users holding this permission. */
  permission?: Permission
}

export const NAV_SECTIONS = ['Monitor', 'Investigate', 'Administration', 'System'] as const

export const NAV_ITEMS: readonly NavItem[] = [
  { to: '/', label: 'Dashboard', icon: 'dashboard', section: 'Monitor' },
  { to: '/reports', label: 'Threat Reports', icon: 'chart', section: 'Monitor' },
  { to: '/analyze', label: 'Message Analyzer', icon: 'message', section: 'Investigate' },
  { to: '/scan', label: 'URL Scanner', icon: 'link', section: 'Investigate' },
  { to: '/history', label: 'Analysis History', icon: 'history', section: 'Investigate' },
  { to: '/admin/users', label: 'User Management', icon: 'users', section: 'Administration', permission: 'users:read' },
  { to: '/admin/audit', label: 'Audit Log', icon: 'file-text', section: 'Administration', permission: 'audit:read' },
  { to: '/settings', label: 'Settings', icon: 'settings', section: 'System' },
]

export interface AccountLink {
  to: string
  label: string
  icon: IconName
}

export const ACCOUNT_LINKS: readonly AccountLink[] = [
  { to: '/account', label: 'Profile', icon: 'user' },
  { to: '/account/security', label: 'Password & security', icon: 'key' },
  { to: '/account/sessions', label: 'Sessions', icon: 'monitor' },
]

/** Title for the page at `pathname`: the longest matching navigation entry wins. */
export function pageTitle(pathname: string): string | null {
  const candidates = [...NAV_ITEMS, ...ACCOUNT_LINKS].filter((item) =>
    item.to === '/' ? pathname === '/' : pathname === item.to || pathname.startsWith(`${item.to}/`),
  )
  candidates.sort((a, b) => b.to.length - a.to.length)
  return candidates[0]?.label ?? null
}
