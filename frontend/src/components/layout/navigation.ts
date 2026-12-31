import type { Permission } from '../../types/auth'
import type { IconName } from '../ui/Icon'
import { msg } from '../../i18n/i18n'

export interface NavItem {
  to: string
  label: string
  icon: IconName
  section: 'Monitor' | 'Investigate' | 'Administration' | 'System'
  /** Shown only to signed-in users holding this permission. */
  permission?: Permission
  requiresSoc?: boolean
}

export const NAV_SECTIONS = [msg('Monitor'), msg('Investigate'), msg('Administration'), msg('System')] as const

export const NAV_ITEMS: readonly NavItem[] = [
  { to: '/', label: msg('Dashboard'), icon: 'dashboard', section: msg('Monitor') },
  { to: '/reports', label: msg('Threat Reports'), icon: 'chart', section: msg('Monitor') },
  { to: '/analyze', label: msg('Message Analyzer'), icon: 'message', section: msg('Investigate') },
  { to: '/scan', label: msg('URL Scanner'), icon: 'link', section: msg('Investigate') },
  { to: '/incidents', label: msg('Security Incidents'), icon: 'file-text', section: msg('Investigate'), permission: 'incident:read', requiresSoc: true },
  { to: '/history', label: msg('Analysis History'), icon: 'history', section: msg('Investigate') },
  { to: '/demo', label: msg('Guided demo'), icon: 'sparkle', section: msg('Investigate') },
  { to: '/admin/users', label: msg('User Management'), icon: 'users', section: msg('Administration'), permission: 'users:read' },
  { to: '/admin/audit', label: msg('Audit Log'), icon: 'file-text', section: msg('Administration'), permission: 'audit:read' },
  { to: '/settings', label: msg('Settings'), icon: 'settings', section: msg('System') },
]

export interface AccountLink {
  to: string
  label: string
  icon: IconName
}

export const ACCOUNT_LINKS: readonly AccountLink[] = [
  { to: '/account', label: msg('Profile'), icon: 'user' },
  { to: '/account/security', label: msg('Password & security'), icon: 'key' },
  { to: '/account/sessions', label: msg('Sessions'), icon: 'monitor' },
]

/** Title for the page at `pathname`: the longest matching navigation entry wins. */
export function pageTitle(pathname: string): string | null {
  const candidates = [...NAV_ITEMS, ...ACCOUNT_LINKS].filter((item) =>
    item.to === '/' ? pathname === '/' : pathname === item.to || pathname.startsWith(`${item.to}/`),
  )
  candidates.sort((a, b) => b.to.length - a.to.length)
  return candidates[0]?.label ?? null
}
