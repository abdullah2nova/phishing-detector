import type { IconName } from '../ui/Icon'

export interface NavItem {
  to: string
  label: string
  icon: IconName
  section: 'Monitor' | 'Investigate' | 'System'
}

export const NAV_ITEMS: readonly NavItem[] = [
  { to: '/', label: 'Dashboard', icon: 'dashboard', section: 'Monitor' },
  { to: '/reports', label: 'Threat Reports', icon: 'chart', section: 'Monitor' },
  { to: '/analyze', label: 'Message Analyzer', icon: 'message', section: 'Investigate' },
  { to: '/scan', label: 'URL Scanner', icon: 'link', section: 'Investigate' },
  { to: '/history', label: 'Analysis History', icon: 'history', section: 'Investigate' },
  { to: '/settings', label: 'Settings', icon: 'settings', section: 'System' },
]
