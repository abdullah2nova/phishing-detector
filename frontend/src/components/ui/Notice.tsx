import type { ReactNode } from 'react'
import { Icon, type IconName } from './Icon'

interface NoticeProps {
  tone?: 'neutral' | 'info' | 'warning' | 'danger'
  icon?: IconName
  children: ReactNode
  role?: 'status' | 'alert' | 'note'
}

export function Notice({ tone = 'neutral', icon, children, role = 'note' }: NoticeProps) {
  const fallbackIcon: IconName = tone === 'danger' ? 'shield-alert' : tone === 'warning' ? 'alert' : 'info'
  return (
    <div className={`notice notice--${tone}`} role={role}>
      <Icon name={icon ?? fallbackIcon} />
      <div>{children}</div>
    </div>
  )
}
