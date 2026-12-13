import type { ReactNode } from 'react'
import { useI18n } from '../../i18n/i18n'
import { localizeError, type ApiError } from '../../services/api/errors'
import { Button } from './Button'
import { Icon, type IconName } from './Icon'

export function LoadingState({ label, compact = false }: { label?: string; compact?: boolean }) {
  const { t } = useI18n()
  return (
    <div className={`state${compact ? ' state--compact' : ''}`} role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{label ?? t('Loading…')}</span>
    </div>
  )
}

export function SkeletonRows({ rows = 4, label }: { rows?: number; label?: string }) {
  const { t } = useI18n()
  return (
    <div className="stack stack--sm" style={{ padding: 'var(--space-5)' }} role="status" aria-label={label ?? t('Loading')}>
      {Array.from({ length: rows }, (_, index) => (
        <span key={index} className="skeleton" style={{ height: 18, width: `${92 - index * 9}%` }} />
      ))}
    </div>
  )
}

interface EmptyStateProps {
  icon?: IconName
  title: string
  children?: ReactNode
  action?: ReactNode
  compact?: boolean
}

export function EmptyState({ icon = 'inbox', title, children, action, compact = false }: EmptyStateProps) {
  return (
    <div className={`state${compact ? ' state--compact' : ''}`}>
      <span className="state__icon">
        <Icon name={icon} size={20} />
      </span>
      <p className="state__title">{title}</p>
      {children && <div className="state__body">{children}</div>}
      {action}
    </div>
  )
}

interface ErrorStateProps {
  error: ApiError
  title?: string
  onRetry?: () => void
  compact?: boolean
}

/** Renders a user-safe API error with its request ID for log correlation. */
export function ErrorState({ error, title, onRetry, compact = false }: ErrorStateProps) {
  const i18n = useI18n()
  const { t } = i18n
  const heading =
    title ??
    t(error.kind === 'network' ? 'Backend unreachable' : error.kind === 'timeout' ? 'Request timed out' : 'Request failed')
  return (
    <div className={`state state--error${compact ? ' state--compact' : ''}`} role="alert">
      <span className="state__icon">
        <Icon name="alert" size={20} />
      </span>
      <p className="state__title">{heading}</p>
      <p className="state__body">{localizeError(error, i18n)}</p>
      {error.requestId && (
        <p className="state__meta">
          {t('Request ID')} <code>{error.requestId}</code>
        </p>
      )}
      {onRetry && (
        <Button variant="secondary" size="sm" icon="refresh" onClick={onRetry}>
          {t('Try again')}
        </Button>
      )}
    </div>
  )
}

/** Shown when history/stats endpoints are switched off by server configuration. */
export function HistoryDisabledState() {
  const { t } = useI18n()
  return (
    <EmptyState icon="lock" title={t('History is disabled on this server')}>
      {t('The API is running with {setting} turned off (the production default), so stored analyses and statistics are not exposed. Analysis itself still works.', { setting: 'ENABLE_HISTORY_ENDPOINTS' })}
    </EmptyState>
  )
}
