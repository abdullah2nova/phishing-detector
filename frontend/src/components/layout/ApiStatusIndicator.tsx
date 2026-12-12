import { Link } from 'react-router-dom'
import { useApiStatus } from '../../app/apiStatus'
import { useI18n } from '../../i18n/i18n'
import { msg } from '../../i18n/i18n'

const LABELS = {
  checking: msg('Checking API…'),
  online: msg('API connected'),
  offline: msg('API unreachable'),
} as const

/** Live backend connection state (GET /health). Links to Settings for details. */
export function ApiStatusIndicator({ compact = false }: { compact?: boolean }) {
  const { state, lastError } = useApiStatus()
  const { t } = useI18n()
  const label = t(LABELS[state])
  return (
    <Link
      to="/settings#backend"
      className={`api-status api-status--${state}`}
      title={lastError ? t(lastError) : label}
      aria-label={t('{status}. Open backend settings.', { status: label })}
      style={compact ? { width: 'auto' } : undefined}
    >
      <span className="api-status__dot" aria-hidden="true" />
      <span role="status" aria-live="polite">
        <span className="api-status__label">{label}</span>
      </span>
    </Link>
  )
}
