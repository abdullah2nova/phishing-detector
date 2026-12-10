import { Link } from 'react-router-dom'
import { useApiStatus } from '../../app/apiStatus'

const LABELS = {
  checking: 'Checking API…',
  online: 'API connected',
  offline: 'API unreachable',
} as const

/** Live backend connection state (GET /health). Links to Settings for details. */
export function ApiStatusIndicator({ compact = false }: { compact?: boolean }) {
  const { state, lastError } = useApiStatus()
  return (
    <Link
      to="/settings#backend"
      className={`api-status api-status--${state}`}
      title={lastError ?? LABELS[state]}
      aria-label={`${LABELS[state]}. Open backend settings.`}
      style={compact ? { width: 'auto' } : undefined}
    >
      <span className="api-status__dot" aria-hidden="true" />
      <span role="status" aria-live="polite">
        <span className="api-status__label">{LABELS[state]}</span>
      </span>
    </Link>
  )
}
