import type { AdminUser, Role } from '../../types/auth'
import { ROLE_LABELS } from '../../utils/access'
import { Icon } from '../ui/Icon'

/** Role as text; administrators get the accent outline so they stand out in lists. */
export function RoleBadge({ role }: { role: Role }) {
  return (
    <span className={`badge${role === 'admin' ? ' badge--accent' : ''}`}>
      {role === 'admin' && <Icon name="shield-check" size={12} />}
      {ROLE_LABELS[role]}
    </span>
  )
}

/** Account state for administrators: suspended, temporarily locked, unconfirmed. */
export function AccountStateBadges({ user }: { user: Pick<AdminUser, 'status' | 'locked' | 'email_verified'> }) {
  return (
    <span className="row" style={{ gap: 'var(--space-1)' }}>
      {user.status === 'suspended' ? (
        <span className="badge badge--danger">
          <Icon name="lock" size={12} />
          Suspended
        </span>
      ) : (
        <span className="badge">Active</span>
      )}
      {user.locked && (
        <span className="badge badge--warning" title="Too many failed sign-ins; unlocks automatically">
          <Icon name="alert" size={12} />
          Locked
        </span>
      )}
      {!user.email_verified && <span className="badge badge--muted">Unconfirmed email</span>}
    </span>
  )
}
