import { useId, useState } from 'react'
import { Link } from 'react-router-dom'
import { displayNameOf, useAuth } from '../../app/auth'
import { useApiMutation } from '../../hooks/useApiMutation'
import { useApiQuery } from '../../hooks/useApiQuery'
import { changeUserRole, getUser, reactivateUser, revokeUserSessions, suspendUser } from '../../services/api/auth'
import { ROLES, type AdminUser, type Role } from '../../types/auth'
import { ROLE_DESCRIPTIONS, ROLE_LABELS } from '../../utils/access'
import { formatNumber } from '../../utils/format'
import { plural } from '../../utils/plural'
import { FormError } from '../auth/AuthPanel'
import { AccountStateBadges, RoleBadge } from '../auth/badges'
import { Button } from '../ui/Button'
import { Card } from '../ui/Card'
import { ConfirmButton } from '../ui/ConfirmButton'
import { Notice } from '../ui/Notice'
import { ErrorState, LoadingState } from '../ui/StateViews'
import { Timestamp } from '../ui/Timestamp'

type UserAction =
  | { kind: 'role'; role: Role }
  | { kind: 'suspend' }
  | { kind: 'reactivate' }
  | { kind: 'unlock' }
  | { kind: 'revoke' }

interface UserDetailPanelProps {
  userId: string
  onClose: () => void
  /** Something changed: refresh the list as well. */
  onChanged: () => void
}

/** One account, fetched fresh, with the actions the current admin may take. */
export function UserDetailPanel({ userId, onClose, onChanged }: UserDetailPanelProps) {
  const detail = useApiQuery(`admin-user:${userId}`, (signal) => getUser(userId, signal))
  const user = detail.data?.user

  return (
    <Card
      title="Details"
      actions={
        <Button variant="ghost" size="sm" icon="x" onClick={onClose}>
          Close
        </Button>
      }
    >
      {detail.error ? (
        <ErrorState compact error={detail.error} onRetry={detail.reload} />
      ) : !user ? (
        <LoadingState compact label="Loading account…" />
      ) : (
        <div className="stack">
          <div>
            <p className="detail-title">
              <bdi>{displayNameOf(user)}</bdi>
            </p>
            <div className="row" style={{ marginTop: 'var(--space-2)', gap: 'var(--space-1)' }}>
              <RoleBadge role={user.role} />
              <AccountStateBadges user={user} />
            </div>
          </div>
          <dl className="kv">
            <dt>Email</dt>
            <dd>
              <bdi>{user.email}</bdi>
            </dd>
            <dt>Active sessions</dt>
            <dd className="tabular">{formatNumber(user.active_sessions)}</dd>
            <dt>Last sign-in</dt>
            <dd>{user.last_login_at ? <Timestamp iso={user.last_login_at} /> : 'Never'}</dd>
            <dt>Created</dt>
            <dd>
              <Timestamp iso={user.created_at} />
            </dd>
            <dt>User ID</dt>
            <dd className="mono subtle">{user.id}</dd>
          </dl>
          <UserActions
            user={user}
            onChanged={() => {
              detail.reload()
              onChanged()
            }}
          />
          <Link to={`/admin/audit?user=${encodeURIComponent(user.id)}`}>View this account's audit trail</Link>
        </div>
      )}
    </Card>
  )
}

function UserActions({ user, onChanged }: { user: AdminUser; onChanged: () => void }) {
  const auth = useAuth()
  const roleSelectId = useId()
  const [role, setRole] = useState<Role>(user.role)
  const action = useApiMutation(async (op: UserAction, signal): Promise<string> => {
    let message: string
    if (op.kind === 'role') {
      await changeUserRole(user.id, op.role, signal)
      message = `Role changed to ${ROLE_LABELS[op.role]}.`
    } else if (op.kind === 'suspend') {
      await suspendUser(user.id, signal)
      message = 'Account suspended. Every session it had was signed out.'
    } else if (op.kind === 'reactivate' || op.kind === 'unlock') {
      // One endpoint lifts both a suspension and a sign-in lockout.
      await reactivateUser(user.id, signal)
      message = op.kind === 'unlock' ? 'Sign-in unlocked. They can try their password again now.' : 'Account reactivated.'
    } else {
      const result = await revokeUserSessions(user.id, signal)
      message = `Signed out ${formatNumber(result.revoked)} ${plural(result.revoked, 'session')}.`
    }
    onChanged()
    return message
  })
  const canManage = auth.can('users:manage')
  const canRevoke = auth.can('sessions:revoke_any')
  const busy = action.status === 'pending'
  const name = displayNameOf(user)

  // The server refuses these for your own account too; this just explains why up front.
  if (auth.user?.id === user.id) {
    return (
      <Notice>
        This is your account. Your role and status can only be changed by another administrator, and your sessions are
        managed from <Link to="/account/sessions">your sessions page</Link>.
      </Notice>
    )
  }
  if (!canManage && !canRevoke) return null

  return (
    <section className="stack stack--sm" aria-label="Account actions">
      <p className="section-title">Actions</p>
      <FormError error={action.error} />
      {action.status === 'success' && action.data && (
        <Notice tone="info" icon="check-circle" role="status">
          {action.data}
        </Notice>
      )}
      {canManage && (
        <div className="field">
          <label className="field__label" htmlFor={roleSelectId}>
            Role
          </label>
          <div className="row">
            <select
              id={roleSelectId}
              className="select"
              value={role}
              onChange={(event) => setRole(event.target.value as Role)}
            >
              {ROLES.map((option) => (
                <option key={option} value={option}>
                  {ROLE_LABELS[option]}
                </option>
              ))}
            </select>
            <ConfirmButton
              label="Change role"
              disabled={busy || role === user.role}
              prompt={`Make ${name} ${/^[aeiou]/i.test(ROLE_LABELS[role]) ? 'an' : 'a'} ${ROLE_LABELS[role]}? ${ROLE_DESCRIPTIONS[role]}`}
              confirmLabel="Change role"
              onConfirm={() => void action.run({ kind: 'role', role })}
            />
          </div>
        </div>
      )}
      <div className="row">
        {canManage &&
          (user.status === 'suspended' ? (
            <Button icon="check" loading={busy} onClick={() => void action.run({ kind: 'reactivate' })}>
              Reactivate account
            </Button>
          ) : (
            <ConfirmButton
              label="Suspend account"
              icon="lock"
              disabled={busy}
              prompt={`Suspend ${name}? They are signed out everywhere at once and can't sign in until reactivated. Their analyses are kept.`}
              confirmLabel="Suspend"
              onConfirm={() => void action.run({ kind: 'suspend' })}
            />
          ))}
        {canManage && user.status === 'active' && user.locked && (
          <Button icon="key" loading={busy} onClick={() => void action.run({ kind: 'unlock' })}>
            Unlock sign-in
          </Button>
        )}
        {canRevoke && user.status === 'active' && (
          <ConfirmButton
            label="Sign out everywhere"
            icon="log-out"
            disabled={busy || user.active_sessions === 0}
            prompt={`End all ${formatNumber(user.active_sessions)} active ${plural(user.active_sessions, 'session')} for ${name}? They can sign in again.`}
            confirmLabel="Sign out"
            onConfirm={() => void action.run({ kind: 'revoke' })}
          />
        )}
      </div>
    </section>
  )
}
