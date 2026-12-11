import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { FormError } from '../../components/auth/AuthPanel'
import { RoleBadge } from '../../components/auth/badges'
import { TextField } from '../../components/forms/fields'
import { Button } from '../../components/ui/Button'
import { Card } from '../../components/ui/Card'
import { Icon } from '../../components/ui/Icon'
import { Notice } from '../../components/ui/Notice'
import { PageHeader } from '../../components/ui/PageHeader'
import { Timestamp } from '../../components/ui/Timestamp'
import { useApiMutation } from '../../hooks/useApiMutation'
import { updateProfile } from '../../services/api/auth'
import type { UserProfile } from '../../types/auth'
import { PERMISSION_LABELS, ROLE_DESCRIPTIONS } from '../../utils/access'

export function ProfilePage() {
  const { user, config } = useAuth()
  if (!user) return null

  return (
    <>
      <PageHeader eyebrow="Account" title="Profile" description="Who you are signed in as, and what your role allows." />
      <div className="grid grid--2" style={{ alignItems: 'start' }}>
        <div className="stack">
          <Card title="Account">
            <dl className="kv">
              <dt>Email</dt>
              <dd>
                <bdi>{user.email}</bdi>
              </dd>
              <dt>Email status</dt>
              <dd>
                {user.email_verified ? (
                  'Confirmed'
                ) : (
                  <>
                    Not confirmed
                    {config?.email_enabled && (
                      <>
                        {' · '}
                        <Link to="/verify-email">Send a confirmation link</Link>
                      </>
                    )}
                  </>
                )}
              </dd>
              <dt>Role</dt>
              <dd>
                <RoleBadge role={user.role} />
              </dd>
              <dt>Member since</dt>
              <dd>{user.created_at ? <Timestamp iso={user.created_at} /> : '—'}</dd>
              <dt>Last sign-in</dt>
              <dd>{user.last_login_at ? <Timestamp iso={user.last_login_at} /> : '—'}</dd>
            </dl>
          </Card>
          <DisplayNameForm user={user} />
        </div>

        <Card title="What your role allows" subtitle={ROLE_DESCRIPTIONS[user.role]}>
          <ul className="bullet-list" aria-label="Permissions">
            {user.permissions.map((permission) => (
              <li key={permission}>
                <Icon name="check" size={14} />
                <span>
                  {PERMISSION_LABELS[permission] ?? permission} <code className="subtle">{permission}</code>
                </span>
              </li>
            ))}
          </ul>
          <p className="subtle" style={{ marginTop: 'var(--space-4)' }}>
            Roles are assigned by an administrator and checked by the server on every request.
          </p>
        </Card>
      </div>
    </>
  )
}

function DisplayNameForm({ user }: { user: UserProfile }) {
  const { setUser } = useAuth()
  const [displayName, setDisplayName] = useState(user.display_name ?? '')
  const save = useApiMutation(async (value: string | null, signal) => {
    const response = await updateProfile(value, signal)
    setUser(response.user)
    return response.user
  })
  const unchanged = displayName.trim() === (user.display_name ?? '')

  function submit(event: FormEvent) {
    event.preventDefault()
    void save.run(displayName.trim() || null)
  }

  return (
    <Card title="Display name" subtitle="Shown in the console instead of your email. Leave empty to use your email.">
      <form className="stack stack--sm" onSubmit={submit} noValidate>
        <FormError error={save.error} />
        {save.status === 'success' && unchanged && (
          <Notice tone="info" icon="check-circle" role="status">
            Profile saved.
          </Notice>
        )}
        <TextField
          label="Display name"
          value={displayName}
          onChange={(event) => setDisplayName(event.target.value)}
          autoComplete="name"
          maxLength={80}
          dir="auto"
        />
        <div className="form-actions">
          <Button type="submit" variant="primary" loading={save.status === 'pending'} disabled={unchanged}>
            Save
          </Button>
        </div>
      </form>
    </Card>
  )
}
