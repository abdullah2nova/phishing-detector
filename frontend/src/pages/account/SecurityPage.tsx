import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { FormError } from '../../components/auth/AuthPanel'
import { PasswordField } from '../../components/forms/fields'
import { Button } from '../../components/ui/Button'
import { Card } from '../../components/ui/Card'
import { Icon } from '../../components/ui/Icon'
import { Notice } from '../../components/ui/Notice'
import { PageHeader } from '../../components/ui/PageHeader'
import { useApiMutation } from '../../hooks/useApiMutation'
import { changePassword } from '../../services/api/auth'
import { plural } from '../../utils/plural'
import { checkNewPassword, type NewPasswordErrors } from '../../utils/validation'

interface PasswordChange {
  current: string
  next: string
}

export function SecurityPage() {
  const auth = useAuth()
  const minLength = auth.config?.password_min_length ?? 12
  const idleMinutes = auth.session?.idle_timeout_seconds ? Math.round(auth.session.idle_timeout_seconds / 60) : null
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [errors, setErrors] = useState<NewPasswordErrors & { current?: string }>({})
  const change = useApiMutation(async (input: PasswordChange, signal) => {
    const response = await changePassword(input.current, input.next, signal)
    // The server rotated this session; the old CSRF token is now worthless.
    auth.sessionRotated(response.csrf_token, response.session)
    setCurrent('')
    setNext('')
    setConfirmation('')
    return response
  })
  const wrongCurrent = change.error?.code === 'INVALID_CURRENT_PASSWORD'

  function submit(event: FormEvent) {
    event.preventDefault()
    const found = { current: current ? undefined : 'Enter your current password.', ...checkNewPassword(next, confirmation, minLength) }
    setErrors(found)
    if (found.current || found.password || found.confirmation) return
    void change.run({ current, next })
  }

  return (
    <>
      <PageHeader
        eyebrow="Account"
        title="Password & security"
        description="Change your password and see how your sign-in is protected."
      />
      <div className="grid grid--2" style={{ alignItems: 'start' }}>
        <Card title="Change password" subtitle="Changing it signs out every other session on your account.">
          <form className="stack stack--sm" onSubmit={submit} noValidate>
            {!wrongCurrent && <FormError error={change.error} />}
            {change.status === 'success' && change.data && (
              <Notice tone="info" icon="check-circle" role="status">
                {change.data.message}
              </Notice>
            )}
            <PasswordField
              label="Current password"
              value={current}
              onChange={(event) => setCurrent(event.target.value)}
              error={errors.current ?? (wrongCurrent ? change.error?.message : undefined)}
              autoComplete="current-password"
              maxLength={1024}
            />
            <PasswordField
              label="New password"
              hint={`At least ${minLength} characters. Common, repetitive and email-based passwords are refused.`}
              value={next}
              onChange={(event) => setNext(event.target.value)}
              error={errors.password}
              autoComplete="new-password"
              maxLength={1024}
            />
            <PasswordField
              label="Confirm new password"
              value={confirmation}
              onChange={(event) => setConfirmation(event.target.value)}
              error={errors.confirmation}
              autoComplete="new-password"
              maxLength={1024}
            />
            <div className="form-actions">
              <Button type="submit" variant="primary" icon="key" loading={change.status === 'pending'}>
                Change password
              </Button>
            </div>
          </form>
        </Card>

        <Card title="How your sign-in is protected">
          <ul className="bullet-list">
            <li>
              <Icon name="lock" size={14} />
              <span>Passwords are stored only as Argon2id hashes. Nobody, administrators included, can read yours.</span>
            </li>
            <li>
              <Icon name="key" size={14} />
              <span>
                Your session is an HttpOnly cookie that scripts on this page can't read. The CSRF token is held in
                memory and never written to browser storage.
              </span>
            </li>
            <li>
              <Icon name="history" size={14} />
              <span>
                {idleMinutes
                  ? `Sessions end after ${idleMinutes} ${plural(idleMinutes, 'minute')} without activity, and at a fixed expiry time regardless.`
                  : 'Sessions end after a period without activity, and at a fixed expiry time regardless.'}
              </span>
            </li>
            <li>
              <Icon name="shield-alert" size={14} />
              <span>Repeated failed sign-ins lock the account for a while, whoever is guessing.</span>
            </li>
          </ul>
          <p style={{ marginTop: 'var(--space-4)' }}>
            <Link to="/account/sessions">Review your active sessions</Link>
          </p>
        </Card>
      </div>
    </>
  )
}
