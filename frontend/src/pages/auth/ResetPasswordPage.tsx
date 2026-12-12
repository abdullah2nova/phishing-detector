import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { AuthPanel, FormError } from '../../components/auth/AuthPanel'
import { PasswordField } from '../../components/forms/fields'
import { Button } from '../../components/ui/Button'
import { Notice } from '../../components/ui/Notice'
import { useApiMutation } from '../../hooks/useApiMutation'
import { useI18n } from '../../i18n/i18n'
import { useFragmentToken } from '../../hooks/useFragmentToken'
import { resetPassword } from '../../services/api/auth'
import { checkNewPassword, type NewPasswordErrors } from '../../utils/validation'

export function ResetPasswordPage() {
  const auth = useAuth()
  const { t } = useI18n()
  const token = useFragmentToken()
  const minLength = auth.config?.password_min_length ?? 12
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [errors, setErrors] = useState<NewPasswordErrors>({})
  const reset = useApiMutation(async (value: string, signal) => {
    const result = await resetPassword(token ?? '', value, signal)
    // Every session for the account just ended, possibly including ours.
    void auth.refresh()
    return result
  })

  const requestNew = <Link to="/forgot-password">{t('Request a new link')}</Link>

  if (!token) {
    return (
      <AuthPanel title={t('This reset link is incomplete')} footer={requestNew}>
        <p className="muted">{t('Open the link from your email again, or request a new one.')}</p>
      </AuthPanel>
    )
  }

  if (reset.status === 'success' && reset.data) {
    return (
      <AuthPanel title={t('Password updated')}>
        <Notice tone="info" icon="check-circle" role="status">
          {t(reset.data.message)}
        </Notice>
        <Link className="btn btn--primary" to="/login">
          {t('Sign in')}
        </Link>
      </AuthPanel>
    )
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    const next = checkNewPassword(password, confirmation, minLength, t)
    setErrors(next)
    if (!next.password && !next.confirmation) void reset.run(password)
  }

  return (
    <AuthPanel
      title={t('Choose a new password')}
      description={t('Saving it signs this account out everywhere, so anyone using the old password is locked out too.')}
      footer={requestNew}
    >
      <FormError error={reset.error} />
      <form className="stack stack--sm" onSubmit={submit} noValidate>
        <PasswordField
          label={t('New password')}
          hint={t('At least {count} characters.', { count: minLength })}
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          error={errors.password}
          autoComplete="new-password"
          maxLength={1024}
          autoFocus
        />
        <PasswordField
          label={t('Confirm new password')}
          value={confirmation}
          onChange={(event) => setConfirmation(event.target.value)}
          error={errors.confirmation}
          autoComplete="new-password"
          maxLength={1024}
        />
        <Button type="submit" variant="primary" icon="key" loading={reset.status === 'pending'}>
          {t('Save new password')}
        </Button>
      </form>
    </AuthPanel>
  )
}
