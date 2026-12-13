import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { AuthPanel, FormError } from '../../components/auth/AuthPanel'
import { EmailField, PasswordField } from '../../components/forms/fields'
import { Button } from '../../components/ui/Button'
import { Notice } from '../../components/ui/Notice'
import { useApiMutation } from '../../hooks/useApiMutation'
import { useI18n } from '../../i18n/i18n'
import { checkEmail } from '../../utils/validation'

interface Credentials {
  email: string
  password: string
}

export function LoginPage() {
  const auth = useAuth()
  const { t } = useI18n()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [fieldErrors, setFieldErrors] = useState<{ email?: string; password?: string }>({})
  // On success the provider flips to signed-in and GuestOnly takes us onward.
  const attempt = useApiMutation((input: Credentials, signal) => auth.signIn(input.email, input.password, signal))

  function submit(event: FormEvent) {
    event.preventDefault()
    const errors = { email: checkEmail(email, t) ?? undefined, password: password ? undefined : t('Enter your password.') }
    setFieldErrors(errors)
    if (errors.email || errors.password) return
    void attempt.run({ email: email.trim(), password })
  }

  return (
    <AuthPanel
      title={t('Sign in')}
      description={t('Use your Phishing Guard account to reach the analysis console.')}
      footer={
        <>
          <Link to="/forgot-password">{t('Forgot your password?')}</Link>
          {auth.config?.registration_open && <Link to="/register">{t('Create an account')}</Link>}
        </>
      }
    >
      {auth.endedReason === 'expired' && attempt.status === 'idle' && (
        <Notice tone="info" role="status">
          {t('Your session ended. Sign in again to continue.')}
        </Notice>
      )}
      {auth.endedReason === 'logout' && attempt.status === 'idle' && <Notice role="status">{t("You've signed out.")}</Notice>}
      <FormError error={attempt.error}>
        {attempt.error?.code === 'EMAIL_NOT_VERIFIED' && auth.config?.email_enabled && (
          <>
            {' '}
            <Link to="/verify-email">{t('Send a new confirmation link')}</Link>
          </>
        )}
      </FormError>
      <form className="stack stack--sm" onSubmit={submit} noValidate>
        <EmailField
          label={t('Email')}
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          error={fieldErrors.email}
          autoComplete="username"
          autoFocus
        />
        <PasswordField
          label={t('Password')}
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          error={fieldErrors.password}
          autoComplete="current-password"
          maxLength={1024}
        />
        <Button type="submit" variant="primary" icon="lock" loading={attempt.status === 'pending'}>
          {attempt.status === 'pending' ? t('Signing in…') : t('Sign in')}
        </Button>
      </form>
    </AuthPanel>
  )
}
