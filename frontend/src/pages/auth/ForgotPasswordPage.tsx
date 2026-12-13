import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { AuthPanel, FormError } from '../../components/auth/AuthPanel'
import { EmailField } from '../../components/forms/fields'
import { Button } from '../../components/ui/Button'
import { Notice } from '../../components/ui/Notice'
import { useApiMutation } from '../../hooks/useApiMutation'
import { useI18n } from '../../i18n/i18n'
import { requestPasswordReset } from '../../services/api/auth'
import { checkEmail } from '../../utils/validation'

export function ForgotPasswordPage() {
  const auth = useAuth()
  const { t } = useI18n()
  const [email, setEmail] = useState('')
  const [emailError, setEmailError] = useState<string | null>(null)
  const request = useApiMutation((value: string, signal) => requestPasswordReset(value, signal))
  const back = <Link to="/login">{t('Back to sign in')}</Link>

  // No mail provider means no reset email. Saying "check your inbox" anyway would be a lie.
  if (auth.config && !auth.config.email_enabled) {
    return (
      <AuthPanel title={t('Reset your password')} footer={back}>
        <Notice tone="warning">
          {t(
            "Email isn't configured on this server, so reset links can't be sent. An administrator can issue one for you from the server with {command}.",
            { command: 'flask users reset-link' },
          )}
        </Notice>
      </AuthPanel>
    )
  }

  if (request.status === 'success' && request.data) {
    return (
      <AuthPanel title={t('Check your inbox')} footer={back}>
        <Notice tone="info" icon="mail" role="status">
          {t(request.data.message)} {t('The link works once and expires soon.')}
        </Notice>
      </AuthPanel>
    )
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    const problem = checkEmail(email, t)
    setEmailError(problem)
    if (!problem) void request.run(email.trim())
  }

  return (
    <AuthPanel
      title={t('Reset your password')}
      description={t("Enter the email you sign in with. If it belongs to an account, we'll send a reset link.")}
      footer={back}
    >
      <FormError error={request.error} />
      <form className="stack stack--sm" onSubmit={submit} noValidate>
        <EmailField
          label={t('Email')}
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          error={emailError}
          autoFocus
        />
        <Button type="submit" variant="primary" icon="mail" loading={request.status === 'pending'}>
          {t('Send reset link')}
        </Button>
      </form>
    </AuthPanel>
  )
}
