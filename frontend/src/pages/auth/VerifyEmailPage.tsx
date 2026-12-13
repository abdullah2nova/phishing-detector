import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { AuthPanel, FormError } from '../../components/auth/AuthPanel'
import { EmailField } from '../../components/forms/fields'
import { Button } from '../../components/ui/Button'
import { Notice } from '../../components/ui/Notice'
import { useApiMutation } from '../../hooks/useApiMutation'
import { useI18n } from '../../i18n/i18n'
import { useFragmentToken } from '../../hooks/useFragmentToken'
import { resendVerification, verifyEmail } from '../../services/api/auth'
import { checkEmail } from '../../utils/validation'

/**
 * Confirming takes a click rather than happening on page load: mail scanners
 * that pre-open links would otherwise spend the single-use token.
 */
export function VerifyEmailPage() {
  const auth = useAuth()
  const { t } = useI18n()
  const token = useFragmentToken()
  const verify = useApiMutation(async (value: string, signal) => {
    const result = await verifyEmail(value, signal)
    void auth.refresh()
    return result
  })
  const continueLink =
    auth.status === 'signed-in' ? (
      <Link to="/">{t('Continue to the dashboard')}</Link>
    ) : (
      <Link to="/login">{t('Sign in')}</Link>
    )

  if (verify.status === 'success' && verify.data) {
    return (
      <AuthPanel title={t('Email confirmed')} footer={continueLink}>
        <Notice tone="info" icon="check-circle" role="status">
          {t(verify.data.message)}
        </Notice>
      </AuthPanel>
    )
  }

  if (token) {
    return (
      <AuthPanel title={t('Confirm your email address')} footer={continueLink}>
        <FormError error={verify.error} />
        {verify.error?.code === 'INVALID_TOKEN' ? (
          <ResendForm />
        ) : (
          <Button variant="primary" icon="check" loading={verify.status === 'pending'} onClick={() => void verify.run(token)}>
            {t('Confirm email')}
          </Button>
        )}
      </AuthPanel>
    )
  }

  return (
    <AuthPanel title={t('Confirm your email address')} footer={continueLink}>
      <ResendForm />
    </AuthPanel>
  )
}

function ResendForm() {
  const auth = useAuth()
  const { t } = useI18n()
  const [email, setEmail] = useState(auth.user?.email ?? '')
  const [emailError, setEmailError] = useState<string | null>(null)
  const resend = useApiMutation((value: string, signal) => resendVerification(value, signal))

  if (auth.config && !auth.config.email_enabled) {
    return <Notice tone="warning">{t("Email isn't configured on this server, so confirmation links can't be sent.")}</Notice>
  }
  if (resend.status === 'success' && resend.data) {
    return (
      <Notice tone="info" icon="mail" role="status">
        {t(resend.data.message)}
      </Notice>
    )
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    const problem = checkEmail(email, t)
    setEmailError(problem)
    if (!problem) void resend.run(email.trim())
  }

  return (
    <form className="stack stack--sm" onSubmit={submit} noValidate>
      <p className="muted">{t('Need a new link? Enter the address you registered with.')}</p>
      <FormError error={resend.error} />
      <EmailField label={t('Email')} value={email} onChange={(event) => setEmail(event.target.value)} error={emailError} />
      <Button type="submit" icon="mail" loading={resend.status === 'pending'}>
        {t('Send a new link')}
      </Button>
    </form>
  )
}
