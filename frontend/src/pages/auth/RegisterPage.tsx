import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth, type RegistrationOutcome } from '../../app/auth'
import { AuthPanel, FormError } from '../../components/auth/AuthPanel'
import { EmailField, PasswordField, TextField } from '../../components/forms/fields'
import { Button } from '../../components/ui/Button'
import { Notice } from '../../components/ui/Notice'
import { useApiMutation } from '../../hooks/useApiMutation'
import { useI18n } from '../../i18n/i18n'
import type { RegistrationInput } from '../../services/api/auth'
import { checkEmail, checkNewPassword } from '../../utils/validation'

const MAX_DISPLAY_NAME_LENGTH = 80

interface FieldErrors {
  email?: string
  password?: string
  confirmation?: string
}

export function RegisterPage() {
  const auth = useAuth()
  const { t } = useI18n()
  const minLength = auth.config?.password_min_length ?? 12
  const [displayName, setDisplayName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [errors, setErrors] = useState<FieldErrors>({})
  const signUp = useApiMutation<RegistrationInput, RegistrationOutcome>((input, signal) => auth.register(input, signal))

  const signIn = <Link to="/login">{t('Already have an account? Sign in')}</Link>

  if (auth.config && !auth.config.registration_open) {
    return (
      <AuthPanel title={t('Registration is closed')} footer={signIn}>
        <p className="muted">{t('New accounts are created by an administrator on this server.')}</p>
      </AuthPanel>
    )
  }

  // With email configured the server never says whether an address was new:
  // everyone gets the same answer and the next step arrives by email.
  if (signUp.data && !signUp.data.signedIn) {
    return (
      <AuthPanel title={t('Check your inbox')} footer={<Link to="/login">{t('Back to sign in')}</Link>}>
        <Notice tone="info" icon="mail" role="status">
          {t(signUp.data.message)}
        </Notice>
      </AuthPanel>
    )
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    const next: FieldErrors = {
      email: checkEmail(email, t) ?? undefined,
      ...checkNewPassword(password, confirmation, minLength, t),
    }
    setErrors(next)
    if (next.email || next.password || next.confirmation) return
    void signUp.run({ email: email.trim(), password, display_name: displayName.trim() || undefined })
  }

  return (
    <AuthPanel
      title={t('Create an account')}
      description={t('New accounts start with the User role: your own analyses, history and statistics.')}
      footer={signIn}
    >
      <FormError error={signUp.error} />
      <form className="stack stack--sm" onSubmit={submit} noValidate>
        <TextField
          label={t('Display name')}
          hint={t('Optional. Shown in the console instead of your email.')}
          value={displayName}
          onChange={(event) => setDisplayName(event.target.value)}
          autoComplete="name"
          maxLength={MAX_DISPLAY_NAME_LENGTH}
          dir="auto"
        />
        <EmailField label={t('Email')} value={email} onChange={(event) => setEmail(event.target.value)} error={errors.email} />
        <PasswordField
          label={t('Password')}
          hint={t(
            'At least {count} characters. A few unrelated words make a strong passphrase; common and repetitive passwords are refused.',
            { count: minLength },
          )}
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          error={errors.password}
          autoComplete="new-password"
          maxLength={1024}
        />
        <PasswordField
          label={t('Confirm password')}
          value={confirmation}
          onChange={(event) => setConfirmation(event.target.value)}
          error={errors.confirmation}
          autoComplete="new-password"
          maxLength={1024}
        />
        <Button type="submit" variant="primary" icon="user" loading={signUp.status === 'pending'}>
          {signUp.status === 'pending' ? t('Creating account…') : t('Create account')}
        </Button>
      </form>
    </AuthPanel>
  )
}
