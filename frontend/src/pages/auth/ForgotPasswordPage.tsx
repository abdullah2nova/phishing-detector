import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { AuthPanel, FormError } from '../../components/auth/AuthPanel'
import { EmailField } from '../../components/forms/fields'
import { Button } from '../../components/ui/Button'
import { Notice } from '../../components/ui/Notice'
import { useApiMutation } from '../../hooks/useApiMutation'
import { requestPasswordReset } from '../../services/api/auth'
import { checkEmail } from '../../utils/validation'

export function ForgotPasswordPage() {
  const auth = useAuth()
  const [email, setEmail] = useState('')
  const [emailError, setEmailError] = useState<string | null>(null)
  const request = useApiMutation((value: string, signal) => requestPasswordReset(value, signal))
  const back = <Link to="/login">Back to sign in</Link>

  // No mail provider means no reset email. Saying "check your inbox" anyway would be a lie.
  if (auth.config && !auth.config.email_enabled) {
    return (
      <AuthPanel title="Reset your password" footer={back}>
        <Notice tone="warning">
          Email isn't configured on this server, so reset links can't be sent. An administrator can issue one for you
          from the server with <code>flask users reset-link</code>.
        </Notice>
      </AuthPanel>
    )
  }

  if (request.status === 'success' && request.data) {
    return (
      <AuthPanel title="Check your inbox" footer={back}>
        <Notice tone="info" icon="mail" role="status">
          {request.data.message} The link works once and expires soon.
        </Notice>
      </AuthPanel>
    )
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    const problem = checkEmail(email)
    setEmailError(problem)
    if (!problem) void request.run(email.trim())
  }

  return (
    <AuthPanel
      title="Reset your password"
      description="Enter the email you sign in with. If it belongs to an account, we'll send a reset link."
      footer={back}
    >
      <FormError error={request.error} />
      <form className="stack stack--sm" onSubmit={submit} noValidate>
        <EmailField
          label="Email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          error={emailError}
          autoFocus
        />
        <Button type="submit" variant="primary" icon="mail" loading={request.status === 'pending'}>
          Send reset link
        </Button>
      </form>
    </AuthPanel>
  )
}
