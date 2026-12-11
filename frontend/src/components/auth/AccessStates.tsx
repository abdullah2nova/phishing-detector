import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { ROLE_LABELS } from '../../utils/access'
import { Card } from '../ui/Card'
import { EmptyState } from '../ui/StateViews'

/** Account pages on a server running the single-analyst local workspace. */
export function SignInDisabledState() {
  return (
    <Card>
      <EmptyState
        icon="lock"
        title="Sign-in is not enabled on this server"
        action={
          <Link className="btn btn--secondary btn--sm" to="/settings">
            Open settings
          </Link>
        }
      >
        This console is running as a single local workspace without accounts. Accounts need PostgreSQL history and{' '}
        <code>AUTH_ENABLED</code> on the backend.
      </EmptyState>
    </Card>
  )
}

/**
 * Shown instead of a page the current role can't use. The API would refuse
 * the requests anyway; this just avoids making them.
 */
export function ForbiddenState() {
  const { user } = useAuth()
  return (
    <Card>
      <EmptyState
        icon="shield-alert"
        title="You don't have access to this page"
        action={
          <Link className="btn btn--secondary btn--sm" to="/">
            Back to dashboard
          </Link>
        }
      >
        {user ? `Your role is ${ROLE_LABELS[user.role]}. ` : ''}Ask an administrator if you need it.
      </EmptyState>
    </Card>
  )
}
