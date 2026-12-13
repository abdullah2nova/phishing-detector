import { Link } from 'react-router-dom'
import { useAuth } from '../../app/auth'
import { useI18n } from '../../i18n/i18n'
import { ROLE_LABELS } from '../../utils/access'
import { Card } from '../ui/Card'
import { EmptyState } from '../ui/StateViews'

/** Account pages on a server running the single-analyst local workspace. */
export function SignInDisabledState() {
  const { t } = useI18n()
  return (
    <Card>
      <EmptyState
        icon="lock"
        title={t('Sign-in is not enabled on this server')}
        action={
          <Link className="btn btn--secondary btn--sm" to="/settings">
            {t('Open settings')}
          </Link>
        }
      >
        {t('This console is running as a single local workspace without accounts. Accounts need PostgreSQL history and {setting} on the backend.', { setting: 'AUTH_ENABLED' })}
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
  const { t } = useI18n()
  return (
    <Card>
      <EmptyState
        icon="shield-alert"
        title={t("You don't have access to this page")}
        action={
          <Link className="btn btn--secondary btn--sm" to="/">
            {t('Back to dashboard')}
          </Link>
        }
      >
        {user ? `${t('Your role is {role}.', { role: t(ROLE_LABELS[user.role]) })} ` : ''}
        {t('Ask an administrator if you need it.')}
      </EmptyState>
    </Card>
  )
}
