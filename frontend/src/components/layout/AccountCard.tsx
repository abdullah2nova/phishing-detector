import { useState } from 'react'
import { NavLink } from 'react-router-dom'
import { displayNameOf, useAuth } from '../../app/auth'
import { useI18n } from '../../i18n/i18n'
import { toApiError } from '../../services/api/errors'
import type { UserProfile } from '../../types/auth'
import { ROLE_LABELS, initialsOf } from '../../utils/access'
import { Button } from '../ui/Button'
import { Icon } from '../ui/Icon'
import { ACCOUNT_LINKS } from './navigation'

/** Signed-in identity in the sidebar footer, with account links and sign-out. */
export function AccountCard({ user, onNavigate }: { user: UserProfile; onNavigate: () => void }) {
  const { signOut } = useAuth()
  const { t } = useI18n()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const name = displayNameOf(user)

  async function handleSignOut() {
    setPending(true)
    setError(null)
    try {
      await signOut()
    } catch (caught) {
      setError(t('Sign-out was not confirmed: {reason}', { reason: t(toApiError(caught).message) }))
      setPending(false)
    }
  }

  return (
    <div className="account-card">
      <div className="account-card__identity">
        <span className="workspace-card__avatar" aria-hidden="true">
          {initialsOf(name)}
        </span>
        <div style={{ minWidth: 0 }}>
          <p className="account-card__name" title={name}>
            <bdi>{name}</bdi>
          </p>
          <p className="account-card__meta" title={user.email}>
            {t(ROLE_LABELS[user.role])}
            {user.display_name ? (
              <>
                {' · '}
                <bdi>{user.email}</bdi>
              </>
            ) : null}
          </p>
        </div>
      </div>
      <nav className="account-card__links" aria-label={t('Account')}>
        {ACCOUNT_LINKS.map((link) => (
          <NavLink key={link.to} to={link.to} end className="account-card__link" onClick={onNavigate}>
            <Icon name={link.icon} size={15} />
            {t(link.label)}
          </NavLink>
        ))}
      </nav>
      <Button variant="ghost" size="sm" icon="log-out" loading={pending} onClick={() => void handleSignOut()}>
        {t('Sign out')}
      </Button>
      {error && (
        <p className="field__error" role="alert">
          {error}
        </p>
      )}
    </div>
  )
}

/** The original footer card for the single-analyst local workspace. */
export function LocalWorkspaceCard() {
  const { t } = useI18n()
  return (
    <div className="workspace-card">
      <span className="workspace-card__avatar" aria-hidden="true">
        <Icon name="user" size={15} />
      </span>
      <div>
        <p className="workspace-card__title">{t('Local workspace')}</p>
        <p className="workspace-card__meta">{t('No sign-in · single analyst')}</p>
      </div>
    </div>
  )
}
