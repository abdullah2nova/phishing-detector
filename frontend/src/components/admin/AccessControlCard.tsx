import { useAuth } from '../../app/auth'
import { useApiMutation } from '../../hooks/useApiMutation'
import { useApiQuery } from '../../hooks/useApiQuery'
import { getSystemSettings, updateSystemSettings } from '../../services/api/auth'
import type { SystemSettings } from '../../types/auth'
import { FormError } from '../auth/AuthPanel'
import { Card } from '../ui/Card'
import { ErrorState, LoadingState } from '../ui/StateViews'
import { ToggleGroup } from '../ui/ToggleGroup'

const REGISTRATION_OPTIONS = [
  { value: 'open', label: 'Open' },
  { value: 'closed', label: 'Closed' },
] as const

/** Server-wide sign-in settings, for holders of settings:manage. Changes are audited. */
export function AccessControlCard() {
  const auth = useAuth()
  const settings = useApiQuery('admin-settings', (signal) => getSystemSettings(signal))
  const save = useApiMutation(async (changes: Partial<SystemSettings>, signal) => {
    const response = await updateSystemSettings(changes, signal)
    settings.reload()
    // The sign-in pages read registration_open from the session endpoint.
    void auth.refresh()
    return response.settings
  })
  const current = save.data ?? settings.data?.settings

  return (
    <Card title="Access control" subtitle="Applies to everyone on this server. Each change is written to the audit log.">
      {settings.error ? (
        <ErrorState compact error={settings.error} onRetry={settings.reload} />
      ) : !current ? (
        <LoadingState compact label="Loading settings…" />
      ) : (
        <div className="setting">
          <div>
            <p className="setting__label">Self-registration</p>
            <p className="setting__description">
              When closed, nobody can create an account from the sign-in page. Existing accounts keep working.
            </p>
            <FormError error={save.error} />
          </div>
          <div>
            <ToggleGroup
              label="Self-registration"
              options={REGISTRATION_OPTIONS}
              value={current.registration_open ? 'open' : 'closed'}
              onChange={(value) => void save.run({ registration_open: value === 'open' })}
            />
          </div>
        </div>
      )}
    </Card>
  )
}
