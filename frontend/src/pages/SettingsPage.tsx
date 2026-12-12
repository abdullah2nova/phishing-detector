import { useEffect, type ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import { useApiStatus } from '../app/apiStatus'
import { accountsEnabled, useAuth, type AuthStatus } from '../app/auth'
import { PREFERENCE_OPTIONS, usePreferences, type Language } from '../app/preferences'
import { AccessControlCard } from '../components/admin/AccessControlCard'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Timestamp } from '../components/ui/Timestamp'
import { ToggleGroup } from '../components/ui/ToggleGroup'
import { useApiQuery } from '../hooks/useApiQuery'
import { countLabel, useI18n, type Translate } from '../i18n/i18n'
import { API_BASE_URL } from '../services/api/client'
import { getStats } from '../services/api/endpoints'
import type { StatsResponse } from '../types/api'
import { formatNumber } from '../utils/format'
import { msg } from '../i18n/i18n'

/** How much history the backend keeps: an item cap (memory) or a retention period (database). */
function storageLimit(storage: StatsResponse['storage'], t: Translate): string {
  if (storage.max_items != null) return t('up to {count} records', { count: formatNumber(storage.max_items) })
  if (storage.retention_days) {
    return countLabel(
      t,
      storage.retention_days,
      'kept {count} day by retention policy',
      'kept {count} days by retention policy',
      formatNumber(storage.retention_days),
    )
  }
  return t('kept until an operator purges them')
}

const SIGN_IN_STATUS: Record<AuthStatus, string> = {
  loading: msg('Checking…'),
  local: msg('Disabled — single local workspace'),
  'signed-in': msg('Enabled — accounts with server-side sessions'),
  'signed-out': msg('Enabled — accounts with server-side sessions'),
  unavailable: msg('Unknown (API unreachable)'),
}

/** Each language is named in its own script, so it can be found whatever the current language. */
const LANGUAGE_OPTIONS: readonly { value: Language; label: string }[] = [
  { value: 'en', label: 'English' },
  { value: 'ar', label: 'العربية' },
]

const THEME_OPTIONS = [
  { value: 'dark', label: msg('Dark') },
  { value: 'light', label: msg('Light') },
  { value: 'system', label: msg('System') },
] as const

const TIME_OPTIONS = [
  { value: 'local', label: msg('Local time') },
  { value: 'utc', label: msg('UTC') },
] as const

const PAGE_SIZE_OPTIONS = PREFERENCE_OPTIONS.historyPageSize.map((value) => ({ value, label: String(value) }))

function Setting({ label, description, children }: { label: string; description: string; children: ReactNode }) {
  return (
    <div className="setting">
      <div>
        <p className="setting__label">{label}</p>
        <p className="setting__description">{description}</p>
      </div>
      <div>{children}</div>
    </div>
  )
}

export function SettingsPage() {
  const { preferences, updatePreferences, resetPreferences } = usePreferences()
  const { t } = useI18n()
  const translated = <T extends string | number>(options: readonly { value: T; label: string }[]) =>
    options.map((option) => ({ ...option, label: t(option.label) }))
  const refreshOptions = PREFERENCE_OPTIONS.dashboardRefreshSec.map((value) => ({
    value,
    label: value === 0 ? t('Off') : t('{seconds}s', { seconds: formatNumber(value) }),
  }))
  const healthOptions = PREFERENCE_OPTIONS.healthCheckSec.map((value) => ({
    value,
    label: value === 0 ? t('On load only') : t('{seconds}s', { seconds: formatNumber(value) }),
  }))
  const apiStatus = useApiStatus()
  const auth = useAuth()
  const location = useLocation()
  const historyProbe = useApiQuery('settings-history-probe', (signal) => getStats(1, signal))

  useEffect(() => {
    if (location.hash === '#backend') document.getElementById('backend')?.scrollIntoView()
  }, [location.hash])

  const historyStatus = t(
    historyProbe.data
      ? 'Enabled'
      : historyProbe.error?.isFeatureDisabled
        ? 'Disabled by server configuration'
        : historyProbe.error
          ? 'Unknown (API unreachable)'
          : 'Checking…',
  )

  return (
    <>
      <PageHeader
        eyebrow={t('System')}
        title={t('Settings')}
        description={t('Display preferences for this browser and the status of the connected backend.')}
      />

      <div className="grid grid--2" style={{ alignItems: 'start' }}>
        <Card
          title={t('Preferences')}
          subtitle={t('Saved in this browser only. They contain no analysis content.')}
          actions={
            <Button variant="ghost" size="sm" onClick={resetPreferences}>
              {t('Reset to defaults')}
            </Button>
          }
        >
          <Setting
            label={t('Language')}
            description={t('Interface language and reading direction. Analyzed content is always shown as received.')}
          >
            <ToggleGroup
              label={t('Language')}
              options={LANGUAGE_OPTIONS}
              value={preferences.language}
              onChange={(language) => updatePreferences({ language })}
            />
          </Setting>
          <Setting label={t('Theme')} description={t('Dark, light, or follow the operating system setting.')}>
            <ToggleGroup
              label={t('Theme')}
              options={translated(THEME_OPTIONS)}
              value={preferences.theme}
              onChange={(theme) => updatePreferences({ theme })}
            />
          </Setting>
          <Setting label={t('Timestamp display')} description={t('How analysis times are shown throughout the app.')}>
            <ToggleGroup
              label={t('Timestamp display')}
              options={translated(TIME_OPTIONS)}
              value={preferences.timeDisplay}
              onChange={(timeDisplay) => updatePreferences({ timeDisplay })}
            />
          </Setting>
          <Setting label={t('History page size')} description={t('Records per page in Analysis History.')}>
            <ToggleGroup
              label={t('History page size')}
              options={PAGE_SIZE_OPTIONS}
              value={preferences.historyPageSize}
              onChange={(historyPageSize) => updatePreferences({ historyPageSize })}
            />
          </Setting>
          <Setting
            label={t('Dashboard auto-refresh')}
            description={t('Re-fetch dashboard figures periodically while the tab is visible.')}
          >
            <ToggleGroup
              label={t('Dashboard auto-refresh')}
              options={refreshOptions}
              value={preferences.dashboardRefreshSec}
              onChange={(dashboardRefreshSec) => updatePreferences({ dashboardRefreshSec })}
            />
          </Setting>
          <Setting label={t('API health check')} description={t('How often the connection indicator polls the backend.')}>
            <ToggleGroup
              label={t('API health check interval')}
              options={healthOptions}
              value={preferences.healthCheckSec}
              onChange={(healthCheckSec) => updatePreferences({ healthCheckSec })}
            />
          </Setting>
        </Card>

        <div className="stack">
          <section id="backend" className="card" aria-labelledby="backend-title">
            <header className="card__header">
              <div>
                <h2 className="card__title" id="backend-title">
                  {t('Backend connection')}
                </h2>
                <p className="card__subtitle">{t('Read-only. Server behavior is configured in the Flask environment.')}</p>
              </div>
              <Button size="sm" icon="refresh" loading={apiStatus.state === 'checking'} onClick={apiStatus.check}>
                {t('Check now')}
              </Button>
            </header>
            <div className="card__body">
              <dl className="kv">
                <dt>{t('Status')}</dt>
                <dd>
                  <span className={`api-status--${apiStatus.state}`} style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}>
                    <span className="api-status__dot" aria-hidden="true" />
                    {t(apiStatus.state === 'online' ? 'Connected' : apiStatus.state === 'offline' ? 'Unreachable' : 'Checking…')}
                  </span>
                  {apiStatus.lastError && <span className="subtle"> — {t(apiStatus.lastError)}</span>}
                </dd>
                <dt>{t('Last checked')}</dt>
                <dd>{apiStatus.lastCheckedAt ? <Timestamp iso={apiStatus.lastCheckedAt} /> : '—'}</dd>
                <dt>{t('API endpoint')}</dt>
                <dd className="mono">{API_BASE_URL || t('Same origin (/api, proxied to Flask in development)')}</dd>
                <dt>{t('Sign-in')}</dt>
                <dd>{t(SIGN_IN_STATUS[auth.status])}</dd>
                <dt>{t('History & stats')}</dt>
                <dd>{historyStatus}</dd>
                {historyProbe.data && (
                  <>
                    <dt>{t('History storage')}</dt>
                    <dd>
                      {t(historyProbe.data.storage.persistent ? 'Persistent' : 'In memory — cleared on restart')} ·{' '}
                      {storageLimit(historyProbe.data.storage, t)} ·{' '}
                      {t('{count} stored now', { count: formatNumber(historyProbe.data.total_analyzed) })}
                    </dd>
                  </>
                )}
              </dl>
            </div>
          </section>

          {auth.can('settings:manage') && <AccessControlCard />}

          <Card title={t('Security & privacy')}>
            <ul className="bullet-list">
              <li>
                <Icon name="lock" size={14} />
                <span>
                  {t(
                    'API keys (such as ANTHROPIC_API_KEY) live only in the backend environment. This app never receives, stores, or asks for them.',
                  )}
                </span>
              </li>
              <li>
                <Icon name="link" size={14} />
                <span>
                  {t(
                    'URLs are analyzed offline and are never rendered as clickable links. Use “Copy defanged” to share them safely.',
                  )}
                </span>
              </li>
              <li>
                <Icon name="eye" size={14} />
                <span>{t('Submitted content is always displayed as plain text, never interpreted as HTML.')}</span>
              </li>
              <li>
                <Icon name="sparkle" size={14} />
                <span>
                  {t(
                    'When the server enables the optional AI layer, submitted message text is also sent to Anthropic for analysis. Without it, analysis runs only on your backend.',
                  )}
                </span>
              </li>
              {accountsEnabled(auth.status) && (
                <li>
                  <Icon name="key" size={14} />
                  <span>
                    {t(
                      "Your session is an HttpOnly cookie this app's scripts can't read. The CSRF token is kept in memory and never written to browser storage. Preferences on this page are the only thing stored locally.",
                    )}
                  </span>
                </li>
              )}
              <li>
                <Icon name="database" size={14} />
                <span>
                  {t(
                    'When history is enabled, the backend stores full message text (in memory, or in PostgreSQL when configured). Disable it with {setting} for sensitive data.',
                    { setting: 'STORE_ANALYSIS_HISTORY=false' },
                  )}
                </span>
              </li>
            </ul>
          </Card>
        </div>
      </div>
    </>
  )
}
