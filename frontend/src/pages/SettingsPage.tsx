import { useEffect, type ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import { useApiStatus } from '../app/apiStatus'
import { accountsEnabled, useAuth, type AuthStatus } from '../app/auth'
import { PREFERENCE_OPTIONS, usePreferences } from '../app/preferences'
import { AccessControlCard } from '../components/admin/AccessControlCard'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Icon } from '../components/ui/Icon'
import { PageHeader } from '../components/ui/PageHeader'
import { Timestamp } from '../components/ui/Timestamp'
import { ToggleGroup } from '../components/ui/ToggleGroup'
import { useApiQuery } from '../hooks/useApiQuery'
import { API_BASE_URL } from '../services/api/client'
import { getStats } from '../services/api/endpoints'
import type { StatsResponse } from '../types/api'
import { formatNumber } from '../utils/format'
import { plural } from '../utils/plural'

/** How much history the backend keeps: an item cap (memory) or a retention period (database). */
function storageLimit(storage: StatsResponse['storage']): string {
  if (storage.max_items != null) return `up to ${formatNumber(storage.max_items)} records`
  if (storage.retention_days) {
    return `kept ${formatNumber(storage.retention_days)} ${plural(storage.retention_days, 'day')} by retention policy`
  }
  return 'kept until an operator purges them'
}

const SIGN_IN_STATUS: Record<AuthStatus, string> = {
  loading: 'Checking…',
  local: 'Disabled — single local workspace',
  'signed-in': 'Enabled — accounts with server-side sessions',
  'signed-out': 'Enabled — accounts with server-side sessions',
  unavailable: 'Unknown (API unreachable)',
}

const TIME_OPTIONS = [
  { value: 'local', label: 'Local time' },
  { value: 'utc', label: 'UTC' },
] as const

const PAGE_SIZE_OPTIONS = PREFERENCE_OPTIONS.historyPageSize.map((value) => ({ value, label: String(value) }))
const DASHBOARD_REFRESH_OPTIONS = PREFERENCE_OPTIONS.dashboardRefreshSec.map((value) => ({
  value,
  label: value === 0 ? 'Off' : `${value}s`,
}))
const HEALTH_OPTIONS = PREFERENCE_OPTIONS.healthCheckSec.map((value) => ({
  value,
  label: value === 0 ? 'On load only' : `${value}s`,
}))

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
  const apiStatus = useApiStatus()
  const auth = useAuth()
  const location = useLocation()
  const historyProbe = useApiQuery('settings-history-probe', (signal) => getStats(1, signal))

  useEffect(() => {
    if (location.hash === '#backend') document.getElementById('backend')?.scrollIntoView()
  }, [location.hash])

  const historyStatus = historyProbe.data
    ? 'Enabled'
    : historyProbe.error?.isFeatureDisabled
      ? 'Disabled by server configuration'
      : historyProbe.error
        ? 'Unknown (API unreachable)'
        : 'Checking…'

  return (
    <>
      <PageHeader
        eyebrow="System"
        title="Settings"
        description="Display preferences for this browser and the status of the connected backend."
      />

      <div className="grid grid--2" style={{ alignItems: 'start' }}>
        <Card
          title="Preferences"
          subtitle="Saved in this browser only. They contain no analysis content."
          actions={
            <Button variant="ghost" size="sm" onClick={resetPreferences}>
              Reset to defaults
            </Button>
          }
        >
          <Setting label="Timestamp display" description="How analysis times are shown throughout the app.">
            <ToggleGroup
              label="Timestamp display"
              options={TIME_OPTIONS}
              value={preferences.timeDisplay}
              onChange={(timeDisplay) => updatePreferences({ timeDisplay })}
            />
          </Setting>
          <Setting label="History page size" description="Records per page in Analysis History.">
            <ToggleGroup
              label="History page size"
              options={PAGE_SIZE_OPTIONS}
              value={preferences.historyPageSize}
              onChange={(historyPageSize) => updatePreferences({ historyPageSize })}
            />
          </Setting>
          <Setting
            label="Dashboard auto-refresh"
            description="Re-fetch dashboard figures periodically while the tab is visible."
          >
            <ToggleGroup
              label="Dashboard auto-refresh"
              options={DASHBOARD_REFRESH_OPTIONS}
              value={preferences.dashboardRefreshSec}
              onChange={(dashboardRefreshSec) => updatePreferences({ dashboardRefreshSec })}
            />
          </Setting>
          <Setting label="API health check" description="How often the connection indicator polls the backend.">
            <ToggleGroup
              label="API health check interval"
              options={HEALTH_OPTIONS}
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
                  Backend connection
                </h2>
                <p className="card__subtitle">Read-only. Server behavior is configured in the Flask environment.</p>
              </div>
              <Button size="sm" icon="refresh" loading={apiStatus.state === 'checking'} onClick={apiStatus.check}>
                Check now
              </Button>
            </header>
            <div className="card__body">
              <dl className="kv">
                <dt>Status</dt>
                <dd>
                  <span className={`api-status--${apiStatus.state}`} style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}>
                    <span className="api-status__dot" aria-hidden="true" />
                    {apiStatus.state === 'online' ? 'Connected' : apiStatus.state === 'offline' ? 'Unreachable' : 'Checking…'}
                  </span>
                  {apiStatus.lastError && <span className="subtle"> — {apiStatus.lastError}</span>}
                </dd>
                <dt>Last checked</dt>
                <dd>{apiStatus.lastCheckedAt ? <Timestamp iso={apiStatus.lastCheckedAt} /> : '—'}</dd>
                <dt>API endpoint</dt>
                <dd className="mono">{API_BASE_URL || 'Same origin (/api, proxied to Flask in development)'}</dd>
                <dt>Sign-in</dt>
                <dd>{SIGN_IN_STATUS[auth.status]}</dd>
                <dt>History & stats</dt>
                <dd>{historyStatus}</dd>
                {historyProbe.data && (
                  <>
                    <dt>History storage</dt>
                    <dd>
                      {historyProbe.data.storage.persistent ? 'Persistent' : 'In memory — cleared on restart'} ·{' '}
                      {storageLimit(historyProbe.data.storage)} ·{' '}
                      {formatNumber(historyProbe.data.total_analyzed)} stored now
                    </dd>
                  </>
                )}
              </dl>
            </div>
          </section>

          {auth.can('settings:manage') && <AccessControlCard />}

          <Card title="Security & privacy">
            <ul className="bullet-list">
              <li>
                <Icon name="lock" size={14} />
                <span>
                  API keys (such as <code>ANTHROPIC_API_KEY</code>) live only in the backend environment. This app never
                  receives, stores, or asks for them.
                </span>
              </li>
              <li>
                <Icon name="link" size={14} />
                <span>
                  URLs are analyzed offline and are never rendered as clickable links. Use “Copy defanged” to share them
                  safely.
                </span>
              </li>
              <li>
                <Icon name="eye" size={14} />
                <span>Submitted content is always displayed as plain text, never interpreted as HTML.</span>
              </li>
              {accountsEnabled(auth.status) && (
                <li>
                  <Icon name="key" size={14} />
                  <span>
                    Your session is an HttpOnly cookie this app's scripts can't read. The CSRF token is kept in memory
                    and never written to browser storage. Preferences on this page are the only thing stored locally.
                  </span>
                </li>
              )}
              <li>
                <Icon name="database" size={14} />
                <span>
                  When history is enabled, the backend stores full message text (in memory, or in PostgreSQL when
                  configured). Disable it with{' '}
                  <code>STORE_ANALYSIS_HISTORY=false</code> for sensitive data.
                </span>
              </li>
            </ul>
          </Card>
        </div>
      </div>
    </>
  )
}
