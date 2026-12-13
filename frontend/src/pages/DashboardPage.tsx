import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../app/auth'
import { usePreferences } from '../app/preferences'
import { RiskDistributionBar } from '../components/charts/RiskDistributionBar'
import { TimelineChart } from '../components/charts/TimelineChart'
import { HistoryTable } from '../components/history/HistoryTable'
import { RecordTypeLabel } from '../components/history/RecordTypeLabel'
import { recordScore, recordSubject } from '../components/history/recordSummary'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Icon } from '../components/ui/Icon'
import { Notice } from '../components/ui/Notice'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, HistoryDisabledState, SkeletonRows } from '../components/ui/StateViews'
import { StatTile } from '../components/ui/StatTile'
import { Timestamp } from '../components/ui/Timestamp'
import { useApiQuery } from '../hooks/useApiQuery'
import { useI18n } from '../i18n/i18n'
import { getHistory, getStats } from '../services/api/endpoints'
import { formatNumber, formatPercent } from '../utils/format'
import { formatTypeCounts } from '../utils/plural'

const TIMELINE_DAYS = 14

export function DashboardPage() {
  const { preferences } = usePreferences()
  const { status } = useAuth()
  const { t } = useI18n()
  const navigate = useNavigate()
  const refreshIntervalMs = preferences.dashboardRefreshSec * 1000

  const stats = useApiQuery(`dashboard-stats:${TIMELINE_DAYS}`, (signal) => getStats(TIMELINE_DAYS, signal), {
    refreshIntervalMs,
  })
  const recent = useApiQuery('dashboard-recent', (signal) => getHistory({ limit: 8 }, signal), { refreshIntervalMs })
  const highRisk = useApiQuery('dashboard-high', (signal) => getHistory({ levels: ['HIGH'], limit: 5 }, signal), {
    refreshIntervalMs,
  })

  const reloadAll = () => {
    stats.reload()
    recent.reload()
    highRisk.reload()
  }

  const isRefreshing = (stats.isLoading && Boolean(stats.data)) || (recent.isLoading && Boolean(recent.data))
  const openRecord = (id: string) => navigate(`/history?id=${encodeURIComponent(id)}`)

  const header = (
    <PageHeader
      eyebrow={t('Monitor')}
      title={t('Security overview')}
      description={t("Live figures from this Phishing Guard backend's analysis history.")}
      actions={
        <>
          <Link className="btn btn--secondary" to="/scan">
            <Icon name="link" /> {t('Scan URL')}
          </Link>
          <Link className="btn btn--primary" to="/analyze">
            <Icon name="message" /> {t('Analyze message')}
          </Link>
        </>
      }
    />
  )

  if (stats.error?.isFeatureDisabled) {
    return (
      <>
        {header}
        <Card>
          <HistoryDisabledState />
        </Card>
      </>
    )
  }

  const data = stats.data
  const total = data?.total_analyzed ?? null
  const level = (key: 'LOW' | 'MEDIUM' | 'HIGH') => (data ? (data.by_level[key] ?? 0) : null)
  const share = (value: number | null) => (value !== null && total ? t('{percent} of analyses', { percent: formatPercent(value, total) }) : undefined)

  return (
    <>
      {header}
      <div className="stack">
        {stats.error && !data ? (
          <Card>
            <ErrorState error={stats.error} title={t('Could not load statistics')} onRetry={reloadAll} />
          </Card>
        ) : (
          <div className="grid grid--stats" aria-busy={!data}>
            <StatTile
              label={t('Total analyses')}
              value={total}
              meta={
                data
                  ? formatTypeCounts(data.by_type.message.total, data.by_type.url.total, formatNumber, t)
                  : undefined
              }
            />
            <StatTile label={t('High risk')} swatch="high" value={level('HIGH')} meta={share(level('HIGH'))} />
            <StatTile label={t('Medium risk')} swatch="medium" value={level('MEDIUM')} meta={share(level('MEDIUM'))} />
            <StatTile label={t('Low risk')} swatch="low" value={level('LOW')} meta={share(level('LOW'))} />
            <StatTile
              label={t('Average risk score')}
              value={data ? data.average_score : null}
              format={(value) => value.toFixed(1)}
              meta={t('Mean of 0–100 scores')}
            />
          </div>
        )}

        <div className="grid grid--main-side">
          <Card
            title={t('Analysis activity')}
            subtitle={t('Last {days} days by risk level · UTC days', { days: formatNumber(TIMELINE_DAYS) })}
            actions={
              <Button variant="ghost" size="sm" icon="refresh" onClick={reloadAll} loading={isRefreshing}>
                {t('Refresh')}
              </Button>
            }
          >
            {data ? (
              data.total_analyzed === 0 ? (
                <EmptyState compact icon="chart" title={t('No activity yet')}>
                  {t('Charts fill in as messages and URLs are analyzed.')}
                </EmptyState>
              ) : (
                <TimelineChart series={data.timeline.series} title={t('Analyses per day, last {days} days', { days: formatNumber(TIMELINE_DAYS) })} />
              )
            ) : stats.error ? (
              <ErrorState compact error={stats.error} onRetry={stats.reload} />
            ) : (
              <SkeletonRows rows={5} label={t('Loading activity')} />
            )}
          </Card>

          <Card title={t('Risk distribution')} subtitle={t('All stored analyses')}>
            {data ? (
              <div className="stack">
                <RiskDistributionBar counts={data.by_level} label={t('Risk distribution of all stored analyses')} />
                <div className="stack stack--sm">
                  {(['message', 'url'] as const).map((type) => (
                    <div key={type} className="stack stack--sm" style={{ gap: 6 }}>
                      <div className="row row--between">
                        <RecordTypeLabel type={type} />
                        <span className="muted tabular">{formatNumber(data.by_type[type].total)}</span>
                      </div>
                      <RiskDistributionBar
                        thin
                        counts={data.by_type[type].by_level}
                        label={t(type === 'url' ? 'URL scan risk distribution' : 'Message risk distribution')}
                      />
                    </div>
                  ))}
                </div>
              </div>
            ) : stats.error ? (
              <ErrorState compact error={stats.error} onRetry={stats.reload} />
            ) : (
              <SkeletonRows rows={3} label={t('Loading distribution')} />
            )}
          </Card>
        </div>

        <div className="grid grid--main-side">
          <Card
            title={t('Recent activity')}
            flush
            actions={
              <Link className="btn btn--ghost btn--sm" to="/history">
                {t('View all')} <Icon name="arrow" />
              </Link>
            }
          >
            {recent.error ? (
              <ErrorState compact error={recent.error} onRetry={recent.reload} />
            ) : !recent.data ? (
              <SkeletonRows rows={5} label={t('Loading recent activity')} />
            ) : recent.data.results.length === 0 ? (
              <EmptyState
                title={t('No analyses yet')}
                action={
                  <div className="row">
                    <Link className="btn btn--primary btn--sm" to="/analyze">
                      {t('Analyze your first message')}
                    </Link>
                    <Link className="btn btn--secondary btn--sm" to="/demo">
                      <Icon name="sparkle" /> {t('Try the guided demo')}
                    </Link>
                  </div>
                }
              />
            ) : (
              <HistoryTable
                caption={t('Most recent analyses')}
                records={recent.data.results}
                relativeTime
                onSelect={(record) => openRecord(record.id)}
              />
            )}
          </Card>

          <Card title={t('Latest high-risk detections')} subtitle={t('Score 50 or above')}>
            {highRisk.error ? (
              <ErrorState compact error={highRisk.error} onRetry={highRisk.reload} />
            ) : !highRisk.data ? (
              <SkeletonRows rows={4} label={t('Loading detections')} />
            ) : highRisk.data.results.length === 0 ? (
              <EmptyState compact icon="shield" title={t('No high-risk detections recorded')}>
                {t('That reflects only what has been analyzed here, not the absence of threats.')}
              </EmptyState>
            ) : (
              <ul className="signal-list">
                {highRisk.data.results.map((record) => (
                  <li key={record.id}>
                    <button
                      type="button"
                      className="row-button signal"
                      style={{ gridTemplateColumns: 'minmax(0,1fr) auto' }}
                      onClick={() => openRecord(record.id)}
                    >
                      <span style={{ minWidth: 0 }}>
                        <span className="table__subject" style={{ display: 'block' }} dir="auto">
                          {recordSubject(record, 80)}
                        </span>
                        <span className="row subtle" style={{ gap: 'var(--space-2)', fontSize: 'var(--fs-xs)' }}>
                          <RecordTypeLabel type={record.type} />·<Timestamp iso={record.created_at} relative />
                        </span>
                      </span>
                      <span className="signal__weight">
                        <strong>{recordScore(record)}</strong>
                        {t('score')}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>

        {data && (
          <Notice>
            {t(
              status === 'signed-in'
                ? "Figures cover your {count} analyses in the backend's {store} store."
                : "Figures cover the {count} analyses in the backend's {store} store.",
              { count: formatNumber(data.total_analyzed), store: t(data.storage.backend) },
            )}
            {data.storage.max_items != null &&
              ` ${t('The most recent {max} are kept.', { max: formatNumber(data.storage.max_items) })}`}
            {!data.storage.persistent && ` ${t('History is not persistent and resets when the API server restarts.')}`}
          </Notice>
        )}
      </div>
    </>
  )
}
