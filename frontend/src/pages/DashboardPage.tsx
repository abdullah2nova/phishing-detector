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
import { getHistory, getStats } from '../services/api/endpoints'
import { formatNumber, formatPercent } from '../utils/format'
import { formatTypeCounts } from '../utils/plural'

const TIMELINE_DAYS = 14

export function DashboardPage() {
  const { preferences } = usePreferences()
  const { status } = useAuth()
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
      eyebrow="Monitor"
      title="Security overview"
      description="Live figures from this Phishing Guard backend's analysis history."
      actions={
        <>
          <Link className="btn btn--secondary" to="/scan">
            <Icon name="link" /> Scan URL
          </Link>
          <Link className="btn btn--primary" to="/analyze">
            <Icon name="message" /> Analyze message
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
  const share = (value: number | null) => (value !== null && total ? `${formatPercent(value, total)} of analyses` : undefined)

  return (
    <>
      {header}
      <div className="stack">
        {stats.error && !data ? (
          <Card>
            <ErrorState error={stats.error} title="Could not load statistics" onRetry={reloadAll} />
          </Card>
        ) : (
          <div className="grid grid--stats" aria-busy={!data}>
            <StatTile
              label="Total analyses"
              value={total}
              meta={
                data
                  ? formatTypeCounts(data.by_type.message.total, data.by_type.url.total, formatNumber)
                  : undefined
              }
            />
            <StatTile label="High risk" swatch="high" value={level('HIGH')} meta={share(level('HIGH'))} />
            <StatTile label="Medium risk" swatch="medium" value={level('MEDIUM')} meta={share(level('MEDIUM'))} />
            <StatTile label="Low risk" swatch="low" value={level('LOW')} meta={share(level('LOW'))} />
            <StatTile
              label="Average risk score"
              value={data ? data.average_score : null}
              format={(value) => value.toFixed(1)}
              meta="Mean of 0–100 scores"
            />
          </div>
        )}

        <div className="grid grid--main-side">
          <Card
            title="Analysis activity"
            subtitle={`Last ${TIMELINE_DAYS} days by risk level · UTC days`}
            actions={
              <Button variant="ghost" size="sm" icon="refresh" onClick={reloadAll} loading={isRefreshing}>
                Refresh
              </Button>
            }
          >
            {data ? (
              data.total_analyzed === 0 ? (
                <EmptyState compact icon="chart" title="No activity yet">
                  Charts fill in as messages and URLs are analyzed.
                </EmptyState>
              ) : (
                <TimelineChart series={data.timeline.series} title={`Analyses per day, last ${TIMELINE_DAYS} days`} />
              )
            ) : stats.error ? (
              <ErrorState compact error={stats.error} onRetry={stats.reload} />
            ) : (
              <SkeletonRows rows={5} label="Loading activity" />
            )}
          </Card>

          <Card title="Risk distribution" subtitle="All stored analyses">
            {data ? (
              <div className="stack">
                <RiskDistributionBar counts={data.by_level} label="Risk distribution of all stored analyses" />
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
                        label={type === 'url' ? 'URL scan risk distribution' : 'Message risk distribution'}
                      />
                    </div>
                  ))}
                </div>
              </div>
            ) : stats.error ? (
              <ErrorState compact error={stats.error} onRetry={stats.reload} />
            ) : (
              <SkeletonRows rows={3} label="Loading distribution" />
            )}
          </Card>
        </div>

        <div className="grid grid--main-side">
          <Card
            title="Recent activity"
            flush
            actions={
              <Link className="btn btn--ghost btn--sm" to="/history">
                View all <Icon name="arrow" />
              </Link>
            }
          >
            {recent.error ? (
              <ErrorState compact error={recent.error} onRetry={recent.reload} />
            ) : !recent.data ? (
              <SkeletonRows rows={5} label="Loading recent activity" />
            ) : recent.data.results.length === 0 ? (
              <EmptyState
                title="No analyses yet"
                action={
                  <Link className="btn btn--primary btn--sm" to="/analyze">
                    Analyze your first message
                  </Link>
                }
              />
            ) : (
              <HistoryTable
                caption="Most recent analyses"
                records={recent.data.results}
                relativeTime
                onSelect={(record) => openRecord(record.id)}
              />
            )}
          </Card>

          <Card title="Latest high-risk detections" subtitle="Score 50 or above">
            {highRisk.error ? (
              <ErrorState compact error={highRisk.error} onRetry={highRisk.reload} />
            ) : !highRisk.data ? (
              <SkeletonRows rows={4} label="Loading detections" />
            ) : highRisk.data.results.length === 0 ? (
              <EmptyState compact icon="shield" title="No high-risk detections recorded">
                That reflects only what has been analyzed here, not the absence of threats.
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
                        score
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
            Figures cover {status === 'signed-in' ? 'your' : 'the'} {formatNumber(data.total_analyzed)} analyses in the backend's {data.storage.backend} store
            {data.storage.max_items != null ? ` (most recent ${formatNumber(data.storage.max_items)} kept).` : '.'}
            {!data.storage.persistent && ' History is not persistent and resets when the API server restarts.'}
          </Notice>
        )}
      </div>
    </>
  )
}
