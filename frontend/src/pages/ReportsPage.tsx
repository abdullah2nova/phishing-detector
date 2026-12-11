import { useState } from 'react'
import { accountsEnabled, useAuth } from '../app/auth'
import { BarList } from '../components/charts/BarList'
import { RiskDistributionBar } from '../components/charts/RiskDistributionBar'
import { TimelineChart } from '../components/charts/TimelineChart'
import { RecordTypeLabel } from '../components/history/RecordTypeLabel'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Notice } from '../components/ui/Notice'
import { PageHeader } from '../components/ui/PageHeader'
import { ClassificationBadge } from '../components/ui/RiskBadge'
import { EmptyState, ErrorState, HistoryDisabledState, SkeletonRows } from '../components/ui/StateViews'
import { StatTile } from '../components/ui/StatTile'
import { ToggleGroup } from '../components/ui/ToggleGroup'
import { useApiQuery } from '../hooks/useApiQuery'
import { getStats } from '../services/api/endpoints'
import type { StatsResponse, UrlClassification } from '../types/api'
import type { StatsScope } from '../types/auth'
import { formatNumber, formatPercent } from '../utils/format'
import { formatTypeCounts } from '../utils/plural'

const RANGE_OPTIONS = [
  { value: 7, label: '7 days' },
  { value: 14, label: '14 days' },
  { value: 30, label: '30 days' },
  { value: 90, label: '90 days' },
] as const

type RangeDays = (typeof RANGE_OPTIONS)[number]['value']

const SCOPE_OPTIONS = [
  { value: 'mine', label: 'My analyses' },
  { value: 'all', label: 'Organization' },
] as const

const CLASSIFICATIONS: UrlClassification[] = ['PHISHING', 'SUSPICIOUS', 'UNKNOWN']

/** Download the exact stats payload the report is built from. */
function exportReport(stats: StatsResponse) {
  const report = { generated_at: new Date().toISOString(), source: '/api/stats', stats }
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `phishing-guard-report-${report.generated_at.slice(0, 10)}.json`
  anchor.click()
  URL.revokeObjectURL(url)
}

export function ReportsPage() {
  const auth = useAuth()
  const [days, setDays] = useState<RangeDays>(30)
  const [requestedScope, setScope] = useState<StatsScope>('mine')
  // Organization-wide counts need the analyst role; the server checks it too.
  const canSeeAll = auth.can('stats:read_global')
  const scope: StatsScope = canSeeAll ? requestedScope : 'mine'
  const stats = useApiQuery(`reports:${days}:${scope}`, (signal) => getStats(days, signal, scope))
  const data = stats.data

  if (stats.error?.isFeatureDisabled) {
    return (
      <>
        <PageHeader eyebrow="Monitor" title="Threat Reports" />
        <Card>
          <HistoryDisabledState />
        </Card>
      </>
    )
  }

  const windowSeries = data?.timeline.series ?? []
  const windowTotal = windowSeries.reduce((sum, day) => sum + day.total, 0)
  const windowHigh = windowSeries.reduce((sum, day) => sum + day.by_level.HIGH, 0)
  const windowMessages = windowSeries.reduce((sum, day) => sum + day.by_type.message, 0)
  const windowUrls = windowSeries.reduce((sum, day) => sum + day.by_type.url, 0)

  return (
    <>
      <PageHeader
        eyebrow="Monitor"
        title="Threat Reports"
        description={
          !accountsEnabled(auth.status)
            ? 'Trends and recurring tactics across everything this backend has analyzed.'
            : scope === 'all'
              ? 'Trends and recurring tactics across every account on this server. Counts only; no message content.'
              : 'Trends and recurring tactics in your own analyses.'
        }
        actions={
          <>
            {canSeeAll && <ToggleGroup label="Report scope" options={SCOPE_OPTIONS} value={scope} onChange={setScope} />}
            <ToggleGroup label="Reporting window" options={RANGE_OPTIONS} value={days} onChange={setDays} />
            <Button icon="download" disabled={!data} onClick={() => data && exportReport(data)}>
              Export JSON
            </Button>
          </>
        }
      />

      {stats.error && !data ? (
        <Card>
          <ErrorState error={stats.error} title="Could not load report data" onRetry={stats.reload} />
        </Card>
      ) : !data ? (
        <Card>
          <SkeletonRows rows={8} label="Loading report" />
        </Card>
      ) : data.total_analyzed === 0 ? (
        <Card>
          <EmptyState icon="chart" title="Nothing to report yet">
            Reports are built only from real analyses. Analyze messages or scan URLs and they will appear here.
          </EmptyState>
        </Card>
      ) : (
        <div className="stack" aria-busy={stats.isLoading}>
          <div className="grid grid--stats">
            <StatTile label={`Analyses · last ${days} days`} value={windowTotal} meta={formatTypeCounts(windowMessages, windowUrls, formatNumber)} />
            <StatTile
              label={`High risk · last ${days} days`}
              swatch="high"
              value={windowHigh}
              meta={windowTotal ? `${formatPercent(windowHigh, windowTotal)} of the window` : 'No analyses in window'}
            />
            <StatTile label="URLs analyzed · all stored" value={data.urls_analyzed} meta="Scans plus links found in messages" />
            <StatTile label="Average score · all stored" value={data.average_score} format={(value) => value.toFixed(1)} />
          </div>

          <Card title="Analysis volume" subtitle={`Per UTC day, last ${days} days, stacked by risk level`}>
            {windowTotal === 0 ? (
              <EmptyState compact icon="chart" title={`No analyses in the last ${days} days`} />
            ) : (
              <TimelineChart series={windowSeries} title={`Analyses per day, last ${days} days`} />
            )}
          </Card>

          <div className="grid grid--2">
            <Card title="Risk by analysis type" subtitle="All stored records">
              <div className="stack">
                {(['message', 'url'] as const).map((type) => {
                  const breakdown = data.by_type[type]
                  return (
                    <div key={type} className="stack stack--sm">
                      <div className="row row--between">
                        <RecordTypeLabel type={type} />
                        <span className="muted tabular">
                          {formatNumber(breakdown.total)} total · avg {breakdown.average_score.toFixed(1)}
                        </span>
                      </div>
                      <RiskDistributionBar
                        counts={breakdown.by_level}
                        label={type === 'url' ? 'URL scans by risk level' : 'Messages by risk level'}
                      />
                    </div>
                  )
                })}
              </div>
            </Card>

            <Card title="URL verdicts" subtitle="Local classification of every URL finding">
              <table className="table">
                <caption className="visually-hidden">URL findings by classification</caption>
                <thead>
                  <tr>
                    <th scope="col">Classification</th>
                    <th scope="col" className="num">
                      Findings
                    </th>
                    <th scope="col" className="num">
                      Share
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {CLASSIFICATIONS.map((classification) => (
                    <tr key={classification}>
                      <td>
                        <ClassificationBadge classification={classification} />
                      </td>
                      <td className="num">{formatNumber(data.url_classifications[classification])}</td>
                      <td className="num">{formatPercent(data.url_classifications[classification], data.urls_analyzed)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="chart-caption">
                “No local verdict” means the offline rules found too little evidence either way, not that the URL is
                safe.
              </p>
            </Card>
          </div>

          <div className="grid grid--2">
            <Card title="Social-engineering tactics" subtitle="Messages that triggered each tactic · all stored">
              {data.message_patterns.length === 0 ? (
                <EmptyState compact title="No tactics detected in stored messages" />
              ) : (
                <BarList
                  label="Messages per social-engineering tactic"
                  items={data.message_patterns.map((item) => ({ key: item.category, label: item.category, value: item.count }))}
                />
              )}
            </Card>

            <Card title="Top URL indicators" subtitle="URL findings that raised each scored indicator · all stored">
              {data.url_signals.length === 0 ? (
                <EmptyState compact title="No scored URL indicators yet" />
              ) : (
                <BarList
                  label="URL findings per indicator"
                  items={data.url_signals.map((item) => ({ key: item.type, label: item.title, value: item.count }))}
                />
              )}
            </Card>
          </div>

          <Notice>
            Source: <code>/api/stats</code>. Window figures use UTC days; “all stored” figures cover the{' '}
            {formatNumber(data.total_analyzed)} records in the backend's {data.storage.backend} store
            {data.storage.persistent ? '.' : ', which resets when the server restarts.'}
          </Notice>
        </div>
      )}
    </>
  )
}
