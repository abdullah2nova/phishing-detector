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
import { categoryNameFromStored } from '../i18n/analysisText'
import { useI18n } from '../i18n/i18n'
import { getStats } from '../services/api/endpoints'
import type { StatsResponse, UrlClassification } from '../types/api'
import type { StatsScope } from '../types/auth'
import { formatNumber, formatPercent } from '../utils/format'
import { formatTypeCounts } from '../utils/plural'
import { msg } from '../i18n/i18n'

const RANGE_OPTIONS = [
  { value: 7, label: msg('{days} days') },
  { value: 14, label: msg('{days} days') },
  { value: 30, label: msg('{days} days') },
  { value: 90, label: msg('{days} days') },
] as const

type RangeDays = (typeof RANGE_OPTIONS)[number]['value']

const SCOPE_OPTIONS = [
  { value: 'mine', label: msg('My analyses') },
  { value: 'all', label: msg('Organization') },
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
  const { t } = useI18n()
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
        <PageHeader eyebrow={t('Monitor')} title={t('Threat Reports')} />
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
        eyebrow={t('Monitor')}
        title={t('Threat Reports')}
        description={t(
          !accountsEnabled(auth.status)
            ? 'Trends and recurring tactics across everything this backend has analyzed.'
            : scope === 'all'
              ? 'Trends and recurring tactics across every account on this server. Counts only; no message content.'
              : 'Trends and recurring tactics in your own analyses.',
        )}
        actions={
          <>
            {canSeeAll && (
              <ToggleGroup
                label={t('Report scope')}
                options={SCOPE_OPTIONS.map((option) => ({ ...option, label: t(option.label) }))}
                value={scope}
                onChange={setScope}
              />
            )}
            <ToggleGroup
              label={t('Reporting window')}
              options={RANGE_OPTIONS.map((option) => ({
                ...option,
                label: t(option.label, { days: formatNumber(option.value) }),
              }))}
              value={days}
              onChange={setDays}
            />
            <Button icon="download" disabled={!data} onClick={() => data && exportReport(data)}>
              {t('Export JSON')}
            </Button>
          </>
        }
      />

      {stats.error && !data ? (
        <Card>
          <ErrorState error={stats.error} title={t('Could not load report data')} onRetry={stats.reload} />
        </Card>
      ) : !data ? (
        <Card>
          <SkeletonRows rows={8} label={t('Loading report')} />
        </Card>
      ) : data.total_analyzed === 0 ? (
        <Card>
          <EmptyState icon="chart" title={t('Nothing to report yet')}>
            {t('Reports are built only from real analyses. Analyze messages or scan URLs and they will appear here.')}
          </EmptyState>
        </Card>
      ) : (
        <div className="stack" aria-busy={stats.isLoading}>
          <div className="grid grid--stats">
            <StatTile
              label={t('Analyses · last {days} days', { days: formatNumber(days) })}
              value={windowTotal}
              meta={formatTypeCounts(windowMessages, windowUrls, formatNumber, t)}
            />
            <StatTile
              label={t('High risk · last {days} days', { days: formatNumber(days) })}
              swatch="high"
              value={windowHigh}
              meta={
                windowTotal
                  ? t('{percent} of the window', { percent: formatPercent(windowHigh, windowTotal) })
                  : t('No analyses in window')
              }
            />
            <StatTile
              label={t('URLs analyzed · all stored')}
              value={data.urls_analyzed}
              meta={t('Scans plus links found in messages')}
            />
            <StatTile
              label={t('Average score · all stored')}
              value={data.average_score}
              format={(value) => value.toFixed(1)}
            />
          </div>

          <Card
            title={t('Analysis volume')}
            subtitle={t('Per UTC day, last {days} days, stacked by risk level', { days: formatNumber(days) })}
          >
            {windowTotal === 0 ? (
              <EmptyState
                compact
                icon="chart"
                title={t('No analyses in the last {days} days', { days: formatNumber(days) })}
              />
            ) : (
              <TimelineChart
                series={windowSeries}
                title={t('Analyses per day, last {days} days', { days: formatNumber(days) })}
              />
            )}
          </Card>

          <div className="grid grid--2">
            <Card title={t('Risk by analysis type')} subtitle={t('All stored records')}>
              <div className="stack">
                {(['message', 'url'] as const).map((type) => {
                  const breakdown = data.by_type[type]
                  return (
                    <div key={type} className="stack stack--sm">
                      <div className="row row--between">
                        <RecordTypeLabel type={type} />
                        <span className="muted tabular">
                          {t('{total} total · avg {average}', {
                            total: formatNumber(breakdown.total),
                            average: breakdown.average_score.toFixed(1),
                          })}
                        </span>
                      </div>
                      <RiskDistributionBar
                        counts={breakdown.by_level}
                        label={t(type === 'url' ? 'URL scans by risk level' : 'Messages by risk level')}
                      />
                    </div>
                  )
                })}
              </div>
            </Card>

            <Card title={t('URL verdicts')} subtitle={t('Local classification of every URL finding')}>
              <table className="table">
                <caption className="visually-hidden">{t('URL findings by classification')}</caption>
                <thead>
                  <tr>
                    <th scope="col">{t('Classification')}</th>
                    <th scope="col" className="num">
                      {t('Findings')}
                    </th>
                    <th scope="col" className="num">
                      {t('Share')}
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
                {t(
                  '“No local verdict” means the offline rules found too little evidence either way, not that the URL is safe.',
                )}
              </p>
            </Card>
          </div>

          <div className="grid grid--2">
            <Card
              title={t('Social-engineering tactics')}
              subtitle={t('Messages that triggered each tactic · all stored')}
            >
              {data.message_patterns.length === 0 ? (
                <EmptyState compact title={t('No tactics detected in stored messages')} />
              ) : (
                <BarList
                  label={t('Messages per social-engineering tactic')}
                  items={data.message_patterns.map((item) => ({
                    key: item.category,
                    label: categoryNameFromStored(item.category, t),
                    value: item.count,
                  }))}
                />
              )}
            </Card>

            <Card
              title={t('Top URL indicators')}
              subtitle={t('URL findings that raised each scored indicator · all stored')}
            >
              {data.url_signals.length === 0 ? (
                <EmptyState compact title={t('No scored URL indicators yet')} />
              ) : (
                <BarList
                  label={t('URL findings per indicator')}
                  items={data.url_signals.map((item) => ({ key: item.type, label: t(item.title), value: item.count }))}
                />
              )}
            </Card>
          </div>

          <Notice>
            {t('Source:')} <code>/api/stats</code>.{' '}
            {t(
              data.storage.persistent
                ? "Window figures use UTC days; “all stored” figures cover the {count} records in the backend's {store} store."
                : "Window figures use UTC days; “all stored” figures cover the {count} records in the backend's {store} store, which resets when the server restarts.",
              { count: formatNumber(data.total_analyzed), store: t(data.storage.backend) },
            )}
          </Notice>
        </div>
      )}
    </>
  )
}
