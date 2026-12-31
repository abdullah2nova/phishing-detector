import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { ErrorState, LoadingState } from '../components/ui/StateViews'
import type { ApiQuery } from '../hooks/useApiQuery'
import { msg, useI18n } from '../i18n/i18n'

import { reportCsv, type SocReport } from '../utils/socReport'

const riskNames = { HIGH: msg('High'), MEDIUM: msg('Medium'), LOW: msg('Low') }

function download(report: SocReport) {
  const url = URL.createObjectURL(new Blob(['\uFEFF' + reportCsv(report)], { type: 'text/csv;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = 'phishing-guard-soc-report.csv'
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function SocPerformanceReport({ query, days, onDaysChange, disabled }: {
  query: ApiQuery<SocReport>; days: number; onDaysChange: (days: number) => void; disabled: boolean
}) {
  const { t, lang } = useI18n()
  // useApiQuery can hold a previous scope's result during reload. Never render
  // or export that stale snapshot, including while a mutation is pending.
  const report = !query.isLoading && !query.error ? query.data : undefined
  const number = new Intl.NumberFormat(lang === 'ar' ? 'ar-SA' : 'en-GB', { maximumFractionDigits: 1 })
  const minutes = (seconds: number | null) => seconds === null ? '—' : number.format(seconds / 60)
  return (
    <Card title={t('SOC performance report')} subtitle={t('Incidents created in the selected period and visible in the selected scope.')}
      actions={<>
        <label>{t('Report period')}{' '}
          <select value={days} onChange={event => onDaysChange(Number(event.target.value))} disabled={disabled}>
            <option value={7}>{t('Last 7 days')}</option>
            <option value={30}>{t('Last 30 days')}</option>
            <option value={90}>{t('Last 90 days')}</option>
          </select>
        </label>
        <Button disabled={disabled || !report} onClick={() => { if (report && !disabled) download(report) }}>{t('Export SOC CSV')}</Button>
      </>}>
      {query.error ? <ErrorState error={query.error} onRetry={query.reload} /> : !report ? <LoadingState /> : (
        <div className="stack">
          <div className="grid grid--2">
            <dl className="kv">
              <dt>{t('Total incidents')}</dt><dd>{number.format(report.total)}</dd>
              <dt>{t('Open incident')}</dt><dd>{number.format(report.status_counts.open)}</dd>
              <dt>{t('In review')}</dt><dd>{number.format(report.status_counts.in_review)}</dd>
              <dt>{t('Closed incident')}</dt><dd>{number.format(report.status_counts.closed)}</dd>
              <dt>{t('Active high-risk incidents')}</dt><dd>{number.format(report.high_active)}</dd>
            </dl>
            <dl className="kv">
              <dt>{t('High')}</dt><dd>{number.format(report.risk_counts.HIGH)}</dd>
              <dt>{t('Medium')}</dt><dd>{number.format(report.risk_counts.MEDIUM)}</dd>
              <dt>{t('Low')}</dt><dd>{number.format(report.risk_counts.LOW)}</dd>
              <dt>{t('Confirmed phishing')}</dt><dd>{number.format(report.resolution_counts.phishing)}</dd>
              <dt>{t('Benign')}</dt><dd>{number.format(report.resolution_counts.benign)}</dd>
              <dt>{t('Inconclusive')}</dt><dd>{number.format(report.resolution_counts.inconclusive)}</dd>
            </dl>
          </div>
          <div className="grid grid--2">
            <div className="stack stack--sm">
              <h3>{t('Mean time to first claim (min)')}</h3>
              <strong>{minutes(report.mean_claim_seconds)}</strong>
              <span className="subtle">{t('Sample: {count} incidents', { count: number.format(report.claimed_sample) })}</span>
            </div>
            <div className="stack stack--sm">
              <h3>{t('Mean time to close (min)')}</h3>
              <strong>{minutes(report.mean_close_seconds)}</strong>
              <span className="subtle">{t('Sample: {count} incidents', { count: number.format(report.closed_sample) })}</span>
            </div>
          </div>
          <section className="stack stack--sm">
            <h3>{t('Detector risk vs human review')}</h3>
            <div className="grid grid--2">
              {(['HIGH', 'MEDIUM', 'LOW'] as const).map(risk => (
                <div key={risk}>
                  <h4>{t(riskNames[risk])}</h4>
                  <dl className="kv">
                    <dt>{t('Confirmed phishing')}</dt><dd>{number.format(report.review_monitor.matrix[risk].phishing)}</dd>
                    <dt>{t('Benign')}</dt><dd>{number.format(report.review_monitor.matrix[risk].benign)}</dd>
                    <dt>{t('Inconclusive')}</dt><dd>{number.format(report.review_monitor.matrix[risk].inconclusive)}</dd>
                  </dl>
                </div>
              ))}
              <dl className="kv">
                <dt>{t('Conclusive reviews')}</dt><dd>{number.format(report.review_monitor.conclusive)}</dd>
                <dt>{t('Risk-review contrasts')}</dt><dd>{number.format(report.review_monitor.contrast_flags)}</dd>
                <dt>{t('Medium-risk conclusive reviews')}</dt><dd>{number.format(report.review_monitor.medium_conclusive)}</dd>
              </dl>
            </div>
            <p className="subtle">{t('Selected reviewed incidents only. These counts are not model accuracy, error rates, or shadow-model results.')}</p>
          </section>
          <p className="subtle">{t('Times start at escalation, not attack onset. Missing timestamps are excluded; no sample is shown as a dash. Register filters do not change the report.')}</p>
          <p className="subtle">{t('Report generated')}: <time dateTime={report.generated_at}>{new Date(report.generated_at).toLocaleString(lang === 'ar' ? 'ar-SA' : 'en-GB')}</time></p>
        </div>
      )}
    </Card>
  )
}
