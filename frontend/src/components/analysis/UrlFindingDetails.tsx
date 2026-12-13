import { assessmentStatement, CONFIDENCE_TEXT, urlExplanation, urlRecommendation } from '../../i18n/analysisText'
import { useI18n } from '../../i18n/i18n'
import { brandRelationText } from '../../i18n/intelText'
import type { Assessment, UrlFinding } from '../../types/api'
import { formatNumber } from '../../utils/format'
import { Notice } from '../ui/Notice'
import { ClassificationBadge, RiskBadge } from '../ui/RiskBadge'
import { ScoreMeter, ScorePanel } from '../ui/ScoreMeter'
import { UrlText } from '../ui/UrlText'
import { SignalList } from './SignalList'

/** Full explanation of one URL finding (standalone scan or link inside a message). */
export function UrlFindingDetails({
  finding,
  compact = false,
}: {
  finding: UrlFinding & { assessment?: Assessment }
  compact?: boolean
}) {
  const i18n = useI18n()
  const { t } = i18n
  const scored = finding.signals.filter((signal) => signal.weight > 0)
  const context = finding.signals.filter((signal) => signal.weight <= 0)
  const features = finding.features
  const yesNo = (value: boolean) => (value ? t('Yes') : t('No'))
  const domain = finding.domain
  const relation = finding.brand_relation
  const embedded = finding.embedded_urls ?? []

  const domainRows: [string, string, boolean][] = domain
    ? [
        [t('Registrable domain'), domain.registrable_domain ?? '—', true],
        [t('Public suffix'), domain.public_suffix || '—', true],
        [t('Subdomains'), domain.subdomains.length ? domain.subdomains.join('.') : t('None'), true],
        [t('Scheme'), domain.scheme || '—', false],
        ...(domain.unicode_hostname && domain.unicode_hostname !== domain.hostname
          ? ([[t('Hostname as displayed'), domain.unicode_hostname, true]] as [string, string, boolean][])
          : []),
        ...(relation ? ([[t('Listed organisation'), brandRelationText(relation, t, i18n.lang), false]] as [string, string, boolean][]) : []),
        ...(embedded.length ? ([[t('Links carried inside'), embedded.join(' '), true]] as [string, string, boolean][]) : []),
      ]
    : []

  const featureRows: [string, string, boolean][] = features
    ? [
        [t('Normalized URL'), finding.normalized_url ?? '—', true],
        [t('Hostname'), finding.hostname, true],
        ...domainRows,
        [t('Top-level domain'), features.tld ?? '—', false],
        [t('IP-address host'), features.ip_address_type ?? t('No'), false],
        [t('Subdomain depth'), formatNumber(features.subdomain_depth), false],
        [t('Total length'), t('{count} characters', { count: formatNumber(features.total_length) }), false],
        [t('Path segments'), formatNumber(features.path_segments), false],
        [t('Query parameters'), formatNumber(features.query_parameters), false],
        [t('Percent-encoded sequences'), formatNumber(features.percent_encoded_sequences), false],
        [t('Hyphens in hostname'), formatNumber(features.hyphen_count), false],
        [t('Known URL shortener'), yesNo(features.is_shortened_url), false],
        [t('Sensitive terms'), features.suspicious_terms.length ? features.suspicious_terms.join(', ') : t('None'), false],
      ]
    : []

  const featureTable = (
    <dl className="kv">
      {featureRows.map(([label, value, isUrl]) => (
        <div key={label} style={{ display: 'contents' }}>
          <dt>{label}</dt>
          <dd className={isUrl ? 'url-text' : undefined} dir={isUrl ? 'ltr' : undefined}>
            {value}
          </dd>
        </div>
      ))}
    </dl>
  )

  return (
    <div className="stack">
      <div className="stack stack--sm">
        <UrlText url={finding.url} />
        <div className="row">
          <ClassificationBadge classification={finding.classification} />
          <RiskBadge level={finding.level} />
          <span className="subtle">{t('Evidence confidence: {level}', { level: t(finding.confidence) })}</span>
        </div>
      </div>

      {compact ? (
        <div className="row" style={{ flexWrap: 'nowrap' }}>
          <strong className="tabular">{finding.score}</strong>
          <div style={{ flex: 1 }}>
            <ScoreMeter
              score={finding.score}
              level={finding.level}
              label={t('URL risk score for {host}', { host: finding.hostname })}
              size="sm"
            />
          </div>
        </div>
      ) : (
        <ScorePanel score={finding.score} level={finding.level} label={t('URL risk score')} />
      )}

      {relation && relation.status !== 'none' && <p className="subtle">{brandRelationText(relation, t, i18n.lang)}</p>}
      <p>{urlExplanation(finding, i18n)}</p>
      <Notice tone={finding.classification === 'PHISHING' ? 'danger' : finding.classification === 'SUSPICIOUS' ? 'warning' : 'neutral'}>
        <strong>{t('Recommendation.')}</strong> {urlRecommendation(finding, t)}
      </Notice>
      {finding.assessment && <p className="subtle">{assessmentStatement(finding.assessment, t)}</p>}

      <section>
        <h3 className="section-title">{t('Scored indicators ({count})', { count: formatNumber(scored.length) })}</h3>
        {scored.length > 0 ? (
          <SignalList signals={scored} />
        ) : (
          <p className="empty-hint">
            {t('No scored indicators were found by the local rules. This does not establish that the URL is safe.')}
          </p>
        )}
      </section>

      {context.length > 0 && (
        <section>
          <h3 className="section-title">{t('Context (not scored)')}</h3>
          <SignalList signals={context} />
        </section>
      )}

      {!compact && !!features && (
        <section>
          <h3 className="section-title">{t('URL structure')}</h3>
          {featureTable}
        </section>
      )}
      {compact && !!features && (
        <details>
          <summary className="muted" style={{ cursor: 'pointer' }}>
            {t('URL structure details')}
          </summary>
          <div style={{ marginTop: 'var(--space-3)' }}>{featureTable}</div>
        </details>
      )}

      {!compact && (
        <p className="subtle" style={{ fontSize: 'var(--fs-xs)' }}>
          {t(CONFIDENCE_TEXT[finding.confidence] ?? '')}{' '}
          {t('Analysis engine {version}: offline and rule-based. The URL was not visited and no DNS, certificate, or reputation lookup was performed.', {
            version: finding.analysis_version,
          })}
        </p>
      )}
    </div>
  )
}
