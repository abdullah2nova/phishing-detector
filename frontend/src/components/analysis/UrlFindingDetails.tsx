import type { UrlFinding } from '../../types/api'
import { Notice } from '../ui/Notice'
import { ClassificationBadge, RiskBadge } from '../ui/RiskBadge'
import { ScoreMeter, ScorePanel } from '../ui/ScoreMeter'
import { UrlText } from '../ui/UrlText'
import { SignalList } from './SignalList'

const CONFIDENCE_TEXT: Record<string, string> = {
  high: 'High — several independent or strong indicators agree.',
  medium: 'Medium — at least one strong indicator, or several weaker ones.',
  low: 'Low — a single weak indicator; treat the classification as tentative.',
  unknown: 'Unknown — no scored indicators, so there is no evidence either way.',
}

function yesNo(value: boolean): string {
  return value ? 'Yes' : 'No'
}

/** Full explanation of one URL finding (standalone scan or link inside a message). */
export function UrlFindingDetails({ finding, compact = false }: { finding: UrlFinding; compact?: boolean }) {
  const scored = finding.signals.filter((signal) => signal.weight > 0)
  const context = finding.signals.filter((signal) => signal.weight <= 0)
  const features = finding.features

  const featureRows: [string, string][] = features
    ? [
        ['Normalized URL', finding.normalized_url ?? '—'],
        ['Hostname', finding.hostname],
        ['Top-level domain', features.tld ?? '—'],
        ['IP-address host', features.ip_address_type ?? 'No'],
        ['Subdomain depth', String(features.subdomain_depth)],
        ['Total length', `${features.total_length} characters`],
        ['Path segments', String(features.path_segments)],
        ['Query parameters', String(features.query_parameters)],
        ['Percent-encoded sequences', String(features.percent_encoded_sequences)],
        ['Hyphens in hostname', String(features.hyphen_count)],
        ['Known URL shortener', yesNo(features.is_shortened_url)],
        ['Sensitive terms', features.suspicious_terms.length ? features.suspicious_terms.join(', ') : 'None'],
      ]
    : []

  const featureTable = (
    <dl className="kv">
      {featureRows.map(([label, value]) => (
        <div key={label} style={{ display: 'contents' }}>
          <dt>{label}</dt>
          <dd className={label === 'Normalized URL' || label === 'Hostname' ? 'url-text' : undefined}>{value}</dd>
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
          <span className="subtle">Evidence confidence: {finding.confidence}</span>
        </div>
      </div>

      {compact ? (
        <div className="row" style={{ flexWrap: 'nowrap' }}>
          <strong className="tabular">{finding.score}</strong>
          <div style={{ flex: 1 }}>
            <ScoreMeter score={finding.score} level={finding.level} label={`URL risk score for ${finding.hostname}`} size="sm" />
          </div>
        </div>
      ) : (
        <ScorePanel score={finding.score} level={finding.level} label="URL risk score" />
      )}

      <p>{finding.explanation}</p>
      <Notice tone={finding.classification === 'PHISHING' ? 'danger' : finding.classification === 'SUSPICIOUS' ? 'warning' : 'neutral'}>
        <strong>Recommendation.</strong> {finding.recommendation}
      </Notice>

      <section>
        <h3 className="section-title">Scored indicators ({scored.length})</h3>
        {scored.length > 0 ? (
          <SignalList signals={scored} />
        ) : (
          <p className="empty-hint">
            No scored indicators were found by the local rules. This does not establish that the URL is safe.
          </p>
        )}
      </section>

      {context.length > 0 && (
        <section>
          <h3 className="section-title">Context (not scored)</h3>
          <SignalList signals={context} />
        </section>
      )}

      {!compact && !!features && (
        <section>
          <h3 className="section-title">URL structure</h3>
          {featureTable}
        </section>
      )}
      {compact && !!features && (
        <details>
          <summary className="muted" style={{ cursor: 'pointer' }}>
            URL structure details
          </summary>
          <div style={{ marginTop: 'var(--space-3)' }}>{featureTable}</div>
        </details>
      )}

      {!compact && (
        <p className="subtle" style={{ fontSize: 'var(--fs-xs)' }}>
          {CONFIDENCE_TEXT[finding.confidence] ?? ''} Analysis engine {finding.analysis_version}: offline and
          rule-based. The URL was not visited and no DNS, certificate, or reputation lookup was performed.
        </p>
      )}
    </div>
  )
}
