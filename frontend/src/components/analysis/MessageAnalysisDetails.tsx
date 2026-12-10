import type { MessageAnalysis } from '../../types/api'
import { riskMeta } from '../../utils/risk'
import { Icon } from '../ui/Icon'
import { Notice } from '../ui/Notice'
import { RiskBadge } from '../ui/RiskBadge'
import { ScorePanel } from '../ui/ScoreMeter'
import { Timestamp } from '../ui/Timestamp'
import { UntrustedText } from '../ui/UntrustedText'
import { AiFindingPanel } from './AiFindingPanel'
import { UrlFindingDetails } from './UrlFindingDetails'

interface MessageAnalysisDetailsProps {
  result: MessageAnalysis
  /** Show the submitted message (history view). The analyzer already shows its own input. */
  showMessage?: boolean
}

function Layer({ name, value, note }: { name: string; value: string; note: string }) {
  return (
    <div className="layer">
      <span className="layer__name">{name}</span>
      <span className="layer__value">{value}</span>
      <span className="layer__note">{note}</span>
    </div>
  )
}

export function MessageAnalysisDetails({ result, showMessage = false }: MessageAnalysisDetailsProps) {
  const meta = riskMeta(result.overall_level)
  const patternEntries = Object.entries(result.patterns.signals).filter(([, terms]) => terms.length > 0)
  const urlMax = result.urls.reduce((max, finding) => Math.max(max, finding.score), 0)
  const keywordDisplay = Math.min(100, result.keyword.score)
  const aiUsable = result.ai !== null && !result.ai.error

  return (
    <div className="stack">
      <section className="verdict" aria-label="Verdict">
        <div className="row row--between">
          <RiskBadge level={result.overall_level} size="lg" />
          <span className="subtle">
            <Timestamp iso={result.created_at} />
          </span>
        </div>
        <ScorePanel score={result.overall_score} level={result.overall_level} label="Overall message risk score" />
        <Notice tone={result.overall_level === 'HIGH' ? 'danger' : result.overall_level === 'MEDIUM' ? 'warning' : 'neutral'}>
          {meta.description}
        </Notice>
        <p className="verdict__summary">{result.patterns.explanation}</p>
      </section>

      <section aria-label="Score by analysis layer">
        <h3 className="section-title">Score by layer — the overall score is the highest layer</h3>
        <div className="layer-grid">
          <Layer
            name="Keywords"
            value={String(keywordDisplay)}
            note={
              result.keyword.score > 100
                ? `Raw ${result.keyword.score}, capped at 100`
                : `${result.keyword.matches.length} risky term${result.keyword.matches.length === 1 ? '' : 's'}`
            }
          />
          <Layer name="Behavior patterns" value={String(result.patterns.score)} note={`${patternEntries.length} of 5 tactic categories`} />
          <Layer
            name="Links"
            value={result.urls.length ? String(urlMax) : '—'}
            note={result.urls.length ? `Highest of ${result.urls.length} link${result.urls.length === 1 ? '' : 's'}` : 'No links found'}
          />
          <Layer
            name="AI semantic"
            value={aiUsable && result.ai ? String(result.ai.score) : '—'}
            note={result.ai === null ? 'Not configured' : result.ai.error ? 'Unavailable' : `Confidence ${result.ai.confidence}`}
          />
        </div>
      </section>

      <section aria-label="Social engineering tactics">
        <h3 className="section-title">Social-engineering tactics</h3>
        {patternEntries.length > 0 ? (
          <ul className="signal-list">
            {patternEntries.map(([category, terms]) => (
              <li key={category} className="signal" style={{ gridTemplateColumns: 'auto minmax(0,1fr)' }}>
                <Icon name="alert" size={16} />
                <div>
                  <p className="signal__title">{category}</p>
                  <ul className="chip-list" style={{ marginTop: 'var(--space-2)' }} aria-label={`Terms matched for ${category}`}>
                    {terms.map((term) => (
                      <li key={term} className="chip">
                        {term}
                      </li>
                    ))}
                  </ul>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p className="empty-hint">No common social-engineering patterns were matched.</p>
        )}
      </section>

      <section aria-label="Risky keywords">
        <h3 className="section-title">Risky keywords</h3>
        {result.keyword.matches.length > 0 ? (
          <ul className="chip-list">
            {result.keyword.matches.map((match) => (
              <li key={match} className="chip">
                {match}
              </li>
            ))}
          </ul>
        ) : (
          <p className="empty-hint">No weighted keywords were matched.</p>
        )}
      </section>

      <section aria-label="AI semantic analysis">
        <h3 className="section-title">AI semantic analysis</h3>
        <AiFindingPanel ai={result.ai} />
      </section>

      <section aria-label="Links found in the message">
        <h3 className="section-title">Links found in the message ({result.urls.length})</h3>
        {result.urls.length > 0 ? (
          <div className="stack">
            {result.urls.map((finding, index) => (
              <div key={`${finding.url}-${index}`} className="card" style={{ padding: 'var(--space-4)', background: 'var(--surface-sunken)' }}>
                <UrlFindingDetails finding={finding} compact />
              </div>
            ))}
          </div>
        ) : (
          <p className="empty-hint">No URLs or bare domains were detected in the text.</p>
        )}
      </section>

      <section aria-label="Recommended actions">
        <h3 className="section-title">Recommended actions</h3>
        <ul className="bullet-list">
          {result.recommendations.map((recommendation) => (
            <li key={recommendation}>
              <Icon name="check" size={14} />
              <span>{recommendation}</span>
            </li>
          ))}
        </ul>
      </section>

      {showMessage && (
        <section aria-label="Submitted message">
          <h3 className="section-title">Submitted message</h3>
          <UntrustedText text={result.message} label="Message" />
        </section>
      )}

      <p className="subtle" style={{ fontSize: 'var(--fs-xs)' }}>
        Analysis <code>{result.id}</code> · {result.analysis.engine} ({result.analysis.version}). Heuristic results can
        miss novel attacks and flag legitimate messages; verify through a trusted channel.
      </p>
    </div>
  )
}
