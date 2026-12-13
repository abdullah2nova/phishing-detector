import {
  LANGUAGE_TEXT,
  assessmentStatement,
  categoriesOf,
  categoryName,
  messageExplanation,
  recommendationsOf,
} from '../../i18n/analysisText'
import { countLabel, useI18n } from '../../i18n/i18n'
import { INTEL_LEVEL, pick } from '../../i18n/intelText'
import type { MessageAnalysis } from '../../types/api'
import { formatNumber } from '../../utils/format'
import { riskMeta } from '../../utils/risk'
import { Icon } from '../ui/Icon'
import { Notice } from '../ui/Notice'
import { RiskBadge } from '../ui/RiskBadge'
import { ScorePanel } from '../ui/ScoreMeter'
import { Timestamp } from '../ui/Timestamp'
import { UntrustedText } from '../ui/UntrustedText'
import { AiFindingPanel } from './AiFindingPanel'
import { IntelligencePanel } from './IntelligencePanel'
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

/** Number of tactic categories in the rules that produced this result. */
function categoryTotal(version: string): number {
  return version === 'message-rules-v2' ? 5 : 7
}

export function MessageAnalysisDetails({ result, showMessage = false }: MessageAnalysisDetailsProps) {
  const i18n = useI18n()
  const { t } = i18n
  const meta = riskMeta(result.overall_level)
  const categories = categoriesOf(result)
  const urlMax = result.urls.reduce((max, finding) => Math.max(max, finding.score), 0)
  const keywordDisplay = Math.min(100, result.keyword.score)
  const aiUsable = result.ai !== null && !result.ai.error
  const intel = result.intelligence ?? null
  const recommendations =
    intel && intel.recommendations.length > 0
      ? intel.recommendations.map((item) => pick(item, i18n.lang))
      : recommendationsOf(result, t)

  return (
    <div className="stack">
      <section className="verdict" aria-label={t('Verdict')}>
        <div className="row row--between">
          <RiskBadge level={result.overall_level} size="lg" />
          <span className="subtle">
            <Timestamp iso={result.created_at} />
          </span>
        </div>
        <ScorePanel score={result.overall_score} level={result.overall_level} label={t('Overall message risk score')} />
        <Notice tone={result.overall_level === 'HIGH' ? 'danger' : result.overall_level === 'MEDIUM' ? 'warning' : 'neutral'}>
          {t(meta.description)}
        </Notice>
        <p className="verdict__summary">{messageExplanation(result, i18n)}</p>
        {(result.language || result.assessment) && (
          <dl className="kv kv--compact">
            {result.language && (
              <>
                <dt>{t('Language detected')}</dt>
                <dd>{t(LANGUAGE_TEXT[result.language] ?? result.language)}</dd>
              </>
            )}
            {result.assessment && (
              <>
                <dt>{t('Evidence basis')}</dt>
                <dd>
                  {result.assessment.basis === 'indicators' ? t('Risk indicators only') : t('No indicators found')} ·{' '}
                  {t('not confirmed malicious')}
                </dd>
                <dt>{t('Confidence')}</dt>
                <dd>
                  {result.assessment.confidence
                    ? t('{level} (from the AI model)', { level: t(result.assessment.confidence) })
                    : intel
                      ? t('{level} ({score} of 100): how much evidence there is, not a probability', {
                          level: t(intel.confidence.level),
                          score: formatNumber(intel.confidence.score),
                        })
                      : t('Not reported: the rule layers produce no calibrated confidence')}
                </dd>
              </>
            )}
          </dl>
        )}
        {(intel || result.assessment) && (
          <p className="subtle" style={{ fontSize: 'var(--fs-sm)' }}>
            {intel ? pick(intel.statement, i18n.lang) : result.assessment && assessmentStatement(result.assessment, t)}
          </p>
        )}
      </section>

      <section aria-label={t('Score by analysis layer')}>
        <h3 className="section-title">
          {intel
            ? t('Score by layer — the overall score is the combined evidence assessment')
            : t('Score by layer — the overall score is the highest layer')}
        </h3>
        <div className="layer-grid">
          {intel && (
            <Layer name={t('Combined evidence')} value={String(intel.score)} note={t(INTEL_LEVEL[intel.level]?.label ?? intel.level)} />
          )}
          <Layer
            name={t('Keywords')}
            value={String(keywordDisplay)}
            note={
              result.keyword.score > 100
                ? t('Raw {score}, capped at 100', { score: result.keyword.score })
                : countLabel(t, result.keyword.matches.length, '{count} risky term', '{count} risky terms', formatNumber(result.keyword.matches.length))
            }
          />
          <Layer
            name={t('Behavior patterns')}
            value={String(result.patterns.score)}
            note={t('{count} of {total} tactic categories', {
              count: formatNumber(categories.length),
              total: formatNumber(categoryTotal(result.analysis.version)),
            })}
          />
          <Layer
            name={t('Links')}
            value={result.urls.length ? String(urlMax) : '—'}
            note={
              result.urls.length
                ? countLabel(t, result.urls.length, 'Highest of {count} link', 'Highest of {count} links', formatNumber(result.urls.length))
                : t('No links found')
            }
          />
          <Layer
            name={t('AI semantic')}
            value={aiUsable && result.ai ? String(result.ai.score) : '—'}
            note={
              result.ai === null
                ? t('Not configured')
                : result.ai.error
                  ? t('Unavailable')
                  : t('Confidence {level}', { level: t(result.ai.confidence) })
            }
          />
        </div>
      </section>

      {intel && <IntelligencePanel intel={intel} />}

      <section aria-label={t('Social-engineering tactics')}>
        <h3 className="section-title">{t('Social-engineering tactics')}</h3>
        {categories.length > 0 ? (
          <ul className="signal-list">
            {categories.map((category) => {
              const name = categoryName(category, t)
              return (
                <li key={category.code} className="signal" style={{ gridTemplateColumns: 'auto minmax(0,1fr) auto' }}>
                  <Icon name="alert" size={16} />
                  <div>
                    <p className="signal__title">{name}</p>
                    {category.explanation && <p className="signal__description">{t(category.explanation)}</p>}
                    <ul className="chip-list" style={{ marginTop: 'var(--space-2)' }} aria-label={t('Terms matched for {category}', { category: name })}>
                      {category.terms.map((term) => (
                        <li key={term} className="chip" dir="auto">
                          {term}
                        </li>
                      ))}
                    </ul>
                  </div>
                  {category.weight > 0 && (
                    <div className="signal__weight">
                      <strong>+{category.weight}</strong>
                      {t('points')}
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        ) : (
          <p className="empty-hint">{t('No common social-engineering patterns were matched.')}</p>
        )}
      </section>

      <section aria-label={t('Risky keywords')}>
        <h3 className="section-title">{t('Risky keywords')}</h3>
        {result.keyword.matches.length > 0 ? (
          <ul className="chip-list">
            {result.keyword.matches.map((match) => (
              <li key={match} className="chip" dir="auto">
                {match}
              </li>
            ))}
          </ul>
        ) : (
          <p className="empty-hint">{t('No weighted keywords were matched.')}</p>
        )}
      </section>

      <section aria-label={t('AI semantic analysis')}>
        <h3 className="section-title">{t('AI semantic analysis')}</h3>
        <AiFindingPanel ai={result.ai} />
      </section>

      <section aria-label={t('Links found in the message')}>
        <h3 className="section-title">{t('Links found in the message ({count})', { count: formatNumber(result.urls.length) })}</h3>
        {result.urls.length > 0 ? (
          <div className="stack">
            {result.urls.map((finding, index) => (
              <div key={`${finding.url}-${index}`} className="card" style={{ padding: 'var(--space-4)', background: 'var(--surface-sunken)' }}>
                <UrlFindingDetails finding={finding} compact />
              </div>
            ))}
          </div>
        ) : (
          <p className="empty-hint">{t('No URLs or bare domains were detected in the text.')}</p>
        )}
      </section>

      <section aria-label={t('Recommended actions')}>
        <h3 className="section-title">{t('Recommended actions')}</h3>
        <ul className="bullet-list">
          {recommendations.map((recommendation) => (
            <li key={recommendation}>
              <Icon name="check" size={14} />
              <span>{recommendation}</span>
            </li>
          ))}
        </ul>
      </section>

      {showMessage && (
        <section aria-label={t('Submitted message')}>
          <h3 className="section-title">{t('Submitted message')}</h3>
          <UntrustedText text={result.message} label={t('Message')} />
        </section>
      )}

      <p className="subtle" style={{ fontSize: 'var(--fs-xs)' }}>
        {t('Analysis')} <code>{result.id}</code> · {t(result.analysis.engine)} ({result.analysis.version}).{' '}
        {t('Heuristic results can miss novel attacks and flag legitimate messages; verify through a trusted channel.')}
      </p>
    </div>
  )
}
