import { useI18n } from '../../i18n/i18n'
import type { AiFinding } from '../../types/api'
import { Notice } from '../ui/Notice'
import { RiskBadge } from '../ui/RiskBadge'

/** Optional semantic (LLM) layer. Distinguishes "not configured" from "failed". */
export function AiFindingPanel({ ai }: { ai: AiFinding | null }) {
  const { t, lang } = useI18n()
  if (ai === null) {
    return (
      <p className="empty-hint">
        {t('The AI layer is not configured on this server (no {setting} in the backend environment). The verdict is based on the rule-based layers only.', {
          setting: 'ANTHROPIC_API_KEY',
        })}
      </p>
    )
  }
  if (ai.error) {
    return (
      <Notice tone="warning">
        <strong>{t('AI analysis unavailable.')}</strong> {t(ai.error)} {t('The verdict is based on the rule-based layers only.')}
      </Notice>
    )
  }
  return (
    <div className="stack stack--sm">
      <div className="row">
        <RiskBadge level={ai.level} />
        <span className="muted">
          {t('Score')} <strong className="tabular">{ai.score}</strong> · {t('model confidence {level}', { level: t(ai.confidence) })}
        </span>
      </div>
      {ai.summary && <p dir="auto">{ai.summary}</p>}
      {ai.red_flags.length > 0 && (
        <ul className="chip-list" aria-label={t('AI red flags')}>
          {ai.red_flags.map((flag, index) => (
            <li key={index} className="chip" style={{ fontFamily: 'var(--font-sans)' }} dir="auto">
              {flag}
            </li>
          ))}
        </ul>
      )}
      <p className="subtle" style={{ fontSize: 'var(--fs-xs)' }}>
        {lang === 'ar' && t('The summary and red flags are shown as the model wrote them.')}{' '}
        {t('AI output is advisory and can be wrong. It is one input to the score, never the sole basis for trust.')}
      </p>
    </div>
  )
}
