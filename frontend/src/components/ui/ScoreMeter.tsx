import { useI18n } from '../../i18n/i18n'
import type { RiskLevel } from '../../types/api'
import { riskMeta } from '../../utils/risk'

interface ScoreMeterProps {
  score: number
  level: RiskLevel | string
  label: string
  size?: 'md' | 'sm'
}

/** A 0-100 risk meter. Exposes role="meter" so the value is announced, not only drawn. */
export function ScoreMeter({ score, level, label, size = 'md' }: ScoreMeterProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)))
  const meta = riskMeta(level)
  const { t } = useI18n()
  return (
    <div
      className={`meter meter--${meta.tone}${size === 'sm' ? ' meter--sm' : ''}`}
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={clamped}
      aria-valuetext={t('{score} out of 100, {level}', { score: clamped, level: t(meta.label) })}
    >
      <div className="meter__fill" style={{ width: `${clamped}%` }} />
    </div>
  )
}

export function ScorePanel({ score, level, label }: { score: number; level: RiskLevel; label: string }) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)))
  const { t } = useI18n()
  return (
    <div className="score">
      <div>
        <span className="score__value">{clamped}</span>
        <span className="score__max">/100</span>
      </div>
      <div className="score__details">
        <ScoreMeter score={clamped} level={level} label={label} />
        <div className="meter-scale" aria-hidden="true">
          <span>0</span>
          <span>{t('Medium ≥ 20')}</span>
          <span>{t('High ≥ 50')}</span>
          <span>100</span>
        </div>
      </div>
    </div>
  )
}
