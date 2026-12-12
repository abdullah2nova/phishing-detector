import { useI18n } from '../../i18n/i18n'
import { RISK_LEVELS, type RiskLevel } from '../../types/api'
import { formatNumber, formatPercent } from '../../utils/format'
import { RISK_META } from '../../utils/risk'

interface RiskDistributionBarProps {
  counts: Partial<Record<RiskLevel, number>>
  /** Thin variant: 8px bar, no inline labels (for compact rows). */
  thin?: boolean
  label?: string
}

/** Minimum share for an inline percentage label to fit inside a tall segment. */
const LABEL_MIN_SHARE = 0.09

/**
 * One whole split into LOW / MEDIUM / HIGH parts (segmented bar).
 * Identity: legend (always) + accessible name; color is never the only channel.
 */
export function RiskDistributionBar({ counts, thin = false, label }: RiskDistributionBarProps) {
  const { t } = useI18n()
  const name = label ?? t('Risk distribution')
  const values = RISK_LEVELS.map((level) => ({ level, count: counts[level] ?? 0 }))
  const total = values.reduce((sum, item) => sum + item.count, 0)
  const description =
    total === 0
      ? t('{label}: no analyses recorded', { label: name })
      : `${name}: ` +
        values
          .map((item) => `${t(RISK_META[item.level].label)} ${formatNumber(item.count)} (${formatPercent(item.count, total)})`)
          .join(t(', '))

  return (
    <div>
      {total === 0 ? (
        <div className={`segbar segbar--empty${thin ? ' segbar--thin' : ''}`} role="img" aria-label={description} />
      ) : (
        <div className={`segbar${thin ? ' segbar--thin' : ''}`} role="img" aria-label={description}>
          {values
            .filter((item) => item.count > 0)
            .map((item) => {
              const share = item.count / total
              return (
                <div
                  key={item.level}
                  className={`segbar__part segbar__part--${RISK_META[item.level].tone} swatch--${RISK_META[item.level].tone}`}
                  style={{ flexGrow: item.count, flexBasis: 0 }}
                  title={`${t(RISK_META[item.level].label)}: ${formatNumber(item.count)} (${formatPercent(item.count, total)})`}
                >
                  {!thin && share >= LABEL_MIN_SHARE ? formatPercent(item.count, total) : null}
                </div>
              )
            })}
        </div>
      )}
      {!thin && (
        <ul className="legend" aria-hidden="true">
          {values.map((item) => (
            <li key={item.level} className="legend__item">
              <span className={`legend__swatch swatch--${RISK_META[item.level].tone}`} />
              {t(RISK_META[item.level].label)}
              <span className="legend__value">{formatNumber(item.count)}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
