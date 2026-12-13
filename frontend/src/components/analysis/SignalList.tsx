import { useI18n } from '../../i18n/i18n'
import type { ThreatSignal } from '../../types/api'
import { SeverityBadge } from '../ui/RiskBadge'

/** Renders backend-provided threat signals. Evidence is shown as inert text. */
export function SignalList({ signals }: { signals: ThreatSignal[] }) {
  const { t } = useI18n()
  return (
    <ul className="signal-list">
      {signals.map((signal, index) => (
        <li key={`${signal.type}-${index}`} className="signal">
          <SeverityBadge severity={signal.severity} />
          <div>
            <p className="signal__title">{t(signal.title)}</p>
            <p className="signal__description">{t(signal.description)}</p>
            <p className="signal__evidence">
              {t('Evidence:')} <code dir="ltr">{signal.evidence}</code> ·{' '}
              {t('confidence {level}', { level: t(signal.confidence) })}
            </p>
          </div>
          <div className="signal__weight">
            {signal.weight > 0 ? (
              <>
                <strong>+{signal.weight}</strong>
                {t('points')}
              </>
            ) : (
              <span>{t('Context only')}</span>
            )}
          </div>
        </li>
      ))}
    </ul>
  )
}
