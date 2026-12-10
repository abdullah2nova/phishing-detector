import type { ThreatSignal } from '../../types/api'
import { SeverityBadge } from '../ui/RiskBadge'

/** Renders backend-provided threat signals. Evidence is shown as inert text. */
export function SignalList({ signals }: { signals: ThreatSignal[] }) {
  return (
    <ul className="signal-list">
      {signals.map((signal, index) => (
        <li key={`${signal.type}-${index}`} className="signal">
          <SeverityBadge severity={signal.severity} />
          <div>
            <p className="signal__title">{signal.title}</p>
            <p className="signal__description">{signal.description}</p>
            <p className="signal__evidence">
              Evidence: <code dir="ltr">{signal.evidence}</code> · confidence {signal.confidence}
            </p>
          </div>
          <div className="signal__weight">
            {signal.weight > 0 ? (
              <>
                <strong>+{signal.weight}</strong>
                points
              </>
            ) : (
              <span>Context only</span>
            )}
          </div>
        </li>
      ))}
    </ul>
  )
}
