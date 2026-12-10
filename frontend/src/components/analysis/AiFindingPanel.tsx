import type { AiFinding } from '../../types/api'
import { Notice } from '../ui/Notice'
import { RiskBadge } from '../ui/RiskBadge'

/** Optional semantic (LLM) layer. Distinguishes "not configured" from "failed". */
export function AiFindingPanel({ ai }: { ai: AiFinding | null }) {
  if (ai === null) {
    return (
      <p className="empty-hint">
        The AI layer is not configured on this server (no <code>ANTHROPIC_API_KEY</code> in the backend
        environment). The verdict is based on the rule-based layers only.
      </p>
    )
  }
  if (ai.error) {
    return (
      <Notice tone="warning">
        <strong>AI analysis unavailable.</strong> {ai.error} The verdict is based on the rule-based layers only.
      </Notice>
    )
  }
  return (
    <div className="stack stack--sm">
      <div className="row">
        <RiskBadge level={ai.level} />
        <span className="muted">
          Score <strong className="tabular">{ai.score}</strong> · model confidence {ai.confidence}
        </span>
      </div>
      {ai.summary && <p>{ai.summary}</p>}
      {ai.red_flags.length > 0 && (
        <ul className="chip-list" aria-label="AI red flags">
          {ai.red_flags.map((flag, index) => (
            <li key={index} className="chip" style={{ fontFamily: 'var(--font-sans)' }}>
              {flag}
            </li>
          ))}
        </ul>
      )}
      <p className="subtle" style={{ fontSize: 'var(--fs-xs)' }}>
        AI output is advisory and can be wrong. It is one input to the score, never the sole basis for trust.
      </p>
    </div>
  )
}
