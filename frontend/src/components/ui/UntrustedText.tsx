import { containsDeceptiveFormatting } from '../../utils/text'
import { Icon } from './Icon'
import { Notice } from './Notice'

/**
 * Displays attacker-controlled text verbatim and inertly.
 *
 * React renders it as a text node (no HTML parsing, no dangerouslySetInnerHTML),
 * links are not made clickable, and `unicode-bidi: plaintext` limits
 * bidirectional-override tricks. A warning is shown if such characters exist.
 */
export function UntrustedText({ text, label = 'Submitted content' }: { text: string; label?: string }) {
  const deceptive = containsDeceptiveFormatting(text)
  return (
    <div className="stack stack--sm">
      {deceptive && (
        <Notice tone="warning">
          This text contains invisible or text-direction control characters. What you see may differ from
          the underlying characters — a common obfuscation technique.
        </Notice>
      )}
      <div className="untrusted">
        <div className="untrusted__label">
          <Icon name="eye" size={13} />
          {label} · untrusted, shown as plain text
        </div>
        <pre className="untrusted__body" dir="auto">
          {text}
        </pre>
      </div>
    </div>
  )
}
