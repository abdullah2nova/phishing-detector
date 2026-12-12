import { useI18n } from '../../i18n/i18n'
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
export function UntrustedText({ text, label }: { text: string; label?: string }) {
  const deceptive = containsDeceptiveFormatting(text)
  const { t } = useI18n()
  return (
    <div className="stack stack--sm">
      {deceptive && (
        <Notice tone="warning">
          {t('This text contains invisible or text-direction control characters. What you see may differ from the underlying characters — a common obfuscation technique.')}
        </Notice>
      )}
      <div className="untrusted">
        <div className="untrusted__label">
          <Icon name="eye" size={13} />
          {t('{label} · untrusted, shown as plain text', { label: label ?? t('Submitted content') })}
        </div>
        <pre className="untrusted__body" dir="auto">
          {text}
        </pre>
      </div>
    </div>
  )
}
