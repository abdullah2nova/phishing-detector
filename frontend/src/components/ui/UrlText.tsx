import { useState } from 'react'
import { useI18n } from '../../i18n/i18n'
import { defangUrl } from '../../utils/text'
import { Button } from './Button'

/**
 * Shows a submitted URL as inert monospace text. It is intentionally never
 * rendered as a link: this UI must not make a suspicious destination one
 * click away. "Copy defanged" produces a share-safe form (hxxps://a[.]b).
 */
export function UrlText({ url, allowCopy = true }: { url: string; allowCopy?: boolean }) {
  const [copied, setCopied] = useState(false)
  const { t } = useI18n()

  async function copyDefanged() {
    try {
      await navigator.clipboard.writeText(defangUrl(url))
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch {
      setCopied(false)
    }
  }

  return (
    <span className="row" style={{ gap: 'var(--space-2)', alignItems: 'flex-start', flexWrap: 'nowrap' }}>
      <span className="url-text" dir="ltr">
        {url}
      </span>
      {allowCopy && typeof navigator !== 'undefined' && navigator.clipboard && (
        <Button variant="ghost" size="sm" icon={copied ? 'check' : 'copy'} onClick={copyDefanged}>
          {copied ? t('Copied') : t('Copy defanged')}
        </Button>
      )}
    </span>
  )
}
