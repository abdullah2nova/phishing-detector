import { useState, type ReactNode } from 'react'
import { useI18n } from '../../i18n/i18n'
import { Button } from './Button'
import type { IconName } from './Icon'

interface ConfirmButtonProps {
  label: string
  /** What will happen, in plain words. */
  prompt: ReactNode
  confirmLabel?: string
  icon?: IconName
  disabled?: boolean
  loading?: boolean
  onConfirm: () => void
}

/**
 * Two-step button for actions that are hard to undo: the first click asks,
 * the second does it. Focus lands on the confirm button; Cancel backs out.
 */
export function ConfirmButton({ label, prompt, confirmLabel, icon, disabled, loading, onConfirm }: ConfirmButtonProps) {
  const [asking, setAsking] = useState(false)
  const { t } = useI18n()

  if (!asking) {
    return (
      <Button icon={icon} disabled={disabled} loading={loading} onClick={() => setAsking(true)}>
        {label}
      </Button>
    )
  }

  return (
    <div className="confirm" role="group" aria-label={label}>
      <p>{prompt}</p>
      <div className="row">
        <Button
          variant="primary"
          size="sm"
          autoFocus
          onClick={() => {
            setAsking(false)
            onConfirm()
          }}
        >
          {confirmLabel ?? t('Confirm')}
        </Button>
        <Button variant="ghost" size="sm" onClick={() => setAsking(false)}>
          {t('Cancel')}
        </Button>
      </div>
    </div>
  )
}
