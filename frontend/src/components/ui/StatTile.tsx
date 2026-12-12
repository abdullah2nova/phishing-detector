import type { ReactNode } from 'react'
import { useI18n } from '../../i18n/i18n'
import { formatStatValue } from '../../utils/format'

interface StatTileProps {
  label: string
  value: number | null
  meta?: ReactNode
  swatch?: 'low' | 'medium' | 'high'
  format?: (value: number) => string
}

/** A single headline number. `null` renders an explicit "unavailable" state, never a fake zero. */
export function StatTile({ label, value, meta, swatch, format = formatStatValue }: StatTileProps) {
  const { t } = useI18n()
  return (
    <div className="stat">
      <span className="stat__label">
        {swatch && <span className={`stat__swatch swatch--${swatch}`} aria-hidden="true" />}
        {label}
      </span>
      <span className="stat__value">{value === null ? '—' : format(value)}</span>
      {value === null ? <span className="stat__meta">{t('Unavailable')}</span> : meta && <span className="stat__meta">{meta}</span>}
    </div>
  )
}
