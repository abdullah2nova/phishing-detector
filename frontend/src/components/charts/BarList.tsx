import { useI18n } from '../../i18n/i18n'
import { formatNumber } from '../../utils/format'

export interface BarListItem {
  key: string
  label: string
  value: number
}

interface BarListProps {
  items: BarListItem[]
  label: string
  /** Max rows before folding the remainder into "Other". */
  maxItems?: number
}

/**
 * Single-series horizontal bars (one hue, so no legend). Value at the bar tip.
 * Rendered as a list so the numbers are real text for assistive tech.
 */
export function BarList({ items, label, maxItems = 8 }: BarListProps) {
  const { t } = useI18n()
  const sorted = [...items].sort((a, b) => b.value - a.value)
  const visible = sorted.slice(0, maxItems)
  const rest = sorted.slice(maxItems)
  if (rest.length > 0) {
    visible.push({ key: '__other', label: t('Other ({count})', { count: formatNumber(rest.length) }), value: rest.reduce((sum, item) => sum + item.value, 0) })
  }
  const max = Math.max(1, ...visible.map((item) => item.value))

  return (
    <ul className="barlist" aria-label={label}>
      {visible.map((item) => (
        <li key={item.key} className="barlist__row">
          <span className="barlist__label" title={item.label}>
            {item.label}
          </span>
          <span className="barlist__track" aria-hidden="true">
            <span className="barlist__bar" style={{ display: 'block', width: `${(item.value / max) * 100}%` }} />
          </span>
          <span className="barlist__value">{formatNumber(item.value)}</span>
        </li>
      ))}
    </ul>
  )
}
