import { useEffect, useId, useRef, useState } from 'react'
import { useI18n } from '../../i18n/i18n'
import { RISK_LEVELS, type TimelineDay } from '../../types/api'
import { formatNumber, formatUtcDay } from '../../utils/format'
import { RISK_META } from '../../utils/risk'
import { Button } from '../ui/Button'

interface TimelineChartProps {
  series: TimelineDay[]
  title: string
}

const HEIGHT = 200
const PAD = { top: 12, right: 8, bottom: 26, left: 34 }
const MAX_BAR = 24
const GAP = 2
const RADIUS = 4
/** Stack from the baseline: HIGH anchors the base, LOW sits on top. */
const STACK_ORDER = ['HIGH', 'MEDIUM', 'LOW'] as const

function niceMax(value: number): number {
  if (value <= 4) return 4
  const magnitude = 10 ** Math.floor(Math.log10(value))
  const step = [1, 2, 2.5, 5, 10].map((m) => m * magnitude).find((m) => value / m <= 4) ?? magnitude * 10
  return Math.ceil(value / step) * step
}

/** Rectangle with rounded top corners only (the data end), square at the base. */
function topRoundedRect(x: number, y: number, width: number, height: number, radius: number): string {
  const r = Math.min(radius, width / 2, height)
  return `M${x},${y + height}V${y + r}Q${x},${y} ${x + r},${y}H${x + width - r}Q${x + width},${y} ${x + width},${y + r}V${y + height}Z`
}

/**
 * Daily analysis volume, stacked by risk level (UTC days).
 * Hover or keyboard-focus a day for exact counts; "Show table" exposes all values.
 */
export function TimelineChart({ series, title }: TimelineChartProps) {
  const [active, setActive] = useState<number | null>(null)
  const [showTable, setShowTable] = useState(false)
  const tableId = useId()
  const containerRef = useRef<HTMLDivElement>(null)
  const [measuredWidth, setMeasuredWidth] = useState(720)
  const { t } = useI18n()

  useEffect(() => {
    const element = containerRef.current
    if (!element || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver((entries) => {
      const next = Math.round(entries[0]?.contentRect.width ?? 0)
      if (next > 0) setMeasuredWidth(next)
    })
    observer.observe(element)
    return () => observer.disconnect()
  }, [])

  const width = Math.max(280, measuredWidth)
  const plotWidth = width - PAD.left - PAD.right
  const plotHeight = HEIGHT - PAD.top - PAD.bottom
  const maxTotal = Math.max(0, ...series.map((day) => day.total))
  const yMax = niceMax(maxTotal)
  const slot = plotWidth / Math.max(1, series.length)
  const barWidth = Math.min(MAX_BAR, slot * 0.6)
  const ticks = [0, yMax / 4, yMax / 2, (yMax * 3) / 4, yMax]
  const labelEvery = Math.max(1, Math.ceil(series.length / Math.max(1, Math.floor(plotWidth / 56))))
  const y = (value: number) => PAD.top + plotHeight - (value / yMax) * plotHeight
  const activeDay = active === null ? null : series[active]
  const total = series.reduce((sum, day) => sum + day.total, 0)

  return (
    <div className="stack stack--sm">
      <div className="row row--between">
        <ul className="legend" aria-label={t('Legend')}>
          {RISK_LEVELS.map((level) => (
            <li key={level} className="legend__item">
              <span className={`legend__swatch swatch--${RISK_META[level].tone}`} aria-hidden="true" />
              {t(RISK_META[level].label)}
            </li>
          ))}
        </ul>
        <Button
          variant="ghost"
          size="sm"
          onClick={() => setShowTable((value) => !value)}
          aria-expanded={showTable}
          aria-controls={tableId}
        >
          {showTable ? t('Hide table') : t('Show table')}
        </Button>
      </div>

      <div className="columns" ref={containerRef}>
        <svg
          viewBox={`0 0 ${width} ${HEIGHT}`}
          width={width}
          height={HEIGHT}
          role="group"
          aria-label={t('{title}. {total} analyses over {days} days. Use Tab to step through days.', {
            title,
            total: formatNumber(total),
            days: formatNumber(series.length),
          })}
          onMouseLeave={() => setActive(null)}
        >
          {ticks.map((tick) => (
            <g key={tick}>
              <line
                x1={PAD.left}
                x2={width - PAD.right}
                y1={y(tick)}
                y2={y(tick)}
                stroke={tick === 0 ? 'var(--axis)' : 'var(--grid)'}
                strokeWidth={1}
              />
              <text className="columns__axis-label" x={PAD.left - 8} y={y(tick) + 4} textAnchor="end">
                {formatNumber(tick)}
              </text>
            </g>
          ))}

          {series.map((day, index) => {
            const cx = PAD.left + slot * index + slot / 2
            const x = cx - barWidth / 2
            const present = STACK_ORDER.filter((level) => day.by_level[level] > 0)
            let base = 0
            return (
              <g key={day.date}>
                {present.map((level, levelIndex) => {
                  const value = day.by_level[level]
                  const top = y(base + value)
                  // 2px surface gap between stacked segments, taken from the upper segment's base.
                  const bottom = y(base) - (levelIndex > 0 ? GAP : 0)
                  base += value
                  const height = Math.max(1, bottom - top)
                  const fill = { fill: `var(--risk-${RISK_META[level].tone})` }
                  return levelIndex === present.length - 1 ? (
                    <path key={level} style={fill} d={topRoundedRect(x, top, barWidth, height, RADIUS)} />
                  ) : (
                    <rect key={level} style={fill} x={x} y={top} width={barWidth} height={height} />
                  )
                })}
                {index % labelEvery === 0 && (
                  <text className="columns__axis-label" x={cx} y={HEIGHT - 8} textAnchor="middle">
                    {formatUtcDay(day.date)}
                  </text>
                )}
                <rect
                  className={`columns__hit${active === index ? ' columns__hit--active' : ''}`}
                  x={PAD.left + slot * index}
                  y={PAD.top}
                  width={slot}
                  height={plotHeight}
                  tabIndex={0}
                  role="img"
                  aria-label={t('{day}: {total} analyses; {levels}', {
                    day: formatUtcDay(day.date, 'long'),
                    total: formatNumber(day.total),
                    levels: RISK_LEVELS.map((level) => `${t(RISK_META[level].short)} ${formatNumber(day.by_level[level])}`).join(t(', ')),
                  })}
                  onMouseEnter={() => setActive(index)}
                  onFocus={() => setActive(index)}
                  onBlur={() => setActive(null)}
                />
              </g>
            )
          })}
        </svg>

        {activeDay && active !== null && (
          <div
            className="tooltip"
            aria-hidden="true"
            style={{
              left: `${Math.min(Math.max(PAD.left + slot * active + slot / 2, 90), width - 90)}px`,
              top: `${y(Math.max(activeDay.total, yMax * 0.35))}px`,
            }}
          >
            <div className="tooltip__title">{formatUtcDay(activeDay.date, 'long')} ({t('UTC')})</div>
            {RISK_LEVELS.map((level) => (
              <div key={level} className="tooltip__row">
                <span className="legend__item">
                  <span className={`legend__swatch swatch--${RISK_META[level].tone}`} />
                  {t(RISK_META[level].short)}
                </span>
                <span>{formatNumber(activeDay.by_level[level])}</span>
              </div>
            ))}
            <div className="tooltip__row">
              <span>{t('Total')}</span>
              <span>{formatNumber(activeDay.total)}</span>
            </div>
          </div>
        )}
      </div>

      <div id={tableId} hidden={!showTable} className="table-wrap">
        <table className="table">
          <caption className="visually-hidden">{title}</caption>
          <thead>
            <tr>
              <th scope="col">{t('Day (UTC)')}</th>
              {RISK_LEVELS.map((level) => (
                <th key={level} scope="col" className="num">
                  {t(RISK_META[level].short)}
                </th>
              ))}
              <th scope="col" className="num">
                {t('Messages')}
              </th>
              <th scope="col" className="num">
                {t('URLs')}
              </th>
              <th scope="col" className="num">
                {t('Total')}
              </th>
            </tr>
          </thead>
          <tbody>
            {series.map((day) => (
              <tr key={day.date}>
                <td>{formatUtcDay(day.date, 'long')}</td>
                {RISK_LEVELS.map((level) => (
                  <td key={level} className="num">
                    {formatNumber(day.by_level[level])}
                  </td>
                ))}
                <td className="num">{formatNumber(day.by_type.message)}</td>
                <td className="num">{formatNumber(day.by_type.url)}</td>
                <td className="num">{formatNumber(day.total)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
