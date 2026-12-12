import type { KeyboardEvent } from 'react'
import { useSamples } from '../../app/samples'
import { useI18n } from '../../i18n/i18n'
import type { HistoryRecord } from '../../types/api'
import { SampleBadge } from '../demo/SampleParts'
import { RiskBadge } from '../ui/RiskBadge'
import { Timestamp } from '../ui/Timestamp'
import { RecordTypeLabel } from './RecordTypeLabel'
import { recordLevel, recordScore, recordSubject } from './recordSummary'

interface HistoryTableProps {
  records: HistoryRecord[]
  selectedId?: string | null
  onSelect?: (record: HistoryRecord) => void
  relativeTime?: boolean
  caption: string
}

/**
 * History records. Subjects are untrusted and rendered as truncated plain text.
 * When `onSelect` is given, rows are keyboard-selectable (Enter/Space).
 */
export function HistoryTable({ records, selectedId, onSelect, relativeTime = false, caption }: HistoryTableProps) {
  const interactive = Boolean(onSelect)
  const { t } = useI18n()
  const { sampleFor } = useSamples()

  function handleKeyDown(event: KeyboardEvent<HTMLTableRowElement>, record: HistoryRecord) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      onSelect?.(record)
    }
  }

  return (
    <div className="table-wrap">
      <table className={`table${interactive ? ' table--interactive' : ''}`}>
        <caption className="visually-hidden">{caption}</caption>
        <thead>
          <tr>
            <th scope="col">{t('Time')}</th>
            <th scope="col" className="col--wide-only">{t('Type')}</th>
            <th scope="col">{t('Subject')}</th>
            <th scope="col">{t('Risk')}</th>
            <th scope="col" className="num">
              {t('Score')}
            </th>
          </tr>
        </thead>
        <tbody>
          {records.map((record) => {
            const sample = sampleFor(record.type === 'url' ? record.url : record.message)
            return (
            <tr
              key={record.id}
              aria-current={interactive && record.id === selectedId ? 'true' : undefined}
              data-selected={interactive && record.id === selectedId ? 'true' : undefined}
              tabIndex={interactive ? 0 : undefined}
              onClick={interactive ? () => onSelect?.(record) : undefined}
              onKeyDown={interactive ? (event) => handleKeyDown(event, record) : undefined}
            >
              <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                <Timestamp iso={record.created_at} relative={relativeTime} />
              </td>
              <td className="col--wide-only">
                <RecordTypeLabel type={record.type} />
              </td>
              <td className="table__subject-cell">
                <div className={`table__subject${record.type === 'url' ? ' mono' : ''}`} dir="auto">
                  {recordSubject(record)}
                </div>
                {sample && <SampleBadge sample={sample} />}
              </td>
              <td>
                <RiskBadge level={recordLevel(record)} />
              </td>
              <td className="num">{recordScore(record)}</td>
            </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
