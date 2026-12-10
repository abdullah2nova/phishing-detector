import type { HistoryRecord } from '../../types/api'
import { MessageAnalysisDetails } from '../analysis/MessageAnalysisDetails'
import { UrlFindingDetails } from '../analysis/UrlFindingDetails'
import { Timestamp } from '../ui/Timestamp'

export function HistoryDetail({ record }: { record: HistoryRecord }) {
  if (record.type === 'url') {
    return (
      <div className="stack">
        <p className="subtle">
          Scanned <Timestamp iso={record.created_at} /> · ID <code>{record.id}</code>
        </p>
        <UrlFindingDetails finding={record} />
      </div>
    )
  }
  return <MessageAnalysisDetails result={record} showMessage />
}
