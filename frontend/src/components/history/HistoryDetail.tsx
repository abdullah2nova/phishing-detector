import { useI18n } from '../../i18n/i18n'
import type { HistoryRecord } from '../../types/api'
import { MessageAnalysisDetails } from '../analysis/MessageAnalysisDetails'
import { UrlFindingDetails } from '../analysis/UrlFindingDetails'
import { Timestamp } from '../ui/Timestamp'

export function HistoryDetail({ record }: { record: HistoryRecord }) {
  const { t } = useI18n()
  if (record.type === 'url') {
    return (
      <div className="stack">
        <p className="subtle">
          {t('Scanned')} <Timestamp iso={record.created_at} /> · {t('ID')} <code>{record.id}</code>
        </p>
        <UrlFindingDetails finding={record} />
      </div>
    )
  }
  return <MessageAnalysisDetails result={record} showMessage />
}
