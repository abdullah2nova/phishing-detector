import type { HistoryRecord } from '../../types/api'
import { previewText } from '../../utils/text'

export function recordScore(record: HistoryRecord): number {
  return record.type === 'url' ? record.score : record.overall_score
}

export function recordLevel(record: HistoryRecord): string {
  return record.type === 'url' ? record.level : record.overall_level
}

/** One-line, whitespace-collapsed preview of the analyzed subject. */
export function recordSubject(record: HistoryRecord, maxLength = 110): string {
  return record.type === 'url' ? previewText(record.url, maxLength) : previewText(record.message, maxLength)
}
