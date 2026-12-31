export interface SocReport {
  scope: 'mine' | 'queue' | 'assigned' | 'all'
  days: number
  generated_at: string
  total: number
  status_counts: { open: number; in_review: number; closed: number }
  risk_counts: { HIGH: number; MEDIUM: number; LOW: number }
  high_active: number
  resolution_counts: { phishing: number; benign: number; inconclusive: number }
  review_monitor: {
    matrix: Record<'LOW' | 'MEDIUM' | 'HIGH', { phishing: number; benign: number; inconclusive: number }>
    conclusive: number
    contrast_flags: number
    medium_conclusive: number
  }
  claimed_sample: number
  closed_sample: number
  mean_claim_seconds: number | null
  mean_close_seconds: number | null
}

/** Fixed schema: no event IDs, email addresses, raw evidence or user text. */
export function reportCsv(report: SocReport): string {
  const fields: Array<[string, string | number | null]> = [
    ['schema', 'soc_report_v2'],
    ['scope', report.scope], ['cohort_days', report.days], ['generated_at', report.generated_at],
    ['total', report.total], ['open', report.status_counts.open],
    ['in_review', report.status_counts.in_review], ['closed', report.status_counts.closed],
    ['high_risk', report.risk_counts.HIGH], ['medium_risk', report.risk_counts.MEDIUM],
    ['low_risk', report.risk_counts.LOW], ['high_risk_active', report.high_active],
    ['confirmed_phishing', report.resolution_counts.phishing], ['benign', report.resolution_counts.benign],
    ['inconclusive', report.resolution_counts.inconclusive],
    ['first_claim_sample', report.claimed_sample], ['mean_first_claim_seconds', report.mean_claim_seconds],
    ['closed_sample', report.closed_sample], ['mean_close_seconds', report.mean_close_seconds],
  ]
  for (const risk of ['LOW', 'MEDIUM', 'HIGH'] as const) {
    for (const decision of ['phishing', 'benign', 'inconclusive'] as const) {
      fields.push([`review_${risk.toLowerCase()}_${decision}`, report.review_monitor.matrix[risk][decision]])
    }
  }
  fields.push(['review_conclusive', report.review_monitor.conclusive],
    ['review_contrast_flags', report.review_monitor.contrast_flags],
    ['review_medium_conclusive', report.review_monitor.medium_conclusive])
  // RFC-style quoting; guard textual fields against spreadsheet formula injection.
  const quote = (value: string | number | null) => {
    if (value === null) return '""'
    const str = String(value)
    const safe = typeof value === 'string' && /^[\s]*[=+@-]/.test(str) ? "'" + str : str
    return '"' + safe.replace(/"/g, '""') + '"'
  }
  return ['metric,value', ...fields.map(([key, value]) => quote(key) + ',' + quote(value))].join('\r\n') + '\r\n'
}
