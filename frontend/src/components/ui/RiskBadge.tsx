import { useI18n } from '../../i18n/i18n'
import type { RiskLevel, SignalSeverity, UrlClassification } from '../../types/api'
import { CLASSIFICATION_META, SEVERITY_LABEL, SEVERITY_TONE, riskMeta } from '../../utils/risk'
import { Icon } from './Icon'

export function RiskBadge({ level, size = 'md' }: { level: RiskLevel | string; size?: 'md' | 'lg' }) {
  const meta = riskMeta(level)
  const { t } = useI18n()
  return (
    <span className={`badge badge--${meta.tone}${size === 'lg' ? ' badge--lg' : ''}`}>
      <Icon name={meta.icon} size={size === 'lg' ? 15 : 13} />
      {t(meta.label)}
    </span>
  )
}

export function ClassificationBadge({ classification }: { classification: UrlClassification }) {
  const meta = CLASSIFICATION_META[classification] ?? CLASSIFICATION_META.UNKNOWN
  const icon = meta.tone === 'high' ? 'shield-alert' : meta.tone === 'medium' ? 'alert' : 'info'
  const { t } = useI18n()
  return (
    <span className={`badge badge--${meta.tone}`}>
      <Icon name={icon} size={13} />
      {t(meta.label)}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: SignalSeverity }) {
  const tone = SEVERITY_TONE[severity] ?? 'neutral'
  const icon = tone === 'high' ? 'shield-alert' : tone === 'medium' ? 'alert' : 'info'
  const label = SEVERITY_LABEL[severity] ?? severity.charAt(0) + severity.slice(1).toLowerCase()
  const { t } = useI18n()
  return (
    <span className={`badge badge--${tone}`}>
      <Icon name={icon} size={13} />
      {t(label)}
    </span>
  )
}
