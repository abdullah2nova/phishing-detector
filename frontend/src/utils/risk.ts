import type { RiskLevel, SignalSeverity, UrlClassification } from '../types/api'

export interface RiskMeta {
  label: string
  short: string
  /** CSS modifier used for color, always paired with text and an icon. */
  tone: 'low' | 'medium' | 'high'
  icon: 'info' | 'alert' | 'shield-alert'
  /** Plain-language reading of the level. Low never claims "safe". */
  description: string
}

export const RISK_META: Record<RiskLevel, RiskMeta> = {
  LOW: {
    label: 'Low risk',
    short: 'Low',
    tone: 'low',
    icon: 'info',
    description:
      'No strong phishing indicators were detected. This is not a guarantee that the content is safe.',
  },
  MEDIUM: {
    label: 'Medium risk',
    short: 'Medium',
    tone: 'medium',
    icon: 'alert',
    description: 'Some indicators warrant caution. Verify independently before acting.',
  },
  HIGH: {
    label: 'High risk',
    short: 'High',
    tone: 'high',
    icon: 'shield-alert',
    description: 'Multiple or strong phishing indicators were detected. Do not act on this content.',
  },
}

export function riskMeta(level: string): RiskMeta {
  return RISK_META[level as RiskLevel] ?? RISK_META.LOW
}

export const CLASSIFICATION_META: Record<UrlClassification, { label: string; tone: RiskMeta['tone'] | 'neutral' }> = {
  PHISHING: { label: 'Likely phishing', tone: 'high' },
  SUSPICIOUS: { label: 'Suspicious', tone: 'medium' },
  UNKNOWN: { label: 'No local verdict', tone: 'neutral' },
}

export const SEVERITY_TONE: Record<SignalSeverity, RiskMeta['tone'] | 'neutral'> = {
  INFO: 'neutral',
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
}
