import type { RiskLevel, SignalSeverity, UrlClassification } from '../types/api'
import { msg } from '../i18n/i18n'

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
    label: msg('Low risk'),
    short: msg('Low'),
    tone: 'low',
    icon: 'info',
    description:
      msg('No strong phishing indicators were detected. This is not a guarantee that the content is safe.'),
  },
  MEDIUM: {
    label: msg('Medium risk'),
    short: msg('Medium'),
    tone: 'medium',
    icon: 'alert',
    description: msg('Some indicators warrant caution. Verify independently before acting.'),
  },
  HIGH: {
    label: msg('High risk'),
    short: msg('High'),
    tone: 'high',
    icon: 'shield-alert',
    description: msg('Multiple or strong phishing indicators were detected. Do not act on this content.'),
  },
}

export function riskMeta(level: string): RiskMeta {
  return RISK_META[level as RiskLevel] ?? RISK_META.LOW
}

export const CLASSIFICATION_META: Record<UrlClassification, { label: string; tone: RiskMeta['tone'] | 'neutral' }> = {
  PHISHING: { label: msg('Likely phishing'), tone: 'high' },
  SUSPICIOUS: { label: msg('Suspicious'), tone: 'medium' },
  UNKNOWN: { label: msg('No local verdict'), tone: 'neutral' },
}

/** Interface text for each signal severity, written out so the translation coverage test sees it. */
export const SEVERITY_LABEL: Record<SignalSeverity, string> = {
  INFO: msg('Info'),
  LOW: msg('Low'),
  MEDIUM: msg('Medium'),
  HIGH: msg('High'),
}

export const SEVERITY_TONE: Record<SignalSeverity, RiskMeta['tone'] | 'neutral'> = {
  INFO: 'neutral',
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
}
