/**
 * Localizing analysis results. The backend answers in English and, from
 * message-rules-v3, adds stable codes (category, recommendation, assessment
 * statement). These helpers turn a result into interface-language text: by
 * code when the result carries one, by exact English text for the fixed
 * strings of earlier versions, and as received otherwise.
 *
 * The English strings below mirror app/services/phishing_analyzer.py and
 * app/models/analysis_result.py; src/test/i18n.test.ts checks every one of
 * them has an Arabic translation.
 */
import type { Assessment, MessageAnalysis, MessageLanguage, PatternCategory, UrlFinding } from '../types/api'
import type { I18n, Translate } from './i18n'

export interface CategoryText {
  name: string
  explanation: string
}

export const CATEGORY_TEXT: Record<string, CategoryText> = {
  urgency: { name: 'Urgency tactics', explanation: 'It pressures the reader to act quickly.' },
  fear: { name: 'Fear tactics', explanation: 'It uses fear or account consequences to influence behavior.' },
  credentials: {
    name: 'Credential requests',
    explanation: 'It asks for information that could enable account takeover.',
  },
  financial: { name: 'Financial requests', explanation: 'It references money or financial accounts.' },
  action_request: {
    name: 'Social engineering indicators',
    explanation: 'It directs the reader toward an action that benefits the sender.',
  },
  prize_or_job_lure: {
    name: 'Prize or job lures',
    explanation: 'It promises an unexpected prize, reward or job, a common lure for fees or personal data.',
  },
  impersonation: {
    name: 'Impersonation indicators',
    explanation:
      'It names a bank, government service or delivery company. Impersonation messages rely on trusted names; naming one is not proof the message came from it.',
  },
}

const CODE_BY_NAME: Record<string, string> = Object.fromEntries(
  Object.entries(CATEGORY_TEXT).map(([code, text]) => [text.name, code]),
)

export const RECOMMENDATION_TEXT: Record<string, string> = {
  avoid_suspicious_links: 'Do not click suspicious links.',
  verify_sender_independently: 'Verify the sender independently using a trusted channel — not by replying to the message.',
  never_share_codes: 'Never share passwords, passcodes, or one-time codes.',
  contact_official_channel: 'Contact the official organization directly through its known website or app.',
  type_official_address: 'Open the official website by typing its address yourself instead of using the message link.',
  pause_on_threats: 'Pause before reacting to threats of suspension, fraud, or account closure.',
  confirm_payment_by_phone: 'Confirm any payment or transfer request by phone, using a number you already know is correct.',
  check_entity_official_app:
    "If the message claims to come from a bank, government service or courier, check your account in that organization's official app instead.",
  distrust_unexpected_prizes:
    'Be skeptical of unexpected prizes, rewards or job offers, especially ones that ask for a fee or personal details.',
  stay_cautious_unexpected: 'Treat unexpected messages cautiously even when no checklist signal is found.',
}

export const ASSESSMENT_TEXT: Record<Assessment['statement_code'], string> = {
  indicators_not_proof:
    'These findings are risk indicators, not confirmation that it is malicious. PhishGuard has no threat-intelligence source that can confirm a message or link is malicious.',
  no_indicators_not_proof_of_safety: 'No risk indicators were found. This does not establish that it is safe.',
}

export const LANGUAGE_TEXT: Record<MessageLanguage, string> = {
  ar: 'Arabic',
  en: 'English',
  mixed: 'Mixed Arabic and English',
  arabizi: 'Arabizi (Arabic in Latin letters)',
  unknown: 'Undetermined',
}

export const NO_PATTERNS_EXPLANATION = 'No common phishing tone or social-engineering patterns were detected.'

/** URL classifications: the backend's recommendation per class (url_intelligence._build_recommendation). */
export const URL_RECOMMENDATION_TEXT: Record<string, string> = {
  PHISHING: 'Do not open the link or enter credentials. Verify the organization through a trusted channel.',
  SUSPICIOUS: 'Proceed cautiously and verify the registrable domain independently before interacting with the site.',
  UNKNOWN:
    'No strong local verdict is available. Treat unexpected links cautiously and verify the destination independently.',
}

const URL_EXPLANATION_TEMPLATES = {
  none: 'No significant local phishing indicators were detected. This offline rule-based assessment cannot establish that a URL is safe.',
  PHISHING: 'Multiple phishing indicators were detected: {reasons}.',
  SUSPICIOUS: 'The URL contains indicators that warrant caution: {reasons}.',
  UNKNOWN: 'Limited indicators were detected: {reasons}. More evidence is needed for a stronger classification.',
} as const

/** The active categories, also for records stored before categories carried codes. */
export function categoriesOf(result: MessageAnalysis): PatternCategory[] {
  if (result.patterns.categories) return result.patterns.categories
  return Object.entries(result.patterns.signals)
    .filter(([, terms]) => terms.length > 0)
    .map(([name, terms]) => {
      const code = CODE_BY_NAME[name] ?? name
      return { code, name, weight: 0, terms, explanation: CATEGORY_TEXT[code]?.explanation ?? '' }
    })
}

export function categoryName(category: Pick<PatternCategory, 'code' | 'name'>, t: Translate): string {
  return t(CATEGORY_TEXT[category.code]?.name ?? category.name)
}

/** A stats entry is keyed by the stored category name. */
export function categoryNameFromStored(name: string, t: Translate): string {
  return t(name)
}

export function messageExplanation(result: MessageAnalysis, { t, lang }: Pick<I18n, 't' | 'lang'>): string {
  if (lang === 'en') return result.patterns.explanation
  const categories = categoriesOf(result)
  if (categories.length === 0) return t(NO_PATTERNS_EXPLANATION)
  return categories.map((category) => t(CATEGORY_TEXT[category.code]?.explanation ?? category.explanation)).join(' ')
}

export function recommendationsOf(result: MessageAnalysis, t: Translate): string[] {
  if (result.recommendation_codes && result.recommendation_codes.length === result.recommendations.length) {
    return result.recommendation_codes.map((code, index) => t(RECOMMENDATION_TEXT[code] ?? result.recommendations[index]))
  }
  return result.recommendations.map((text) => t(text))
}

export function assessmentStatement(assessment: Assessment, t: Translate): string {
  return t(ASSESSMENT_TEXT[assessment.statement_code] ?? assessment.statement)
}

export function urlExplanation(finding: UrlFinding, { t, lang }: Pick<I18n, 't' | 'lang'>): string {
  if (lang === 'en') return finding.explanation
  const weighted = finding.signals.filter((signal) => signal.weight > 0)
  if (weighted.length === 0) return t(URL_EXPLANATION_TEMPLATES.none)
  const reasons = weighted
    .slice(0, 3)
    .map((signal) => t(signal.title))
    .join(t(', '))
  const template = URL_EXPLANATION_TEMPLATES[finding.classification] ?? URL_EXPLANATION_TEMPLATES.UNKNOWN
  return t(template, { reasons })
}

export function urlRecommendation(finding: UrlFinding, t: Translate): string {
  return t(URL_RECOMMENDATION_TEXT[finding.classification] ?? finding.recommendation)
}

/** What each URL evidence-confidence level means. */
export const CONFIDENCE_TEXT: Record<string, string> = {
  high: 'High — several independent or strong indicators agree.',
  medium: 'Medium — at least one strong indicator, or several weaker ones.',
  low: 'Low — a single weak indicator; treat the classification as tentative.',
  unknown: 'Unknown — no scored indicators, so there is no evidence either way.',
}

/** Every fixed English string above, for the translation-coverage test. */
export const ANALYSIS_STRINGS: readonly string[] = [
  ...Object.values(CATEGORY_TEXT).flatMap((text) => [text.name, text.explanation]),
  ...Object.values(RECOMMENDATION_TEXT),
  ...Object.values(ASSESSMENT_TEXT),
  ...Object.values(LANGUAGE_TEXT),
  NO_PATTERNS_EXPLANATION,
  ...Object.values(URL_RECOMMENDATION_TEXT),
  ...Object.values(URL_EXPLANATION_TEMPLATES),
  ...Object.values(CONFIDENCE_TEXT),
]
