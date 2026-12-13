import { msg, type Translate } from './i18n'
import type { Bilingual, BrandRelation, IntelLevel, IntelSeverity, IntelUrl, LocalizedText } from '../types/api'

/** Interface text for the engine's four levels (app/engine/evidence.py LEVELS). */
export const INTEL_LEVEL: Record<IntelLevel, { label: string; tone: 'low' | 'medium' | 'high'; icon: 'info' | 'alert' | 'shield-alert' }> = {
  LOW: { label: msg('Low risk'), tone: 'low', icon: 'info' },
  MEDIUM: { label: msg('Medium risk'), tone: 'medium', icon: 'alert' },
  HIGH: { label: msg('High risk'), tone: 'high', icon: 'shield-alert' },
  CRITICAL: { label: msg('Critical risk'), tone: 'high', icon: 'shield-alert' },
}

export const INTEL_SEVERITY: Record<IntelSeverity, { label: string; tone: 'neutral' | 'low' | 'medium' | 'high' }> = {
  info: { label: msg('Info'), tone: 'neutral' },
  low: { label: msg('Low'), tone: 'low' },
  medium: { label: msg('Medium'), tone: 'medium' },
  high: { label: msg('High'), tone: 'high' },
  critical: { label: msg('Critical'), tone: 'high' },
}

export const CATEGORY_LABEL: Record<string, string> = {
  message_intent: msg('Message intent'),
  social_engineering: msg('Social engineering'),
  credential_harvesting: msg('Credential harvesting'),
  financial_manipulation: msg('Financial manipulation'),
  brand_impersonation: msg('Brand impersonation'),
  url_structure: msg('Link structure'),
  domain_reputation: msg('Domain reputation'),
  consistency: msg('Consistency'),
  obfuscation: msg('Obfuscation'),
  contradiction: msg('Contradiction'),
}

export const CONSISTENCY_LABEL: Record<IntelUrl['consistency'], string> = {
  official: msg('Official domain of a listed organisation'),
  matches_claimed_sender: msg('Matches the organisation the message speaks for'),
  differs_from_claimed_sender: msg('Not an official domain of the organisation the message speaks for'),
  imitates_claimed_sender: msg('Imitates the organisation the message speaks for'),
  not_government: msg('Not a government domain, although the message speaks as one'),
  no_claim: msg('The message names no organisation to compare with'),
}

export const BRAND_TECHNIQUE: Record<string, string> = {
  official_domain: msg('listed official domain'),
  government_suffix: msg('government domain suffix'),
  subdomain: msg('name placed in front of another domain'),
  other_suffix: msg('same name under another suffix'),
  combosquat: msg('name combined with extra words'),
  character_substitution: msg('lookalike characters'),
  typo: msg('misspelled name'),
  homograph: msg('lookalike letters from another alphabet'),
  path: msg('name only in the path'),
}

/** One line describing how a link relates to a listed organisation. */
export function brandRelationText(relation: BrandRelation, t: Translate, lang: string): string {
  const name = (lang === 'ar' ? relation.brand_name_ar : relation.brand_name) ?? relation.brand_name ?? ''
  const technique = relation.technique ? t(BRAND_TECHNIQUE[relation.technique] ?? relation.technique) : ''
  if (relation.status === 'official') {
    return name ? t('Official domain of {name}', { name }) : t('Government domain ({technique})', { technique })
  }
  if (relation.status === 'imitation') {
    const text = t('Imitates {name}: {technique}', { name, technique })
    return relation.via_redirect ? `${text} ${t('(through a link carried inside this one)')}` : text
  }
  return t('No relation to a listed organisation was found')
}

/** The text of a fixed engine statement in the interface language. */
export function pick(text: Bilingual, lang: string): string {
  return lang === 'ar' ? text.ar : text.en
}

export function titleOf(text: LocalizedText, lang: string): string {
  return lang === 'ar' ? text.title_ar : text.title
}

export function descriptionOf(text: LocalizedText, lang: string): string {
  return lang === 'ar' ? text.description_ar : text.description
}
