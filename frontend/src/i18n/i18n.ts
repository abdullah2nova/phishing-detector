import { useMemo } from 'react'
import { usePreferences, type Language } from '../app/preferences'
import { AR } from './ar'

/**
 * Interface translation. English text is the key: `t('Message Analyzer')`
 * shows the English string in English and its entry in `ar.ts` in Arabic,
 * falling back to English if an entry is missing (src/test/i18n.test.ts
 * fails the build when one is). `{name}` placeholders are filled from `vars`.
 *
 * Content from outside the interface (analyzed messages, URLs, model output,
 * user names) is never translated: it is shown as received.
 */
export type TranslationVars = Record<string, string | number>
export type Translate = (key: string, vars?: TranslationVars) => string

export interface I18n {
  lang: Language
  dir: 'ltr' | 'rtl'
  t: Translate
}

const DICTIONARIES: Record<Language, Readonly<Record<string, string>>> = { en: {}, ar: AR }

export function translate(lang: Language, key: string, vars?: TranslationVars): string {
  const template = DICTIONARIES[lang][key] ?? key
  if (!vars) return template
  return template.replace(/\{(\w+)\}/g, (match, name: string) => (name in vars ? String(vars[name]) : match))
}

/**
 * Marks a string for translation where it is defined (a table, an option
 * list) when `t()` is applied where it is shown. It returns the key
 * unchanged; the coverage test collects its argument like a `t()` key.
 */
export function msg<T extends string>(key: T): T {
  return key
}

/** The English interface text, for code that formats a message outside a component. */
export const ENGLISH: Translate = (key, vars) => translate('en', key, vars)

export function makeI18n(lang: Language): I18n {
  return { lang, dir: lang === 'ar' ? 'rtl' : 'ltr', t: (key, vars) => translate(lang, key, vars) }
}

export function useI18n(): I18n {
  const { preferences } = usePreferences()
  return useMemo(() => makeI18n(preferences.language), [preferences.language])
}

/** "1 message" / "3 messages" in English; Arabic entries avoid number agreement ("رسائل: 3"). */
export function countLabel(t: Translate, count: number, one: string, many: string, formatted: string): string {
  return t(count === 1 ? one : many, { count: formatted })
}
