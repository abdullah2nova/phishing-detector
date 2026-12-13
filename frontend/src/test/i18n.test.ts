import { describe, expect, it } from 'vitest'
import { AR } from '../i18n/ar'
import { ANALYSIS_STRINGS } from '../i18n/analysisText'
import { BACKEND_TEXT } from '../i18n/backendText'
import { countLabel, makeI18n, translate } from '../i18n/i18n'
import { SEVERITY_LABEL } from '../utils/risk'

/** Every interface source file (tests excluded), as text. */
const SOURCES = import.meta.glob(['../**/*.{ts,tsx}', '!../test/**', '!../**/*.d.ts'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>

/**
 * String literals in the first argument of every `t(...)` and `msg(...)`
 * call, including both branches of a conditional (`t(a ? 'x' : 'y')`), and
 * the literal singular and plural forms passed to `countLabel(...)`.
 * Operands of a comparison (`t(kind === 'url' ? …)`) and empty strings are not keys.
 */
export function extractKeys(source: string): string[] {
  const keys: string[] = []
  const call = /(?<![\w.$])(t|msg|countLabel)\(/g
  for (let match = call.exec(source); match; match = call.exec(source)) {
    const allArguments = match[1] === 'countLabel'
    let depth = 0
    let index = match.index + match[0].length
    for (; index < source.length; index++) {
      const char = source[index]
      if (char === "'" || char === '"') {
        let end = index + 1
        let value = ''
        while (end < source.length && source[end] !== char) {
          if (source[end] === '\\') {
            const next = source[end + 1]
            value += next === 'n' ? '\n' : next
            end += 2
          } else {
            value += source[end]
            end += 1
          }
        }
        const compared = /[=!]=$/.test(source.slice(0, index).trimEnd())
        if (depth === 0 && value && !compared) keys.push(value)
        index = end
      } else if (char === '`') {
        throw new Error(`template literal as a translation key near: ${source.slice(match.index, match.index + 80)}`)
      } else if ('([{'.includes(char)) depth += 1
      else if (')]}'.includes(char)) {
        if (depth === 0) break
        depth -= 1
      } else if (char === ',' && depth === 0 && !allArguments) break
    }
  }
  return keys
}

const sourceKeys = new Map<string, string>()
for (const [file, source] of Object.entries(SOURCES)) {
  for (const key of extractKeys(source)) {
    if (!sourceKeys.has(key)) sourceKeys.set(key, file)
  }
}
const ALL_KEYS = new Set([...sourceKeys.keys(), ...ANALYSIS_STRINGS, ...BACKEND_TEXT])

describe('Arabic interface text', () => {
  it('finds the keys it checks', () => {
    expect(Object.keys(SOURCES).length).toBeGreaterThan(50)
    expect(sourceKeys.size).toBeGreaterThan(300)
    expect(sourceKeys.has('Message Analyzer')).toBe(true)
    expect(sourceKeys.has('Only http and https URLs (or bare hostnames) can be scanned.')).toBe(true)
  })

  it('has an Arabic entry for every interface string', () => {
    const missing = [...ALL_KEYS].filter((key) => !(key in AR)).map((key) => `${sourceKeys.get(key) ?? 'list'}: ${key}`)
    expect(missing).toEqual([])
  })

  it('keeps every placeholder of the English text', () => {
    const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort()
    const mismatched = Object.entries(AR).filter(([key, value]) => placeholders(key).join() !== placeholders(value).join())
    expect(mismatched).toEqual([])
  })

  it('has no stale entries and no untranslated copies', () => {
    expect(Object.keys(AR).filter((key) => !ALL_KEYS.has(key))).toEqual([])
    // Identical text is fine only without English words (acronyms such as UTC, placeholders).
    const words = (text: string) => /[a-z]{3}/.test(text.replace(/\{\w+\}/g, ''))
    const untranslated = Object.entries(AR).filter(([key, value]) => value === key && words(key))
    expect(untranslated.map(([key]) => key)).toEqual([])
  })
})

describe('labels built from backend codes', () => {
  it('translates every signal severity, including INFO', () => {
    const { t } = makeI18n('ar')
    for (const label of Object.values(SEVERITY_LABEL)) expect(label in AR, label).toBe(true)
    expect(t(SEVERITY_LABEL.INFO)).toBe('معلومة')
  })
})

describe('translate', () => {
  it('returns English keys unchanged and fills placeholders', () => {
    expect(translate('en', 'Page {page} of {count}', { page: 2, count: 5 })).toBe('Page 2 of 5')
    expect(translate('ar', 'Page {page} of {count}', { page: 2, count: 5 })).toContain('2')
  })

  it('falls back to the English text for content it does not know', () => {
    expect(translate('ar', 'text from an analyzed message')).toBe('text from an analyzed message')
  })

  it('sets the reading direction from the language', () => {
    expect(makeI18n('ar').dir).toBe('rtl')
    expect(makeI18n('en').dir).toBe('ltr')
  })

  it('picks the singular or plural form', () => {
    const { t } = makeI18n('en')
    expect(countLabel(t, 1, '{count} message', '{count} messages', '1')).toBe('1 message')
    expect(countLabel(t, 3, '{count} message', '{count} messages', '3')).toBe('3 messages')
  })
})
