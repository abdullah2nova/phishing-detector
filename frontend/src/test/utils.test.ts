import { describe, expect, it } from 'vitest'
import { DEFAULT_PREFERENCES, sanitizePreferences } from '../app/preferences'
import { formatPercent, formatStatValue } from '../utils/format'
import { containsDeceptiveFormatting, defangUrl, previewText } from '../utils/text'
import { validateMessage, validateUrl } from '../utils/validation'

describe('validateUrl', () => {
  it.each([
    'https://example.com/login',
    'http://192.168.1.10/login',
    'paypal-secure-login.tk',
    'xn--pypal-4ve.com',
  ])('accepts %s', (url) => {
    expect(validateUrl(url).ok).toBe(true)
  })

  it.each([
    ['', 'Enter a URL'],
    ['javascript:alert(1)', 'Only http and https'],
    ['data:text/html,<b>x</b>', 'Only http and https'],
    ['ftp://example.com/file', 'Only http and https'],
    ['https://user:pass@example.com', 'embedded credentials'],
    ['https://example.com/has space', 'spaces'],
    ['https://exa‮mple.com', 'control characters'],
  ])('rejects %j', (url, message) => {
    const result = validateUrl(url)
    expect(result.ok).toBe(false)
    if (!result.ok) expect(result.error).toContain(message)
  })
})

describe('validateMessage', () => {
  it('rejects blank input and trims valid input', () => {
    expect(validateMessage('   ').ok).toBe(false)
    expect(validateMessage('  hello  ')).toEqual({ ok: true, value: 'hello' })
  })

  it('enforces the backend default length limit', () => {
    expect(validateMessage('a'.repeat(100_001)).ok).toBe(false)
  })
})

describe('text helpers', () => {
  it('defangs the scheme and authority dots but leaves the path intact', () => {
    expect(defangUrl('https://login.evil.example/a.php?x=1')).toBe('hxxps://login[.]evil[.]example/a.php?x=1')
    expect(defangUrl('evil.example')).toBe('evil[.]example')
  })

  it('detects bidi overrides and zero-width characters', () => {
    expect(containsDeceptiveFormatting('invoice‮fdp.exe')).toBe(true)
    expect(containsDeceptiveFormatting('pay​pal')).toBe(true)
    expect(containsDeceptiveFormatting('ordinary text')).toBe(false)
  })

  it('collapses whitespace and truncates without splitting surrogate pairs', () => {
    expect(previewText('a\n\n  b')).toBe('a b')
    expect(previewText('😀😀😀😀', 3)).toBe('😀😀…')
  })
})

describe('preferences', () => {
  it('drops unknown keys and invalid values from untrusted storage', () => {
    expect(sanitizePreferences({ timeDisplay: 'utc', historyPageSize: 9999, injected: '<script>' })).toEqual({
      ...DEFAULT_PREFERENCES,
      timeDisplay: 'utc',
    })
    expect(sanitizePreferences('garbage')).toEqual(DEFAULT_PREFERENCES)
  })
})

describe('format', () => {
  it('formats shares and compact stat values', () => {
    expect(formatPercent(1, 3)).toBe('33%')
    expect(formatPercent(1, 1000)).toBe('<1%')
    expect(formatPercent(0, 0)).toBe('0%')
    expect(formatStatValue(1284)).toBe('1,284')
  })
})
