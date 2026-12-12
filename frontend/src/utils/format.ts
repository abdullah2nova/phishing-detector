import type { Language, Preferences } from '../app/preferences'

type TimeDisplay = Preferences['timeDisplay']

/**
 * Numbers and dates follow the interface language, never the OS default
 * (which mixed, e.g., Arabic-Indic digits into English text). Arabic uses
 * Arabic month and day names with Western digits, as Saudi interfaces
 * commonly do, and the Gregorian calendar. Time zones follow the user's
 * preference (local or UTC).
 */
export const UI_LOCALES: Record<Language, string> = { en: 'en-US', ar: 'ar-u-nu-latn-ca-gregory' }

let uiLocale = UI_LOCALES.en
let numberFormatter = new Intl.NumberFormat(uiLocale)
let compactFormatter = new Intl.NumberFormat(uiLocale, { notation: 'compact', maximumFractionDigits: 1 })

/** Called by the preferences provider whenever the interface language changes. */
export function setFormatLanguage(language: Language): void {
  const locale = UI_LOCALES[language] ?? UI_LOCALES.en
  if (locale === uiLocale) return
  uiLocale = locale
  numberFormatter = new Intl.NumberFormat(uiLocale)
  compactFormatter = new Intl.NumberFormat(uiLocale, { notation: 'compact', maximumFractionDigits: 1 })
}

export function currentLocale(): string {
  return uiLocale
}

export function formatNumber(value: number): string {
  return numberFormatter.format(value)
}

/** Stat-tile values: full below 10,000, compact above (12.9K). */
export function formatStatValue(value: number): string {
  return Math.abs(value) < 10_000 ? numberFormatter.format(value) : compactFormatter.format(value)
}

export function formatPercent(part: number, whole: number): string {
  if (whole <= 0) return '0%'
  const percent = (part / whole) * 100
  return `${percent < 1 && percent > 0 ? '<1' : Math.round(percent)}%`
}

function parseDate(iso: string): Date | null {
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? null : date
}

export function formatDateTime(iso: string, timeDisplay: TimeDisplay): string {
  const date = parseDate(iso)
  if (!date) return uiLocale === UI_LOCALES.ar ? 'وقت غير معروف' : 'Unknown time'
  const formatted = new Intl.DateTimeFormat(uiLocale, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZone: timeDisplay === 'utc' ? 'UTC' : undefined,
  }).format(date)
  return timeDisplay === 'utc' ? `${formatted} UTC` : formatted
}

export function formatRelativeTime(iso: string, now: Date = new Date()): string {
  const date = parseDate(iso)
  if (!date) return uiLocale === UI_LOCALES.ar ? 'وقت غير معروف' : 'Unknown time'
  const seconds = Math.round((date.getTime() - now.getTime()) / 1000)
  const formatter = new Intl.RelativeTimeFormat(uiLocale, { numeric: 'auto' })
  const abs = Math.abs(seconds)
  if (abs < 60) return formatter.format(seconds, 'second')
  if (abs < 3600) return formatter.format(Math.round(seconds / 60), 'minute')
  if (abs < 86_400) return formatter.format(Math.round(seconds / 3600), 'hour')
  return formatter.format(Math.round(seconds / 86_400), 'day')
}

/** Label a backend UTC calendar date (YYYY-MM-DD) without shifting it into local time. */
export function formatUtcDay(day: string, style: 'short' | 'long' = 'short'): string {
  const date = parseDate(`${day}T00:00:00Z`)
  if (!date) return day
  return new Intl.DateTimeFormat(uiLocale, {
    month: 'short',
    day: 'numeric',
    weekday: style === 'long' ? 'short' : undefined,
    timeZone: 'UTC',
  }).format(date)
}

export function humanizeIdentifier(value: string): string {
  const spaced = value.replace(/[_-]+/g, ' ').trim()
  return spaced.charAt(0).toUpperCase() + spaced.slice(1)
}
