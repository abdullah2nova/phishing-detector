import { createContext, useContext } from 'react'

/**
 * Client-side display preferences. Stored in localStorage; contains no
 * secrets and no analysis content. Every value is applied somewhere real:
 *   timeDisplay          -> utils/format.ts (all timestamps)
 *   historyPageSize      -> History page `limit`
 *   dashboardRefreshSec  -> Dashboard polling interval
 *   healthCheckSec       -> API status indicator polling
 *   language             -> interface language and direction (i18n/, <html lang dir>)
 *   theme                -> color theme (<html data-theme>, styles/tokens.css)
 */
export type Language = 'en' | 'ar'
export type ThemePreference = 'dark' | 'light' | 'system'

export interface Preferences {
  timeDisplay: 'local' | 'utc'
  historyPageSize: number
  dashboardRefreshSec: number
  healthCheckSec: number
  language: Language
  theme: ThemePreference
}

export const PREFERENCE_OPTIONS = {
  language: ['en', 'ar'] as const,
  theme: ['dark', 'light', 'system'] as const,
  timeDisplay: ['local', 'utc'] as const,
  historyPageSize: [25, 50, 100] as const,
  dashboardRefreshSec: [0, 30, 60] as const,
  healthCheckSec: [0, 15, 30, 60] as const,
}

/** Arabic when the browser prefers it, English otherwise. */
function defaultLanguage(): Language {
  try {
    return typeof navigator !== 'undefined' && navigator.language?.toLowerCase().startsWith('ar') ? 'ar' : 'en'
  } catch {
    return 'en'
  }
}

export const DEFAULT_PREFERENCES: Preferences = {
  timeDisplay: 'local',
  historyPageSize: 25,
  dashboardRefreshSec: 0,
  healthCheckSec: 30,
  language: defaultLanguage(),
  theme: 'dark',
}

export const PREFERENCES_STORAGE_KEY = 'phishguard.preferences.v1'

function pick<T>(value: unknown, allowed: readonly T[], fallback: T): T {
  return allowed.includes(value as T) ? (value as T) : fallback
}

/** Accept only known keys with allowed values; anything else falls back to defaults. */
export function sanitizePreferences(raw: unknown): Preferences {
  const source = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>) : {}
  return {
    timeDisplay: pick(source.timeDisplay, PREFERENCE_OPTIONS.timeDisplay, DEFAULT_PREFERENCES.timeDisplay),
    historyPageSize: pick(source.historyPageSize, PREFERENCE_OPTIONS.historyPageSize, DEFAULT_PREFERENCES.historyPageSize),
    dashboardRefreshSec: pick(
      source.dashboardRefreshSec,
      PREFERENCE_OPTIONS.dashboardRefreshSec,
      DEFAULT_PREFERENCES.dashboardRefreshSec,
    ),
    healthCheckSec: pick(source.healthCheckSec, PREFERENCE_OPTIONS.healthCheckSec, DEFAULT_PREFERENCES.healthCheckSec),
    language: pick(source.language, PREFERENCE_OPTIONS.language, DEFAULT_PREFERENCES.language),
    theme: pick(source.theme, PREFERENCE_OPTIONS.theme, DEFAULT_PREFERENCES.theme),
  }
}

export function loadPreferences(): Preferences {
  try {
    const stored = window.localStorage.getItem(PREFERENCES_STORAGE_KEY)
    return sanitizePreferences(stored ? JSON.parse(stored) : null)
  } catch {
    return DEFAULT_PREFERENCES
  }
}

export function savePreferences(preferences: Preferences): void {
  try {
    window.localStorage.setItem(PREFERENCES_STORAGE_KEY, JSON.stringify(preferences))
  } catch {
    // Storage may be unavailable (private mode, quota); preferences still apply for this session.
  }
}

/** The color theme actually shown: "system" follows the operating system. */
export function resolveTheme(theme: ThemePreference): 'dark' | 'light' {
  if (theme !== 'system') return theme
  try {
    return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

/** Language, direction and theme on <html>, so CSS, screen readers and the browser agree. */
export function applyDocumentPreferences(preferences: Preferences): void {
  const root = document.documentElement
  root.lang = preferences.language
  root.dir = preferences.language === 'ar' ? 'rtl' : 'ltr'
  const theme = resolveTheme(preferences.theme)
  root.dataset.theme = theme
  root.style.colorScheme = theme
}

export interface PreferencesContextValue {
  preferences: Preferences
  updatePreferences: (changes: Partial<Preferences>) => void
  resetPreferences: () => void
}

export const PreferencesContext = createContext<PreferencesContextValue>({
  preferences: DEFAULT_PREFERENCES,
  updatePreferences: () => undefined,
  resetPreferences: () => undefined,
})

export function usePreferences(): PreferencesContextValue {
  return useContext(PreferencesContext)
}
