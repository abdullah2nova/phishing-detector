import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { setFormatLanguage } from '../utils/format'
import {
  DEFAULT_PREFERENCES,
  PreferencesContext,
  applyDocumentPreferences,
  loadPreferences,
  sanitizePreferences,
  savePreferences,
  type Preferences,
} from './preferences'

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [preferences, setPreferences] = useState<Preferences>(loadPreferences)
  // Before children render, so every number and date in this render uses the chosen language.
  setFormatLanguage(preferences.language)

  useEffect(() => {
    applyDocumentPreferences(preferences)
    if (preferences.theme !== 'system' || !window.matchMedia) return
    // Follow the operating system while "system" is selected.
    const query = window.matchMedia('(prefers-color-scheme: light)')
    const onChange = () => applyDocumentPreferences(preferences)
    query.addEventListener?.('change', onChange)
    return () => query.removeEventListener?.('change', onChange)
  }, [preferences])

  const updatePreferences = useCallback((changes: Partial<Preferences>) => {
    setPreferences((current) => {
      const next = sanitizePreferences({ ...current, ...changes })
      savePreferences(next)
      return next
    })
  }, [])

  const resetPreferences = useCallback(() => {
    savePreferences(DEFAULT_PREFERENCES)
    setPreferences(DEFAULT_PREFERENCES)
  }, [])

  const value = useMemo(
    () => ({ preferences, updatePreferences, resetPreferences }),
    [preferences, updatePreferences, resetPreferences],
  )
  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>
}
