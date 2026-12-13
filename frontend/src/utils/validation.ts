/**
 * Client-side input checks for fast feedback. They mirror the backend rules in
 * app/utils/validators.py but are NOT a security boundary: the server
 * re-validates everything and its error is always shown if it disagrees.
 */

import { ENGLISH, msg, type Translate } from '../i18n/i18n'

/** Backend defaults (config.py MAX_MESSAGE_LENGTH / MAX_URL_LENGTH). */
export const MAX_MESSAGE_LENGTH = 100_000
export const MAX_URL_LENGTH = 8_192

export type ValidationResult = { ok: true; value: string } | { ok: false; error: string }

export function validateMessage(raw: string): ValidationResult {
  const value = raw.trim()
  if (!value) return { ok: false, error: msg('Paste the message you want to analyze.') }
  if (value.length > MAX_MESSAGE_LENGTH) {
    // {max} is filled in, formatted for the interface language, where the error is shown.
    return { ok: false, error: msg('Messages are limited to {max} characters.') }
  }
  return { ok: true, value }
}

// Whitespace or Unicode control/format characters (category C), as the backend rejects.
const FORBIDDEN_URL_CHARS = /[\s\p{C}]/u
const BLOCKED_SCHEMES = /^(javascript|data|file|ftp|gopher|vbscript|blob):/i

export function validateUrl(raw: string): ValidationResult {
  const value = raw.trim()
  if (!value) return { ok: false, error: msg('Enter a URL or hostname to scan.') }
  if (value.length > MAX_URL_LENGTH) {
    return { ok: false, error: msg('URLs are limited to {max} characters.') }
  }
  if (FORBIDDEN_URL_CHARS.test(value)) {
    return { ok: false, error: msg('The URL must not contain spaces or invisible control characters.') }
  }
  if (BLOCKED_SCHEMES.test(value)) {
    return { ok: false, error: msg('Only http and https URLs (or bare hostnames) can be scanned.') }
  }
  const hasScheme = value.includes('://')
  if (hasScheme && !/^https?:\/\//i.test(value)) {
    return { ok: false, error: msg('Only http and https URLs (or bare hostnames) can be scanned.') }
  }
  let parsed: URL
  try {
    parsed = new URL(hasScheme ? value : `http://${value}`)
  } catch {
    return { ok: false, error: msg('This does not look like a valid URL or hostname.') }
  }
  if (!parsed.hostname) return { ok: false, error: msg('The URL must include a hostname.') }
  if (parsed.username || parsed.password) {
    return { ok: false, error: msg('URLs with embedded credentials (user:password@) are not accepted.') }
  }
  return { ok: true, value }
}

/* ---------- Account forms ---------- */

/** Matches the backend's MAX_EMAIL_LENGTH; the server normalizes and decides. */
export const MAX_EMAIL_LENGTH = 254
/** The backend refuses longer passwords (app/auth/passwords.py). */
export const MAX_PASSWORD_LENGTH = 256

export function checkEmail(raw: string, t: Translate = ENGLISH): string | null {
  const value = raw.trim()
  if (!value) return t('Enter your email address.')
  if (value.length > MAX_EMAIL_LENGTH || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return t('Enter a valid email address.')
  return null
}

export interface NewPasswordErrors {
  password?: string
  confirmation?: string
}

/**
 * Length and confirmation only. The server also refuses common, repetitive
 * and email-derived passwords; its message is shown when it does.
 */
export function checkNewPassword(
  password: string,
  confirmation: string,
  minLength: number,
  t: Translate = ENGLISH,
): NewPasswordErrors {
  const errors: NewPasswordErrors = {}
  // Count characters the way the server does (code points), not UTF-16 units.
  const length = Array.from(password).length
  if (length < minLength) errors.password = t('Use at least {count} characters.', { count: minLength })
  else if (length > MAX_PASSWORD_LENGTH) errors.password = t('Use at most {count} characters.', { count: MAX_PASSWORD_LENGTH })
  if (confirmation !== password) errors.confirmation = t("The passwords don't match.")
  return errors
}
