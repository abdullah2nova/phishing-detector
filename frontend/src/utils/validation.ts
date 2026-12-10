/**
 * Client-side input checks for fast feedback. They mirror the backend rules in
 * app/utils/validators.py but are NOT a security boundary: the server
 * re-validates everything and its error is always shown if it disagrees.
 */

/** Backend defaults (config.py MAX_MESSAGE_LENGTH / MAX_URL_LENGTH). */
export const MAX_MESSAGE_LENGTH = 100_000
export const MAX_URL_LENGTH = 8_192

export type ValidationResult = { ok: true; value: string } | { ok: false; error: string }

export function validateMessage(raw: string): ValidationResult {
  const value = raw.trim()
  if (!value) return { ok: false, error: 'Paste the message you want to analyze.' }
  if (value.length > MAX_MESSAGE_LENGTH) {
    return { ok: false, error: `Messages are limited to ${MAX_MESSAGE_LENGTH.toLocaleString('en-US')} characters.` }
  }
  return { ok: true, value }
}

// Whitespace or Unicode control/format characters (category C), as the backend rejects.
const FORBIDDEN_URL_CHARS = /[\s\p{C}]/u
const BLOCKED_SCHEMES = /^(javascript|data|file|ftp|gopher|vbscript|blob):/i

export function validateUrl(raw: string): ValidationResult {
  const value = raw.trim()
  if (!value) return { ok: false, error: 'Enter a URL or hostname to scan.' }
  if (value.length > MAX_URL_LENGTH) {
    return { ok: false, error: `URLs are limited to ${MAX_URL_LENGTH.toLocaleString('en-US')} characters.` }
  }
  if (FORBIDDEN_URL_CHARS.test(value)) {
    return { ok: false, error: 'The URL must not contain spaces or invisible control characters.' }
  }
  if (BLOCKED_SCHEMES.test(value)) {
    return { ok: false, error: 'Only http and https URLs (or bare hostnames) can be scanned.' }
  }
  const hasScheme = value.includes('://')
  if (hasScheme && !/^https?:\/\//i.test(value)) {
    return { ok: false, error: 'Only http and https URLs (or bare hostnames) can be scanned.' }
  }
  let parsed: URL
  try {
    parsed = new URL(hasScheme ? value : `http://${value}`)
  } catch {
    return { ok: false, error: 'This does not look like a valid URL or hostname.' }
  }
  if (!parsed.hostname) return { ok: false, error: 'The URL must include a hostname.' }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'URLs with embedded credentials (user:password@) are not accepted.' }
  }
  return { ok: true, value }
}
