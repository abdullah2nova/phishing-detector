import type { Permission, Role } from '../types/auth'
import { ENGLISH, msg, type Translate } from '../i18n/i18n'

export const ROLE_LABELS: Record<Role, string> = {
  user: msg('User'),
  analyst: msg('Analyst'),
  admin: msg('Administrator'),
}

export const ROLE_DESCRIPTIONS: Record<Role, string> = {
  user: msg('Analyzes messages and URLs and sees only their own history and statistics.'),
  analyst: msg('Everything a user can do, plus organization-wide statistics.'),
  admin: msg('Manages accounts, roles and sign-in settings, reads every analysis and the audit log.'),
}

export const PERMISSION_LABELS: Record<Permission, string> = {
  'account:read_own': msg('View your own account'),
  'account:update_own': msg('Update your profile and password'),
  'sessions:manage_own': msg('Manage your own sessions'),
  'analysis:create': msg('Analyze messages and URLs'),
  'history:read_own': msg('Read your own analysis history'),
  'stats:read_own': msg('Read your own statistics'),
  'incident:create': msg('Escalate your own analyses to SOC'),
  'incident:read': msg('Read permitted security incidents'),
  'incident:triage': msg('Triage assigned security incidents'),
  'stats:read_global': msg('Read organization-wide statistics'),
  'history:read_all': msg("Read every user's analyses (audited)"),
  'users:read': msg('View user accounts'),
  'users:manage': msg('Change roles, suspend and reactivate accounts'),
  'sessions:revoke_any': msg("Sign out any user's sessions"),
  'audit:read': msg('Read the audit log'),
  'settings:manage': msg('Change sign-in settings'),
}

/** Paths that make no sense to "return to" after signing in. */
const AUTH_PATHS = ['/login', '/register', '/forgot-password', '/reset-password', '/verify-email']

/**
 * Where to go after signing in. Only same-app paths are accepted: anything
 * that could leave the origin ("//evil.example", "/\evil", full URLs) falls
 * back to the dashboard.
 */
export function safeReturnPath(value: unknown): string {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/'
  const pathname = value.split(/[?#]/, 1)[0]
  return AUTH_PATHS.includes(pathname) ? '/' : value
}

/**
 * Read `token` from a URL fragment (#token=...). Email links carry tokens in
 * the fragment because browsers never send fragments to servers, so they
 * stay out of access logs and Referer headers.
 */
export function tokenFromFragment(hash: string): string | null {
  const token = new URLSearchParams(hash.replace(/^#/, '')).get('token')?.trim()
  return token && /^[A-Za-z0-9_-]{32,128}$/.test(token) ? token : null
}

const BROWSERS: [RegExp, string][] = [
  [/Edg\//, 'Edge'],
  [/OPR\/|Opera/, 'Opera'],
  [/Firefox\//, 'Firefox'],
  [/Chrome\//, 'Chrome'],
  [/Safari\//, 'Safari'],
  [/curl\//i, 'curl'],
  [/python-requests|httpx|aiohttp/i, 'Python client'],
]

const PLATFORMS: [RegExp, string][] = [
  [/Windows/, 'Windows'],
  [/Android/, 'Android'],
  [/iPhone|iPad|iOS/, 'iOS'],
  [/Mac OS X|Macintosh/, 'macOS'],
  [/CrOS/, 'ChromeOS'],
  [/Linux/, 'Linux'],
]

/** "Firefox on Windows" from a User-Agent header; a rough label, not an identity. */
export function describeUserAgent(userAgent: string | null, t: Translate = ENGLISH): string {
  if (!userAgent) return t('Unknown device')
  const browser = BROWSERS.find(([pattern]) => pattern.test(userAgent))?.[1]
  const platform = PLATFORMS.find(([pattern]) => pattern.test(userAgent))?.[1]
  if (browser && platform) return t('{browser} on {platform}', { browser, platform })
  return browser ?? platform ?? t('Unknown device')
}

/** Up to two initials for an avatar, from a display name or email. */
export function initialsOf(name: string): string {
  const words = name.replace(/@.*/, '').split(/[\s._-]+/).filter(Boolean)
  const letters = words.slice(0, 2).map((word) => Array.from(word)[0] ?? '')
  return letters.join('').toUpperCase() || '?'
}
