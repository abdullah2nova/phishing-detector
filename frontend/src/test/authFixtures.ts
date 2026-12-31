import type { AdminUser, AuthServerConfig, Permission, Role, UserProfile } from '../types/auth'
import { jsonResponse } from './http'

/** Mirrors ROLE_PERMISSIONS in app/auth/permissions.py. */
const USER_PERMISSIONS: Permission[] = [
  'account:read_own',
  'account:update_own',
  'sessions:manage_own',
  'analysis:create',
  'history:read_own',
  'stats:read_own',
  'incident:create',
  'incident:read',
]
const ANALYST_PERMISSIONS: Permission[] = [...USER_PERMISSIONS, 'stats:read_global', 'incident:triage']
const ADMIN_PERMISSIONS: Permission[] = [
  ...ANALYST_PERMISSIONS,
  'history:read_all',
  'users:read',
  'users:manage',
  'sessions:revoke_any',
  'audit:read',
  'settings:manage',
]

export const PERMISSIONS: Record<Role, Permission[]> = {
  user: USER_PERMISSIONS,
  analyst: ANALYST_PERMISSIONS,
  admin: ADMIN_PERMISSIONS,
}

export const CSRF_TOKEN = 'a'.repeat(64)
/** Shaped like a real token (43 URL-safe characters), but obviously fake. */
export const LINK_TOKEN = 'test-link-token-0123456789-abcdefghijklmnopq'

export function profile(role: Role = 'user', overrides: Partial<UserProfile> = {}): UserProfile {
  return {
    id: `00000000-0000-4000-8000-00000000000${['user', 'analyst', 'admin'].indexOf(role) + 1}`,
    email: `${role}@example.com`,
    display_name: null,
    role,
    email_verified: true,
    created_at: '2026-12-01T09:00:00+00:00',
    last_login_at: '2026-12-10T09:00:00+00:00',
    permissions: PERMISSIONS[role],
    ...overrides,
  }
}

export function serverConfig(overrides: Partial<AuthServerConfig> = {}): AuthServerConfig {
  return {
    registration_open: true,
    email_enabled: false,
    require_email_verification: false,
    password_min_length: 12,
    ...overrides,
  }
}

const SESSION_TIMING = { expires_at: '2026-12-11T21:00:00+00:00', idle_timeout_seconds: 1800 }

export function signedOutSession(config: Partial<AuthServerConfig> = {}) {
  return jsonResponse({ auth_enabled: true, authenticated: false, ...serverConfig(config) })
}

export function signedInSession(user: UserProfile, config: Partial<AuthServerConfig> = {}) {
  return jsonResponse({
    auth_enabled: true,
    authenticated: true,
    ...serverConfig(config),
    user,
    csrf_token: CSRF_TOKEN,
    session: SESSION_TIMING,
  })
}

export function signedInResponse(user: UserProfile, csrfToken = CSRF_TOKEN, status = 200) {
  return jsonResponse({ authenticated: true, user, csrf_token: csrfToken, session: SESSION_TIMING }, status)
}

export function adminUser(overrides: Partial<AdminUser> = {}): AdminUser {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    email: 'layla@example.com',
    display_name: 'Layla Haddad',
    role: 'user',
    status: 'active',
    email_verified: true,
    locked: false,
    created_at: '2026-12-02T10:00:00+00:00',
    last_login_at: '2026-12-10T08:00:00+00:00',
    active_sessions: 2,
    ...overrides,
  }
}

/** The headers of a fetch call, as the client always sends them. */
export function headersOf(init: RequestInit | undefined): Record<string, string> {
  return (init?.headers ?? {}) as Record<string, string>
}
