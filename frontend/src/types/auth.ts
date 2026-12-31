/**
 * Types for the identity API, derived from the backend:
 *   app/routes/auth_routes.py     (session, sign-in, recovery)
 *   app/auth/accounts.py          (user_profile, session_summary)
 *   app/auth/admin.py             (_user_view, _event_view)
 *   app/auth/permissions.py       (roles and permissions)
 *
 * Roles and permissions here only decide what the console shows. The server
 * re-checks every request, so editing them in devtools unlocks nothing.
 */

export type Role = 'user' | 'analyst' | 'admin'
export const ROLES: readonly Role[] = ['user', 'analyst', 'admin']

export type Permission =
  | 'account:read_own'
  | 'account:update_own'
  | 'sessions:manage_own'
  | 'analysis:create'
  | 'history:read_own'
  | 'stats:read_own'
  | 'stats:read_global'
  | 'incident:create'
  | 'incident:read'
  | 'incident:triage'
  | 'history:read_all'
  | 'users:read'
  | 'users:manage'
  | 'sessions:revoke_any'
  | 'audit:read'
  | 'settings:manage'

export interface UserProfile {
  id: string
  email: string
  display_name: string | null
  role: Role
  email_verified: boolean
  created_at: string | null
  last_login_at: string | null
  permissions: Permission[]
}

export interface SessionTiming {
  expires_at: string
  idle_timeout_seconds?: number
}

/** Server-side switches the sign-in pages adapt to. */
export interface AuthServerConfig {
  registration_open: boolean
  email_enabled: boolean
  require_email_verification: boolean
  password_min_length: number
  soc_enabled?: boolean
}

/** GET /api/auth/session */
export type SessionResponse =
  | { auth_enabled: false; authenticated: false }
  | (AuthServerConfig & {
      auth_enabled: true
      authenticated: boolean
      user?: UserProfile
      csrf_token?: string
      session?: SessionTiming
    })

/** 200/201 from login and register when a session was started. */
export interface SignedInResponse {
  authenticated: true
  user: UserProfile
  csrf_token: string
  session: SessionTiming
}

/** Generic acknowledgements ("check your inbox", "password reset", ...). */
export interface StatusResponse {
  status: string
  message: string
}

export interface PasswordChangedResponse extends StatusResponse {
  csrf_token: string
  session: SessionTiming
}

export interface ActiveSession {
  id: string
  created_at: string
  last_seen_at: string
  expires_at: string
  ip_address: string | null
  user_agent: string | null
  current: boolean
}

export type UserStatus = 'active' | 'suspended'

export interface AdminUser {
  id: string
  email: string
  display_name: string | null
  role: Role
  status: UserStatus
  email_verified: boolean
  /** Temporarily locked after repeated failed sign-ins. */
  locked: boolean
  created_at: string
  last_login_at: string | null
  active_sessions: number
}

export interface Page<T> {
  count: number
  total: number
  offset: number
  limit: number
  results: T[]
}

export interface AuditParty {
  id: string
  email: string | null
}

export interface AuditEvent {
  id: number
  occurred_at: string
  action: string
  actor: AuditParty | null
  target: AuditParty | null
  request_id: string | null
  ip_address: string | null
  details: Record<string, unknown>
}

/** Mirror of AUDIT_ACTIONS in app/auth/audit.py (used for the filter list). */
export const AUDIT_ACTIONS = [
  'auth.registered',
  'auth.registration_duplicate',
  'auth.login',
  'auth.login_failed',
  'auth.login_blocked',
  'auth.account_locked',
  'auth.logout',
  'auth.password_reset_requested',
  'auth.password_reset_completed',
  'auth.email_verified',
  'account.password_changed',
  'account.profile_updated',
  'account.session_revoked',
  'account.sessions_revoked',
  'history.read_all',
  'history.purged',
  'user.created',
  'user.role_changed',
  'user.suspended',
  'user.reactivated',
  'user.sessions_revoked',
  'user.reset_link_issued',
  'settings.updated',
] as const

export interface SystemSettings {
  registration_open: boolean
}

export type HistoryScope = 'mine' | 'all' | 'legacy'
export type StatsScope = 'mine' | 'all'
