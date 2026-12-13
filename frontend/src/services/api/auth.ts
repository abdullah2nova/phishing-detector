import type {
  ActiveSession,
  AdminUser,
  AuditEvent,
  Page,
  PasswordChangedResponse,
  Role,
  SessionResponse,
  SignedInResponse,
  StatusResponse,
  SystemSettings,
  UserProfile,
  UserStatus,
} from '../../types/auth'
import { apiRequest } from './client'

/* ---------- Session & sign-in (/api/auth) ---------- */

/**
 * Who am I, and does this server have accounts at all? Sent with the session
 * cookie even before the mode is known; in the local workspace there is none.
 */
export function getSession(signal?: AbortSignal): Promise<SessionResponse> {
  return apiRequest<SessionResponse>('/api/auth/session', { signal, credentials: 'same-origin', timeoutMs: 8_000 })
}

export function login(email: string, password: string, signal?: AbortSignal): Promise<SignedInResponse> {
  return apiRequest<SignedInResponse>('/api/auth/login', { method: 'POST', body: { email, password }, signal })
}

export interface RegistrationInput {
  email: string
  password: string
  display_name?: string
}

/** 201 with a session, or 202 "check your inbox" when email is configured. */
export function register(input: RegistrationInput, signal?: AbortSignal): Promise<SignedInResponse | StatusResponse> {
  return apiRequest<SignedInResponse | StatusResponse>('/api/auth/register', { method: 'POST', body: input, signal })
}

export function logout(signal?: AbortSignal): Promise<{ authenticated: false }> {
  return apiRequest<{ authenticated: false }>('/api/auth/logout', { method: 'POST', body: {}, signal })
}

export function requestPasswordReset(email: string, signal?: AbortSignal): Promise<StatusResponse> {
  return apiRequest<StatusResponse>('/api/auth/password/forgot', { method: 'POST', body: { email }, signal })
}

export function resetPassword(token: string, password: string, signal?: AbortSignal): Promise<StatusResponse> {
  return apiRequest<StatusResponse>('/api/auth/password/reset', { method: 'POST', body: { token, password }, signal })
}

export function verifyEmail(token: string, signal?: AbortSignal): Promise<StatusResponse> {
  return apiRequest<StatusResponse>('/api/auth/email/verify', { method: 'POST', body: { token }, signal })
}

export function resendVerification(email: string, signal?: AbortSignal): Promise<StatusResponse> {
  return apiRequest<StatusResponse>('/api/auth/email/resend', { method: 'POST', body: { email }, signal })
}

/* ---------- Own account (/api/account) ---------- */

export function updateProfile(displayName: string | null, signal?: AbortSignal): Promise<{ user: UserProfile }> {
  return apiRequest<{ user: UserProfile }>('/api/account', {
    method: 'PATCH',
    body: { display_name: displayName },
    signal,
  })
}

export function changePassword(
  currentPassword: string,
  newPassword: string,
  signal?: AbortSignal,
): Promise<PasswordChangedResponse> {
  return apiRequest<PasswordChangedResponse>('/api/account/password', {
    method: 'POST',
    body: { current_password: currentPassword, new_password: newPassword },
    signal,
  })
}

export function listOwnSessions(signal?: AbortSignal): Promise<{ sessions: ActiveSession[] }> {
  return apiRequest<{ sessions: ActiveSession[] }>('/api/account/sessions', { signal })
}

export function revokeOwnSession(sessionId: string, signal?: AbortSignal): Promise<{ revoked: number; signed_out: boolean }> {
  return apiRequest<{ revoked: number; signed_out: boolean }>(`/api/account/sessions/${encodeURIComponent(sessionId)}`, {
    method: 'DELETE',
    signal,
  })
}

export function revokeOtherSessions(signal?: AbortSignal): Promise<{ revoked: number }> {
  return apiRequest<{ revoked: number }>('/api/account/sessions/revoke-others', { method: 'POST', body: {}, signal })
}

/* ---------- Administration (/api/admin) ---------- */

export interface UserQuery {
  q?: string
  role?: Role
  status?: UserStatus
  limit?: number
  offset?: number
}

export function listUsers(query: UserQuery, signal?: AbortSignal): Promise<Page<AdminUser>> {
  return apiRequest<Page<AdminUser>>('/api/admin/users', {
    signal,
    query: { q: query.q?.trim() || undefined, role: query.role, status: query.status, limit: query.limit, offset: query.offset },
  })
}

const userPath = (userId: string) => `/api/admin/users/${encodeURIComponent(userId)}`

export function getUser(userId: string, signal?: AbortSignal): Promise<{ user: AdminUser }> {
  return apiRequest<{ user: AdminUser }>(userPath(userId), { signal })
}

export function changeUserRole(userId: string, role: Role, signal?: AbortSignal): Promise<{ user: AdminUser }> {
  return apiRequest<{ user: AdminUser }>(`${userPath(userId)}/role`, { method: 'PUT', body: { role }, signal })
}

export function suspendUser(userId: string, signal?: AbortSignal): Promise<{ user: AdminUser }> {
  return apiRequest<{ user: AdminUser }>(`${userPath(userId)}/suspend`, { method: 'POST', body: {}, signal })
}

export function reactivateUser(userId: string, signal?: AbortSignal): Promise<{ user: AdminUser }> {
  return apiRequest<{ user: AdminUser }>(`${userPath(userId)}/reactivate`, { method: 'POST', body: {}, signal })
}

export function revokeUserSessions(userId: string, signal?: AbortSignal): Promise<{ revoked: number }> {
  return apiRequest<{ revoked: number }>(`${userPath(userId)}/sessions/revoke`, { method: 'POST', body: {}, signal })
}

export interface AuditQuery {
  action?: string
  user?: string
  limit?: number
  offset?: number
}

export function listAuditEvents(query: AuditQuery, signal?: AbortSignal): Promise<Page<AuditEvent>> {
  return apiRequest<Page<AuditEvent>>('/api/admin/audit', {
    signal,
    query: { action: query.action, user: query.user, limit: query.limit, offset: query.offset },
  })
}

export function getSystemSettings(signal?: AbortSignal): Promise<{ settings: SystemSettings }> {
  return apiRequest<{ settings: SystemSettings }>('/api/admin/settings', { signal })
}

export function updateSystemSettings(
  changes: Partial<SystemSettings>,
  signal?: AbortSignal,
): Promise<{ settings: SystemSettings }> {
  return apiRequest<{ settings: SystemSettings }>('/api/admin/settings', { method: 'PATCH', body: changes, signal })
}
