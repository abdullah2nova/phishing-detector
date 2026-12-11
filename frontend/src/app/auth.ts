import { createContext, useContext } from 'react'
import type { RegistrationInput } from '../services/api/auth'
import type { AuthServerConfig, Permission, SessionTiming, UserProfile } from '../types/auth'

export type AuthStatus =
  /** Asking the server which mode it runs in. */
  | 'loading'
  /** Sign-in is disabled: the single-analyst local workspace. */
  | 'local'
  | 'signed-out'
  | 'signed-in'
  /** The session check could not reach the API; retried once it is back. */
  | 'unavailable'

/** Why the last session ended, so the sign-in page can say so. */
export type SessionEndReason = 'logout' | 'expired'

export interface AuthState {
  status: AuthStatus
  config: AuthServerConfig | null
  user: UserProfile | null
  session: SessionTiming | null
  endedReason: SessionEndReason | null
}

export type RegistrationOutcome = { signedIn: true } | { signedIn: false; message: string }

export interface AuthContextValue extends AuthState {
  /** Re-read the session from the server (the source of truth). */
  refresh: () => Promise<void>
  signIn: (email: string, password: string, signal?: AbortSignal) => Promise<UserProfile>
  register: (input: RegistrationInput, signal?: AbortSignal) => Promise<RegistrationOutcome>
  /** Ends the session on the server; throws if the server could not confirm it. */
  signOut: () => Promise<void>
  /** The server rotated the session (password change): adopt the new CSRF token. */
  sessionRotated: (csrfToken: string, session: SessionTiming) => void
  /** The current session was ended from the sessions page. */
  sessionEnded: () => void
  setUser: (user: UserProfile) => void
  /** UI hint only. The server checks the same permission on every request. */
  can: (permission: Permission) => boolean
}

export const INITIAL_AUTH_STATE: AuthState = {
  status: 'loading',
  config: null,
  user: null,
  session: null,
  endedReason: null,
}

const notReady = () => Promise.reject(new Error('AuthProvider is missing'))

export const AuthContext = createContext<AuthContextValue>({
  ...INITIAL_AUTH_STATE,
  refresh: () => Promise.resolve(),
  signIn: notReady,
  register: notReady,
  signOut: notReady,
  sessionRotated: () => undefined,
  sessionEnded: () => undefined,
  setUser: () => undefined,
  can: () => false,
})

export function useAuth(): AuthContextValue {
  return useContext(AuthContext)
}

/** True when the server has accounts (whether or not anyone is signed in). */
export function accountsEnabled(status: AuthStatus): boolean {
  return status === 'signed-in' || status === 'signed-out'
}

/** Name to show for a user: their display name, else their email. */
export function displayNameOf(user: Pick<UserProfile, 'display_name' | 'email'>): string {
  return user.display_name?.trim() || user.email
}
