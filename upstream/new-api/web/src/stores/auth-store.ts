/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { create } from 'zustand'

import type {
  AdminCapabilities,
  EnterpriseCapabilityProjection,
} from '@/lib/admin-permissions'

export type UserPermissions = {
  sidebar_settings?: boolean
  sidebar_modules?: Record<string, unknown>
  admin_permissions?: AdminCapabilities
}

export interface AuthUser {
  id: number
  username: string
  display_name?: string
  email?: string
  role: number
  status?: number
  group?: string
  quota?: number
  used_quota?: number
  request_count?: number
  aff_code?: string
  aff_count?: number
  aff_quota?: number
  aff_history_quota?: number
  inviter_id?: number
  github_id?: string
  discord_id?: string
  oidc_id?: string
  wechat_id?: string
  telegram_id?: string
  linux_do_id?: string
  language?: string
  setting?: Record<string, unknown> | string
  stripe_customer?: string
  sidebar_modules?: string
  permissions?: UserPermissions
}

export interface LoginSession {
  sid: string
  current: boolean
  login_method: string
  ip: string
  user_agent: string
  created_at: number
  last_active_at: number
  expires_at: number
}

// Authorization mode declared by the backend for this session. `managed` means
// the session's authority comes exclusively from the enterprise capability
// projection; `legacy` means the local numeric role / admin-permission matrix
// applies. The field is MANDATORY on the wire: a bundle or rotation without a
// valid mode fails validation and is never accepted as a session. The store's
// own `null` is reserved for the pre-auth / cleared state only.
export type AuthorizationMode = 'managed' | 'legacy'

export interface AuthBundle {
  access_token: string
  token_type: 'Bearer' | string
  access_expires_at: number
  // Required on the wire — the backend declares the session's authority mode
  // on every bundle. Missing, null, or malformed values fail validation
  // (fail closed), never silently normalize to a legacy session.
  authorization_mode: AuthorizationMode
  user: AuthUser
  session: LoginSession
  // The managed enterprise capability projection, when the governance plane is
  // wired. Absent on legacy/bootstrap deployments (treated as unmanaged).
  enterprise?: EnterpriseCapabilityProjection | null
}

export type AuthBootstrapState = 'idle' | 'checking' | 'complete'

interface AuthState {
  auth: {
    user: AuthUser | null
    accessToken: string | null
    accessExpiresAt: number | null
    session: LoginSession | null
    // `null` is the local pre-auth / cleared state only; an accepted session
    // bundle always carries the backend-declared mode.
    authorizationMode: AuthorizationMode | null
    enterprise: EnterpriseCapabilityProjection | null
    pending2FAFlowToken: string | null
    bootstrapState: AuthBootstrapState
    setBundle: (bundle: AuthBundle) => void
    setUser: (user: AuthUser | null) => void
    setEnterprise: (enterprise: EnterpriseCapabilityProjection | null) => void
    setPending2FAFlowToken: (flowToken: string | null) => void
    setBootstrapState: (bootstrapState: AuthBootstrapState) => void
    reset: (bootstrapState?: AuthBootstrapState) => void
  }
}

export const useAuthStore = create<AuthState>()((set) => ({
  auth: {
    user: null,
    accessToken: null,
    accessExpiresAt: null,
    session: null,
    authorizationMode: null,
    enterprise: null,
    pending2FAFlowToken: null,
    bootstrapState: 'idle',
    setBundle: (bundle) =>
      set((state) => ({
        ...state,
        auth: {
          ...state.auth,
          user: bundle.user,
          accessToken: bundle.access_token,
          accessExpiresAt: bundle.access_expires_at,
          session: bundle.session,
          // The wire field is mandatory and validated before the bundle is
          // accepted, so the store never carries null for a live session.
          authorizationMode: bundle.authorization_mode,
          enterprise: bundle.enterprise ?? null,
          pending2FAFlowToken: null,
          bootstrapState: 'complete',
        },
      })),
    setUser: (user) =>
      set((state) => ({
        ...state,
        auth: { ...state.auth, user },
      })),
    setEnterprise: (enterprise) =>
      set((state) => ({
        ...state,
        auth: { ...state.auth, enterprise },
      })),
    setPending2FAFlowToken: (pending2FAFlowToken) =>
      set((state) => ({
        ...state,
        auth: { ...state.auth, pending2FAFlowToken },
      })),
    setBootstrapState: (bootstrapState) =>
      set((state) => ({
        ...state,
        auth: { ...state.auth, bootstrapState },
      })),
    reset: (bootstrapState = 'complete') =>
      set((state) => ({
        ...state,
        auth: {
          ...state.auth,
          user: null,
          accessToken: null,
          accessExpiresAt: null,
          session: null,
          authorizationMode: null,
          enterprise: null,
          pending2FAFlowToken: null,
          bootstrapState,
        },
      })),
  },
}))

// markEnterpriseProjectionStale synchronously revokes the managed projection's
// `ready` status in place. It runs at the projection's expires_at boundary —
// BEFORE any async refresh starts — so every route/sidebar/action decision
// recomputes against a non-ready snapshot and fails closed immediately, even
// if the refresh promise never resolves. A subsequent successful refresh
// replaces the whole snapshot; a failed one leaves the fail-closed state.
export function markEnterpriseProjectionStale(): void {
  const current = useAuthStore.getState().auth.enterprise
  if (!current || current.status !== 'ready') return
  useAuthStore.getState().auth.setEnterprise({ ...current, status: 'stale' })
}
