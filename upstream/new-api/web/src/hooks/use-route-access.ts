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
import { useEffect, useMemo } from 'react'

import { refreshAuthentication } from '@/lib/auth-session'
import {
  buildAccessContext,
  evaluateSurface,
  type AccessContext,
  type RouteAccessDecision,
} from '@/lib/enterprise-route-guard'
import type { ScopeSpec, SurfaceSpec } from '@/lib/surface-requirements'
import {
  markEnterpriseProjectionStale,
  useAuthStore,
  type AuthorizationMode,
} from '@/stores/auth-store'

// ===========================================================================
// Surface access hooks — the React binding over SURFACE_REQUIREMENTS.
//
// These hooks are the ONLY supported way for components to consult managed
// capabilities or legacy role/matrix authority. Components pass a SurfaceSpec
// from the registry, never a bare capability string or a raw role comparison.
// ===========================================================================

export function useAccessContext(): AccessContext {
  const authorizationMode = useAuthStore(
    (state) => state.auth.authorizationMode
  )
  const projection = useAuthStore((state) => state.auth.enterprise)
  const bootstrapState = useAuthStore((state) => state.auth.bootstrapState)
  return useMemo(
    () =>
      buildAccessContext({
        authorizationMode,
        enterprise: projection,
        bootstrapState,
      }),
    [authorizationMode, projection, bootstrapState]
  )
}

export function useAuthorizationMode(): AuthorizationMode | null {
  return useAuthStore((state) => state.auth.authorizationMode)
}

// True only for an explicit managed (SSO-governed) session.
export function useIsManagedSession(): boolean {
  return useAuthStore((state) => state.auth.authorizationMode === 'managed')
}

// useSurfaceDecision resolves a full surface spec: managed sessions get
// allow/deny/unavailable; legacy sessions collapse to allow/deny via the
// surface's legacy requirement.
export function useSurfaceDecision(spec: SurfaceSpec): RouteAccessDecision {
  const context = useAccessContext()
  const user = useAuthStore((state) => state.auth.user)
  return evaluateSurface(spec, context, user)
}

// useSurfaceAllowed is the affordance-level check (sidebar items, buttons,
// gated queries): anything other than an explicit allow hides/disables.
export function useSurfaceAllowed(spec: SurfaceSpec): boolean {
  return useSurfaceDecision(spec) === 'allow'
}

export interface ScopeAccess {
  // Fleet-wide view allowed.
  canAll: boolean
  // Own-data view allowed.
  canSelf: boolean
  // Authority cannot be evaluated right now (bootstrapping / unavailable).
  unavailable: boolean
}

export function useScopeAccess(scope: ScopeSpec): ScopeAccess {
  const context = useAccessContext()
  const user = useAuthStore((state) => state.auth.user)
  const all = evaluateSurface(scope.all, context, user)
  const self = evaluateSurface(scope.self, context, user)
  return {
    canAll: all === 'allow',
    canSelf: self === 'allow',
    unavailable: all === 'unavailable' || self === 'unavailable',
  }
}

// useManagedProjectionExpiryWatcher schedules a single session refresh at the
// projection's expires_at boundary so a managed session replaces its snapshot
// instead of silently acting on an expired one. Mount once near the
// authenticated layout root.
//
// At the boundary the watcher FIRST synchronously marks the projection stale
// (markEnterpriseProjectionStale), so every route/sidebar/action decision
// recomputes into the fail-closed unavailable state immediately — even while
// the refresh promise is still pending (including forever). Only then does it
// kick off the async refresh; refreshAuthentication dedupes concurrent calls,
// and every refresh outcome mutates the auth store, which re-renders
// subscribers either back into a ready projection or leaves them fail-closed.
export function useManagedProjectionExpiryWatcher(): void {
  const authorizationMode = useAuthStore(
    (state) => state.auth.authorizationMode
  )
  const expiresAt = useAuthStore((state) => state.auth.enterprise?.expires_at)

  useEffect(() => {
    if (authorizationMode !== 'managed' || !expiresAt) return
    const expireAndRefresh = () => {
      markEnterpriseProjectionStale()
      void refreshAuthentication()
    }
    const delayMs = expiresAt * 1000 - Date.now()
    if (delayMs <= 0) {
      expireAndRefresh()
      return
    }
    const timer = globalThis.setTimeout(expireAndRefresh, delayMs)
    return () => globalThis.clearTimeout(timer)
  }, [authorizationMode, expiresAt])
}
