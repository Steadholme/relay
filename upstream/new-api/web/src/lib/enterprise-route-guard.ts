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
import { redirect } from '@tanstack/react-router'

import {
  resolveCapabilityKey,
  type EnterpriseCapabilityProjection,
} from '@/lib/admin-permissions'
import { ROLE } from '@/lib/roles'
import type {
  CapabilityRequirement,
  LegacyRequirement,
  SurfaceSpec,
} from '@/lib/surface-requirements'
import {
  useAuthStore,
  type AuthorizationMode,
  type AuthUser,
} from '@/stores/auth-store'

// ===========================================================================
// decideAccess — the fail-closed authorization state machine.
//
// Four outcomes:
//   'allow'       — managed session, projection ready+fresh, requirement met
//   'deny'        — managed session, projection ready+fresh, requirement unmet
//                   (or legacy session failing its legacy requirement at the
//                   surface level — see evaluateSurface)
//   'unavailable' — bootstrapping/checking, undeclared mode (pre-contract
//                   backend), or the projection is missing/stale/invalid/
//                   expired. Never silently falls back to legacy.
//   'legacy'      — explicit legacy session; the caller applies the surface's
//                   legacy requirement (numeric role / local matrix).
// ===========================================================================

export type AccessDecision = 'allow' | 'deny' | 'unavailable' | 'legacy'

// Routes resolve to three outcomes: legacy deny collapses into 'deny'.
export type RouteAccessDecision = 'allow' | 'deny' | 'unavailable'

export interface AccessContext {
  authorizationMode: AuthorizationMode | null
  projection: EnterpriseCapabilityProjection | null
  // Epoch seconds used for projection freshness.
  now: number
  // Session bootstrap/refresh in flight: surfaces must not flash either
  // privileged or denied UI while authority is unknown.
  bootstrapping: boolean
}

export function requirementMet(
  requirement: CapabilityRequirement,
  projection: EnterpriseCapabilityProjection
): boolean {
  const allOf = requirement.allOf ?? []
  const anyOf = requirement.anyOf ?? []
  // A malformed requirement (no keys at all) fails closed.
  if (allOf.length === 0 && anyOf.length === 0) return false
  if (
    !allOf.every((key) => resolveCapabilityKey(projection.capabilities, key))
  ) {
    return false
  }
  if (anyOf.length > 0) {
    return anyOf.some((key) =>
      resolveCapabilityKey(projection.capabilities, key)
    )
  }
  return true
}

export function decideAccess(
  requirement: CapabilityRequirement,
  context: AccessContext
): AccessDecision {
  if (context.bootstrapping) return 'unavailable'
  if (context.authorizationMode === 'legacy') return 'legacy'
  // Undeclared mode (pre-contract backend wire): fail closed on every
  // governed surface rather than guessing legacy authority.
  if (context.authorizationMode !== 'managed') return 'unavailable'

  const projection = context.projection
  if (!projection || projection.status !== 'ready') return 'unavailable'
  if (projection.expires_at !== null && context.now >= projection.expires_at) {
    return 'unavailable'
  }
  return requirementMet(requirement, projection) ? 'allow' : 'deny'
}

export function resolveLegacyAccess(
  legacy: LegacyRequirement,
  user: AuthUser | null | undefined
): boolean {
  switch (legacy.kind) {
    case 'never':
      return false
    case 'authenticated':
      return Boolean(user)
    case 'min-role':
      return user != null && user.role >= legacy.role
    case 'exact-role':
      return user != null && user.role === legacy.role
    case 'admin-permission':
      if (!user) return false
      if (user.role === ROLE.SUPER_ADMIN) return true
      return (
        user.permissions?.admin_permissions?.[legacy.resource]?.[
          legacy.action
        ] === true
      )
  }
}

// evaluateSurface resolves a full surface spec to the three route-level
// outcomes: the managed branch keeps allow/deny/unavailable apart; the legacy
// branch collapses to allow/deny. A surface declared `legacy-only` is denied
// to every managed session — even one holding every capability — because the
// backend keeps those flows on legacy session semantics.
export function evaluateSurface(
  spec: SurfaceSpec,
  context: AccessContext,
  user: AuthUser | null | undefined
): RouteAccessDecision {
  const decision = decideAccess(spec.managed, context)
  if (decision !== 'legacy') {
    if (spec.availability === 'legacy-only' && decision === 'allow') {
      return 'deny'
    }
    return decision
  }
  return resolveLegacyAccess(spec.legacy, user) ? 'allow' : 'deny'
}

export function buildAccessContext(
  auth: Pick<
    ReturnType<typeof useAuthStore.getState>['auth'],
    'authorizationMode' | 'enterprise' | 'bootstrapState'
  >,
  now: number = Math.floor(Date.now() / 1000)
): AccessContext {
  return {
    authorizationMode: auth.authorizationMode,
    projection: auth.enterprise,
    now,
    bootstrapping: auth.bootstrapState !== 'complete',
  }
}

const BOOTSTRAP_SETTLE_TIMEOUT_MS = 10_000

// whenBootstrapSettled waits for an in-flight bootstrap/refresh to settle so a
// route guard never misreads a transient 'checking' state as unavailable. On
// timeout it proceeds with whatever state is present (which fails closed).
export function whenBootstrapSettled(
  timeoutMs: number = BOOTSTRAP_SETTLE_TIMEOUT_MS
): Promise<void> {
  if (useAuthStore.getState().auth.bootstrapState !== 'checking') {
    return Promise.resolve()
  }
  return new Promise((resolve) => {
    const timer = globalThis.setTimeout(() => {
      unsubscribe()
      resolve()
    }, timeoutMs)
    const unsubscribe = useAuthStore.subscribe((state) => {
      if (state.auth.bootstrapState !== 'checking') {
        globalThis.clearTimeout(timer)
        unsubscribe()
        resolve()
      }
    })
  })
}

// assertRouteAccess is the single route-guard entry point. It throws a
// redirect to /403 for an explicit deny and to /access-unavailable when
// governed access cannot be evaluated (bootstrapping, undeclared mode, or a
// missing/stale/invalid/expired projection).
export async function assertRouteAccess(spec: SurfaceSpec): Promise<void> {
  await whenBootstrapSettled()
  const { auth } = useAuthStore.getState()
  const outcome = evaluateSurface(spec, buildAccessContext(auth), auth.user)
  if (outcome === 'allow') return
  if (outcome === 'deny') {
    throw redirect({ to: '/403' })
  }
  throw redirect({ to: '/access-unavailable' })
}
