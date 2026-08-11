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
import assert from 'node:assert/strict'
import { afterEach, describe, test } from 'node:test'

import type {
  CapabilityTree,
  EnterpriseCapabilityProjection,
  EnterpriseCapabilityStatus,
} from '@/lib/admin-permissions'
import {
  assertRouteAccess,
  buildAccessContext,
  decideAccess,
  evaluateSurface,
  requirementMet,
  resolveLegacyAccess,
  whenBootstrapSettled,
  type AccessContext,
} from '@/lib/enterprise-route-guard'
import { ROLE } from '@/lib/roles'
import {
  SURFACE_REQUIREMENTS,
  type CapabilityRequirement,
  type SurfaceSpec,
} from '@/lib/surface-requirements'
import {
  useAuthStore,
  type AuthorizationMode,
  type AuthUser,
} from '@/stores/auth-store'

const NOW = 1_754_002_000
const CHANNEL_READ = 'newapi.channel.read'

function projection(
  status: EnterpriseCapabilityStatus,
  capabilities: CapabilityTree,
  expiresAt: number | null = 1_754_003_600
): EnterpriseCapabilityProjection {
  return {
    status,
    revision: 'rev-5',
    policy_epoch: 2,
    generated_at: 1_754_000_000,
    expires_at: expiresAt,
    source: 'access-governance',
    capabilities,
  }
}

const READY_GRANTED = projection('ready', {
  newapi: { channel: { read: true } },
})

function context(overrides: Partial<AccessContext> = {}): AccessContext {
  return {
    authorizationMode: 'managed',
    projection: READY_GRANTED,
    now: NOW,
    bootstrapping: false,
    ...overrides,
  }
}

const CHANNEL_REQUIREMENT: CapabilityRequirement = { allOf: [CHANNEL_READ] }

afterEach(() => {
  useAuthStore.getState().auth.reset('idle')
})

describe('requirementMet', () => {
  test('an empty requirement is malformed and fails closed', () => {
    assert.equal(requirementMet({}, READY_GRANTED), false)
    assert.equal(requirementMet({ allOf: [] }, READY_GRANTED), false)
    assert.equal(requirementMet({ anyOf: [] }, READY_GRANTED), false)
  })

  test('allOf requires every key to be effectively granted', () => {
    assert.equal(requirementMet(CHANNEL_REQUIREMENT, READY_GRANTED), true)
    assert.equal(
      requirementMet(
        { allOf: [CHANNEL_READ, 'newapi.channel.write'] },
        READY_GRANTED
      ),
      false
    )
    assert.equal(
      requirementMet(
        CHANNEL_REQUIREMENT,
        projection('ready', { newapi: { channel: { read: false } } })
      ),
      false
    )
  })

  test('anyOf requires at least one granted key', () => {
    assert.equal(
      requirementMet(
        { anyOf: ['newapi.channel.write', CHANNEL_READ] },
        READY_GRANTED
      ),
      true
    )
    assert.equal(
      requirementMet(
        { anyOf: ['newapi.channel.write', 'newapi.channel.operate'] },
        READY_GRANTED
      ),
      false
    )
  })

  test('allOf and anyOf combine conjunctively', () => {
    const both: CapabilityRequirement = {
      allOf: [CHANNEL_READ],
      anyOf: ['newapi.channel.write'],
    }
    assert.equal(requirementMet(both, READY_GRANTED), false)
    assert.equal(
      requirementMet(
        both,
        projection('ready', {
          newapi: { channel: { read: true, write: true } },
        })
      ),
      true
    )
  })
})

describe('decideAccess', () => {
  test('bootstrapping always resolves unavailable before any mode check', () => {
    assert.equal(
      decideAccess(CHANNEL_REQUIREMENT, context({ bootstrapping: true })),
      'unavailable'
    )
    assert.equal(
      decideAccess(
        CHANNEL_REQUIREMENT,
        context({ bootstrapping: true, authorizationMode: 'legacy' })
      ),
      'unavailable'
    )
  })

  test('an explicit legacy session resolves to the legacy branch', () => {
    assert.equal(
      decideAccess(
        CHANNEL_REQUIREMENT,
        context({ authorizationMode: 'legacy', projection: null })
      ),
      'legacy'
    )
  })

  test('an undeclared mode fails closed instead of guessing legacy', () => {
    assert.equal(
      decideAccess(
        CHANNEL_REQUIREMENT,
        context({ authorizationMode: null, projection: null })
      ),
      'unavailable'
    )
  })

  test('a managed session without a projection is unavailable', () => {
    assert.equal(
      decideAccess(CHANNEL_REQUIREMENT, context({ projection: null })),
      'unavailable'
    )
  })

  test('missing, stale, invalid, and unmanaged projections are unavailable even when they carry the grant', () => {
    for (const status of [
      'missing',
      'stale',
      'invalid',
      'unmanaged',
    ] as const) {
      assert.equal(
        decideAccess(
          CHANNEL_REQUIREMENT,
          context({
            projection: projection(status, READY_GRANTED.capabilities),
          })
        ),
        'unavailable',
        `status ${status} must fail closed`
      )
    }
  })

  test('a ready projection past its expires_at boundary is unavailable', () => {
    const expired = projection('ready', READY_GRANTED.capabilities, NOW)
    assert.equal(
      decideAccess(CHANNEL_REQUIREMENT, context({ projection: expired })),
      'unavailable'
    )
    const expiresNextSecond = projection(
      'ready',
      READY_GRANTED.capabilities,
      NOW + 1
    )
    assert.equal(
      decideAccess(
        CHANNEL_REQUIREMENT,
        context({ projection: expiresNextSecond })
      ),
      'allow'
    )
  })

  test('a ready projection without expiry still gates on the requirement', () => {
    const timeless = projection('ready', READY_GRANTED.capabilities, null)
    assert.equal(
      decideAccess(CHANNEL_REQUIREMENT, context({ projection: timeless })),
      'allow'
    )
    assert.equal(
      decideAccess(
        { allOf: ['newapi.channel.write'] },
        context({ projection: timeless })
      ),
      'deny'
    )
  })

  test('a ready fresh projection allows only when the requirement is met', () => {
    assert.equal(decideAccess(CHANNEL_REQUIREMENT, context()), 'allow')
    assert.equal(
      decideAccess({ allOf: ['newapi.channel.write'] }, context()),
      'deny'
    )
  })
})

describe('resolveLegacyAccess', () => {
  const user = (role: number): AuthUser => ({ id: 7, username: 'u', role })

  test('never denies even a super admin', () => {
    assert.equal(
      resolveLegacyAccess({ kind: 'never' }, user(ROLE.SUPER_ADMIN)),
      false
    )
  })

  test('authenticated requires any session user', () => {
    assert.equal(
      resolveLegacyAccess({ kind: 'authenticated' }, user(ROLE.USER)),
      true
    )
    assert.equal(resolveLegacyAccess({ kind: 'authenticated' }, null), false)
    assert.equal(
      resolveLegacyAccess({ kind: 'authenticated' }, undefined),
      false
    )
  })

  test('min-role honors the numeric floor', () => {
    const admin = { kind: 'min-role', role: ROLE.ADMIN } as const
    assert.equal(resolveLegacyAccess(admin, user(ROLE.USER)), false)
    assert.equal(resolveLegacyAccess(admin, user(ROLE.ADMIN)), true)
    assert.equal(resolveLegacyAccess(admin, user(ROLE.SUPER_ADMIN)), true)
    assert.equal(resolveLegacyAccess(admin, null), false)
  })

  test('exact-role matches only the precise role', () => {
    const root = { kind: 'exact-role', role: ROLE.SUPER_ADMIN } as const
    assert.equal(resolveLegacyAccess(root, user(ROLE.SUPER_ADMIN)), true)
    assert.equal(resolveLegacyAccess(root, user(ROLE.ADMIN)), false)
  })

  test('admin-permission keeps the pre-wire super-admin bypass and matrix cells', () => {
    const sensitive = {
      kind: 'admin-permission',
      resource: 'channel',
      action: 'sensitive_write',
    } as const
    assert.equal(resolveLegacyAccess(sensitive, null), false)
    assert.equal(resolveLegacyAccess(sensitive, user(ROLE.SUPER_ADMIN)), true)
    assert.equal(resolveLegacyAccess(sensitive, user(ROLE.ADMIN)), false)

    const matrixAdmin: AuthUser = {
      ...user(ROLE.ADMIN),
      permissions: {
        admin_permissions: { channel: { sensitive_write: true } },
      },
    }
    assert.equal(resolveLegacyAccess(sensitive, matrixAdmin), true)
  })
})

describe('evaluateSurface', () => {
  const adminSurface: SurfaceSpec = {
    managed: { allOf: [CHANNEL_READ] },
    legacy: { kind: 'min-role', role: ROLE.ADMIN },
  }
  const admin = { id: 1, username: 'ops', role: ROLE.ADMIN }

  test('managed outcomes propagate without consulting the user role', () => {
    assert.equal(evaluateSurface(adminSurface, context(), admin), 'allow')
    assert.equal(
      evaluateSurface(
        adminSurface,
        context({ projection: projection('ready', {}) }),
        admin
      ),
      'deny'
    )
    assert.equal(
      evaluateSurface(
        adminSurface,
        context({ projection: projection('stale', {}) }),
        admin
      ),
      'unavailable'
    )
  })

  test('a managed super admin without the capability is denied', () => {
    const root = { id: 2, username: 'root', role: ROLE.SUPER_ADMIN }
    assert.equal(
      evaluateSurface(
        adminSurface,
        context({ projection: projection('ready', {}) }),
        root
      ),
      'deny'
    )
  })

  test('a legacy session collapses to allow or deny via the legacy requirement', () => {
    const legacyContext = context({
      authorizationMode: 'legacy',
      projection: null,
    })
    assert.equal(evaluateSurface(adminSurface, legacyContext, admin), 'allow')
    assert.equal(
      evaluateSurface(adminSurface, legacyContext, {
        id: 3,
        username: 'user',
        role: ROLE.USER,
      }),
      'deny'
    )
  })
})

describe('buildAccessContext', () => {
  test('bootstrapping is any state other than complete', () => {
    for (const state of ['idle', 'checking'] as const) {
      assert.equal(
        buildAccessContext(
          { authorizationMode: null, enterprise: null, bootstrapState: state },
          NOW
        ).bootstrapping,
        true
      )
    }
    assert.deepEqual(
      buildAccessContext(
        {
          authorizationMode: 'managed',
          enterprise: READY_GRANTED,
          bootstrapState: 'complete',
        },
        NOW
      ),
      {
        authorizationMode: 'managed',
        projection: READY_GRANTED,
        now: NOW,
        bootstrapping: false,
      }
    )
  })
})

describe('whenBootstrapSettled', () => {
  test('resolves immediately when no check is in flight', async () => {
    useAuthStore.getState().auth.reset('complete')
    await whenBootstrapSettled(5)
  })

  test('waits for an in-flight check to settle', async () => {
    useAuthStore.getState().auth.reset('checking')
    let settled = false
    const pending = whenBootstrapSettled(5_000).then(() => {
      settled = true
    })
    await new Promise((resolve) => globalThis.setTimeout(resolve, 25))
    assert.equal(settled, false)

    useAuthStore.getState().auth.setBootstrapState('complete')
    await pending
    assert.equal(settled, true)
  })

  test('a stuck check resolves on timeout so the caller can fail closed', async () => {
    useAuthStore.getState().auth.reset('checking')
    const started = Date.now()
    await whenBootstrapSettled(30)
    assert.equal(Date.now() - started >= 25, true)
    assert.equal(useAuthStore.getState().auth.bootstrapState, 'checking')
  })
})

// ---------------------------------------------------------------------------
// assertRouteAccess — route-level redirects driven by the real auth store.
// ---------------------------------------------------------------------------

function establishSession(options: {
  mode: AuthorizationMode | null
  user: AuthUser
  projection?: EnterpriseCapabilityProjection | null
}): void {
  useAuthStore.getState().auth.reset('complete')
  if (options.mode === null) {
    // The wire mode is mandatory, so an "undeclared" session can no longer be
    // accepted through setBundle. The guard must still fail closed on the
    // residual runtime state: a user object with no declared mode.
    useAuthStore.getState().auth.setUser(options.user)
    return
  }
  useAuthStore.getState().auth.setBundle({
    access_token: 'token',
    token_type: 'Bearer',
    access_expires_at: Math.floor(Date.now() / 1000) + 3_600,
    authorization_mode: options.mode,
    user: options.user,
    session: {
      sid: 'sid-route',
      current: true,
      login_method: 'password',
      ip: '127.0.0.1',
      user_agent: 'test',
      created_at: 100,
      last_active_at: 100,
      expires_at: 4_000,
    },
    enterprise: options.projection ?? null,
  })
}

async function redirectTarget(spec: SurfaceSpec): Promise<string | null> {
  try {
    await assertRouteAccess(spec)
    return null
  } catch (error) {
    const target = (error as { options?: { to?: string } })?.options?.to
    if (error instanceof Response && typeof target === 'string') return target
    throw error
  }
}

const ADMIN_USER: AuthUser = { id: 11, username: 'ops', role: ROLE.ADMIN }
const ROOT_USER: AuthUser = { id: 12, username: 'root', role: ROLE.SUPER_ADMIN }

// assertRouteAccess reads the wall clock, so route-level fixtures use a
// projection that stays fresh for the duration of the test run.
function freshProjection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return projection(
    'ready',
    capabilities,
    Math.floor(Date.now() / 1000) + 3_600
  )
}

describe('assertRouteAccess', () => {
  test('legacy sessions keep their pre-wire outcomes bit-for-bit', async () => {
    establishSession({ mode: 'legacy', user: ADMIN_USER })
    assert.equal(await redirectTarget(SURFACE_REQUIREMENTS.channels), null)
    assert.equal(
      await redirectTarget(SURFACE_REQUIREMENTS.systemSettings),
      '/403'
    )

    establishSession({ mode: 'legacy', user: ROOT_USER })
    assert.equal(
      await redirectTarget(SURFACE_REQUIREMENTS.systemSettings),
      null
    )

    establishSession({
      mode: 'legacy',
      user: { id: 13, username: 'user', role: ROLE.USER },
    })
    assert.equal(await redirectTarget(SURFACE_REQUIREMENTS.channels), '/403')
  })

  test('a ready managed session allows granted surfaces and redirects denied ones to /403', async () => {
    establishSession({
      mode: 'managed',
      user: ADMIN_USER,
      projection: freshProjection({ newapi: { channel: { read: true } } }),
    })
    assert.equal(await redirectTarget(SURFACE_REQUIREMENTS.channels), null)
    assert.equal(
      await redirectTarget(SURFACE_REQUIREMENTS.systemSettings),
      '/403'
    )
  })

  test('a managed super admin without the capability redirects to /403', async () => {
    establishSession({
      mode: 'managed',
      user: ROOT_USER,
      projection: freshProjection({}),
    })
    assert.equal(await redirectTarget(SURFACE_REQUIREMENTS.channels), '/403')
  })

  test('stale, missing, and expired managed projections redirect to /access-unavailable', async () => {
    const granted = { newapi: { channel: { read: true } } }
    for (const status of ['stale', 'missing', 'invalid'] as const) {
      establishSession({
        mode: 'managed',
        user: ADMIN_USER,
        projection: projection(status, granted),
      })
      assert.equal(
        await redirectTarget(SURFACE_REQUIREMENTS.channels),
        '/access-unavailable',
        `status ${status} must not reach a governed route`
      )
    }

    establishSession({
      mode: 'managed',
      user: ADMIN_USER,
      projection: projection(
        'ready',
        granted,
        Math.floor(Date.now() / 1000) - 1
      ),
    })
    assert.equal(
      await redirectTarget(SURFACE_REQUIREMENTS.channels),
      '/access-unavailable'
    )

    establishSession({ mode: 'managed', user: ADMIN_USER, projection: null })
    assert.equal(
      await redirectTarget(SURFACE_REQUIREMENTS.channels),
      '/access-unavailable'
    )
  })

  test('an undeclared mode fails closed even for a local super admin', async () => {
    establishSession({ mode: null, user: ROOT_USER })
    assert.equal(
      await redirectTarget(SURFACE_REQUIREMENTS.channels),
      '/access-unavailable'
    )
    assert.equal(
      await redirectTarget(SURFACE_REQUIREMENTS.systemSettings),
      '/access-unavailable'
    )
  })

  test('an in-flight bootstrap settles before the decision is made', async () => {
    establishSession({
      mode: 'managed',
      user: ADMIN_USER,
      projection: freshProjection({ newapi: { channel: { read: true } } }),
    })
    useAuthStore.getState().auth.setBootstrapState('checking')

    let observed: string | null | undefined
    const pending = redirectTarget(SURFACE_REQUIREMENTS.channels).then(
      (target) => {
        observed = target
      }
    )
    await new Promise((resolve) => globalThis.setTimeout(resolve, 25))
    assert.equal(observed, undefined)

    useAuthStore.getState().auth.setBootstrapState('complete')
    await pending
    assert.equal(observed, null)
  })
})
