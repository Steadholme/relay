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
import { describe, test } from 'node:test'

import {
  evaluateSurface,
  type AccessContext,
} from '@/lib/enterprise-route-guard'
import { ROLE } from '@/lib/roles'
import {
  SURFACE_REQUIREMENTS,
  type SurfaceSpec,
} from '@/lib/surface-requirements'
import type { AuthUser } from '@/stores/auth-store'

// ---------------------------------------------------------------------------
// Caller-ownership remediation: the surfaces whose gates changed now resolve
// against their exact contract — playground all-of-3, deployment settings /
// test / logs split, usage-log user detail, language self-write persistence,
// and the legacy-only profile security family.
// ---------------------------------------------------------------------------

const NOW = 1_754_000_000

function readyProjection(
  capabilities: Record<string, boolean>
): AccessContext['projection'] {
  return {
    status: 'ready',
    revision: 'rev-caller-parity',
    policy_epoch: 1,
    generated_at: NOW - 60,
    expires_at: NOW + 3_600,
    source: 'access-governance',
    capabilities,
  }
}

function managedContext(capabilities: Record<string, boolean>): AccessContext {
  return {
    authorizationMode: 'managed',
    projection: readyProjection(capabilities),
    now: NOW,
    bootstrapping: false,
  }
}

const LEGACY_USER: AuthUser = { id: 3, username: 'plain', role: ROLE.USER }
const LEGACY_ADMIN: AuthUser = { id: 4, username: 'ops', role: ROLE.ADMIN }

function legacyContext(): AccessContext {
  return {
    authorizationMode: 'legacy',
    projection: null,
    now: NOW,
    bootstrapping: false,
  }
}

function bootstrappingManagedContext(): AccessContext {
  return {
    authorizationMode: 'managed',
    projection: null,
    now: NOW,
    bootstrapping: true,
  }
}

/** A managed session holding exactly `grants` (flat leaf form). */
function decide(spec: SurfaceSpec, grants: string[]) {
  const capabilities: Record<string, boolean> = {}
  for (const grant of grants) capabilities[grant] = true
  return evaluateSurface(spec, managedContext(capabilities), null)
}

function assertIndependentGrant(
  spec: SurfaceSpec,
  capability: string,
  decoys: string[] = []
) {
  assert.equal(
    decide(spec, [capability]),
    'allow',
    `${capability} should allow its surface`
  )
  assert.equal(
    decide(spec, decoys),
    'deny',
    `surface gated by ${capability} must deny without it`
  )
}

describe('playground entry', () => {
  const playground = SURFACE_REQUIREMENTS.playground

  test('requires all of playground-use + model self-read + group self-read', () => {
    assert.equal(
      decide(playground, [
        'newapi.model.playground-use',
        'newapi.model.self-read',
        'newapi.group.self-read',
      ]),
      'allow'
    )
    // Dropping any one leg denies the entry: a partial playground would
    // mount and fire requests it cannot complete.
    assert.equal(
      decide(playground, ['newapi.model.self-read', 'newapi.group.self-read']),
      'deny'
    )
    assert.equal(
      decide(playground, [
        'newapi.model.playground-use',
        'newapi.group.self-read',
      ]),
      'deny'
    )
    assert.equal(
      decide(playground, [
        'newapi.model.playground-use',
        'newapi.model.self-read',
      ]),
      'deny'
    )
  })

  test('option queries stay independently gated on their own capability', () => {
    assertIndependentGrant(
      playground.queries.userModels,
      'newapi.model.self-read',
      ['newapi.model.playground-use', 'newapi.group.self-read']
    )
    assertIndependentGrant(
      playground.queries.userGroups,
      'newapi.group.self-read',
      ['newapi.model.playground-use', 'newapi.model.self-read']
    )
  })

  test('legacy sessions keep the previous behavior', () => {
    assert.equal(
      evaluateSurface(playground, legacyContext(), LEGACY_USER),
      'allow'
    )
    assert.equal(
      evaluateSurface(
        playground.queries.userModels,
        legacyContext(),
        LEGACY_USER
      ),
      'allow'
    )
  })
})

describe('model deployments', () => {
  const deployments = SURFACE_REQUIREMENTS.modelsDeployments

  test('settings read and connection test are separately gated', () => {
    assertIndependentGrant(
      deployments.queries.settings,
      'newapi.deployment.read',
      ['newapi.deployment.test', 'newapi.deployment.log-read']
    )
    assertIndependentGrant(deployments.actions.test, 'newapi.deployment.test', [
      'newapi.deployment.read',
      'newapi.deployment.write',
    ])
    // A session holding only the settings read must not be able to run the
    // connection test (the previous shared gate let it).
    assert.equal(
      decide(deployments.actions.test, ['newapi.deployment.read']),
      'deny'
    )
  })

  test('log action requires log-read AND deployment read end-to-end', () => {
    assert.equal(
      decide(deployments.actions.logRead, [
        'newapi.deployment.log-read',
        'newapi.deployment.read',
      ]),
      'allow'
    )
    // log-read alone would fire the container list (deployment.read) it is
    // not allowed to touch; read alone would reach the log route.
    assert.equal(
      decide(deployments.actions.logRead, ['newapi.deployment.log-read']),
      'deny'
    )
    assert.equal(
      decide(deployments.actions.logRead, ['newapi.deployment.read']),
      'deny'
    )
  })

  test('legacy admins keep the previous behavior', () => {
    for (const spec of [
      deployments.queries.settings,
      deployments.queries.containers,
      deployments.actions.test,
      deployments.actions.logRead,
    ]) {
      assert.equal(
        evaluateSurface(spec, legacyContext(), LEGACY_ADMIN),
        'allow'
      )
      assert.equal(evaluateSurface(spec, legacyContext(), LEGACY_USER), 'deny')
    }
  })
})

describe('usage-log user detail', () => {
  test('requires exactly newapi.user.admin-read', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.usageLogUserDetail,
      'newapi.user.admin-read',
      ['newapi.user.self-read', 'newapi.log.read', 'newapi.user.write']
    )
  })

  test('legacy requires an admin role', () => {
    assert.equal(
      evaluateSurface(
        SURFACE_REQUIREMENTS.usageLogUserDetail,
        legacyContext(),
        LEGACY_ADMIN
      ),
      'allow'
    )
    assert.equal(
      evaluateSurface(
        SURFACE_REQUIREMENTS.usageLogUserDetail,
        legacyContext(),
        LEGACY_USER
      ),
      'deny'
    )
  })
})

describe('language persistence', () => {
  test('PUT /api/user/self requires exactly newapi.user.self-write', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.profile.actions.selfWrite,
      'newapi.user.self-write',
      ['newapi.user.self-read', 'newapi.setting.self-write']
    )
  })

  test('legacy sessions keep local + persisted switching', () => {
    assert.equal(
      evaluateSurface(
        SURFACE_REQUIREMENTS.profile.actions.selfWrite,
        legacyContext(),
        LEGACY_USER
      ),
      'allow'
    )
  })
})

describe('profile security (legacy-only)', () => {
  const security = SURFACE_REQUIREMENTS.profileSecurity

  const family: Array<[string, SurfaceSpec, string]> = [
    ['entry', security, 'newapi.user.self-read'],
    ['queries.sessions', security.queries.sessions, 'newapi.user.session-read'],
    [
      'queries.passkeyStatus',
      security.queries.passkeyStatus,
      'newapi.user.passkey-read',
    ],
    [
      'queries.twoFAStatus',
      security.queries.twoFAStatus,
      'newapi.user.twofa-read',
    ],
    [
      'actions.sessionRevoke',
      security.actions.sessionRevoke,
      'newapi.user.session-revoke',
    ],
    [
      'actions.passkeyWrite',
      security.actions.passkeyWrite,
      'newapi.user.passkey-write',
    ],
    [
      'actions.twoFAWrite',
      security.actions.twoFAWrite,
      'newapi.user.twofa-write',
    ],
    [
      'actions.selfDelete',
      security.actions.selfDelete,
      'newapi.user.self-delete',
    ],
    [
      'actions.tokenRotate',
      security.actions.tokenRotate,
      'newapi.user.access-token-rotate',
    ],
    ['actions.selfBind', security.actions.selfBind, 'newapi.oauth.self-bind'],
    [
      'actions.securityVerify',
      security.actions.securityVerify,
      'newapi.user.security-verify',
    ],
  ]

  test('managed sessions deny every surface even with the exact capability', () => {
    for (const [name, spec, capability] of family) {
      assert.equal(
        decide(spec, [capability]),
        'deny',
        `${name}: managed sessions must not mount legacy-only flows`
      )
    }
  })

  test('managed sessions deny even with every capability granted', () => {
    assert.equal(
      decide(
        security,
        family.map(([, , capability]) => capability)
      ),
      'deny'
    )
    assert.equal(
      decide(
        security.actions.securityVerify,
        family.map(([, , capability]) => capability)
      ),
      'deny'
    )
  })

  test('managed bootstrap and stale projections fail closed', () => {
    assert.equal(
      evaluateSurface(security, bootstrappingManagedContext(), null),
      'unavailable'
    )
    const stale = managedContext({ 'newapi.user.self-read': true })
    assert.equal(
      evaluateSurface(security, { ...stale, now: NOW + 7_200 }, null),
      'unavailable'
    )
  })

  test('legacy sessions keep the previous behavior', () => {
    for (const [name, spec] of family) {
      assert.equal(
        evaluateSurface(spec, legacyContext(), LEGACY_USER),
        'allow',
        `${name}: legacy authenticated users keep the cards`
      )
    }
  })
})
