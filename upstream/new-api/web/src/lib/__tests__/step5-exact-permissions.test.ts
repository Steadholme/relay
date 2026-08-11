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
// Step-5 exact-permission contract: every UI-reachable surface added or
// corrected in the RBAC retry must resolve against its EXACT backend
// capability (router/newapi-authz-v1.json), never a neighboring one.
// ---------------------------------------------------------------------------

const NOW = 1_754_000_000

function readyProjection(
  capabilities: Record<string, boolean>
): AccessContext['projection'] {
  return {
    status: 'ready',
    revision: 'rev-step5',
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

describe('/keys token surfaces', () => {
  test('entry requires exactly newapi.token.read', () => {
    assertIndependentGrant(SURFACE_REQUIREMENTS.apiKeys, 'newapi.token.read', [
      'newapi.token.create',
      'newapi.token.key-view',
    ])
  })

  test('every token action is gated by its own exact capability', () => {
    const actions: Array<[SurfaceSpec, string]> = [
      [SURFACE_REQUIREMENTS.apiKeys.actions.create, 'newapi.token.create'],
      [SURFACE_REQUIREMENTS.apiKeys.actions.write, 'newapi.token.write'],
      [SURFACE_REQUIREMENTS.apiKeys.actions.delete, 'newapi.token.delete'],
      [SURFACE_REQUIREMENTS.apiKeys.actions.keyView, 'newapi.token.key-view'],
      [
        SURFACE_REQUIREMENTS.apiKeys.actions.batchDelete,
        'newapi.token.batch-delete',
      ],
      [
        SURFACE_REQUIREMENTS.apiKeys.actions.batchKeyView,
        'newapi.token.batch-key-view',
      ],
    ]
    for (const [spec, capability] of actions) {
      // Decoys: every other token capability plus an unrelated one — the
      // grant under test must be the ONLY one that opens the surface.
      const decoys = [
        ...actions.map(([, other]) => other).filter((k) => k !== capability),
        'newapi.channel.read',
      ]
      assertIndependentGrant(spec, capability, decoys)
    }
  })

  test('ancillary option queries use their own exact capabilities', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.apiKeys.queries.autoGroups,
      'newapi.token.auto-group-read',
      ['newapi.token.read']
    )
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.apiKeys.queries.selfGroups,
      'newapi.group.self-read',
      ['newapi.group.read', 'newapi.token.read']
    )
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.apiKeys.queries.userModels,
      'newapi.model.self-read',
      ['newapi.model.read', 'newapi.token.read']
    )
  })

  test('legacy sessions keep the authenticated behavior', () => {
    const ctx = legacyContext()
    assert.equal(
      evaluateSurface(SURFACE_REQUIREMENTS.apiKeys, ctx, LEGACY_USER),
      'allow'
    )
    assert.equal(
      evaluateSurface(
        SURFACE_REQUIREMENTS.apiKeys.actions.create,
        ctx,
        LEGACY_USER
      ),
      'allow'
    )
    assert.equal(
      evaluateSurface(SURFACE_REQUIREMENTS.apiKeys, ctx, null),
      'deny'
    )
  })
})

describe('chat presets surface', () => {
  // Chat fundamentally needs BOTH the token list (GET /api/token/) and the
  // single-key reveal (POST /api/token/:id/key), so the managed entry is an
  // explicit all-of surface: neither half may open it alone.
  test('entry requires token.read AND token.key-view together', () => {
    const spec = SURFACE_REQUIREMENTS.chat
    assert.equal(
      decide(spec, ['newapi.token.read', 'newapi.token.key-view']),
      'allow'
    )
    assert.equal(
      decide(spec, ['newapi.token.read']),
      'deny',
      'read-only must not open chat: the reveal would be denied'
    )
    assert.equal(
      decide(spec, ['newapi.token.key-view']),
      'deny',
      'key-view without the list must not open chat'
    )
    assert.equal(
      decide(spec, ['newapi.token.create', 'newapi.token.write']),
      'deny'
    )
    assert.equal(decide(spec, []), 'deny')
  })

  test('legacy sessions keep the authenticated chat behavior', () => {
    const ctx = legacyContext()
    assert.equal(
      evaluateSurface(SURFACE_REQUIREMENTS.chat, ctx, LEGACY_USER),
      'allow'
    )
    assert.equal(evaluateSurface(SURFACE_REQUIREMENTS.chat, ctx, null), 'deny')
  })
})

describe('models metadata and prefill groups', () => {
  test('Missing Models requires newapi.model.missing-read, not upstream-preview', () => {
    const spec = SURFACE_REQUIREMENTS.modelsMetadata.queries.missing
    assertIndependentGrant(spec, 'newapi.model.missing-read', [
      'newapi.model.upstream-preview',
      'newapi.model.metadata-read',
    ])
  })

  test('Missing Models Configure requires newapi.model.metadata-create', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.modelsMetadata.actions.create,
      'newapi.model.metadata-create',
      ['newapi.model.missing-read', 'newapi.model.metadata-write']
    )
  })

  test('Prefill Groups resolve through group.*, never model.metadata-write', () => {
    const decoys = ['newapi.model.metadata-write', 'newapi.model.metadata-read']
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.prefillGroups,
      'newapi.group.read',
      decoys
    )
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.prefillGroups.actions.create,
      'newapi.group.create',
      decoys
    )
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.prefillGroups.actions.write,
      'newapi.group.write',
      decoys
    )
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.prefillGroups.actions.delete,
      'newapi.group.delete',
      decoys
    )
  })
})

describe('channels Ollama management', () => {
  test('sensitive-write alone exposes Ollama management; operate never does', () => {
    const spec = SURFACE_REQUIREMENTS.channels.actions.sensitiveWrite
    assert.equal(decide(spec, ['newapi.channel.sensitive-write']), 'allow')
    assert.equal(
      decide(spec, ['newapi.channel.operate']),
      'deny',
      'channel.operate must never satisfy channel.sensitive-write surfaces'
    )
    assert.equal(decide(spec, ['newapi.channel.write']), 'deny')
  })
})

describe('deployment extension billing flow', () => {
  test('quote loading requires newapi.pricing.payment-quote, not deployment.write', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.modelsDeployments.actions.extendQuote,
      'newapi.pricing.payment-quote',
      ['newapi.deployment.write', 'newapi.deployment.read']
    )
  })

  test('extension submit requires newapi.finance.payment-create, not deployment.write', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.modelsDeployments.actions.extendSubmit,
      'newapi.finance.payment-create',
      ['newapi.deployment.write', 'newapi.pricing.payment-quote']
    )
  })
})

describe('binding surfaces', () => {
  test('admin built-in binding removal requires newapi.user.binding-delete', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.users.actions.bindingDeleteBuiltin,
      'newapi.user.binding-delete',
      ['newapi.oauth.binding-delete', 'newapi.user.admin-write']
    )
  })

  test('admin custom OAuth unbind requires newapi.oauth.binding-delete', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.users.actions.bindingDeleteCustom,
      'newapi.oauth.binding-delete',
      ['newapi.user.binding-delete', 'newapi.user.admin-write']
    )
  })

  test('admin binding list requires newapi.oauth.binding-read', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.users.actions.bindingsRead,
      'newapi.oauth.binding-read',
      ['newapi.user.admin-read']
    )
  })

  test('profile self bindings: read and delete are distinct capabilities', () => {
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.profile.queries.bindingsRead,
      'newapi.oauth.binding-read',
      ['newapi.oauth.binding-delete']
    )
    assertIndependentGrant(
      SURFACE_REQUIREMENTS.profile.actions.bindingDelete,
      'newapi.oauth.binding-delete',
      ['newapi.oauth.binding-read']
    )
  })
})

describe('profile self service', () => {
  test('self-read never enables the self-write editor', () => {
    const writeSpec = SURFACE_REQUIREMENTS.profile.actions.selfWrite
    assert.equal(decide(writeSpec, ['newapi.user.self-read']), 'deny')
    assert.equal(decide(writeSpec, ['newapi.user.self-write']), 'allow')
    // The baseline profile surface itself keeps working with plain self-read.
    assert.equal(
      decide(SURFACE_REQUIREMENTS.profile, ['newapi.user.self-read']),
      'allow'
    )
  })

  test('legacy sessions keep the authenticated self-service behavior', () => {
    const ctx = legacyContext()
    assert.equal(
      evaluateSurface(
        SURFACE_REQUIREMENTS.profile.actions.selfWrite,
        ctx,
        LEGACY_USER
      ),
      'allow'
    )
  })
})

describe('root navigation surfaces', () => {
  const ROOT_SURFACES: Array<[string, SurfaceSpec]> = [
    ['playground', SURFACE_REQUIREMENTS.playground],
    ['overview', SURFACE_REQUIREMENTS.overview],
    ['dashboard', SURFACE_REQUIREMENTS.dashboard],
    ['apiKeys', SURFACE_REQUIREMENTS.apiKeys],
    ['usageLogsEntry', SURFACE_REQUIREMENTS.usageLogsEntry],
    ['taskLogsEntry', SURFACE_REQUIREMENTS.taskLogsEntry],
    ['wallet', SURFACE_REQUIREMENTS.wallet],
    ['profile', SURFACE_REQUIREMENTS.profile],
    ['chat', SURFACE_REQUIREMENTS.chat],
  ]

  test('a managed session with an empty projection allows none of them', () => {
    for (const [name, spec] of ROOT_SURFACES) {
      assert.equal(decide(spec, []), 'deny', `${name} must deny without grants`)
    }
  })

  test('deny, checking, expired, and undeclared states never surface as allow', () => {
    const selfReadProjection = readyProjection({
      'newapi.user.self-read': true,
    })
    assert.ok(selfReadProjection)
    const expired: AccessContext = {
      authorizationMode: 'managed',
      projection: { ...selfReadProjection, expires_at: NOW },
      now: NOW,
      bootstrapping: false,
    }
    const checking: AccessContext = {
      authorizationMode: 'managed',
      projection: readyProjection({ 'newapi.user.self-read': true }),
      now: NOW,
      bootstrapping: true,
    }
    const undeclared: AccessContext = {
      authorizationMode: null,
      projection: null,
      now: NOW,
      bootstrapping: false,
    }
    for (const [name, spec] of ROOT_SURFACES) {
      for (const [label, ctx] of [
        ['expired', expired],
        ['checking', checking],
        ['undeclared', undeclared],
      ] as const) {
        const decision = evaluateSurface(spec, ctx, LEGACY_ADMIN)
        assert.notEqual(
          decision,
          'allow',
          `${name} must not allow in ${label} state (got ${decision})`
        )
      }
    }
  })

  test('legacy sessions keep the pre-wire authenticated behavior on all of them', () => {
    const ctx = legacyContext()
    for (const [name, spec] of ROOT_SURFACES) {
      assert.equal(
        evaluateSurface(spec, ctx, LEGACY_ADMIN),
        'allow',
        `${name} should allow legacy admin`
      )
      assert.equal(
        evaluateSurface(spec, ctx, LEGACY_USER),
        'allow',
        `${name} should keep allowing a legacy authenticated user`
      )
      assert.equal(
        evaluateSurface(spec, ctx, null),
        'deny',
        `${name} must deny an unauthenticated legacy visitor`
      )
    }
  })
})

describe('log entry surfaces', () => {
  test('usage logs entry accepts either all-scope or self-scope read', () => {
    const spec = SURFACE_REQUIREMENTS.usageLogsEntry
    assert.equal(decide(spec, ['newapi.log.read']), 'allow')
    assert.equal(decide(spec, ['newapi.log.self-read']), 'allow')
    assert.equal(decide(spec, ['newapi.task.read']), 'deny')
  })

  test('task logs entry accepts task scopes or drawing scopes only', () => {
    const spec = SURFACE_REQUIREMENTS.taskLogsEntry
    assert.equal(decide(spec, ['newapi.task.read']), 'allow')
    assert.equal(decide(spec, ['newapi.task.self-read']), 'allow')
    assert.equal(decide(spec, ['newapi.midjourney.read']), 'allow')
    assert.equal(decide(spec, ['newapi.midjourney.self-read']), 'allow')
    assert.equal(decide(spec, ['newapi.log.read']), 'deny')
  })

  test('task-only section excludes drawing-only holders', () => {
    const spec = SURFACE_REQUIREMENTS.taskLogsSectionEntry
    assert.equal(decide(spec, ['newapi.task.self-read']), 'allow')
    assert.equal(decide(spec, ['newapi.midjourney.self-read']), 'deny')
  })

  test('drawing section excludes task-only holders', () => {
    const spec = SURFACE_REQUIREMENTS.drawingLogsEntry
    assert.equal(decide(spec, ['newapi.midjourney.self-read']), 'allow')
    assert.equal(decide(spec, ['newapi.task.self-read']), 'deny')
  })
})
