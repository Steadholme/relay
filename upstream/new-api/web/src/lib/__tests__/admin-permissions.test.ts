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

import type { AuthUser } from '@/stores/auth-store'

import {
  capabilityEffectiveAt,
  enterprisePermissionKey,
  hasPermission,
  isEnterpriseCapabilityProjection,
  isManagedProjection,
  resolveCapabilityKey,
  UNMANAGED_PROJECTION,
  type CapabilityTree,
  type EnterpriseCapabilityProjection,
  type EnterpriseCapabilityStatus,
} from '../admin-permissions'
import { buildAccessContext, decideAccess } from '../enterprise-route-guard'

const CPA_KEY = 'cpa.console.enter'

function superAdmin(): AuthUser {
  return { id: 1, username: 'root', role: 100 }
}

function matrixAdmin(): AuthUser {
  return {
    id: 2,
    username: 'ops',
    role: 10,
    permissions: { admin_permissions: { channel: { sensitive_write: true } } },
  }
}

function projection(
  status: EnterpriseCapabilityStatus,
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status,
    revision: 'rev-7',
    policy_epoch: 3,
    generated_at: 1_754_000_000,
    expires_at: 1_754_003_600,
    source: 'access-governance',
    capabilities,
  }
}

const GRANTED: CapabilityTree = { cpa: { console: { enter: true } } }

// The fixture projection spans [1_754_000_000, 1_754_003_600]; FRESH_NOW is
// inside the window, EXPIRED_NOW is exactly the boundary (inclusive expiry).
const FRESH_NOW = 1_754_000_100
const EXPIRED_NOW = 1_754_003_600

describe('resolveCapabilityKey', () => {
  test('resolves an exact nested dotted key with a true leaf', () => {
    assert.equal(resolveCapabilityKey(GRANTED, CPA_KEY), true)
  })

  test('resolves an unambiguous flat leaf key', () => {
    assert.equal(resolveCapabilityKey({ [CPA_KEY]: true }, CPA_KEY), true)
  })

  test('returns false for an explicit false leaf (deny)', () => {
    assert.equal(
      resolveCapabilityKey({ cpa: { console: { enter: false } } }, CPA_KEY),
      false
    )
  })

  test('returns false when a segment is missing', () => {
    assert.equal(resolveCapabilityKey({ cpa: { console: {} } }, CPA_KEY), false)
  })

  test('returns false for a non-leaf node at the exact key', () => {
    assert.equal(resolveCapabilityKey(GRANTED, 'cpa.console'), false)
  })

  test('returns false when the path runs into a boolean early', () => {
    assert.equal(resolveCapabilityKey({ cpa: true }, CPA_KEY), false)
  })

  test('returns false for an empty tree or empty key', () => {
    assert.equal(resolveCapabilityKey({}, CPA_KEY), false)
    assert.equal(resolveCapabilityKey(GRANTED, ''), false)
    assert.equal(resolveCapabilityKey(null, CPA_KEY), false)
  })
})

describe('capabilityEffectiveAt', () => {
  test('is true only for a fresh ready projection with an explicit grant', () => {
    assert.equal(
      capabilityEffectiveAt(projection('ready', GRANTED), CPA_KEY, FRESH_NOW),
      true
    )
  })

  test('is false for a ready projection without the capability', () => {
    assert.equal(
      capabilityEffectiveAt(projection('ready', {}), CPA_KEY, FRESH_NOW),
      false
    )
  })

  test('is false for an explicit deny even when ready and fresh', () => {
    assert.equal(
      capabilityEffectiveAt(
        projection('ready', { cpa: { console: { enter: false } } }),
        CPA_KEY,
        FRESH_NOW
      ),
      false
    )
  })

  test('fails closed for stale, invalid, and missing projections that hold the grant', () => {
    for (const status of ['stale', 'invalid', 'missing'] as const) {
      assert.equal(
        capabilityEffectiveAt(projection(status, GRANTED), CPA_KEY, FRESH_NOW),
        false,
        `status ${status} must not leak a capability`
      )
    }
  })

  test('is false for the unmanaged and null projections', () => {
    assert.equal(
      capabilityEffectiveAt(UNMANAGED_PROJECTION, CPA_KEY, FRESH_NOW),
      false
    )
    assert.equal(capabilityEffectiveAt(null, CPA_KEY, FRESH_NOW), false)
  })

  test('a ready projection fails closed at the expiry boundary', () => {
    assert.equal(
      capabilityEffectiveAt(projection('ready', GRANTED), CPA_KEY, EXPIRED_NOW),
      false
    )
  })
})

describe('isManagedProjection', () => {
  test('every governed status is managed', () => {
    for (const status of ['ready', 'missing', 'stale', 'invalid'] as const) {
      assert.equal(isManagedProjection(projection(status, {})), true)
    }
  })

  test('unmanaged, null, and undefined are not managed', () => {
    assert.equal(isManagedProjection(UNMANAGED_PROJECTION), false)
    assert.equal(isManagedProjection(null), false)
    assert.equal(isManagedProjection(undefined), false)
  })
})

describe('enterprise capability contract', () => {
  test('maps local matrix names into globally namespaced permission keys', () => {
    assert.equal(
      enterprisePermissionKey('channel', 'sensitive_write'),
      'newapi.channel.sensitive-write'
    )
  })

  test('rejects malformed ready projections', () => {
    assert.equal(
      isEnterpriseCapabilityProjection(projection('ready', {})),
      true
    )
    assert.equal(
      isEnterpriseCapabilityProjection({
        ...projection('ready', {}),
        expires_at: 1_753_999_999,
      }),
      false
    )
    assert.equal(
      isEnterpriseCapabilityProjection({
        ...projection('ready', {}),
        capabilities: [],
      }),
      false
    )
  })
})

describe('hasPermission — explicit legacy path', () => {
  const legacy = {
    authorizationMode: 'legacy' as const,
    projection: null,
    now: FRESH_NOW,
  }

  test('null user is denied', () => {
    assert.equal(
      hasPermission(null, 'channel', 'sensitive_write', legacy),
      false
    )
  })

  test('SUPER_ADMIN keeps the legacy bypass only in an explicit legacy session', () => {
    assert.equal(
      hasPermission(superAdmin(), 'channel', 'sensitive_write', legacy),
      true
    )
  })

  test('a matrix grant is honored on the legacy path', () => {
    assert.equal(
      hasPermission(matrixAdmin(), 'channel', 'sensitive_write', legacy),
      true
    )
    assert.equal(
      hasPermission(matrixAdmin(), 'channel', 'secret_view', legacy),
      false
    )
  })
})

describe('hasPermission — undeclared mode fails closed', () => {
  test('a null mode never falls back to the SUPER_ADMIN bypass', () => {
    assert.equal(
      hasPermission(superAdmin(), 'channel', 'sensitive_write', {
        authorizationMode: null,
        projection: null,
        now: FRESH_NOW,
      }),
      false
    )
  })

  test('a null mode never honors the local matrix', () => {
    assert.equal(
      hasPermission(matrixAdmin(), 'channel', 'sensitive_write', {
        authorizationMode: null,
        projection: null,
        now: FRESH_NOW,
      }),
      false
    )
  })
})

describe('hasPermission — managed path prohibits the super-admin bypass', () => {
  test('a managed SUPER_ADMIN without the capability is denied', () => {
    const managed = {
      authorizationMode: 'managed' as const,
      projection: projection('ready', {}),
      now: FRESH_NOW,
    }
    assert.equal(
      hasPermission(superAdmin(), 'channel', 'sensitive_write', managed),
      false
    )
  })

  test('a managed identity is granted only via the exact capability', () => {
    const managed = {
      authorizationMode: 'managed' as const,
      projection: projection('ready', {
        newapi: { channel: { 'sensitive-write': true } },
      }),
      now: FRESH_NOW,
    }
    assert.equal(
      hasPermission(superAdmin(), 'channel', 'sensitive_write', managed),
      true
    )
  })

  test('a stale managed projection fails closed despite holding the grant', () => {
    const managed = {
      authorizationMode: 'managed' as const,
      projection: projection('stale', {
        newapi: { channel: { 'sensitive-write': true } },
      }),
      now: FRESH_NOW,
    }
    assert.equal(
      hasPermission(superAdmin(), 'channel', 'sensitive_write', managed),
      false
    )
  })

  test('an expired managed projection fails closed at the now boundary', () => {
    const managed = {
      authorizationMode: 'managed' as const,
      projection: projection('ready', {
        newapi: { channel: { 'sensitive-write': true } },
      }),
      now: EXPIRED_NOW,
    }
    assert.equal(
      hasPermission(superAdmin(), 'channel', 'sensitive_write', managed),
      false
    )
  })
})

describe('expired projection — no evaluation path can skip freshness', () => {
  // A ready projection whose expires_at is in the REAL past: every public
  // evaluation must fail closed without the caller supplying any special
  // time override — hasPermission/capabilityEffectiveAt take the required
  // `now`, and the route-guard context derives the current epoch internally.
  const realNow = Math.floor(Date.now() / 1000)
  const expiredReady: EnterpriseCapabilityProjection = {
    status: 'ready',
    revision: 'rev-expired',
    policy_epoch: 9,
    generated_at: realNow - 3_700,
    expires_at: realNow - 100,
    source: 'access-governance',
    capabilities: {
      cpa: { console: { enter: true } },
      newapi: { channel: { 'sensitive-write': true } },
    },
  }

  test('capabilityEffectiveAt fails closed against the real clock', () => {
    assert.equal(capabilityEffectiveAt(expiredReady, CPA_KEY, realNow), false)
  })

  test('hasPermission fails closed against the real clock', () => {
    assert.equal(
      hasPermission(superAdmin(), 'channel', 'sensitive_write', {
        authorizationMode: 'managed',
        projection: expiredReady,
        now: realNow,
      }),
      false
    )
  })

  test('the route-guard context fails closed on its internally derived clock', () => {
    const context = buildAccessContext({
      authorizationMode: 'managed',
      enterprise: expiredReady,
      bootstrapState: 'complete',
    })
    assert.equal(decideAccess({ allOf: [CPA_KEY] }, context), 'unavailable')
  })
})
