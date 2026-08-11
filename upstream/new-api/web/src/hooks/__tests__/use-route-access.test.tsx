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
// The DOM side-effect import must stay first: it installs happy-dom globals
// before React and the modules under test evaluate (see dom-globals.ts).
import '@/lib/__tests__/dom-globals'
import { afterEach, beforeAll as before, describe, test } from 'bun:test'
import assert from 'node:assert/strict'

import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from '@tanstack/react-query'
import { act } from 'react'

import {
  useAuthorizationMode,
  useIsManagedSession,
  useManagedProjectionExpiryWatcher,
  useScopeAccess,
  useSurfaceAllowed,
  useSurfaceDecision,
  type ScopeAccess,
} from '@/hooks/use-route-access'
import type {
  CapabilityTree,
  EnterpriseCapabilityProjection,
  EnterpriseCapabilityStatus,
} from '@/lib/admin-permissions'
import type { RouteAccessDecision } from '@/lib/enterprise-route-guard'
import { ROLE } from '@/lib/roles'
import {
  SCOPE_REQUIREMENTS,
  SURFACE_REQUIREMENTS,
  type SurfaceSpec,
} from '@/lib/surface-requirements'
import {
  useAuthStore,
  type AuthorizationMode,
  type AuthUser,
} from '@/stores/auth-store'

// react-dom must not evaluate during Bun's module-graph pass (it breaks
// controlled-input onChange dispatch process-wide); load it in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
})

const ADMIN_USER: AuthUser = { id: 21, username: 'ops', role: ROLE.ADMIN }

function projection(
  status: EnterpriseCapabilityStatus,
  capabilities: CapabilityTree,
  expiresAt: number | null = Math.floor(Date.now() / 1000) + 3_600
): EnterpriseCapabilityProjection {
  return {
    status,
    revision: 'rev-3',
    policy_epoch: 1,
    generated_at: 1_754_000_000,
    expires_at: expiresAt,
    source: 'access-governance',
    capabilities,
  }
}

function establishSession(options: {
  mode: AuthorizationMode
  user?: AuthUser
  projection?: EnterpriseCapabilityProjection | null
}): void {
  useAuthStore.getState().auth.setBundle({
    access_token: 'token',
    token_type: 'Bearer',
    access_expires_at: Math.floor(Date.now() / 1000) + 3_600,
    authorization_mode: options.mode,
    user: options.user ?? ADMIN_USER,
    session: {
      sid: 'sid-hooks',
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

async function renderProbe(element: React.ReactElement) {
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  await act(async () => root.render(element))
  return {
    container,
    async cleanup() {
      await act(async () => root.unmount())
      container.remove()
    },
  }
}

afterEach(() => {
  useAuthStore.getState().auth.reset('idle')
})

// ---------------------------------------------------------------------------
// Surface decision hooks
// ---------------------------------------------------------------------------

interface SurfaceSnapshot {
  decision: RouteAccessDecision
  allowed: boolean
  mode: AuthorizationMode | null
  isManaged: boolean
}

function SurfaceProbe({
  spec,
  sink,
}: {
  spec: SurfaceSpec
  sink: (snapshot: SurfaceSnapshot) => void
}) {
  const decision = useSurfaceDecision(spec)
  const allowed = useSurfaceAllowed(spec)
  const mode = useAuthorizationMode()
  const isManaged = useIsManagedSession()
  sink({ decision, allowed, mode, isManaged })
  return null
}

describe('surface decision hooks', () => {
  const spec = SURFACE_REQUIREMENTS.channels

  test('a ready managed session reports allow only with the grant', async () => {
    const snapshots: SurfaceSnapshot[] = []
    establishSession({
      mode: 'managed',
      projection: projection('ready', { newapi: { channel: { read: true } } }),
    })
    const view = await renderProbe(
      <SurfaceProbe spec={spec} sink={(s) => snapshots.push(s)} />
    )

    const granted = snapshots.at(-1)
    assert.equal(granted?.decision, 'allow')
    assert.equal(granted?.allowed, true)
    assert.equal(granted?.mode, 'managed')
    assert.equal(granted?.isManaged, true)

    // Losing the capability mid-session flips the surface to deny.
    await act(async () => {
      useAuthStore
        .getState()
        .auth.setEnterprise(projection('ready', { newapi: {} }))
    })
    const revoked = snapshots.at(-1)
    assert.equal(revoked?.decision, 'deny')
    assert.equal(revoked?.allowed, false)

    await view.cleanup()
  })

  test('a stale managed projection reports unavailable, never deny or allow', async () => {
    const snapshots: SurfaceSnapshot[] = []
    establishSession({
      mode: 'managed',
      projection: projection('stale', {
        newapi: { channel: { read: true } },
      }),
    })
    const view = await renderProbe(
      <SurfaceProbe spec={spec} sink={(s) => snapshots.push(s)} />
    )

    const snapshot = snapshots.at(-1)
    assert.equal(snapshot?.decision, 'unavailable')
    assert.equal(snapshot?.allowed, false)

    await view.cleanup()
  })

  test('an in-flight bootstrap reports unavailable so no privileged UI flashes', async () => {
    const snapshots: SurfaceSnapshot[] = []
    establishSession({
      mode: 'managed',
      projection: projection('ready', { newapi: { channel: { read: true } } }),
    })
    useAuthStore.getState().auth.setBootstrapState('checking')
    const view = await renderProbe(
      <SurfaceProbe spec={spec} sink={(s) => snapshots.push(s)} />
    )

    const snapshot = snapshots.at(-1)
    assert.equal(snapshot?.decision, 'unavailable')
    assert.equal(snapshot?.allowed, false)

    await view.cleanup()
  })

  test('a legacy session collapses to allow or deny by numeric role', async () => {
    const snapshots: SurfaceSnapshot[] = []
    establishSession({ mode: 'legacy' })
    const view = await renderProbe(
      <SurfaceProbe spec={spec} sink={(s) => snapshots.push(s)} />
    )

    let snapshot = snapshots.at(-1)
    assert.equal(snapshot?.decision, 'allow')
    assert.equal(snapshot?.isManaged, false)

    await act(async () => {
      useAuthStore
        .getState()
        .auth.setUser({ id: 22, username: 'user', role: ROLE.USER })
    })
    snapshot = snapshots.at(-1)
    assert.equal(snapshot?.decision, 'deny')
    assert.equal(snapshot?.allowed, false)

    await view.cleanup()
  })
})

// ---------------------------------------------------------------------------
// Scope hooks (all-vs-self data scope)
// ---------------------------------------------------------------------------

function ScopeProbe({ sink }: { sink: (access: ScopeAccess) => void }) {
  sink(useScopeAccess(SCOPE_REQUIREMENTS.usageLogs))
  return null
}

describe('useScopeAccess', () => {
  test('resolves all and self independently from the projection', async () => {
    const snapshots: ScopeAccess[] = []
    establishSession({
      mode: 'managed',
      projection: projection('ready', {
        newapi: { log: { 'self-read': true } },
      }),
    })
    const view = await renderProbe(
      <ScopeProbe sink={(s) => snapshots.push(s)} />
    )

    let snapshot = snapshots.at(-1)
    assert.deepEqual(snapshot, {
      canAll: false,
      canSelf: true,
      unavailable: false,
    })

    await act(async () => {
      useAuthStore.getState().auth.setEnterprise(
        projection('ready', {
          newapi: { log: { read: true, 'self-read': true } },
        })
      )
    })
    snapshot = snapshots.at(-1)
    assert.deepEqual(snapshot, {
      canAll: true,
      canSelf: true,
      unavailable: false,
    })

    await view.cleanup()
  })

  test('flags unavailable when either scope cannot be evaluated', async () => {
    const snapshots: ScopeAccess[] = []
    establishSession({
      mode: 'managed',
      projection: projection('invalid', {}),
    })
    const view = await renderProbe(
      <ScopeProbe sink={(s) => snapshots.push(s)} />
    )

    assert.equal(snapshots.at(-1)?.unavailable, true)
    assert.equal(snapshots.at(-1)?.canAll, false)
    assert.equal(snapshots.at(-1)?.canSelf, false)

    await view.cleanup()
  })

  test('legacy users keep self scope and admins keep both', async () => {
    const snapshots: ScopeAccess[] = []
    establishSession({
      mode: 'legacy',
      user: { id: 23, username: 'user', role: ROLE.USER },
    })
    const view = await renderProbe(
      <ScopeProbe sink={(s) => snapshots.push(s)} />
    )

    assert.deepEqual(snapshots.at(-1), {
      canAll: false,
      canSelf: true,
      unavailable: false,
    })

    await view.cleanup()
  })
})

// ---------------------------------------------------------------------------
// Query gating — an ancillary query must never fire without its capability.
// ---------------------------------------------------------------------------

function AncillaryQueryProbe({
  spec,
  queryKey,
  onFetch,
}: {
  spec: SurfaceSpec
  queryKey: string
  onFetch: () => void
}) {
  const allowed = useSurfaceAllowed(spec)
  useQuery({
    queryKey: ['probe', queryKey],
    enabled: allowed,
    retry: false,
    staleTime: Number.POSITIVE_INFINITY,
    queryFn: async () => {
      onFetch()
      return 1
    },
  })
  return null
}

describe('ancillary query gating', () => {
  test('the query stays inert while the capability is missing and fires once granted', async () => {
    let fetchCount = 0
    const queryClient = new QueryClient()
    const spec = SURFACE_REQUIREMENTS.groupOptions

    // A managed session with an unrelated grant must not fetch group options.
    establishSession({
      mode: 'managed',
      projection: projection('ready', { newapi: { channel: { read: true } } }),
    })
    const view = await renderProbe(
      <QueryClientProvider client={queryClient}>
        <AncillaryQueryProbe
          spec={spec}
          queryKey='groups'
          onFetch={() => {
            fetchCount += 1
          }}
        />
      </QueryClientProvider>
    )
    await act(async () => {
      await new Promise((resolve) => globalThis.setTimeout(resolve, 30))
    })
    assert.equal(fetchCount, 0)

    // Granting the capability enables the fetch immediately.
    await act(async () => {
      useAuthStore
        .getState()
        .auth.setEnterprise(
          projection('ready', { newapi: { group: { read: true } } })
        )
      await new Promise((resolve) => globalThis.setTimeout(resolve, 30))
    })
    assert.equal(fetchCount, 1)

    await view.cleanup()
  })

  test('a legacy ordinary user never fires an admin-scoped ancillary query', async () => {
    let fetchCount = 0
    const queryClient = new QueryClient()
    establishSession({
      mode: 'legacy',
      user: { id: 24, username: 'user', role: ROLE.USER },
    })
    const view = await renderProbe(
      <QueryClientProvider client={queryClient}>
        <AncillaryQueryProbe
          spec={SURFACE_REQUIREMENTS.channels.queries.channelModels}
          queryKey='channel-models'
          onFetch={() => {
            fetchCount += 1
          }}
        />
      </QueryClientProvider>
    )
    await act(async () => {
      await new Promise((resolve) => globalThis.setTimeout(resolve, 30))
    })
    assert.equal(fetchCount, 0)

    await view.cleanup()
  })
})

// ---------------------------------------------------------------------------
// Projection expiry watcher — a managed session must attempt a refresh at the
// expires_at boundary instead of acting on an expired snapshot. The refresh
// itself has no reachable backend here, so it ends transient and moves the
// bootstrap state out of 'complete'; that transition is the observable signal
// that the watcher fired. Legacy sessions and expiry-less projections must
// never schedule a refresh.
// ---------------------------------------------------------------------------

function WatcherProbe() {
  useManagedProjectionExpiryWatcher()
  return null
}

async function waitForBootstrapState(
  target: string,
  timeoutMs: number
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (useAuthStore.getState().auth.bootstrapState === target) return true
    await new Promise((resolve) => globalThis.setTimeout(resolve, 25))
  }
  return false
}

describe('useManagedProjectionExpiryWatcher', () => {
  test('revokes the allow synchronously at expiry while the refresh stays pending', async () => {
    const snapshots: SurfaceSnapshot[] = []
    establishSession({
      mode: 'managed',
      projection: projection(
        'ready',
        { newapi: { channel: { read: true } } },
        Math.floor(Date.now() / 1000) - 1
      ),
    })

    // One render pass mounts the watcher and the surface probe together. The
    // refresh the watcher kicks off has no reachable backend here, so its
    // promise never resolves within this test — yet the allow must already be
    // revoked before any refresh outcome can arrive.
    function ExpiryProbe() {
      useManagedProjectionExpiryWatcher()
      return (
        <SurfaceProbe
          spec={SURFACE_REQUIREMENTS.channels}
          sink={(s) => snapshots.push(s)}
        />
      )
    }
    const view = await renderProbe(<ExpiryProbe />)

    // The effect ran synchronously during act(): the snapshot is stale and
    // the surface is unavailable even though no refresh has settled.
    assert.equal(useAuthStore.getState().auth.enterprise?.status, 'stale')
    const immediate = snapshots.at(-1)
    assert.equal(immediate?.decision, 'unavailable')
    assert.equal(immediate?.allowed, false)

    // The still-pending (here: unreachable) refresh must not resurrect the
    // allow either.
    await act(async () => {
      await new Promise((resolve) => globalThis.setTimeout(resolve, 60))
    })
    const later = snapshots.at(-1)
    assert.equal(later?.decision, 'unavailable')
    assert.equal(later?.allowed, false)

    await view.cleanup()
  })

  test('fires a session refresh when the projection reaches its expiry boundary', async () => {
    establishSession({
      mode: 'managed',
      projection: projection(
        'ready',
        { newapi: { channel: { read: true } } },
        Math.floor(Date.now() / 1000) + 1
      ),
    })
    const view = await renderProbe(<WatcherProbe />)

    const fired = await waitForBootstrapState('idle', 3_000)
    assert.equal(fired, true)
    // The expiry boundary synchronously downgraded the snapshot before the
    // refresh attempt.
    assert.equal(useAuthStore.getState().auth.enterprise?.status, 'stale')
    // A failed refresh keeps the local session rather than clearing it.
    assert.notEqual(useAuthStore.getState().auth.user, null)

    await view.cleanup()
  })

  test('fires immediately for an already-expired projection', async () => {
    establishSession({
      mode: 'managed',
      projection: projection(
        'ready',
        { newapi: { channel: { read: true } } },
        Math.floor(Date.now() / 1000) - 5
      ),
    })
    const view = await renderProbe(<WatcherProbe />)

    const fired = await waitForBootstrapState('idle', 1_000)
    assert.equal(fired, true)

    await view.cleanup()
  })

  test('stays quiet for legacy sessions and projections without expiry', async () => {
    establishSession({ mode: 'legacy' })
    const legacyView = await renderProbe(<WatcherProbe />)
    await new Promise((resolve) => globalThis.setTimeout(resolve, 120))
    assert.equal(useAuthStore.getState().auth.bootstrapState, 'complete')
    await legacyView.cleanup()

    establishSession({
      mode: 'managed',
      projection: projection(
        'ready',
        { newapi: { channel: { read: true } } },
        null
      ),
    })
    const timelessView = await renderProbe(<WatcherProbe />)
    await new Promise((resolve) => globalThis.setTimeout(resolve, 120))
    assert.equal(useAuthStore.getState().auth.bootstrapState, 'complete')
    await timelessView.cleanup()
  })
})
