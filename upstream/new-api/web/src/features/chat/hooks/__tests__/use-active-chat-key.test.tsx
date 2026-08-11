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

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, createElement } from 'react'

import type {
  CapabilityTree,
  EnterpriseCapabilityProjection,
} from '@/lib/admin-permissions'
import { api } from '@/lib/http-client'
import { ROLE } from '@/lib/roles'
import {
  useAuthStore,
  type AuthorizationMode,
  type AuthUser,
  type AuthBundle,
  type LoginSession,
} from '@/stores/auth-store'

// react-dom and the hook under test must not evaluate during Bun's
// module-graph pass (see dom-globals.ts); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let useActiveChatKey: (typeof import('../use-active-chat-key'))['useActiveChatKey']
let fetchActiveChatKey: (typeof import('../use-active-chat-key'))['fetchActiveChatKey']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ useActiveChatKey, fetchActiveChatKey } =
    await import('../use-active-chat-key'))
})

// ---------------------------------------------------------------------------
// Request spy — counts every outbound request the token API layer would make.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const ENABLED_KEY = {
  id: 7,
  name: 'prod',
  key: 'maskedpreview',
  status: 1,
  remain_quota: 0,
  used_quota: 0,
  unlimited_quota: true,
  expired_time: -1,
  created_time: 1,
  accessed_time: 1,
  group: '',
  auto_groups: null,
  cross_group_retry: false,
  model_limits_enabled: false,
  model_limits: '',
  allow_ips: '',
}

const originalGet = api.get
const originalPost = api.post
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    if (url.startsWith('/api/token/')) {
      return {
        data: {
          success: true,
          data: { items: [ENABLED_KEY], total: 1, page: 1, page_size: 50 },
        },
      }
    }
    throw new Error(`unexpected GET ${url}`)
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    if (url === '/api/token/7/key') {
      return { data: { success: true, data: { key: 'realkey' } } }
    }
    throw new Error(`unexpected POST ${url}`)
  }) as typeof api.post
}

function tokenListCalls(): number {
  return requestCalls.filter(
    (call) => call.method === 'GET' && call.url.startsWith('/api/token/')
  ).length
}

function tokenRevealCalls(): number {
  return requestCalls.filter(
    (call) => call.method === 'POST' && call.url.endsWith('/key')
  ).length
}

afterEach(() => {
  api.get = originalGet
  api.post = originalPost
  useAuthStore.getState().auth.reset('idle')
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const SESSION: LoginSession = {
  sid: 'sid-chat',
  current: true,
  login_method: 'password',
  ip: '127.0.0.1',
  user_agent: 'test',
  created_at: 100,
  last_active_at: 100,
  expires_at: 4_000,
}

const PLAIN_USER: AuthUser = { id: 51, username: 'chatter', role: ROLE.USER }

function projection(
  status: EnterpriseCapabilityProjection['status'],
  capabilities: CapabilityTree,
  expiresAt: number | null = Math.floor(Date.now() / 1000) + 3_600
): EnterpriseCapabilityProjection {
  return {
    status,
    revision: 'rev-chat',
    policy_epoch: 2,
    generated_at: Math.floor(Date.now() / 1000) - 60,
    expires_at: expiresAt,
    source: 'access-governance',
    capabilities,
  }
}

const CHAT_GRANTS: CapabilityTree = {
  newapi: { token: { read: true, 'key-view': true } },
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
    user: options.user ?? PLAIN_USER,
    session: SESSION,
    enterprise: options.projection ?? null,
  } satisfies AuthBundle)
}

// ---------------------------------------------------------------------------
// Hook probe
// ---------------------------------------------------------------------------

interface HookSnapshot {
  data: string | undefined
  isPending: boolean
  isError: boolean
  fetchStatus: string
}

function HookProbe({
  enabled,
  sink,
}: {
  enabled: boolean
  sink: (snapshot: HookSnapshot) => void
}) {
  const query = useActiveChatKey(enabled)
  sink({
    data: query.data,
    isPending: query.isPending,
    isError: query.isError,
    fetchStatus: query.fetchStatus,
  })
  return null
}

async function renderHookProbe(enabled: boolean) {
  const snapshots: HookSnapshot[] = []
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  await act(async () =>
    root.render(
      createElement(
        QueryClientProvider,
        { client: queryClient },
        createElement(HookProbe, {
          enabled,
          sink: (snapshot) => snapshots.push(snapshot),
        })
      )
    )
  )
  return {
    snapshots,
    async cleanup() {
      await act(async () => root.unmount())
      container.remove()
      queryClient.clear()
    },
  }
}

async function waitFor(
  condition: () => boolean,
  timeoutMs = 1_500
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    let ready = false
    // Polling inside act keeps the query-driven re-renders contained.
    await act(async () => {
      await new Promise((resolve) => globalThis.setTimeout(resolve, 20))
    })
    ready = condition()
    if (ready) return true
  }
  return condition()
}

// ---------------------------------------------------------------------------
// Managed sessions: the chat surface requires token.read + token.key-view.
// ---------------------------------------------------------------------------

describe('chat active key — managed gating', () => {
  test('no token.read: neither the hook nor a direct call issues a token request', async () => {
    establishSession({
      mode: 'managed',
      projection: projection('ready', {
        newapi: { quota: { 'self-read': true } },
      }),
    })
    installRequestSpy()

    const view = await renderHookProbe(true)
    await act(async () => {
      await new Promise((resolve) => globalThis.setTimeout(resolve, 60))
    })
    assert.equal(tokenListCalls(), 0)
    assert.equal(tokenRevealCalls(), 0)
    assert.equal(view.snapshots.at(-1)?.fetchStatus, 'idle')

    await assert.rejects(() => fetchActiveChatKey())
    assert.equal(tokenListCalls(), 0)
    assert.equal(tokenRevealCalls(), 0)

    await view.cleanup()
  })

  test('token.read without token.key-view: the list never loads and the reveal never fires', async () => {
    establishSession({
      mode: 'managed',
      projection: projection('ready', { newapi: { token: { read: true } } }),
    })
    installRequestSpy()

    const view = await renderHookProbe(true)
    await act(async () => {
      await new Promise((resolve) => globalThis.setTimeout(resolve, 60))
    })
    // Chat fundamentally needs both: read-only must stay fully inert.
    assert.equal(tokenListCalls(), 0)
    assert.equal(tokenRevealCalls(), 0)

    await assert.rejects(() => fetchActiveChatKey())
    assert.equal(tokenListCalls(), 0)
    assert.equal(tokenRevealCalls(), 0)

    await view.cleanup()
  })

  test('token.key-view without token.read is equally inert', async () => {
    establishSession({
      mode: 'managed',
      projection: projection('ready', {
        newapi: { token: { 'key-view': true } },
      }),
    })
    installRequestSpy()

    const view = await renderHookProbe(true)
    await act(async () => {
      await new Promise((resolve) => globalThis.setTimeout(resolve, 60))
    })
    assert.equal(tokenListCalls(), 0)
    assert.equal(tokenRevealCalls(), 0)

    await view.cleanup()
  })

  test('read plus key-view runs exactly one list and one reveal', async () => {
    establishSession({
      mode: 'managed',
      projection: projection('ready', CHAT_GRANTS),
    })
    installRequestSpy()

    const view = await renderHookProbe(true)
    const settled = await waitFor(
      () => view.snapshots.at(-1)?.data === 'sk-realkey'
    )
    assert.equal(settled, true)
    assert.equal(tokenListCalls(), 1)
    assert.equal(tokenRevealCalls(), 1)
    assert.deepEqual(
      requestCalls.map((call) => `${call.method} ${call.url}`),
      ['GET /api/token/?p=1&size=50', 'POST /api/token/7/key']
    )

    // The direct path resolves the same key.
    assert.equal(await fetchActiveChatKey(), 'sk-realkey')
    assert.equal(tokenListCalls(), 2)
    assert.equal(tokenRevealCalls(), 2)

    await view.cleanup()
  })

  test('a stale or expired projection keeps every request inert', async () => {
    for (const staleProjection of [
      projection('stale', CHAT_GRANTS),
      projection('ready', CHAT_GRANTS, Math.floor(Date.now() / 1000) - 5),
    ]) {
      establishSession({ mode: 'managed', projection: staleProjection })
      installRequestSpy()

      const view = await renderHookProbe(true)
      await act(async () => {
        await new Promise((resolve) => globalThis.setTimeout(resolve, 60))
      })
      assert.equal(tokenListCalls(), 0)
      assert.equal(tokenRevealCalls(), 0)
      await assert.rejects(() => fetchActiveChatKey())
      assert.equal(tokenListCalls(), 0)
      assert.equal(tokenRevealCalls(), 0)

      await view.cleanup()
    }
  })
})

describe('chat active key — explicit legacy behavior', () => {
  test('a legacy ordinary user keeps the pre-wire fetch behavior', async () => {
    establishSession({ mode: 'legacy', user: PLAIN_USER })
    installRequestSpy()

    const view = await renderHookProbe(true)
    const settled = await waitFor(
      () => view.snapshots.at(-1)?.data === 'sk-realkey'
    )
    assert.equal(settled, true)
    assert.equal(tokenListCalls(), 1)
    assert.equal(tokenRevealCalls(), 1)

    assert.equal(await fetchActiveChatKey(), 'sk-realkey')

    await view.cleanup()
  })
})
