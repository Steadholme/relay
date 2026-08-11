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
// before React and the hooks under test evaluate (see dom-globals.ts).
import '@/lib/__tests__/dom-globals'
import { afterEach, describe, test } from 'bun:test'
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
  type AuthBundle,
  type AuthUser,
} from '@/stores/auth-store'

// react-dom and the hooks under test must not evaluate during Bun's static
// module-graph pass (see dom-globals.ts); a top-level `await import()` loads
// them dynamically after the dom-globals side effect while keeping describe()
// at module top level (oven-sh/bun#5090).
const { createRoot } = await import('react-dom/client')
const { useCustomOAuthProviders } =
  await import('../use-custom-oauth-providers')

// ---------------------------------------------------------------------------
// Request spy — counts every outbound request the hook would make.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const originalGet = api.get
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    return { data: { success: true, data: [] } }
  }) as typeof api.get
}

afterEach(() => {
  api.get = originalGet
  useAuthStore.getState().auth.reset('idle')
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const ROOT_USER: AuthUser = { id: 81, username: 'root', role: ROLE.SUPER_ADMIN }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-oauth',
    policy_epoch: 5,
    generated_at: Math.floor(Date.now() / 1000) - 60,
    expires_at: Math.floor(Date.now() / 1000) + 3_600,
    source: 'access-governance',
    capabilities,
  }
}

function establishSession(options: {
  mode: AuthorizationMode
  user?: AuthUser
  capabilities?: CapabilityTree
}): void {
  useAuthStore.getState().auth.setBundle({
    access_token: 'token',
    token_type: 'Bearer',
    access_expires_at: Math.floor(Date.now() / 1000) + 3_600,
    authorization_mode: options.mode,
    user: options.user ?? ROOT_USER,
    session: {
      sid: 'sid-oauth',
      current: true,
      login_method: 'password',
      ip: '127.0.0.1',
      user_agent: 'test',
      created_at: 100,
      last_active_at: 100,
      expires_at: 4_000,
    },
    enterprise:
      options.mode === 'managed'
        ? projection(options.capabilities ?? {})
        : null,
  } satisfies AuthBundle)
}

// ---------------------------------------------------------------------------
// Hook probe
// ---------------------------------------------------------------------------

async function renderProvidersHook() {
  let fetchStatus: string | undefined
  function Probe() {
    fetchStatus = useCustomOAuthProviders().fetchStatus
    return null
  }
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
        createElement(Probe)
      )
    )
  )
  return {
    fetchStatus: () => fetchStatus,
    async settle(ms = 60) {
      await act(async () => {
        await new Promise((resolve) => globalThis.setTimeout(resolve, ms))
      })
    },
    async cleanup() {
      await act(async () => root.unmount())
      container.remove()
      queryClient.clear()
    },
  }
}

// ---------------------------------------------------------------------------
// The providers query auto-mounts with the OAuth settings page; a denied
// managed session must keep it fully inert.
// ---------------------------------------------------------------------------

describe('useCustomOAuthProviders — GET /api/custom-oauth-provider/ on mount', () => {
  test('a managed session without provider-read never fires the request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { setting: { read: true } } },
    })
    installRequestSpy()

    const hook = await renderProvidersHook()
    await hook.settle()

    assert.equal(callsTo().length, 0)
    assert.equal(hook.fetchStatus(), 'idle')

    await hook.cleanup()
  })

  test('the exact provider-read capability fires exactly one list request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { oauth: { 'provider-read': true } } },
    })
    installRequestSpy()

    const hook = await renderProvidersHook()
    await hook.settle()

    assert.deepEqual(callsTo(), [
      { method: 'GET', url: '/api/custom-oauth-provider/' },
    ])

    await hook.cleanup()
  })

  test('a legacy super admin keeps the pre-wire fetch behavior', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const hook = await renderProvidersHook()
    await hook.settle()

    assert.equal(callsTo().length, 1)

    await hook.cleanup()
  })

  test('a legacy non-root admin stays inert (legacy requires SUPER_ADMIN)', async () => {
    establishSession({
      mode: 'legacy',
      user: { id: 82, username: 'ops', role: ROLE.ADMIN },
    })
    installRequestSpy()

    const hook = await renderProvidersHook()
    await hook.settle()

    assert.equal(callsTo().length, 0)
    assert.equal(hook.fetchStatus(), 'idle')

    await hook.cleanup()
  })
})

function callsTo(): RequestCall[] {
  return requestCalls.filter((call) =>
    call.url.startsWith('/api/custom-oauth-provider/')
  )
}
