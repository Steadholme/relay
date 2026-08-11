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
// before React and the component under test evaluates (see dom-globals.ts).
import '@/lib/__tests__/dom-globals'
import { afterEach, beforeAll as before, describe, test } from 'bun:test'
import assert from 'node:assert/strict'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createInstance } from 'i18next'
import { act, createElement } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'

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

import type { UserProfile } from '../../types'

// react-dom and the component under test must not evaluate during Bun's
// module-graph pass (see dom-globals.ts); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let AccountBindingsTab: (typeof import('../tabs/account-bindings-tab'))['AccountBindingsTab']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ AccountBindingsTab } = await import('../tabs/account-bindings-tab'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// ---------------------------------------------------------------------------
// Request spy — the status endpoint advertises one custom provider so the
// bindings fetch would fire the moment it is allowed.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const originalGet = api.get
const originalPost = api.post
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    if (url === '/api/status') {
      return {
        data: {
          success: true,
          data: {
            custom_oauth_providers: [
              { id: 3, name: 'acme', type: 'oidc', icon: '', enabled: true },
            ],
          },
        },
      }
    }
    if (url === '/api/user/oauth/bindings') {
      return { data: { success: true, data: [] } }
    }
    return { data: { success: true, data: null } }
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    return { data: { success: true, data: null } }
  }) as typeof api.post
}

function bindingsCalls(): RequestCall[] {
  return requestCalls.filter((call) =>
    call.url.startsWith('/api/user/oauth/bindings')
  )
}

afterEach(() => {
  api.get = originalGet
  api.post = originalPost
  useAuthStore.getState().auth.reset('idle')
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const PLAIN_USER: AuthUser = { id: 95, username: 'viewer', role: ROLE.USER }

const PROFILE: UserProfile = {
  id: 95,
  username: 'viewer',
  display_name: 'Viewer',
  role: ROLE.USER,
  group: 'default',
  quota: 0,
  used_quota: 0,
  request_count: 0,
  status: 1,
  aff_count: 0,
  aff_quota: 0,
  aff_history_quota: 0,
  created_time: 1,
}

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-bindings',
    policy_epoch: 7,
    generated_at: Math.floor(Date.now() / 1000) - 60,
    expires_at: Math.floor(Date.now() / 1000) + 3_600,
    source: 'access-governance',
    capabilities,
  }
}

function establishSession(options: {
  mode: AuthorizationMode
  capabilities?: CapabilityTree
}): void {
  useAuthStore.getState().auth.setBundle({
    access_token: 'token',
    token_type: 'Bearer',
    access_expires_at: Math.floor(Date.now() / 1000) + 3_600,
    authorization_mode: options.mode,
    user: PLAIN_USER,
    session: {
      sid: 'sid-bindings',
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

async function renderTab() {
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
        createElement(
          I18nextProvider,
          { i18n },
          createElement(AccountBindingsTab, {
            profile: PROFILE,
            onUpdate: () => undefined,
          })
        )
      )
    )
  )
  return {
    container,
    async settle(ms = 80) {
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
// The bindings list auto-fetches once the status advertises a custom
// provider; a denied managed session must never issue the request.
// ---------------------------------------------------------------------------

describe('account bindings — GET /api/user/oauth/bindings on mount', () => {
  test('a managed session without binding-read never fires the request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { user: { 'self-read': true } } },
    })
    installRequestSpy()

    const view = await renderTab()
    // Allow the status query to resolve and the bindings effect to run.
    await view.settle(150)

    assert.equal(bindingsCalls().length, 0)

    await view.cleanup()
  })

  test('the exact binding-read capability fires the list request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { oauth: { 'binding-read': true } } },
    })
    installRequestSpy()

    const view = await renderTab()
    const loaded = await waitFor(() => bindingsCalls().length >= 1)
    assert.equal(loaded, true)
    // Every bindings call is the plain list GET (the status resolution may
    // legitimately re-run the effect; what matters is no other endpoint is
    // touched).
    for (const call of bindingsCalls()) {
      assert.deepEqual(call, { method: 'GET', url: '/api/user/oauth/bindings' })
    }

    await view.cleanup()
  })

  test('a legacy ordinary user keeps the pre-wire fetch behavior', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const view = await renderTab()
    const loaded = await waitFor(() => bindingsCalls().length >= 1)
    assert.equal(loaded, true)

    await view.cleanup()
  })
})

async function waitFor(
  condition: () => boolean,
  timeoutMs = 1_500
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    await act(async () => {
      await new Promise((resolve) => globalThis.setTimeout(resolve, 20))
    })
    if (condition()) return true
  }
  return condition()
}
