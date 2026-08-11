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
// before React and the hook harness evaluates (see dom-globals.ts).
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

// react-dom and the hook under test must not evaluate during Bun's
// module-graph pass (see dom-globals.ts); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let useModelDeploymentSettings: (typeof import('../use-model-deployment-settings'))['useModelDeploymentSettings']
let clearConnectionCache: (typeof import('../use-model-deployment-settings'))['clearConnectionCache']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ useModelDeploymentSettings, clearConnectionCache } =
    await import('../use-model-deployment-settings'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// ---------------------------------------------------------------------------
// Request spy — the settings endpoint reports deployment enabled so the
// connection test would follow if the gate let it through.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const originalGet = api.get
const originalPost = api.post
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    if (url.startsWith('/api/deployments/settings')) {
      return { data: { success: true, data: { enabled: true } } }
    }
    return { data: { success: true, data: null } }
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    return { data: { success: true } }
  }) as typeof api.post
}

function settingsCalls(): number {
  return requestCalls.filter(
    (call) =>
      call.method === 'GET' && call.url.startsWith('/api/deployments/settings')
  ).length
}

function testConnectionCalls(): number {
  return requestCalls.filter(
    (call) =>
      call.method === 'POST' &&
      call.url.startsWith('/api/deployments/settings/test-connection')
  ).length
}

afterEach(() => {
  api.get = originalGet
  api.post = originalPost
  useAuthStore.getState().auth.reset('idle')
  clearConnectionCache()
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const PLAIN_USER: AuthUser = { id: 93, username: 'viewer', role: ROLE.USER }
const ADMIN_USER: AuthUser = { id: 94, username: 'ops', role: ROLE.ADMIN }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-deployment-settings',
    policy_epoch: 6,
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
    user: options.user ?? PLAIN_USER,
    session: {
      sid: 'sid-deployment-settings',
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

let hookState: ReturnType<typeof useModelDeploymentSettings> | null = null

function SettingsHarness() {
  hookState = useModelDeploymentSettings()
  return null
}

async function renderHarness() {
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
        createElement(I18nextProvider, { i18n }, createElement(SettingsHarness))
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
      hookState = null
    },
  }
}

// ---------------------------------------------------------------------------
// Settings read and the connection test are separate surfaces: denied means
// zero requests and an explicit unavailable state, never a fake failure.
// ---------------------------------------------------------------------------

describe('model deployment settings — mount fetch chain', () => {
  test('a managed session without deployment.read fires zero requests and reports denied', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { quota: { 'self-read': true } } },
    })
    installRequestSpy()

    const view = await renderHarness()
    await view.settle()

    assert.equal(settingsCalls(), 0)
    assert.equal(testConnectionCalls(), 0)
    assert.equal(hookState?.settingsDenied, true)
    assert.equal(hookState?.testDenied, true)
    assert.equal(hookState?.loading, false)

    await view.cleanup()
  })

  test('read-only grant loads settings but never runs the connection test', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { deployment: { read: true } } },
    })
    installRequestSpy()

    const view = await renderHarness()
    await view.settle()

    assert.equal(settingsCalls(), 1)
    // Settings report enabled=true; the old shared gate would still have
    // fired the test and shown "Connection failed" on the 403.
    assert.equal(testConnectionCalls(), 0)
    assert.equal(hookState?.settingsDenied, false)
    assert.equal(hookState?.testDenied, true)
    assert.equal(hookState?.connectionOk, null)

    await view.cleanup()
  })

  test('read + test grant loads settings and runs exactly one connection test', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { deployment: { read: true, test: true } } },
    })
    installRequestSpy()

    const view = await renderHarness()
    await view.settle()

    assert.equal(settingsCalls(), 1)
    assert.equal(testConnectionCalls(), 1)
    assert.equal(hookState?.connectionOk, true)

    await view.cleanup()
  })

  test('a legacy admin keeps the pre-wire fetch behavior', async () => {
    establishSession({ mode: 'legacy', user: ADMIN_USER })
    installRequestSpy()

    const view = await renderHarness()
    await view.settle()

    assert.equal(settingsCalls(), 1)
    assert.equal(testConnectionCalls(), 1)

    await view.cleanup()
  })
})
