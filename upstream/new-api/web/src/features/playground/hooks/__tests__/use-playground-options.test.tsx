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
let usePlaygroundOptions: (typeof import('../use-playground-options'))['usePlaygroundOptions']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ usePlaygroundOptions } = await import('../use-playground-options'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// ---------------------------------------------------------------------------
// Request spy — counts every outbound request the options queries would make.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const originalGet = api.get
const originalPost = api.post
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    if (url.startsWith('/api/user/models')) {
      return { data: { success: true, data: [] } }
    }
    if (url.startsWith('/api/user/self/groups')) {
      return { data: { success: true, data: {} } }
    }
    return { data: { success: true, data: null } }
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    return { data: { success: true, data: null } }
  }) as typeof api.post
}

function optionCalls(): RequestCall[] {
  return requestCalls.filter(
    (call) =>
      call.url.startsWith('/api/user/models') ||
      call.url.startsWith('/api/user/self/groups')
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

const PLAIN_USER: AuthUser = { id: 92, username: 'viewer', role: ROLE.USER }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-playground-options',
    policy_epoch: 6,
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
      sid: 'sid-playground-options',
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

function OptionsHarness() {
  usePlaygroundOptions({
    currentGroup: 'default',
    currentModel: '',
    setGroups: () => undefined,
    setModels: () => undefined,
    updateConfig: () => undefined,
  })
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
        createElement(I18nextProvider, { i18n }, createElement(OptionsHarness))
      )
    )
  )
  return {
    container,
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
// The playground entry surface is an all-of-3 gate; a denied session must
// fire zero option requests instead of two 403s and a misleading toast.
// ---------------------------------------------------------------------------

describe('playground options — mount-time option fetches', () => {
  test('a managed session missing any one leg fires zero requests', async () => {
    // playground-use + model self-read, but NO group self-read.
    establishSession({
      mode: 'managed',
      capabilities: {
        newapi: {
          model: { 'playground-use': true, 'self-read': true },
        },
      },
    })
    installRequestSpy()

    const view = await renderHarness()
    await view.settle()

    assert.deepEqual(optionCalls(), [])

    await view.cleanup()
  })

  test('the exact all-of grant fires exactly the models and groups requests', async () => {
    establishSession({
      mode: 'managed',
      capabilities: {
        newapi: {
          model: { 'playground-use': true, 'self-read': true },
          group: { 'self-read': true },
        },
      },
    })
    installRequestSpy()

    const view = await renderHarness()
    await view.settle()

    const calls = optionCalls()
    assert.equal(calls.length, 2)
    assert.equal(
      calls.filter((call) => call.url.startsWith('/api/user/models')).length,
      1
    )
    assert.equal(
      calls.filter((call) => call.url.startsWith('/api/user/self/groups'))
        .length,
      1
    )

    await view.cleanup()
  })

  test('a legacy ordinary user keeps the pre-wire fetch behavior', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const view = await renderHarness()
    await view.settle()

    assert.equal(optionCalls().length, 2)

    await view.cleanup()
  })
})
