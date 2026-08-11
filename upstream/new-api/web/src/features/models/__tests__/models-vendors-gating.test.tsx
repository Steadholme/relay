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
import { afterEach, beforeAll as before, describe, test } from 'bun:test'
import assert from 'node:assert/strict'

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createInstance } from 'i18next'
import { act, createElement } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'

// dom-globals installs the happy-dom window; it must evaluate before
// react-dom and the component under test load in before() (see
// dom-globals.ts). The bare react import above is module-scope safe.
import { domWindow } from '@/lib/__tests__/dom-globals'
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

// react-dom, @tanstack/react-router, and the component under test must NOT be
// imported statically (see dom-globals.ts); they load in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let createMemoryHistory: (typeof import('@tanstack/react-router'))['createMemoryHistory']
let createRootRoute: (typeof import('@tanstack/react-router'))['createRootRoute']
let createRoute: (typeof import('@tanstack/react-router'))['createRoute']
let createRouter: (typeof import('@tanstack/react-router'))['createRouter']
let RouterProvider: (typeof import('@tanstack/react-router'))['RouterProvider']
let ModelsProvider: (typeof import('../components/models-provider'))['ModelsProvider']
let ModelsTable: (typeof import('../components/models-table'))['ModelsTable']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({
    createMemoryHistory,
    createRootRoute,
    createRoute,
    createRouter,
    RouterProvider,
  } = await import('@tanstack/react-router'))
  ;({ ModelsProvider } = await import('../components/models-provider'))
  ;({ ModelsTable } = await import('../components/models-table'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// happy-dom does not implement scrollTo; the router calls the bare global.
Object.defineProperty(globalThis, 'scrollTo', {
  configurable: true,
  value: () => undefined,
})

// useMediaQuery calls the bare matchMedia global; delegate to the happy-dom
// window implementation (matches nothing, which is fine for the assertions).
Object.defineProperty(globalThis, 'matchMedia', {
  configurable: true,
  value: (query: string) => domWindow.matchMedia(query),
})
// Base UI's dialog/tooltip internals touch customElements at render time.
Object.defineProperty(globalThis, 'customElements', {
  configurable: true,
  value: domWindow.customElements,
})

// ---------------------------------------------------------------------------
// Request spy — the models list itself resolves empty; the assertion targets
// only the vendor lookup.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const originalGet = api.get
const originalPost = api.post
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    if (url === '/api/vendors/') {
      return {
        data: { success: true, data: { items: [{ id: 1, name: 'acme' }] } },
      }
    }
    return {
      data: {
        success: true,
        data: { items: [], total: 0, page: 1, page_size: 10 },
      },
    }
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    return { data: { success: true, data: null } }
  }) as typeof api.post
}

function vendorCalls(): RequestCall[] {
  return requestCalls.filter((call) => call.url.startsWith('/api/vendors/'))
}

afterEach(() => {
  api.get = originalGet
  api.post = originalPost
  useAuthStore.getState().auth.reset('idle')
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const ADMIN_USER: AuthUser = { id: 101, username: 'ops', role: ROLE.ADMIN }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-models',
    policy_epoch: 8,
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
    user: ADMIN_USER,
    session: {
      sid: 'sid-models',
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
// Router harness — the table resolves its search params through
// getRouteApi('/_authenticated/models/$section'), so the test router must
// expose that exact route id.
// ---------------------------------------------------------------------------

function buildModelsRouter() {
  const rootRoute = createRootRoute()
  const authenticatedLayout = createRoute({
    getParentRoute: () => rootRoute,
    id: '_authenticated',
  })
  const modelsRoute = createRoute({
    getParentRoute: () => authenticatedLayout,
    path: '/models/$section',
    component: () =>
      createElement(ModelsProvider, null, createElement(ModelsTable)),
  })
  const routeTree = rootRoute.addChildren([
    authenticatedLayout.addChildren([modelsRoute]),
  ])
  return createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ['/models/metadata'] }),
  })
}

async function renderModelsTable() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  const router = buildModelsRouter()
  await act(async () =>
    root.render(
      createElement(
        QueryClientProvider,
        { client: queryClient },
        createElement(
          I18nextProvider,
          { i18n },
          createElement(RouterProvider, { router })
        )
      )
    )
  )
  return {
    container,
    async settle(ms = 100) {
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
// The vendor lookup auto-mounts with the models table; a denied managed
// session must keep it fully inert.
// ---------------------------------------------------------------------------

describe('models table — GET /api/vendors/ on mount', () => {
  test('a managed session without vendor.read never fires the request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { model: { 'metadata-read': true } } },
    })
    installRequestSpy()

    const view = await renderModelsTable()
    await view.settle()

    assert.equal(vendorCalls().length, 0)

    await view.cleanup()
  })

  test('the exact vendor.read capability fires the vendor lookup', async () => {
    establishSession({
      mode: 'managed',
      capabilities: {
        newapi: { model: { 'metadata-read': true }, vendor: { read: true } },
      },
    })
    installRequestSpy()

    const view = await renderModelsTable()
    const loaded = await waitFor(() => vendorCalls().length >= 1)
    assert.equal(loaded, true)
    for (const call of vendorCalls()) {
      assert.equal(call.method, 'GET')
      assert.equal(call.url, '/api/vendors/')
    }

    await view.cleanup()
  })

  test('a legacy admin keeps the pre-wire vendor lookup behavior', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const view = await renderModelsTable()
    const loaded = await waitFor(() => vendorCalls().length >= 1)
    assert.equal(loaded, true)

    await view.cleanup()
  })
})

async function waitFor(
  condition: () => boolean,
  timeoutMs = 2_000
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
