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
// before React and the component under test evaluate (see dom-globals.ts).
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

// react-dom, @tanstack/react-router, and the component under test must NOT be
// imported statically (see dom-globals.ts); they load in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let createMemoryHistory: (typeof import('@tanstack/react-router'))['createMemoryHistory']
let createRootRoute: (typeof import('@tanstack/react-router'))['createRootRoute']
let createRoute: (typeof import('@tanstack/react-router'))['createRoute']
let createRouter: (typeof import('@tanstack/react-router'))['createRouter']
let RouterProvider: (typeof import('@tanstack/react-router'))['RouterProvider']
let OverviewDashboard: (typeof import('../overview-dashboard'))['OverviewDashboard']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({
    createMemoryHistory,
    createRootRoute,
    createRoute,
    createRouter,
    RouterProvider,
  } = await import('@tanstack/react-router'))
  ;({ OverviewDashboard } = await import('../overview-dashboard'))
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

const SETUP_GUIDE_KEY = 'dashboard_overview_setup_guide_expanded'
const COPY_LABEL = 'Copy ready-to-run curl'

// ---------------------------------------------------------------------------
// Request spy — counts every outbound request the dashboard would make.
// ---------------------------------------------------------------------------

type RequestCall = { method: string; url: string }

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
          data: { items: [ENABLED_KEY], total: 1, page: 1, page_size: 10 },
        },
      }
    }
    if (url.startsWith('/api/user/models')) {
      return { data: { success: true, data: ['gpt-4o-mini'] } }
    }
    // Status, quota sparklines, and any other ancillary read resolve to an
    // empty-but-valid envelope.
    return { data: { success: true, data: null } }
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    if (url === '/api/token/7/key') {
      return { data: { success: true, data: { key: 'realkey' } } }
    }
    return { data: { success: true, data: null } }
  }) as typeof api.post
}

function tokenListCalls(): number {
  return requestCalls.filter(
    (call) => call.method === 'GET' && call.url.startsWith('/api/token/')
  ).length
}

function tokenRevealCalls(): number {
  return requestCalls.filter(
    (call) => call.method === 'POST' && call.url.startsWith('/api/token/')
  ).length
}

afterEach(() => {
  api.get = originalGet
  api.post = originalPost
  useAuthStore.getState().auth.reset('idle')
  window.localStorage.removeItem(SETUP_GUIDE_KEY)
})

// ---------------------------------------------------------------------------
// Session + rendering harness
// ---------------------------------------------------------------------------

const PLAIN_USER: AuthUser = {
  id: 61,
  username: 'viewer',
  role: ROLE.USER,
  quota: 100,
  used_quota: 10,
  request_count: 5,
}

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-overview',
    policy_epoch: 3,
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
      sid: 'sid-overview',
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

const STUB_PATHS = [
  '/',
  '/keys',
  '/wallet',
  '/playground',
  '/channels',
  '/usage-logs',
  '/pricing',
] as const

function buildOverviewRouter() {
  const rootRoute = createRootRoute()
  const stubRoutes = STUB_PATHS.map((path) =>
    createRoute({
      getParentRoute: () => rootRoute,
      path,
      component: () => null,
    })
  )
  const overviewRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/overview',
    component: OverviewDashboard,
  })
  const routeTree = rootRoute.addChildren([...stubRoutes, overviewRoute])
  return createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ['/overview'] }),
  })
}

async function renderOverview() {
  // Force the expanded setup guide so the request preview and the start
  // steps render regardless of completion state.
  window.localStorage.setItem(SETUP_GUIDE_KEY, 'expanded')
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  const router = buildOverviewRouter()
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
    async cleanup() {
      await act(async () => root.unmount())
      container.remove()
      queryClient.clear()
    },
  }
}

async function settle(ms = 80): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => globalThis.setTimeout(resolve, ms))
  })
}

function keysLinks(container: HTMLElement): HTMLAnchorElement[] {
  return [...container.querySelectorAll<HTMLAnchorElement>('a[href="/keys"]')]
}

function copyButton(container: HTMLElement): HTMLButtonElement | null {
  return container.querySelector<HTMLButtonElement>(
    `button[aria-label="${COPY_LABEL}"]`
  )
}

// ---------------------------------------------------------------------------
// Token gating on the overview surface
// ---------------------------------------------------------------------------

describe('overview token gating', () => {
  test('managed without token.read: no token query and no /keys shortcut anywhere', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { quota: { 'self-read': true } } },
    })
    installRequestSpy()

    const view = await renderOverview()
    await settle()

    assert.equal(tokenListCalls(), 0)
    assert.equal(tokenRevealCalls(), 0)
    assert.equal(
      keysLinks(view.container).length,
      0,
      'no /keys shortcut may render without token.read'
    )
    assert.equal(copyButton(view.container), null)

    await view.cleanup()
  })

  test('managed with token.read only: the list loads, but the reveal stays absent and inert', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { token: { read: true } } },
    })
    installRequestSpy()

    const view = await renderOverview()
    const loaded = await waitFor(() => tokenListCalls() >= 1)
    assert.equal(loaded, true, 'the token list query may load with token.read')
    await settle()

    // The preferred key is known (the preview shows its masked form)…
    assert.equal(view.container.textContent?.includes('prod'), true)
    // …but the Copy/reveal control is absent and no reveal request fires.
    assert.equal(copyButton(view.container), null)
    assert.equal(tokenRevealCalls(), 0)
    // Read access keeps the /keys shortcuts visible.
    assert.equal(keysLinks(view.container).length > 0, true)

    await view.cleanup()
  })

  test('managed with read plus key-view: Copy fires exactly one reveal request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { token: { read: true, 'key-view': true } } },
    })
    installRequestSpy()

    const view = await renderOverview()
    const buttonFound = await waitFor(() => copyButton(view.container) !== null)
    assert.equal(buttonFound, true)
    const listCallsBefore = tokenListCalls()

    const button = copyButton(view.container)
    assert.ok(button)
    await act(async () => {
      button.dispatchEvent(new MouseEvent('click', { bubbles: true }))
      await new Promise((resolve) => globalThis.setTimeout(resolve, 30))
    })

    assert.equal(tokenRevealCalls(), 1)
    assert.deepEqual(
      requestCalls.filter((call) => call.url === '/api/token/7/key'),
      [{ method: 'POST', url: '/api/token/7/key' }]
    )
    // The reveal never re-lists the tokens.
    assert.equal(tokenListCalls(), listCallsBefore)

    await view.cleanup()
  })

  test('legacy ordinary user keeps the pre-wire list, shortcuts, and copy behavior', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const view = await renderOverview()
    const buttonFound = await waitFor(() => copyButton(view.container) !== null)
    assert.equal(buttonFound, true)
    assert.equal(tokenListCalls() >= 1, true)
    assert.equal(keysLinks(view.container).length > 0, true)

    const button = copyButton(view.container)
    assert.ok(button)
    await act(async () => {
      button.dispatchEvent(new MouseEvent('click', { bubbles: true }))
      await new Promise((resolve) => globalThis.setTimeout(resolve, 30))
    })
    assert.equal(tokenRevealCalls(), 1)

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
