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

// react-dom, @tanstack/react-router, and the component under test must NOT be
// imported statically (see dom-globals.ts); they load in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let createMemoryHistory: (typeof import('@tanstack/react-router'))['createMemoryHistory']
let createRootRoute: (typeof import('@tanstack/react-router'))['createRootRoute']
let createRoute: (typeof import('@tanstack/react-router'))['createRoute']
let createRouter: (typeof import('@tanstack/react-router'))['createRouter']
let RouterProvider: (typeof import('@tanstack/react-router'))['RouterProvider']
let Profile: (typeof import('../index'))['Profile']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({
    createMemoryHistory,
    createRootRoute,
    createRoute,
    createRouter,
    RouterProvider,
  } = await import('@tanstack/react-router'))
  ;({ Profile } = await import('../index'))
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

// ---------------------------------------------------------------------------
// Request spy — counts every outbound request the profile page would make.
// ---------------------------------------------------------------------------

type RequestCall = { method: string; url: string }

const originalGet = api.get
const originalPost = api.post
const originalDelete = api.delete
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    return { data: { success: true, data: null } }
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    return { data: { success: true, data: null } }
  }) as typeof api.post
  api.delete = (async (url: string) => {
    requestCalls.push({ method: 'DELETE', url })
    return { data: { success: true, data: null } }
  }) as typeof api.delete
}

const SECURITY_PREFIXES = [
  '/api/user/sessions',
  '/api/user/passkey',
  '/api/user/2fa',
  '/api/verify',
]

function securityCalls(): RequestCall[] {
  return requestCalls.filter((call) =>
    SECURITY_PREFIXES.some((prefix) => call.url.startsWith(prefix))
  )
}

afterEach(() => {
  api.get = originalGet
  api.post = originalPost
  api.delete = originalDelete
  useAuthStore.getState().auth.reset('idle')
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const PLAIN_USER: AuthUser = { id: 102, username: 'viewer', role: ROLE.USER }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-profile-security',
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
      sid: 'sid-profile-security',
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

function buildProfileRouter() {
  const rootRoute = createRootRoute()
  const stubRoutes = STUB_PATHS.map((path) =>
    createRoute({
      getParentRoute: () => rootRoute,
      path,
      component: () => null,
    })
  )
  const profileRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/profile',
    component: Profile,
  })
  const routeTree = rootRoute.addChildren([...stubRoutes, profileRoute])
  return createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ['/profile'] }),
  })
}

async function renderProfile() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  const router = buildProfileRouter()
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
// Profile security is legacy-only end-to-end: a managed session must never
// mount the sessions / passkey / 2FA cards or fire their requests — not
// even with every capability granted.
// ---------------------------------------------------------------------------

describe('profile security cards — legacy-only surfaces', () => {
  test('a managed session with every capability mounts no security card and fires no security request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: {
        newapi: {
          user: {
            'self-read': true,
            'self-write': true,
            'session-read': true,
            'session-revoke': true,
            'passkey-read': true,
            'passkey-write': true,
            'twofa-read': true,
            'twofa-write': true,
            'self-delete': true,
            'access-token-rotate': true,
            'security-verify': true,
          },
          oauth: { 'self-bind': true, 'binding-read': true },
          checkin: { read: true, write: true },
        },
      },
    })
    installRequestSpy()

    const view = await renderProfile()
    await view.settle()

    assert.deepEqual(securityCalls(), [])
    const html = view.container.textContent ?? ''
    assert.equal(html.includes('Login sessions'), false)
    assert.equal(html.includes('Two-Factor Authentication'), false)

    await view.cleanup()
  })

  test('a legacy ordinary user keeps the cards and their mount requests', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const view = await renderProfile()
    await view.settle()

    const calls = securityCalls()
    // The legacy profile keeps the security cards, so their mount requests
    // fire. The exact count is not the contract: the animated card container
    // can mount a card more than once under this full-page test renderer. The
    // contract is that a legacy session fires them at least once, while a
    // managed session fires exactly zero (asserted in the test above).
    assert.ok(
      calls.filter((call) => call.url.startsWith('/api/user/sessions'))
        .length >= 1,
      'legacy must fire the login-sessions mount request'
    )
    assert.ok(
      calls.filter((call) => call.url.startsWith('/api/user/2fa')).length >= 1,
      'legacy must fire the 2FA status mount request'
    )
    const html = view.container.textContent ?? ''
    assert.equal(html.includes('Login sessions'), true)
    assert.equal(html.includes('Two-Factor Authentication'), true)

    await view.cleanup()
  })
})
