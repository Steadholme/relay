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
// before React and the components under test evaluate (see dom-globals.ts).
import '@/lib/__tests__/dom-globals'
import { afterEach, beforeAll as before, describe, test } from 'bun:test'
import assert from 'node:assert/strict'

import { createInstance } from 'i18next'
import { act } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'

import { ACCESS_REQUEST_URL } from '@/lib/access-governance'
import type { EnterpriseCapabilityProjection } from '@/lib/admin-permissions'
import {
  useAuthStore,
  type AuthorizationMode,
  type AuthUser,
} from '@/stores/auth-store'

// react-dom, @tanstack/react-router, and the components under test must NOT
// be imported statically: their evaluation during Bun's module-graph pass
// breaks controlled-input onChange dispatch for the whole test process (see
// dom-globals.ts header). They are loaded in before() instead.
let createRoot: (typeof import('react-dom/client'))['createRoot']
let createMemoryHistory: (typeof import('@tanstack/react-router'))['createMemoryHistory']
let createRootRoute: (typeof import('@tanstack/react-router'))['createRootRoute']
let createRoute: (typeof import('@tanstack/react-router'))['createRoute']
let createRouter: (typeof import('@tanstack/react-router'))['createRouter']
let RouterProvider: (typeof import('@tanstack/react-router'))['RouterProvider']
let ForbiddenError: (typeof import('@/features/errors/forbidden'))['ForbiddenError']
let GovernedAccessError: (typeof import('@/features/errors/governed-access-error'))['GovernedAccessError']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({
    createMemoryHistory,
    createRootRoute,
    createRoute,
    createRouter,
    RouterProvider,
  } = await import('@tanstack/react-router'))
  ;({ ForbiddenError } = await import('@/features/errors/forbidden'))
  ;({ GovernedAccessError } =
    await import('@/features/errors/governed-access-error'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// happy-dom does not implement scrollTo; the router calls the bare global
// after render.
Object.defineProperty(globalThis, 'scrollTo', {
  configurable: true,
  value: () => undefined,
})

function projection(
  status: EnterpriseCapabilityProjection['status'],
  expiresAt: number | null = Math.floor(Date.now() / 1000) + 3_600
): EnterpriseCapabilityProjection {
  return {
    status,
    revision: 'rev-8',
    policy_epoch: 6,
    generated_at: 1_754_000_000,
    expires_at: expiresAt,
    source: 'access-governance',
    capabilities: { newapi: { channel: { 'secret-view': true } } },
  }
}

const USER: AuthUser = { id: 31, username: 'governed', role: 100 }

function establishSession(
  mode: AuthorizationMode | null,
  enterprise: EnterpriseCapabilityProjection | null
): void {
  useAuthStore.getState().auth.reset('complete')
  if (mode === null) return
  useAuthStore.getState().auth.setBundle({
    access_token: 'token',
    token_type: 'Bearer',
    access_expires_at: Math.floor(Date.now() / 1000) + 3_600,
    authorization_mode: mode,
    user: USER,
    session: {
      sid: 'sid-errors',
      current: true,
      login_method: 'password',
      ip: '127.0.0.1',
      user_agent: 'test',
      created_at: 100,
      last_active_at: 100,
      expires_at: 4_000,
    },
    enterprise,
  })
}

function buildRouter(component: () => React.ReactNode, path: string) {
  const rootRoute = createRootRoute()
  const homeRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/',
    component: () => null,
  })
  const signInRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/sign-in',
    component: () => null,
  })
  const testRoute = createRoute({
    getParentRoute: () => rootRoute,
    path,
    component,
  })
  const routeTree = rootRoute.addChildren([homeRoute, signInRoute, testRoute])
  return createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: [path] }),
  })
}

async function renderRoute(component: () => React.ReactNode, path: string) {
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  const router = buildRouter(component, path)
  await act(async () =>
    root.render(
      <I18nextProvider i18n={i18n}>
        <RouterProvider router={router} />
      </I18nextProvider>
    )
  )
  return {
    container,
    async cleanup() {
      await act(async () => root.unmount())
      container.remove()
    },
  }
}

// WCAG-focused assertions shared by both governed error pages: a single h1
// that receives focus on entry (status announced exactly once), and actions
// that are all keyboard-operable natively.
function assertFocusablePageChrome(container: HTMLElement, code: string): void {
  const heading = container.querySelector('h1')
  assert.ok(heading, 'the page must expose a heading')
  assert.equal(heading.tabIndex, -1)
  assert.equal(heading.textContent?.includes(code), true)
  assert.equal(
    document.activeElement,
    heading,
    'focus must move to the heading on entry'
  )

  const requestAccess = container.querySelector<HTMLAnchorElement>(
    `a[href="${ACCESS_REQUEST_URL}"]`
  )
  assert.ok(requestAccess, 'a Request access entry must be present')
  assert.equal(requestAccess.getAttribute('target'), '_blank')
  assert.equal(requestAccess.getAttribute('rel'), 'noopener noreferrer')
  assert.equal(
    requestAccess.querySelector('.sr-only')?.textContent?.length && true,
    true,
    'the new-tab behavior must be announced to screen readers'
  )

  // Every rendered action is a native button or anchor — focusable and
  // operable with the keyboard alone.
  const actions = container.querySelectorAll<HTMLElement>('button, a')
  assert.equal(actions.length >= 3, true)
  for (const action of actions) {
    assert.notEqual(action.tabIndex, -1)
    assert.equal(action.hasAttribute('disabled'), false)
    assert.equal(action.hasAttribute('aria-disabled'), false)
  }
}

// The denial pages must never disclose capability keys, role names, package
// names, or policy evidence (grant ids, edges, epochs) to a user who lacks
// the underlying grant.
function assertNoInternalNames(text: string): void {
  for (const forbidden of [
    'newapi',
    'cpa.',
    'Super Admin',
    'SUPER_ADMIN',
    'ROLE.',
    'projection',
    'grant_id',
    'epoch',
  ]) {
    assert.equal(
      text.includes(forbidden),
      false,
      `denial copy must not contain "${forbidden}"`
    )
  }
}

afterEach(() => {
  useAuthStore.getState().auth.reset('idle')
})

describe('ForbiddenError (403)', () => {
  test('renders a focus-managed, keyboard-operable page with safe copy and a request-access entry', async () => {
    establishSession('managed', projection('ready'))
    const view = await renderRoute(ForbiddenError, '/403')

    assertFocusablePageChrome(view.container, '403')
    const text = view.container.textContent ?? ''
    assert.equal(text.includes('Access Forbidden'), true)
    assert.equal(
      text.includes('has not been granted access to this page'),
      true
    )
    assertNoInternalNames(text)

    const buttons = [...view.container.querySelectorAll('button')]
    const labels = buttons.map((button) => button.textContent ?? '')
    assert.equal(
      labels.some((label) => label.includes('Go Back')),
      true
    )
    assert.equal(
      labels.some((label) => label.includes('Back to Home')),
      true
    )

    await view.cleanup()
  })
})

describe('GovernedAccessError (503)', () => {
  test('explains provisioning for a missing projection', async () => {
    establishSession('managed', projection('missing'))
    const view = await renderRoute(GovernedAccessError, '/access-unavailable')

    assertFocusablePageChrome(view.container, '503')
    const text = view.container.textContent ?? ''
    assert.equal(text.includes('being provisioned'), true)
    assertNoInternalNames(text)

    await view.cleanup()
  })

  test('explains the paused state for a stale projection', async () => {
    establishSession('managed', projection('stale'))
    const view = await renderRoute(GovernedAccessError, '/access-unavailable')

    const text = view.container.textContent ?? ''
    assert.equal(text.includes('paused for now'), true)
    assertNoInternalNames(text)

    await view.cleanup()
  })

  test('treats a ready-but-expired projection like the paused state', async () => {
    establishSession(
      'managed',
      projection('ready', Math.floor(Date.now() / 1000) - 1)
    )
    const view = await renderRoute(GovernedAccessError, '/access-unavailable')

    const text = view.container.textContent ?? ''
    assert.equal(text.includes('paused for now'), true)

    await view.cleanup()
  })

  test('asks for a fresh sign-in when the projection is invalid or the mode undeclared', async () => {
    establishSession('managed', projection('invalid'))
    const invalidView = await renderRoute(
      GovernedAccessError,
      '/access-unavailable'
    )
    assert.equal(
      (invalidView.container.textContent ?? '').includes(
        'could not be verified'
      ),
      true
    )
    await invalidView.cleanup()

    establishSession(null, null)
    const undeclaredView = await renderRoute(
      GovernedAccessError,
      '/access-unavailable'
    )
    assert.equal(
      (undeclaredView.container.textContent ?? '').includes(
        'could not be verified'
      ),
      true
    )
    assertNoInternalNames(undeclaredView.container.textContent ?? '')
    await undeclaredView.cleanup()
  })

  test('offers retry, sign-in-again, home, and request-access actions', async () => {
    establishSession('managed', projection('stale'))
    const view = await renderRoute(GovernedAccessError, '/access-unavailable')

    const text = view.container.textContent ?? ''
    for (const label of [
      'Try again',
      'Sign in again',
      'Back to Home',
      'Request access',
    ]) {
      assert.equal(
        text.includes(label),
        true,
        `the 503 page must offer "${label}"`
      )
    }

    await view.cleanup()
  })
})
