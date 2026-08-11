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

// react-dom and the component under test must not evaluate during Bun's
// module-graph pass (see dom-globals.ts); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let LanguageSwitcher: (typeof import('../language-switcher'))['LanguageSwitcher']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ LanguageSwitcher } = await import('../language-switcher'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// ---------------------------------------------------------------------------
// Request spy — counts every self-write request the switcher would make.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'PUT'; url: string }

const originalGet = api.get
const originalPut = api.put
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    return { data: { success: true, data: null } }
  }) as typeof api.get
  api.put = (async (url: string) => {
    requestCalls.push({ method: 'PUT', url })
    return { data: { success: true, data: null } }
  }) as typeof api.put
}

function selfWriteCalls(): RequestCall[] {
  return requestCalls.filter((call) => call.url === '/api/user/self')
}

afterEach(() => {
  api.get = originalGet
  api.put = originalPut
  useAuthStore.getState().auth.reset('idle')
  void i18n.changeLanguage('en')
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const PLAIN_USER: AuthUser = { id: 101, username: 'viewer', role: ROLE.USER }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-language-switcher',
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
      sid: 'sid-language-switcher',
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

async function renderSwitcher() {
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
          createElement(LanguageSwitcher)
        )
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

async function pickChinese(container: HTMLElement): Promise<boolean> {
  const trigger = container.querySelector('button')
  assert.ok(trigger, 'switcher trigger should render')
  await act(async () => trigger.click())
  const item = [...document.querySelectorAll('[role="menuitem"]')].find(
    (node) => (node.textContent ?? '').includes('中文')
  ) as HTMLElement | undefined
  if (!item) return false
  await act(async () => item.click())
  return true
}

// ---------------------------------------------------------------------------
// Language switching always works locally; persisting the choice via
// PUT /api/user/self is a governed self-write that denied sessions skip.
// ---------------------------------------------------------------------------

describe('language switcher — persistence gating', () => {
  test('a managed session without self-write switches locally but fires no PUT', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { user: { 'self-read': true } } },
    })
    installRequestSpy()

    const view = await renderSwitcher()
    await view.settle()

    const picked = await pickChinese(view.container)
    await view.settle()

    assert.equal(picked, true)
    assert.equal(i18n.language.startsWith('zh'), true)
    assert.deepEqual(selfWriteCalls(), [])

    await view.cleanup()
  })

  test('the exact self-write capability fires exactly one PUT', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { user: { 'self-write': true } } },
    })
    installRequestSpy()

    const view = await renderSwitcher()
    await view.settle()

    const picked = await pickChinese(view.container)
    await view.settle()

    assert.equal(picked, true)
    assert.equal(selfWriteCalls().length, 1)
    assert.equal(selfWriteCalls()[0].method, 'PUT')

    await view.cleanup()
  })

  test('a legacy ordinary user keeps the pre-wire persist behavior', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const view = await renderSwitcher()
    await view.settle()

    const picked = await pickChinese(view.container)
    await view.settle()

    assert.equal(picked, true)
    assert.equal(selfWriteCalls().length, 1)

    await view.cleanup()
  })
})
