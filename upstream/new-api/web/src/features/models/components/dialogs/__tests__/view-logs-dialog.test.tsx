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
let ViewLogsDialog: (typeof import('../view-logs-dialog'))['ViewLogsDialog']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ ViewLogsDialog } = await import('../view-logs-dialog'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// ---------------------------------------------------------------------------
// Request spy — the containers response carries one container so the logs
// query would follow if the gate let it through.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const originalGet = api.get
const originalPost = api.post
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    if (url.includes('/containers')) {
      return {
        data: {
          success: true,
          data: { containers: [{ container_id: 'c-1' }] },
        },
      }
    }
    if (url.includes('/logs')) {
      return { data: { success: true, data: 'line\n' } }
    }
    return { data: { success: true, data: null } }
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    return { data: { success: true, data: null } }
  }) as typeof api.post
}

function deploymentCalls(): RequestCall[] {
  return requestCalls.filter(
    (call) => call.url.includes('/containers') || call.url.includes('/logs')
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
const ADMIN_USER: AuthUser = { id: 96, username: 'ops', role: ROLE.ADMIN }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-view-logs',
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
      sid: 'sid-view-logs',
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

async function renderDialog() {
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
          createElement(ViewLogsDialog, {
            open: true,
            onOpenChange: () => undefined,
            deploymentId: 7,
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
// The log action requires log-read AND deployment-read end-to-end: the
// dialog loads containers (deployment.read) before any log request, so a
// session missing either leg must fire nothing.
// ---------------------------------------------------------------------------

describe('view-logs dialog — containers-then-logs fetch chain', () => {
  test('log-read without deployment-read fires zero requests', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { deployment: { 'log-read': true } } },
    })
    installRequestSpy()

    const view = await renderDialog()
    await view.settle()

    assert.deepEqual(deploymentCalls(), [])

    await view.cleanup()
  })

  test('deployment-read without log-read fires zero requests', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { deployment: { read: true } } },
    })
    installRequestSpy()

    const view = await renderDialog()
    await view.settle()

    assert.deepEqual(deploymentCalls(), [])

    await view.cleanup()
  })

  test('the exact dual grant loads containers, then the logs', async () => {
    establishSession({
      mode: 'managed',
      capabilities: {
        newapi: { deployment: { read: true, 'log-read': true } },
      },
    })
    installRequestSpy()

    const view = await renderDialog()
    await view.settle()

    const calls = deploymentCalls()
    assert.equal(
      calls.filter((call) => call.url.includes('/containers')).length,
      1
    )
    // Once the container list resolves, the dialog selects c-1 and fires the
    // log request for it.
    assert.equal(calls.filter((call) => call.url.includes('/logs')).length, 1)

    await view.cleanup()
  })

  test('a legacy admin keeps the pre-wire fetch behavior', async () => {
    establishSession({ mode: 'legacy', user: ADMIN_USER })
    installRequestSpy()

    const view = await renderDialog()
    await view.settle()

    assert.equal(
      deploymentCalls().filter((call) => call.url.includes('/containers'))
        .length,
      1
    )

    await view.cleanup()
  })
})
