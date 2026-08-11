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

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createInstance } from 'i18next'
import { act, createElement, type ReactNode } from 'react'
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

// react-dom and the components under test must not evaluate during Bun's
// module-graph pass (see dom-globals.ts); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let UsageLogsProvider: (typeof import('../usage-logs-provider'))['UsageLogsProvider']
let useUsageLogsContext: (typeof import('../usage-logs-provider'))['useUsageLogsContext']
let UserInfoDialog: (typeof import('../dialogs/user-info-dialog'))['UserInfoDialog']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ UsageLogsProvider, useUsageLogsContext } =
    await import('../usage-logs-provider'))
  ;({ UserInfoDialog } = await import('../dialogs/user-info-dialog'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// ---------------------------------------------------------------------------
// Request spy — counts every user-detail request the dialog would make.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const originalGet = api.get
const originalPost = api.post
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
}

function userDetailCalls(): RequestCall[] {
  // /api/user/7 is the drill-in; broader account paths (/api/user/self, ...)
  // belong to other surfaces and are not counted here.
  return requestCalls.filter((call) => /^\/api\/user\/\d+$/.test(call.url))
}

afterEach(() => {
  api.get = originalGet
  api.post = originalPost
  useAuthStore.getState().auth.reset('idle')
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const PLAIN_USER: AuthUser = { id: 97, username: 'viewer', role: ROLE.USER }
const ADMIN_USER: AuthUser = { id: 98, username: 'ops', role: ROLE.ADMIN }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-user-detail',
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
      sid: 'sid-user-detail',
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

async function renderNode(node: ReactNode) {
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
        createElement(I18nextProvider, { i18n }, node)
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

let contextFlag: boolean | null = null

function ContextProbe() {
  contextFlag = useUsageLogsContext().canViewUserDetail
  return null
}

// ---------------------------------------------------------------------------
// The username drill-in requires exactly newapi.user.admin-read: denied
// sessions render plain text (no drill-in affordance) and fire no request.
// ---------------------------------------------------------------------------

describe('usage-log user detail — drill-in gating', () => {
  test('a managed session without admin-read exposes no drill-in affordance', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { log: { read: true } } },
    })
    installRequestSpy()
    contextFlag = null

    const view = await renderNode(
      createElement(UsageLogsProvider, null, createElement(ContextProbe))
    )
    await view.settle()

    assert.equal(contextFlag, false)

    await view.cleanup()
  })

  test('the exact admin-read capability exposes the drill-in', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { user: { 'admin-read': true } } },
    })
    installRequestSpy()
    contextFlag = null

    const view = await renderNode(
      createElement(UsageLogsProvider, null, createElement(ContextProbe))
    )
    await view.settle()

    assert.equal(contextFlag, true)

    await view.cleanup()
  })

  test('a denied managed session opens the dialog with zero requests', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { log: { read: true } } },
    })
    installRequestSpy()

    const view = await renderNode(
      createElement(UsageLogsProvider, null, [
        createElement(ContextProbe, { key: 'probe' }),
        createElement(UserInfoDialog, {
          key: 'dialog',
          userId: 7,
          open: true,
          onOpenChange: () => undefined,
        }),
      ])
    )
    await view.settle()

    assert.deepEqual(userDetailCalls(), [])
    // No spinner flash: the dialog never entered the loading state because
    // fetchUserInfo bails before setIsLoading(true).
    assert.equal(contextFlag, false)

    await view.cleanup()
  })

  test('the exact admin-read capability fires exactly one user detail request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { user: { 'admin-read': true } } },
    })
    installRequestSpy()

    const view = await renderNode(
      createElement(UserInfoDialog, {
        userId: 7,
        open: true,
        onOpenChange: () => undefined,
      })
    )
    await view.settle()

    assert.equal(userDetailCalls().length, 1)
    assert.equal(userDetailCalls()[0].url, '/api/user/7')

    await view.cleanup()
  })

  test('a legacy admin keeps the pre-wire fetch behavior', async () => {
    establishSession({ mode: 'legacy', user: ADMIN_USER })
    installRequestSpy()

    const view = await renderNode(
      createElement(UserInfoDialog, {
        userId: 7,
        open: true,
        onOpenChange: () => undefined,
      })
    )
    await view.settle()

    assert.equal(userDetailCalls().length, 1)

    await view.cleanup()
  })

  test('a legacy ordinary user fires no request', async () => {
    establishSession({ mode: 'legacy', user: PLAIN_USER })
    installRequestSpy()

    const view = await renderNode(
      createElement(UserInfoDialog, {
        userId: 7,
        open: true,
        onOpenChange: () => undefined,
      })
    )
    await view.settle()

    assert.deepEqual(userDetailCalls(), [])

    await view.cleanup()
  })
})
