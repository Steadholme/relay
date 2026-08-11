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
// before React and the hooks under test evaluate (see dom-globals.ts).
import '@/lib/__tests__/dom-globals'
import { afterEach, beforeAll as before, describe, test } from 'bun:test'
import assert from 'node:assert/strict'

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

// react-dom and the hooks under test must not evaluate during Bun's
// module-graph pass (see dom-globals.ts); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let useAffiliate: (typeof import('../use-affiliate'))['useAffiliate']
let useTopupInfo: (typeof import('../use-topup-info'))['useTopupInfo']
let useBillingHistory: (typeof import('../use-billing-history'))['useBillingHistory']
let usePayment: (typeof import('../use-payment'))['usePayment']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ useAffiliate } = await import('../use-affiliate'))
  ;({ useTopupInfo } = await import('../use-topup-info'))
  ;({ useBillingHistory } = await import('../use-billing-history'))
  ;({ usePayment } = await import('../use-payment'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// ---------------------------------------------------------------------------
// Request spy — counts every outbound request the wallet hooks would make.
// ---------------------------------------------------------------------------

type RequestCall = { method: 'GET' | 'POST'; url: string }

const originalGet = api.get
const originalPost = api.post
let requestCalls: RequestCall[] = []

function installRequestSpy(): void {
  requestCalls = []
  api.get = (async (url: string) => {
    requestCalls.push({ method: 'GET', url })
    if (url === '/api/user/aff') {
      return { data: { success: true, data: 'AFFCODE' } }
    }
    if (url === '/api/user/topup/info') {
      return { data: { success: true, data: { enable_online_topup: false } } }
    }
    if (url.startsWith('/api/user/topup')) {
      return { data: { success: true, data: { items: [], total: 0 } } }
    }
    return { data: { success: true, data: null } }
  }) as typeof api.get
  api.post = (async (url: string) => {
    requestCalls.push({ method: 'POST', url })
    if (url === '/api/user/amount') {
      return { data: { success: true, data: '12.5' } }
    }
    return { data: { success: true, data: null } }
  }) as typeof api.post
}

function callsTo(urlPrefix: string): RequestCall[] {
  return requestCalls.filter((call) => call.url.startsWith(urlPrefix))
}

afterEach(() => {
  api.get = originalGet
  api.post = originalPost
  useAuthStore.getState().auth.reset('idle')
})

// ---------------------------------------------------------------------------
// Session fixtures
// ---------------------------------------------------------------------------

const PLAIN_USER: AuthUser = { id: 71, username: 'payer', role: ROLE.USER }
const ADMIN_USER: AuthUser = { id: 72, username: 'ops', role: ROLE.ADMIN }

function projection(
  capabilities: CapabilityTree
): EnterpriseCapabilityProjection {
  return {
    status: 'ready',
    revision: 'rev-wallet',
    policy_epoch: 4,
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
      sid: 'sid-wallet',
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
// Hook probe harness — captures the latest hook return value.
// ---------------------------------------------------------------------------

async function renderHook<T>(useHook: () => T) {
  let latest: T | undefined
  function Probe() {
    latest = useHook()
    return null
  }
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  await act(async () =>
    root.render(createElement(I18nextProvider, { i18n }, createElement(Probe)))
  )
  return {
    current: () => {
      assert.ok(latest !== undefined, 'hook has not rendered yet')
      return latest
    },
    async settle(ms = 60) {
      await act(async () => {
        await new Promise((resolve) => globalThis.setTimeout(resolve, ms))
      })
    },
    async act(fn: () => Promise<void>) {
      await act(fn)
    },
    async cleanup() {
      await act(async () => root.unmount())
      container.remove()
    },
  }
}

// ---------------------------------------------------------------------------
// Auto-mounting wallet queries — denied sessions must issue zero requests.
// ---------------------------------------------------------------------------

describe('useAffiliate — GET /api/user/aff on mount', () => {
  test('a managed session without affiliation-read never fires the request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { quota: { 'self-read': true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => useAffiliate())
    await hook.settle()

    assert.equal(callsTo('/api/user/aff').length, 0)
    assert.equal(hook.current().affiliateCode, '')
    assert.equal(hook.current().loading, false)

    // The exposed refetch must fail closed as well.
    await hook.act(async () => {
      await hook.current().refetch()
    })
    assert.equal(callsTo('/api/user/aff').length, 0)

    await hook.cleanup()
  })

  test('the exact affiliation-read capability loads the code', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { user: { 'affiliation-read': true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => useAffiliate())
    await hook.settle()

    assert.equal(callsTo('/api/user/aff').length, 1)
    assert.equal(hook.current().affiliateCode, 'AFFCODE')
    assert.equal(
      hook.current().affiliateLink.endsWith('/sign-up?aff=AFFCODE'),
      true
    )

    await hook.cleanup()
  })

  test('a legacy ordinary user keeps the pre-wire fetch behavior', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const hook = await renderHook(() => useAffiliate())
    await hook.settle()

    assert.equal(callsTo('/api/user/aff').length, 1)
    assert.equal(hook.current().affiliateCode, 'AFFCODE')

    await hook.cleanup()
  })
})

describe('useTopupInfo — GET /api/user/topup/info on mount', () => {
  test('a managed session without pricing.read never fires the request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { quota: { 'self-read': true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => useTopupInfo())
    await hook.settle()

    assert.equal(callsTo('/api/user/topup/info').length, 0)
    assert.equal(hook.current().topupInfo, null)
    assert.equal(hook.current().loading, false)

    await hook.act(async () => {
      await hook.current().refetch()
    })
    assert.equal(callsTo('/api/user/topup/info').length, 0)

    await hook.cleanup()
  })

  test('the exact pricing.read capability loads the info', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { pricing: { read: true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => useTopupInfo())
    await hook.settle()

    assert.equal(callsTo('/api/user/topup/info').length, 1)
    assert.notEqual(hook.current().topupInfo, null)

    await hook.cleanup()
  })
})

describe('useBillingHistory — GET /api/user/topup[/self] on mount', () => {
  test('a managed session without either topup-read scope never fires', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { quota: { 'self-read': true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => useBillingHistory())
    await hook.settle()

    assert.equal(callsTo('/api/user/topup').length, 0)
    assert.equal(hook.current().records.length, 0)
    assert.equal(hook.current().canViewBilling, false)

    await hook.act(async () => {
      await hook.current().refresh()
    })
    assert.equal(callsTo('/api/user/topup').length, 0)

    await hook.cleanup()
  })

  test('the self scope reads only the self endpoint, never the fleet one', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { finance: { 'topup-read': true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => useBillingHistory())
    await hook.settle()

    const selfCalls = callsTo('/api/user/topup/self')
    assert.equal(selfCalls.length, 1)
    // The all-scope endpoint is /api/user/topup?... (no /self suffix).
    assert.equal(
      callsTo('/api/user/topup').filter(
        (call) => !call.url.startsWith('/api/user/topup/self')
      ).length,
      0
    )
    assert.equal(hook.current().isAdmin, false)

    await hook.cleanup()
  })

  test('a legacy admin keeps the fleet-wide endpoint', async () => {
    establishSession({ mode: 'legacy', user: ADMIN_USER })
    installRequestSpy()

    const hook = await renderHook(() => useBillingHistory())
    await hook.settle()

    const fleetCalls = callsTo('/api/user/topup').filter(
      (call) => !call.url.startsWith('/api/user/topup/self')
    )
    assert.equal(fleetCalls.length, 1)
    assert.equal(hook.current().isAdmin, true)

    await hook.cleanup()
  })
})

describe('usePayment — quote and payment mutations fail closed', () => {
  test('without payment-quote the amount calculation never fires', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { finance: { 'payment-create': true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => usePayment())
    let amount = -1
    await hook.act(async () => {
      amount = await hook.current().calculatePaymentAmount(20, 'creem')
    })

    assert.equal(amount, 0)
    assert.equal(callsTo('/api/user/amount').length, 0)

    await hook.cleanup()
  })

  test('without payment-create the payment request never fires', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { pricing: { 'payment-quote': true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => usePayment())
    let result = true
    await hook.act(async () => {
      result = await hook.current().processPayment(20, 'creem')
    })

    assert.equal(result, false)
    assert.equal(callsTo('/api/user/pay').length, 0)

    await hook.cleanup()
  })

  test('the exact payment-quote capability fires exactly one quote request', async () => {
    establishSession({
      mode: 'managed',
      capabilities: { newapi: { pricing: { 'payment-quote': true } } },
    })
    installRequestSpy()

    const hook = await renderHook(() => usePayment())
    let amount = 0
    await hook.act(async () => {
      amount = await hook.current().calculatePaymentAmount(20, 'creem')
    })

    assert.equal(amount, 12.5)
    assert.deepEqual(callsTo('/api/user/amount'), [
      { method: 'POST', url: '/api/user/amount' },
    ])

    await hook.cleanup()
  })

  test('a legacy ordinary user keeps the pre-wire quote behavior', async () => {
    establishSession({ mode: 'legacy' })
    installRequestSpy()

    const hook = await renderHook(() => usePayment())
    let amount = 0
    await hook.act(async () => {
      amount = await hook.current().calculatePaymentAmount(20, 'creem')
    })

    assert.equal(amount, 12.5)
    assert.equal(callsTo('/api/user/amount').length, 1)

    await hook.cleanup()
  })
})
