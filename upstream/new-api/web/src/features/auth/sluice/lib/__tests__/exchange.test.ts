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
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { isAuthBundle } from '@/lib/auth-session'
import type { AuthBundle } from '@/stores/auth-store'

import {
  isSsoOnlyStatus,
  runSluiceExchange,
  type SluiceExchangeResponse,
  type SluiceExchangeRuntime,
} from '../exchange'

const bundle: AuthBundle = {
  access_token: 'access-token',
  token_type: 'Bearer',
  access_expires_at: 1_900_000_000,
  authorization_mode: 'managed',
  user: { id: 1, username: 'sso-user', role: 1 },
  session: {
    sid: 'session-a',
    current: true,
    login_method: 'sluice',
    ip: '127.0.0.1',
    user_agent: 'test',
    created_at: 1,
    last_active_at: 1,
    expires_at: 1_900_000_000,
  },
}

interface Harness {
  runtime: SluiceExchangeRuntime
  requestCount: () => number
  acceptedBundles: () => AuthBundle[]
}

function createHarness(
  overrides: {
    authenticated?: boolean
    response?: SluiceExchangeResponse | undefined
    requestError?: unknown
    parse?: (value: unknown) => AuthBundle | null
  } = {}
): Harness {
  let requestCalls = 0
  let authenticated = overrides.authenticated ?? false
  const accepted: AuthBundle[] = []

  const runtime: SluiceExchangeRuntime = {
    isAuthenticated: () => authenticated,
    currentBundle: () => (authenticated ? bundle : null),
    request: async () => {
      requestCalls += 1
      if (overrides.requestError) throw overrides.requestError
      return overrides.response
    },
    parseBundle:
      overrides.parse ?? ((value) => (value === bundle ? bundle : null)),
    acceptBundle: (accepted_bundle) => {
      accepted.push(accepted_bundle)
      // Accepting a bundle establishes a session, as the real store does.
      authenticated = true
    },
  }

  return {
    runtime,
    requestCount: () => requestCalls,
    acceptedBundles: () => accepted,
  }
}

describe('runSluiceExchange', () => {
  test('exchanges when anonymous and applies the returned bundle', async () => {
    const harness = createHarness({
      response: { success: true, data: bundle },
    })

    const outcome = await runSluiceExchange(harness.runtime)

    assert.deepEqual(outcome, { kind: 'authenticated', bundle })
    assert.equal(harness.requestCount(), 1)
    assert.deepEqual(harness.acceptedBundles(), [bundle])
  })

  test('does not hit the network when a session already exists', async () => {
    const harness = createHarness({ authenticated: true })

    const outcome = await runSluiceExchange(harness.runtime)

    assert.equal(outcome.kind, 'authenticated')
    assert.equal(harness.requestCount(), 0)
    assert.deepEqual(harness.acceptedBundles(), [])
  })

  test('auto exchange happens only once: a second call short-circuits', async () => {
    const harness = createHarness({
      response: { success: true, data: bundle },
    })

    const first = await runSluiceExchange(harness.runtime)
    const second = await runSluiceExchange(harness.runtime)

    assert.equal(first.kind, 'authenticated')
    assert.equal(second.kind, 'authenticated')
    // The first success establishes the session, so the second exchange must
    // not issue another network request.
    assert.equal(harness.requestCount(), 1)
    assert.deepEqual(harness.acceptedBundles(), [bundle])
  })

  test('reports failure without applying a bundle when unsuccessful', async () => {
    const harness = createHarness({
      response: { success: false, message: 'sso rejected' },
    })

    const outcome = await runSluiceExchange(harness.runtime)

    assert.deepEqual(outcome, { kind: 'failed', message: 'sso rejected' })
    assert.deepEqual(harness.acceptedBundles(), [])
  })

  test('reports failure when the payload is not a valid bundle', async () => {
    const harness = createHarness({
      response: { success: true, data: { not: 'a-bundle' } },
    })

    const outcome = await runSluiceExchange(harness.runtime)

    assert.equal(outcome.kind, 'failed')
    assert.deepEqual(harness.acceptedBundles(), [])
  })

  test('reports failure with the error message when the request throws', async () => {
    const harness = createHarness({ requestError: new Error('offline') })

    const outcome = await runSluiceExchange(harness.runtime)

    assert.deepEqual(outcome, { kind: 'failed', message: 'offline' })
    assert.deepEqual(harness.acceptedBundles(), [])
  })

  test('rejects an exchange payload whose bundle omits or corrupts the authorization mode', async () => {
    // The production parseBundle is the strict wire validator: a Sluice
    // exchange response without a declared mode must fail, never establish a
    // legacy-flavored session.
    const modeLess: Record<string, unknown> = { ...bundle }
    delete modeLess.authorization_mode
    for (const payload of [
      modeLess,
      { ...bundle, authorization_mode: null },
      { ...bundle, authorization_mode: 'Legacy' },
    ]) {
      const harness = createHarness({
        response: { success: true, data: payload },
        parse: (value) => (isAuthBundle(value) ? value : null),
      })

      const outcome = await runSluiceExchange(harness.runtime)

      assert.equal(outcome.kind, 'failed')
      assert.deepEqual(harness.acceptedBundles(), [])
    }
  })

  test('accepts an exchange payload with an explicit managed or legacy mode', async () => {
    for (const mode of ['managed', 'legacy'] as const) {
      const payload = { ...bundle, authorization_mode: mode }
      const harness = createHarness({
        response: { success: true, data: payload },
        parse: (value) => (isAuthBundle(value) ? value : null),
      })

      const outcome = await runSluiceExchange(harness.runtime)

      assert.equal(outcome.kind, 'authenticated')
      assert.deepEqual(harness.acceptedBundles(), [payload])
    }
  })
})

describe('isSsoOnlyStatus', () => {
  test('is true only for an explicit sso_only flag', () => {
    assert.equal(isSsoOnlyStatus({ sso_only: true }), true)
  })

  test('is false for absent, falsy, or non-boolean flags', () => {
    assert.equal(isSsoOnlyStatus(null), false)
    assert.equal(isSsoOnlyStatus(undefined), false)
    assert.equal(isSsoOnlyStatus({}), false)
    assert.equal(isSsoOnlyStatus({ sso_only: false }), false)
    assert.equal(
      isSsoOnlyStatus({ sso_only: 'true' } as { sso_only?: unknown }),
      false
    )
  })
})
