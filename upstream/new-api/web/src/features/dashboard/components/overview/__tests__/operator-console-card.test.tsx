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

import { createInstance } from 'i18next'
import { act } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'

import type {
  CapabilityTree,
  EnterpriseCapabilityProjection,
  EnterpriseCapabilityStatus,
} from '@/lib/admin-permissions'
import {
  useAuthStore,
  type AuthorizationMode,
  type AuthUser,
} from '@/stores/auth-store'

// react-dom and the component under test must not evaluate during Bun's
// module-graph pass (it breaks controlled-input onChange dispatch
// process-wide); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let OperatorConsoleCard: (typeof import('../operator-console-card'))['OperatorConsoleCard']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ OperatorConsoleCard } = await import('../operator-console-card'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: {
    en: {
      translation: {
        'CPA console': 'CPA console',
        'Manage provider subscription credentials for the AI gateway.':
          'Manage provider subscription credentials for the AI gateway.',
        'Open CPA console': 'Open CPA console',
        'Requires WireGuard network access.':
          'Requires WireGuard network access.',
        '(opens in a new tab)': '(opens in a new tab)',
      },
    },
  },
})

function projection(
  status: EnterpriseCapabilityStatus,
  capabilities: CapabilityTree,
  expiresAt: number | null = Math.floor(Date.now() / 1000) + 3_600
): EnterpriseCapabilityProjection {
  return {
    status,
    revision: 'rev-9',
    policy_epoch: 4,
    generated_at: 1_754_000_000,
    expires_at: expiresAt,
    source: 'access-governance',
    capabilities,
  }
}

const CPA_GRANT: CapabilityTree = { cpa: { console: { enter: true } } }

// A super-admin identity: under the managed branch its numeric role must say
// nothing, and under the legacy branch the console entry must stay hidden
// (the surface is managed-only by contract).
function legacyRoot(): AuthUser {
  return { id: 1, username: 'root', role: 100 }
}

function establishSession(options: {
  mode: AuthorizationMode
  user: AuthUser
  projection: EnterpriseCapabilityProjection | null
}): void {
  useAuthStore.getState().auth.setBundle({
    access_token: 'token',
    token_type: 'Bearer',
    access_expires_at: Math.floor(Date.now() / 1000) + 3_600,
    authorization_mode: options.mode,
    user: options.user,
    session: {
      sid: 'sid-console',
      current: true,
      login_method: 'password',
      ip: '127.0.0.1',
      user_agent: 'test',
      created_at: 100,
      last_active_at: 100,
      expires_at: 4_000,
    },
    enterprise: options.projection,
  })
}

async function renderCard() {
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  await act(async () =>
    root.render(
      <I18nextProvider i18n={i18n}>
        <OperatorConsoleCard />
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

describe('Operator console card', () => {
  afterEach(() => {
    useAuthStore.getState().auth.reset('idle')
  })

  test('renders no CPA trace when there is no session at all', async () => {
    const view = await renderCard()

    assert.equal(view.container.children.length, 0)
    assert.equal(view.container.textContent?.includes('CPA'), false)
    assert.equal(
      view.container.querySelector('a[href="https://cpa.w33d.xyz"]'),
      null
    )

    await view.cleanup()
  })

  test('renders no CPA trace for a legacy root identity — the entry is managed-only', async () => {
    establishSession({ mode: 'legacy', user: legacyRoot(), projection: null })
    const view = await renderCard()

    assert.equal(view.container.children.length, 0)
    assert.equal(view.container.textContent?.includes('CPA'), false)

    await view.cleanup()
  })

  test('renders no CPA trace for a legacy root even when an unmanaged projection carries the grant', async () => {
    establishSession({
      mode: 'legacy',
      user: legacyRoot(),
      projection: projection('unmanaged', CPA_GRANT),
    })
    const view = await renderCard()

    assert.equal(view.container.children.length, 0)

    await view.cleanup()
  })

  test('renders no CPA trace while the session bootstrap is still checking', async () => {
    establishSession({
      mode: 'managed',
      user: legacyRoot(),
      projection: projection('ready', CPA_GRANT),
    })
    useAuthStore.getState().auth.setBootstrapState('checking')
    const view = await renderCard()

    // Never flash a privileged affordance before authority is known.
    assert.equal(view.container.children.length, 0)

    await view.cleanup()
  })

  test('renders no CPA trace when the exact capability is absent or explicitly denied', async () => {
    const capabilityVariants: CapabilityTree[] = [
      { cpa: { console: {} } },
      { cpa: { console: { enter: false } } },
    ]
    for (const capabilities of capabilityVariants) {
      establishSession({
        mode: 'managed',
        user: legacyRoot(),
        projection: projection('ready', capabilities),
      })
      const view = await renderCard()

      assert.equal(view.container.children.length, 0)

      await view.cleanup()
    }
  })

  test('renders no CPA trace when the projection is stale or invalid despite holding the grant', async () => {
    for (const status of ['stale', 'invalid', 'missing'] as const) {
      establishSession({
        mode: 'managed',
        user: legacyRoot(),
        projection: projection(status, CPA_GRANT),
      })
      const view = await renderCard()

      assert.equal(
        view.container.children.length,
        0,
        `status ${status} must not expose the console`
      )

      await view.cleanup()
    }
  })

  test('renders no CPA trace when the ready projection is past its expiry boundary', async () => {
    establishSession({
      mode: 'managed',
      user: legacyRoot(),
      projection: projection(
        'ready',
        CPA_GRANT,
        Math.floor(Date.now() / 1000) - 1
      ),
    })
    const view = await renderCard()

    assert.equal(view.container.children.length, 0)

    await view.cleanup()
  })

  test('renders the labelled console with a safe keyboard-operable new-tab link when the capability is effective', async () => {
    establishSession({
      mode: 'managed',
      user: legacyRoot(),
      projection: projection('ready', CPA_GRANT),
    })
    const view = await renderCard()

    assert.equal(view.container.textContent?.includes('CPA console'), true)
    assert.equal(
      view.container.textContent?.includes(
        'Manage provider subscription credentials for the AI gateway.'
      ),
      true
    )
    assert.equal(
      view.container.textContent?.includes(
        'Requires WireGuard network access.'
      ),
      true
    )

    const link = view.container.querySelector<HTMLAnchorElement>(
      'a[href="https://cpa.w33d.xyz"]'
    )
    assert.ok(link)
    assert.equal(link.getAttribute('target'), '_blank')
    assert.equal(link.getAttribute('rel'), 'noopener noreferrer')
    // Accessible name (link text) and keyboard operability (native anchor).
    assert.equal(link.textContent?.includes('Open CPA console'), true)
    assert.equal(link.textContent?.includes('(opens in a new tab)'), true)
    assert.notEqual(link.tabIndex, -1)

    const srOnly = link.querySelector('.sr-only')
    assert.ok(srOnly)
    assert.equal(srOnly.textContent?.includes('(opens in a new tab)'), true)

    await view.cleanup()
  })
})
