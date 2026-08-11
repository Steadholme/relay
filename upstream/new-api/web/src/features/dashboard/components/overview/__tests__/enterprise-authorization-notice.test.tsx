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
import { afterAll as after, beforeEach, describe, test } from 'bun:test'
import assert from 'node:assert/strict'

import { createInstance } from 'i18next'
import { act } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'

import type {
  CapabilityTree,
  EnterpriseCapabilityProjection,
  EnterpriseCapabilityStatus,
} from '@/lib/admin-permissions'
import { useAuthStore } from '@/stores/auth-store'

// react-dom and the component under test must not evaluate during Bun's
// static module-graph pass (it breaks controlled-input onChange dispatch
// process-wide); a top-level `await import()` loads them dynamically after the
// dom-globals side effect, and keeps every describe() at module top level so
// Bun's node:test shim never mis-registers it (oven-sh/bun#5090).
const { createRoot } = await import('react-dom/client')
const { EnterpriseAuthorizationNotice } =
  await import('../enterprise-authorization-notice')

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: {
    en: {
      translation: {
        'Administrative access needs revalidation':
          'Administrative access needs revalidation',
        'Your governed access could not be refreshed and is paused for now. It returns once the directory reconnects.':
          'Your governed access could not be refreshed and is paused for now. It returns once the directory reconnects.',
        'Your governed access could not be verified and is withheld for now. It returns once the directory confirms your access.':
          'Your governed access could not be verified and is withheld for now. It returns once the directory confirms your access.',
      },
    },
  },
})

// A capability tree carrying a resource name that must never surface in the
// user-facing notice.
const SECRET_CAPS: CapabilityTree = {
  channel: { secret_view: true },
  cpa: { console: { enter: true } },
}

function projection(
  status: EnterpriseCapabilityStatus
): EnterpriseCapabilityProjection {
  return {
    status,
    revision: 'rev-11',
    policy_epoch: 5,
    generated_at: 1_754_000_000,
    expires_at: 1_754_003_600,
    source: 'access-governance',
    capabilities: SECRET_CAPS,
  }
}

function setProjection(value: EnterpriseCapabilityProjection | null): void {
  useAuthStore.getState().auth.setEnterprise(value)
}

async function renderNotice() {
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  await act(async () =>
    root.render(
      <I18nextProvider i18n={i18n}>
        <EnterpriseAuthorizationNotice />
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

describe('Enterprise authorization notice', () => {
  beforeEach(() => {
    setProjection(null)
  })

  after(() => {
    setProjection(null)
  })

  test('renders nothing for healthy, unmanaged, or missing projections', async () => {
    for (const status of ['ready', 'unmanaged', 'missing'] as const) {
      setProjection(projection(status))
      const view = await renderNotice()
      assert.equal(
        view.container.children.length,
        0,
        `status ${status} must render no notice`
      )
      await view.cleanup()
    }
  })

  test('renders nothing when there is no projection at all', async () => {
    const view = await renderNotice()
    assert.equal(view.container.children.length, 0)
    await view.cleanup()
  })

  test('renders a restrained status region for a stale projection without leaking resource names', async () => {
    setProjection(projection('stale'))
    const view = await renderNotice()

    const region = view.container.querySelector('[role="status"]')
    assert.ok(region)
    assert.equal(region.getAttribute('aria-live'), 'polite')
    assert.equal(
      view.container.textContent?.includes(
        'Administrative access needs revalidation'
      ),
      true
    )
    assert.equal(
      view.container.textContent?.includes('could not be refreshed'),
      true
    )
    // No resource, capability, or role names may appear.
    assert.equal(view.container.textContent?.includes('channel'), false)
    assert.equal(view.container.textContent?.includes('secret_view'), false)
    assert.equal(view.container.textContent?.includes('cpa'), false)

    await view.cleanup()
  })

  test('renders the withheld copy for an invalid projection', async () => {
    setProjection(projection('invalid'))
    const view = await renderNotice()

    const region = view.container.querySelector('[role="status"]')
    assert.ok(region)
    assert.equal(
      view.container.textContent?.includes('could not be verified'),
      true
    )
    assert.equal(view.container.textContent?.includes('channel'), false)

    await view.cleanup()
  })
})
