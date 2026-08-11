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

import i18next, { createInstance } from 'i18next'
import { act } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'

import type { EnterpriseCapabilityProjection } from '@/lib/admin-permissions'
import { ROLE } from '@/lib/roles'
import {
  useAuthStore,
  type AuthorizationMode,
  type AuthUser,
} from '@/stores/auth-store'

import type { UserProfile } from '../../types'

// react-dom and the components under test must not evaluate during Bun's
// module-graph pass (it breaks controlled-input onChange dispatch
// process-wide); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let ManagedIdentityNotice: (typeof import('@/components/managed-identity-notice'))['ManagedIdentityNotice']
let ProfileHeader: (typeof import('../profile-header'))['ProfileHeader']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ ManagedIdentityNotice } =
    await import('@/components/managed-identity-notice'))
  ;({ ProfileHeader } = await import('../profile-header'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

// getRoleLabel translates through the global i18next instance (not the
// provider); initialize it with key-passthrough so legacy role labels are
// deterministic.
void i18next.init({ lng: 'en', resources: { en: { translation: {} } } })

const READY_PROJECTION: EnterpriseCapabilityProjection = {
  status: 'ready',
  revision: 'rev-1',
  policy_epoch: 1,
  generated_at: 1_754_000_000,
  expires_at: null,
  source: 'access-governance',
  capabilities: { newapi: { user: { 'self-read': true } } },
}

function profile(role: number): UserProfile {
  return {
    id: 42,
    username: 'governed-user',
    display_name: 'Governed User',
    role,
    email: 'governed@example.com',
    group: 'default',
    quota: 1_000,
    used_quota: 250,
    request_count: 7,
    status: 1,
    aff_count: 0,
    aff_quota: 0,
    aff_history_quota: 0,
    created_time: 1_754_000_000,
  }
}

function establishSession(options: {
  mode: AuthorizationMode
  role: number
  projection?: EnterpriseCapabilityProjection | null
}): void {
  const user: AuthUser = {
    id: 42,
    username: 'governed-user',
    role: options.role,
  }
  useAuthStore.getState().auth.setBundle({
    access_token: 'token',
    token_type: 'Bearer',
    access_expires_at: Math.floor(Date.now() / 1000) + 3_600,
    authorization_mode: options.mode,
    user,
    session: {
      sid: 'sid-profile',
      current: true,
      login_method: 'password',
      ip: '127.0.0.1',
      user_agent: 'test',
      created_at: 100,
      last_active_at: 100,
      expires_at: 4_000,
    },
    enterprise: options.projection ?? null,
  })
}

async function renderInto(element: React.ReactElement) {
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  await act(async () =>
    root.render(<I18nextProvider i18n={i18n}>{element}</I18nextProvider>)
  )
  return {
    container,
    async cleanup() {
      await act(async () => root.unmount())
      container.remove()
    },
  }
}

afterEach(() => {
  useAuthStore.getState().auth.reset('idle')
})

describe('ProfileHeader identity display', () => {
  test('a managed session shows the Managed label instead of the local role', async () => {
    // A governed administrator whose local numeric role says nothing must
    // never read as a local role — the label is display-only.
    establishSession({
      mode: 'managed',
      role: ROLE.SUPER_ADMIN,
      projection: READY_PROJECTION,
    })
    const view = await renderInto(
      <ProfileHeader profile={profile(ROLE.SUPER_ADMIN)} loading={false} />
    )

    const text = view.container.textContent ?? ''
    assert.equal(text.includes('Managed'), true)
    assert.equal(text.includes('Super Admin'), false)
    assert.equal(text.includes('Admin'), false)

    await view.cleanup()
  })

  test('a managed ordinary user never reads as a local User', async () => {
    establishSession({
      mode: 'managed',
      role: ROLE.USER,
      projection: READY_PROJECTION,
    })
    const view = await renderInto(
      <ProfileHeader profile={profile(ROLE.USER)} loading={false} />
    )

    const badges = [
      ...view.container.querySelectorAll('[data-slot], span'),
    ].map((el) => el.textContent ?? '')
    assert.equal(
      badges.some((label) => label.includes('Managed')),
      true
    )
    // The 'User ID' badge is unrelated; the standalone role label is absent.
    assert.equal(
      badges.some((label) => label.trim() === 'User'),
      false
    )

    await view.cleanup()
  })

  test('a legacy session keeps the numeric role label bit-for-bit', async () => {
    establishSession({ mode: 'legacy', role: ROLE.ADMIN })
    const view = await renderInto(
      <ProfileHeader profile={profile(ROLE.ADMIN)} loading={false} />
    )

    const text = view.container.textContent ?? ''
    assert.equal(text.includes('Admin'), true)
    assert.equal(text.includes('Managed'), false)

    await view.cleanup()
  })
})

describe('ManagedIdentityNotice', () => {
  test('renders a polite note landmark with governance copy and no internal names', async () => {
    const view = await renderInto(<ManagedIdentityNotice />)

    const note = view.container.querySelector('[role="note"]')
    assert.ok(note)
    const text = note.textContent ?? ''
    assert.equal(
      text.includes("managed by your organization's identity platform"),
      true
    )
    // Display-only copy: no capability keys, role names, or package names.
    assert.equal(text.includes('newapi'), false)
    assert.equal(text.includes('cpa.'), false)
    assert.equal(text.includes('Super Admin'), false)

    await view.cleanup()
  })
})
