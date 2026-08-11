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
import { afterEach, beforeAll as before, describe, test } from 'bun:test'
import assert from 'node:assert/strict'

// The DOM side-effect import must stay first: it installs happy-dom
// globals before React and the component under test evaluate (see
// lib/__tests__/dom-globals.ts).
import '@/lib/__tests__/dom-globals'

import { createInstance } from 'i18next'
import { act } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'

// react-dom and the components under test must not evaluate during Bun's
// module-graph pass (it breaks controlled-input onChange dispatch
// process-wide); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let SluiceAuthPanel: (typeof import('../sluice-auth-panel'))['SluiceAuthPanel']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ SluiceAuthPanel } = await import('../sluice-auth-panel'))
})

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  resources: {
    en: {
      translation: {
        'Signing you in': 'Signing you in',
        'Completing single sign-on, this only takes a moment.':
          'Completing single sign-on, this only takes a moment.',
        'Connecting to single sign-on.': 'Connecting to single sign-on.',
        'We could not complete single sign-on.':
          'We could not complete single sign-on.',
        'Try again': 'Try again',
        'Sign out': 'Sign out',
      },
    },
  },
})

type Rendered = {
  container: HTMLDivElement
  root: ReturnType<typeof createRoot>
}

type PanelProps = React.ComponentProps<typeof SluiceAuthPanel>

let rendered: Rendered | null = null

async function renderPanel(props: PanelProps): Promise<Rendered> {
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)

  await act(async () => {
    root.render(
      <I18nextProvider i18n={i18n}>
        <SluiceAuthPanel {...props} />
      </I18nextProvider>
    )
  })

  rendered = { container, root }
  return rendered
}

function findButton(container: HTMLElement, label: string): HTMLButtonElement {
  const button = [
    ...container.querySelectorAll<HTMLButtonElement>('button'),
  ].find((candidate) => candidate.textContent?.includes(label))
  assert.ok(button, `expected a "${label}" button`)
  return button
}

afterEach(async () => {
  if (!rendered) return
  const current = rendered
  await act(async () => current.root.unmount())
  current.container.remove()
  rendered = null
})

describe('SluiceAuthPanel', () => {
  test('never renders a native credential form', async () => {
    const { container } = await renderPanel({
      state: 'loading',
      onRetry: () => {},
      onExit: () => {},
    })

    assert.equal(container.querySelector('form'), null)
    assert.equal(container.querySelector('input'), null)
    assert.equal(container.querySelector('input[type="password"]'), null)
  })

  test('loading state shows progress and exposes no actions', async () => {
    const { container } = await renderPanel({
      state: 'loading',
      onRetry: () => {},
      onExit: () => {},
    })

    assert.ok(container.querySelector('[role="status"]'))
    assert.equal(container.querySelectorAll('button').length, 0)
    assert.equal(container.querySelector('input'), null)
  })

  test('error state surfaces the reason with retry and sign-out actions', async () => {
    let retried = 0
    let exited = 0

    const { container } = await renderPanel({
      state: 'error',
      errorMessage: 'Session mismatch',
      onRetry: () => {
        retried += 1
      },
      onExit: () => {
        exited += 1
      },
    })

    // Still no native form, even on the failure screen.
    assert.equal(container.querySelector('input'), null)
    assert.equal(container.textContent?.includes('Session mismatch'), true)

    const retry = findButton(container, 'Try again')
    const signOut = findButton(container, 'Sign out')

    await act(async () => retry.click())
    await act(async () => signOut.click())

    assert.equal(retried, 1)
    assert.equal(exited, 1)
  })

  test('disables actions while a retry is in flight', async () => {
    const { container } = await renderPanel({
      state: 'error',
      busy: true,
      onRetry: () => {},
      onExit: () => {},
    })

    const buttons = [...container.querySelectorAll<HTMLButtonElement>('button')]
    assert.equal(buttons.length, 2)
    for (const button of buttons) {
      assert.equal(button.disabled, true)
    }
  })
})
