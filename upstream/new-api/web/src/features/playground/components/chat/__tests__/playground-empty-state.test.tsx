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
import { beforeAll as before, describe, test } from 'bun:test'
import assert from 'node:assert/strict'

// The DOM side-effect import must stay first: it installs happy-dom
// globals before React and the component under test evaluate (see
// lib/__tests__/dom-globals.ts).
import '@/lib/__tests__/dom-globals'
import { createInstance } from 'i18next'
import { act, type ComponentProps } from 'react'
import { I18nextProvider, initReactI18next } from 'react-i18next'

// react-dom and the component under test must not evaluate during Bun's
// module-graph pass (it breaks controlled-input onChange dispatch
// process-wide); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let PlaygroundEmptyState: (typeof import('../playground-empty-state'))['PlaygroundEmptyState']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ PlaygroundEmptyState } = await import('../playground-empty-state'))
})

// The shipped en.json entries for this component (English source strings
// as keys). nsSeparator/keySeparator are disabled like src/i18n/config.ts
// so literal colons and periods inside flat keys resolve.
const enTranslation = {
  'Test models through a unified API': 'Test models through a unified API',
  'Send a request to any supported model through the gateway. Conversations are stored in your browser only.':
    'Send a request to any supported model through the gateway. Conversations are stored in your browser only.',
  'Compare reasoning models': 'Compare reasoning models',
  'Test streaming latency': 'Test streaming latency',
  'Validate output schema': 'Validate output schema',
  'Try a custom prompt': 'Try a custom prompt',
}

const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  nsSeparator: false,
  keySeparator: false,
  interpolation: { escapeValue: false },
  resources: { en: { translation: enTranslation } },
})

// A pseudo locale proves the prompts flow through t(): the rendered card
// and the onSelectPrompt payload must both carry the localized string,
// while untranslated keys fall back to English.
const pseudoI18n = createInstance()
void pseudoI18n.use(initReactI18next).init({
  lng: 'pseudo',
  fallbackLng: 'en',
  nsSeparator: false,
  keySeparator: false,
  interpolation: { escapeValue: false },
  resources: {
    en: { translation: enTranslation },
    pseudo: {
      translation: { 'Try a custom prompt': 'Pseudo-localized custom prompt' },
    },
  },
})

type RenderedEmptyState = {
  container: HTMLDivElement
  root: ReturnType<typeof createRoot>
}

async function renderEmptyState(
  props: ComponentProps<typeof PlaygroundEmptyState>,
  instance = i18n
): Promise<RenderedEmptyState> {
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)

  await act(async () => {
    root.render(
      <I18nextProvider i18n={instance}>
        <PlaygroundEmptyState {...props} />
      </I18nextProvider>
    )
  })

  return { container, root }
}

async function unmountEmptyState(rendered: RenderedEmptyState) {
  await act(async () => rendered.root.unmount())
  rendered.container.remove()
}

describe('playground empty state', () => {
  test('renders the unified-API gateway heading as the section h2', async () => {
    const rendered = await renderEmptyState({ onSelectPrompt: () => {} })

    const headings = rendered.container.querySelectorAll('h2')
    assert.equal(headings.length, 1)
    assert.equal(headings[0]?.textContent, 'Test models through a unified API')

    await unmountEmptyState(rendered)
  })

  test('renders the browser-only storage disclosure as the description', async () => {
    const rendered = await renderEmptyState({ onSelectPrompt: () => {} })

    const description = rendered.container.querySelector('p')
    assert.ok(description)
    assert.equal(
      description.textContent,
      'Send a request to any supported model through the gateway. Conversations are stored in your browser only.'
    )

    await unmountEmptyState(rendered)
  })

  test('renders the four gateway starter prompts as buttons in catalog order', async () => {
    const rendered = await renderEmptyState({ onSelectPrompt: () => {} })

    const buttons = [...rendered.container.querySelectorAll('button')]
    assert.deepEqual(
      buttons.map((button) => button.textContent),
      [
        'Compare reasoning models',
        'Test streaming latency',
        'Validate output schema',
        'Try a custom prompt',
      ]
    )

    await unmountEmptyState(rendered)
  })

  test('clicking a starter prompt reports exactly that prompt to onSelectPrompt', async () => {
    const selected: string[] = []
    const rendered = await renderEmptyState({
      onSelectPrompt: (prompt) => selected.push(prompt),
    })

    const buttons = [...rendered.container.querySelectorAll('button')]
    const first = buttons[0]
    const last = buttons[3]
    assert.ok(first)
    assert.ok(last)

    await act(async () => first.click())
    assert.deepEqual(selected, ['Compare reasoning models'])

    await act(async () => last.click())
    assert.deepEqual(selected, [
      'Compare reasoning models',
      'Try a custom prompt',
    ])

    await unmountEmptyState(rendered)
  })

  test('keeps the decorative icon hidden while every prompt button stays textual', async () => {
    const rendered = await renderEmptyState({ onSelectPrompt: () => {} })

    const decorativeIcon = rendered.container.querySelector(
      'svg[aria-hidden="true"]'
    )
    assert.ok(decorativeIcon)

    const buttons = [...rendered.container.querySelectorAll('button')]
    assert.equal(buttons.length, 4)
    for (const button of buttons) {
      assert.ok((button.textContent ?? '').trim().length > 0)
    }

    await unmountEmptyState(rendered)
  })

  test('localized prompts render translated and reach onSelectPrompt translated', async () => {
    const selected: string[] = []
    const rendered = await renderEmptyState(
      { onSelectPrompt: (prompt) => selected.push(prompt) },
      pseudoI18n
    )

    const buttons = [...rendered.container.querySelectorAll('button')]
    const localized = buttons.find(
      (button) => button.textContent === 'Pseudo-localized custom prompt'
    )
    assert.ok(localized)

    // Keys without a pseudo translation fall back to English.
    assert.equal(
      rendered.container.querySelector('h2')?.textContent,
      'Test models through a unified API'
    )

    await act(async () => localized.click())
    assert.deepEqual(selected, ['Pseudo-localized custom prompt'])

    await unmountEmptyState(rendered)
  })
})
