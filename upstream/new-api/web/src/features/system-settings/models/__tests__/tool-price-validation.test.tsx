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
import {
  afterAll as after,
  beforeAll as before,
  describe,
  test,
} from 'bun:test'
import assert from 'node:assert/strict'

import { Window } from 'happy-dom'

const domWindow = new Window()
const domGlobals = [
  'window',
  'document',
  'navigator',
  'HTMLElement',
  'HTMLInputElement',
  'SVGElement',
  'Node',
  'Element',
  'Event',
  'CustomEvent',
  'MutationObserver',
  'requestAnimationFrame',
  'cancelAnimationFrame',
  'getComputedStyle',
] as const

for (const key of domGlobals) {
  Object.defineProperty(globalThis, key, {
    configurable: true,
    value: domWindow[key],
  })
}

const reactTestGlobals = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean
}
reactTestGlobals.IS_REACT_ACT_ENVIRONMENT = true

// Deferred module references. react-dom (and anything whose import graph
// reaches it) must evaluate AFTER the happy-dom globals above are installed;
// a static import would evaluate react-dom during Bun's module-graph pass and
// its controlled-input onChange dispatch never fires (observed under Bun
// 1.3.14 + happy-dom). Top-level await is not an option either: Bun's
// node:test shim mis-registers describe() blocks in files that suspend module
// evaluation (oven-sh/bun#5090). before() preserves the same load order
// without suspending the module.
let act: (typeof import('react'))['act']
let createRoot: (typeof import('react-dom/client'))['createRoot']
let QueryClient: (typeof import('@tanstack/react-query'))['QueryClient']
let QueryClientProvider: (typeof import('@tanstack/react-query'))['QueryClientProvider']
let I18nextProvider: (typeof import('react-i18next'))['I18nextProvider']
let i18n: import('i18next').i18n
let ToolPriceSettings: (typeof import('../tool-price-settings'))['ToolPriceSettings']

before(async () => {
  ;({ act } = await import('react'))
  ;({ createRoot } = await import('react-dom/client'))
  ;({ QueryClient, QueryClientProvider } =
    await import('@tanstack/react-query'))
  const { createInstance } = await import('i18next')
  const { I18nextProvider: Provider, initReactI18next } =
    await import('react-i18next')
  I18nextProvider = Provider
  ;({ ToolPriceSettings } = await import('../tool-price-settings'))

  i18n = createInstance()
  await i18n.use(initReactI18next).init({
    lng: 'en',
    resources: {
      en: {
        translation: {
          'Price ($/1K calls)': 'Price ($/1K calls)',
          'Please enter a valid number': 'Please enter a valid number',
          'Tool identifier': 'Tool identifier',
        },
      },
    },
  })
})

function changeInputValue(input: HTMLInputElement, value: string) {
  const valueSetter = Object.getOwnPropertyDescriptor(
    domWindow.HTMLInputElement.prototype,
    'value'
  )?.set
  assert.ok(valueSetter)
  valueSetter.call(input, value)
  input.dispatchEvent(
    new domWindow.Event('input', { bubbles: true }) as unknown as Event
  )
}

describe('tool price validation', () => {
  after(() => {
    domWindow.close()
  })

  test('blocks an empty price without converting it to an explicit zero', async () => {
    const container = document.createElement('div')
    document.body.append(container)
    const root = createRoot(container)
    const queryClient = new QueryClient({
      defaultOptions: { mutations: { retry: false } },
    })

    await act(async () => {
      root.render(
        <QueryClientProvider client={queryClient}>
          <I18nextProvider i18n={i18n}>
            <ToolPriceSettings defaultValue='{"web_search":10}' />
          </I18nextProvider>
        </QueryClientProvider>
      )
    })

    const priceInput = container.querySelector<HTMLInputElement>(
      'input[aria-label="Price ($/1K calls): web_search"]'
    )
    assert.ok(priceInput)

    await act(async () => {
      changeInputValue(priceInput, '')
    })

    assert.equal(priceInput.getAttribute('aria-invalid'), 'true')
    assert.equal(
      priceInput.closest('[data-slot="field"]')?.querySelector('[role="alert"]')
        ?.textContent,
      'Please enter a valid number'
    )
    const saveButton = [...container.querySelectorAll('button')].find(
      (button) => button.textContent === 'Save tool prices'
    )
    assert.ok(saveButton)
    assert.equal(saveButton.disabled, true)

    await act(async () => {
      changeInputValue(priceInput, '0')
    })

    assert.equal(priceInput.getAttribute('aria-invalid'), 'false')
    assert.equal(saveButton.disabled, false)

    await act(async () => root.unmount())
    container.remove()
    queryClient.clear()
  })
})
