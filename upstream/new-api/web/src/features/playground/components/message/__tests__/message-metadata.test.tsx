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

import type { Message } from '../../../types'

// react-dom and the component under test must not evaluate during Bun's
// module-graph pass (it breaks controlled-input onChange dispatch
// process-wide); load them in before().
let createRoot: (typeof import('react-dom/client'))['createRoot']
let MessageMetadata: (typeof import('../message-metadata'))['MessageMetadata']

before(async () => {
  ;({ createRoot } = await import('react-dom/client'))
  ;({ MessageMetadata } = await import('../message-metadata'))
})

// The shipped en.json entries for this component (English source strings
// as keys). nsSeparator/keySeparator are disabled like src/i18n/config.ts
// so the literal colon in 'Latency: {{duration}}' resolves.
const i18n = createInstance()
void i18n.use(initReactI18next).init({
  lng: 'en',
  nsSeparator: false,
  keySeparator: false,
  interpolation: { escapeValue: false },
  resources: {
    en: {
      translation: {
        '{{value}}ms': '{{value}}ms',
        '{{value}}s': '{{value}}s',
        'Latency: {{duration}}': 'Latency: {{duration}}',
        'Reasoning: {{duration}}': 'Reasoning: {{duration}}',
      },
    },
  },
})

// 09:05:37 UTC — real time-zone offsets are whole minutes, so the seconds
// digits survive whichever zone the test host runs in.
const CREATED_AT = Date.UTC(2026, 7, 12, 9, 5, 37)

function assistantMessage(overrides: Partial<Message> = {}): Message {
  return {
    key: 'metadata-under-test',
    from: 'assistant',
    versions: [{ id: 'v1', content: 'response body' }],
    ...overrides,
  }
}

type RenderedMetadata = {
  container: HTMLDivElement
  root: ReturnType<typeof createRoot>
}

async function renderMetadata(
  props: ComponentProps<typeof MessageMetadata>
): Promise<RenderedMetadata> {
  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)

  await act(async () => {
    root.render(
      <I18nextProvider i18n={i18n}>
        <MessageMetadata {...props} />
      </I18nextProvider>
    )
  })

  return { container, root }
}

async function unmountMetadata(rendered: RenderedMetadata) {
  await act(async () => rendered.root.unmount())
  rendered.container.remove()
}

const separatorsOf = (container: HTMLElement) => [
  ...container.querySelectorAll('span[aria-hidden="true"]'),
]

describe('message metadata', () => {
  test('renders nothing when the message has no finite timing metadata', async () => {
    const cases = [
      assistantMessage(),
      assistantMessage({ createdAt: Number.NaN }),
      assistantMessage({ durationMs: Number.POSITIVE_INFINITY }),
      assistantMessage({ reasoning: { content: 'thinking', duration: 3200 } }),
    ]

    for (const message of cases) {
      const rendered = await renderMetadata({ alignment: 'left', message })
      assert.equal(rendered.container.firstChild, null)
      await unmountMetadata(rendered)
    }
  })

  test('renders time, latency and reasoning joined by aria-hidden separators', async () => {
    const rendered = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({
        createdAt: CREATED_AT,
        durationMs: 1234,
        reasoning: { content: 'thinking', duration: 456, durationMs: 456 },
      }),
    })

    const time = rendered.container.querySelector('time')
    assert.ok(time)
    const timeText = time.textContent ?? ''
    assert.ok(timeText.includes('37'))

    const separators = separatorsOf(rendered.container)
    assert.equal(separators.length, 2)
    for (const separator of separators) {
      assert.equal(separator.textContent, '·')
    }

    assert.equal(
      rendered.container.textContent,
      `${timeText}·Latency: 1.23s·Reasoning: 456ms`
    )

    await unmountMetadata(rendered)
  })

  test('renders only a time element without separators when durations are absent', async () => {
    const rendered = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({ createdAt: CREATED_AT }),
    })

    const time = rendered.container.querySelector('time')
    assert.ok(time)
    assert.ok((time.textContent ?? '').includes('37'))
    assert.equal(separatorsOf(rendered.container).length, 0)
    assert.equal(rendered.container.textContent, time.textContent)

    await unmountMetadata(rendered)
  })

  test('renders latency alone without a leading separator when time is absent', async () => {
    const rendered = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({ durationMs: 456 }),
    })

    assert.equal(rendered.container.querySelector('time'), null)
    assert.equal(separatorsOf(rendered.container).length, 0)
    assert.equal(rendered.container.textContent, 'Latency: 456ms')

    await unmountMetadata(rendered)
  })

  test('renders reasoning alone without a leading separator when time and latency are absent', async () => {
    const rendered = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({
        reasoning: { content: 'thinking', duration: 2500, durationMs: 2500 },
      }),
    })

    assert.equal(rendered.container.querySelector('time'), null)
    assert.equal(separatorsOf(rendered.container).length, 0)
    assert.equal(rendered.container.textContent, 'Reasoning: 2.50s')

    await unmountMetadata(rendered)
  })

  test('joins exactly two present fields with a single separator', async () => {
    const timeAndLatency = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({ createdAt: CREATED_AT, durationMs: 456 }),
    })
    const latencyTime = timeAndLatency.container.querySelector('time')
    assert.ok(latencyTime)
    assert.equal(separatorsOf(timeAndLatency.container).length, 1)
    assert.equal(
      timeAndLatency.container.textContent,
      `${latencyTime.textContent}·Latency: 456ms`
    )
    await unmountMetadata(timeAndLatency)

    const timeAndReasoning = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({
        createdAt: CREATED_AT,
        reasoning: { content: 'thinking', duration: 789, durationMs: 789 },
      }),
    })
    const reasoningTime = timeAndReasoning.container.querySelector('time')
    assert.ok(reasoningTime)
    assert.equal(separatorsOf(timeAndReasoning.container).length, 1)
    assert.equal(
      timeAndReasoning.container.textContent,
      `${reasoningTime.textContent}·Reasoning: 789ms`
    )
    await unmountMetadata(timeAndReasoning)

    const latencyAndReasoning = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({
        durationMs: 456,
        reasoning: { content: 'thinking', duration: 789, durationMs: 789 },
      }),
    })
    assert.equal(latencyAndReasoning.container.querySelector('time'), null)
    assert.equal(separatorsOf(latencyAndReasoning.container).length, 1)
    assert.equal(
      latencyAndReasoning.container.textContent,
      'Latency: 456ms·Reasoning: 789ms'
    )
    await unmountMetadata(latencyAndReasoning)
  })

  test('omits the reasoning segment when reasoning lacks durationMs', async () => {
    const rendered = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({
        durationMs: 456,
        reasoning: { content: 'thinking', duration: 3200 },
      }),
    })

    assert.equal(separatorsOf(rendered.container).length, 0)
    assert.equal(rendered.container.textContent, 'Latency: 456ms')

    await unmountMetadata(rendered)
  })

  test('formats latency across the millisecond and second threshold from rendered output', async () => {
    const cases = [
      { durationMs: 0.4, expected: 'Latency: 1ms' },
      { durationMs: 456.4, expected: 'Latency: 456ms' },
      { durationMs: 999, expected: 'Latency: 999ms' },
      { durationMs: 1000, expected: 'Latency: 1.00s' },
      { durationMs: 1234, expected: 'Latency: 1.23s' },
    ]

    for (const { durationMs, expected } of cases) {
      const rendered = await renderMetadata({
        alignment: 'left',
        message: assistantMessage({ durationMs }),
      })
      assert.equal(rendered.container.textContent, expected)
      await unmountMetadata(rendered)
    }
  })

  test('right alignment justifies the metadata row to the end', async () => {
    const right = await renderMetadata({
      alignment: 'right',
      message: assistantMessage({ durationMs: 456 }),
    })
    const rightRow = right.container.firstElementChild
    assert.ok(rightRow)
    assert.equal(rightRow.classList.contains('justify-end'), true)
    await unmountMetadata(right)

    const left = await renderMetadata({
      alignment: 'left',
      message: assistantMessage({ durationMs: 456 }),
    })
    const leftRow = left.container.firstElementChild
    assert.ok(leftRow)
    assert.equal(leftRow.classList.contains('justify-end'), false)
    await unmountMetadata(left)
  })
})
