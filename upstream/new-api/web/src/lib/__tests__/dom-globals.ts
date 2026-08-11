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
// Side-effect module: installs a happy-dom Window on globalThis BEFORE any
// React or application module evaluates. Component test files must import
// this module FIRST (import declaration order is evaluation order) so they
// can use static imports instead of top-level `await import(...)`. This
// matters because Bun's node:test shim mis-registers describe() blocks in
// modules that use top-level await when several such files run together
// (oven-sh/bun#5090); side-effect setup keeps every describe at top level.
import { Window } from 'happy-dom'

// Shared across every component test file in the process: individual files
// must NOT close it (a closed window breaks whichever file renders next).
export const domWindow = new Window()

const domGlobals = [
  'window',
  'self',
  'document',
  'navigator',
  'location',
  'history',
  'Document',
  'DocumentFragment',
  'HTMLElement',
  'HTMLAnchorElement',
  'HTMLButtonElement',
  'HTMLInputElement',
  'HTMLSelectElement',
  'HTMLTextAreaElement',
  'HTMLFormElement',
  'HTMLLabelElement',
  'SVGElement',
  'Node',
  'Element',
  'Text',
  'Event',
  'FocusEvent',
  'KeyboardEvent',
  'MouseEvent',
  'PointerEvent',
  'InputEvent',
  'CustomEvent',
  'MutationObserver',
  'ResizeObserver',
  'requestAnimationFrame',
  'cancelAnimationFrame',
  'getComputedStyle',
] as const

for (const key of domGlobals) {
  const value = domWindow[key]
  if (value === undefined) continue
  Object.defineProperty(globalThis, key, {
    configurable: true,
    value,
  })
}

const reactTestGlobals = globalThis as typeof globalThis & {
  IS_REACT_ACT_ENVIRONMENT?: boolean
}
reactTestGlobals.IS_REACT_ACT_ENVIRONMENT = true
