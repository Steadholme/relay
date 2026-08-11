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
/// <reference types="@rsbuild/core/types" />

declare module '@visactor/react-vchart' {
  export const VChart: React.ComponentType<Record<string, unknown>>
}

// The component/hook test suites run under `bun test`, which provides the
// `bun:test` module at runtime; @types/node does not ship its declarations and
// the shared tsconfig cannot add @types/bun here. The subset the suites use
// (describe/test plus the four lifecycle hooks) is signature-compatible with
// node:test, so alias those declarations — `beforeAll`/`afterAll` map onto
// node:test's `before`/`after`.
declare module 'bun:test' {
  export { describe, test, beforeEach, afterEach } from 'node:test'
  export { before as beforeAll, after as afterAll } from 'node:test'
}
