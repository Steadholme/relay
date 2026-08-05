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
export {
  SLUICE_DEFAULT_REDIRECT,
  SLUICE_EXCHANGE_PATH,
  SLUICE_LOGOUT_URL,
} from './constants'
export {
  ensureSluiceSession,
  getSsoOnly,
  loadSsoOnly,
  type SluiceEnsureOutcome,
} from './bootstrap'
export {
  isSsoOnlyStatus,
  runSluiceExchange,
  type SluiceExchangeOutcome,
  type SluiceExchangeResponse,
  type SluiceExchangeRuntime,
} from './lib/exchange'
export { runSluiceLogout, type SluiceLogoutRuntime } from './lib/logout'
export { useSluiceStore } from './store'
export { SluiceSignIn } from './components/sluice-sign-in'
export { SluiceAuthPanel } from './components/sluice-auth-panel'
