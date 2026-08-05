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
import { SLUICE_LOGOUT_URL } from '../constants'

export interface SluiceLogoutRuntime {
  /** Best-effort NewAPI logout; a failure must not block leaving for Sluice. */
  logout: () => Promise<unknown>
  /** Clear local auth and cached client state. */
  clearLocal: () => void
  /** Navigate the browser to the absolute Sluice logout URL. */
  redirect: (url: string) => void
}

/**
 * Sluice SSO logout: best-effort NewAPI session revocation, then clear local
 * state and hand off to the absolute Sluice estate logout URL. The redirect is
 * absolute on purpose — returning to the ai host would silently re-authenticate.
 */
export async function runSluiceLogout(
  runtime: SluiceLogoutRuntime,
  logoutUrl: string = SLUICE_LOGOUT_URL
): Promise<void> {
  try {
    await runtime.logout()
  } catch {
    // Best-effort: still clear local state and leave for Sluice on failure.
  }
  runtime.clearLocal()
  runtime.redirect(logoutUrl)
}
