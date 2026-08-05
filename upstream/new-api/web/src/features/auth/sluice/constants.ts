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
// Deployment-level Sluice SSO integration constants.
//
// These are only active when `/api/status` reports `sso_only === true`. In that
// mode the reverse proxy (Sluice) has already authenticated the browser and
// injects the signed `X-Auth-*` headers on `POST /api/user/auth/sluice`.

// Server-side exchange endpoint. The request carries no body; Sluice injects and
// signs the identity headers at the proxy layer.
export const SLUICE_EXCHANGE_PATH = '/api/user/auth/sluice'

// Absolute Sluice estate logout URL. Must be absolute so logout leaves the ai
// host entirely; navigating to the same path on the ai host would immediately
// re-authenticate through the proxy.
export const SLUICE_LOGOUT_URL = 'https://sso.w33d.xyz/_gw/auth/logout'

// Default landing route once a session is established.
export const SLUICE_DEFAULT_REDIRECT = '/dashboard'

// Loop guard: a full-page redirect back to /sign-in (e.g. on a session-mismatch
// 401) resets module state, so the attempt budget is tracked in sessionStorage
// to survive reloads within the same tab. Auto exchanges stop once the budget is
// spent within the window; a manual retry is always allowed.
export const SLUICE_ATTEMPT_STORAGE_KEY = 'sluice_exchange_attempts'
export const SLUICE_MAX_AUTO_ATTEMPTS = 3
export const SLUICE_ATTEMPT_WINDOW_MS = 15_000
