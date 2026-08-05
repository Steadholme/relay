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
import type { AuthBundle } from '@/stores/auth-store'

export interface SluiceExchangeResponse {
  success?: boolean
  message?: string
  data?: unknown
}

export type SluiceExchangeOutcome =
  | { kind: 'authenticated'; bundle: AuthBundle }
  | { kind: 'failed'; message?: string }

export interface SluiceExchangeRuntime {
  /** True when a valid session already exists; short-circuits the network call. */
  isAuthenticated: () => boolean
  /** The active bundle when already authenticated. */
  currentBundle: () => AuthBundle | null
  /** POST the exchange request and resolve with the parsed response body. */
  request: () => Promise<SluiceExchangeResponse | undefined>
  /** Validate and narrow the response payload into a login bundle. */
  parseBundle: (value: unknown) => AuthBundle | null
  /** Commit a valid bundle to the auth store. */
  acceptBundle: (bundle: AuthBundle) => void
}

/**
 * Exchange the proxy-injected Sluice identity for a NewAPI login bundle.
 *
 * The exchange is a no-op when a session already exists, so callers can invoke
 * it defensively without re-authenticating an active user.
 */
export async function runSluiceExchange(
  runtime: SluiceExchangeRuntime
): Promise<SluiceExchangeOutcome> {
  if (runtime.isAuthenticated()) {
    const existing = runtime.currentBundle()
    if (existing) return { kind: 'authenticated', bundle: existing }
  }

  let response: SluiceExchangeResponse | undefined
  try {
    response = await runtime.request()
  } catch (error: unknown) {
    return {
      kind: 'failed',
      message:
        error instanceof Error && error.message ? error.message : undefined,
    }
  }

  const bundle = runtime.parseBundle(response?.data)
  if (response?.success === true && bundle) {
    runtime.acceptBundle(bundle)
    return { kind: 'authenticated', bundle }
  }

  return {
    kind: 'failed',
    message:
      typeof response?.message === 'string' ? response.message : undefined,
  }
}

/** Whether the deployment restricts authentication to Sluice SSO. */
export function isSsoOnlyStatus(
  status: { sso_only?: unknown } | null | undefined
): boolean {
  return status?.sso_only === true
}
