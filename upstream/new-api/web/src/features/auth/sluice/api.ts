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
import { api } from '@/lib/api'

import { SLUICE_EXCHANGE_PATH } from './constants'
import type { SluiceExchangeResponse } from './lib/exchange'

/**
 * Exchange the proxy-injected Sluice identity for a NewAPI login bundle.
 *
 * No request body is sent — Sluice injects and signs the `X-Auth-*` headers at
 * the proxy layer. Auth refresh and the global error handler are skipped so a
 * failed exchange surfaces through the SSO screen instead of a toast/redirect.
 */
export async function requestSluiceExchange(): Promise<SluiceExchangeResponse> {
  const res = await api.post(SLUICE_EXCHANGE_PATH, undefined, {
    skipAuthRefresh: true,
    skipErrorHandler: true,
    skipBusinessError: true,
  })
  return res.data as SluiceExchangeResponse
}
