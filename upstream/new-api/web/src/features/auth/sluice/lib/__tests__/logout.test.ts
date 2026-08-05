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
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { SLUICE_LOGOUT_URL } from '../../constants'
import { runSluiceLogout } from '../logout'

describe('runSluiceLogout', () => {
  test('signs out, clears local state, then redirects to the absolute Sluice URL', async () => {
    const order: string[] = []
    let redirectedTo: string | null = null

    await runSluiceLogout({
      logout: async () => {
        order.push('logout')
        return { success: true }
      },
      clearLocal: () => order.push('clear'),
      redirect: (url) => {
        order.push('redirect')
        redirectedTo = url
      },
    })

    assert.deepEqual(order, ['logout', 'clear', 'redirect'])
    assert.equal(redirectedTo, SLUICE_LOGOUT_URL)
    assert.equal(redirectedTo, 'https://sso.w33d.xyz/_gw/auth/logout')
  })

  test('still clears and redirects when the NewAPI logout fails', async () => {
    let cleared = false
    let redirectedTo: string | null = null

    await runSluiceLogout({
      logout: async () => {
        throw new Error('logout unavailable')
      },
      clearLocal: () => {
        cleared = true
      },
      redirect: (url) => {
        redirectedTo = url
      },
    })

    assert.equal(cleared, true)
    assert.equal(redirectedTo, SLUICE_LOGOUT_URL)
  })
})
