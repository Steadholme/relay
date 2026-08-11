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

import type { PermissionCatalog } from '@/lib/admin-permissions'
import { ROLE } from '@/lib/roles'

import { transformFormDataToPayload, type UserFormValues } from '../user-form'

// Managed (SSO-governed) targets: local authority fields — password, local
// role, admin-permission matrix — are owned by the identity platform. The
// payload transform must strip them even when a stale component submits them.
// Explicit legacy-owned targets keep the pre-wire behavior bit-for-bit.

const ADMIN_FORM: UserFormValues = {
  username: 'target',
  display_name: 'Target User',
  password: 'sup3r-secret',
  role: ROLE.ADMIN,
  quota_dollars: 0,
  group: 'default',
  remark: '',
  admin_permissions: { channel: { read: true } },
}

const CATALOG: PermissionCatalog = {
  resources: [
    {
      resource: 'channel',
      label_key: 'Channel',
      actions: [{ action: 'read', label_key: 'Read', description_key: 'Read' }],
    },
  ],
  roles: [],
}

describe('transformFormDataToPayload managed-target stripping', () => {
  test('a managed target update carries no password and no permission matrix', () => {
    const payload = transformFormDataToPayload(ADMIN_FORM, 42, CATALOG, {
      targetIdentityManaged: true,
    })
    assert.equal(
      payload.password,
      undefined,
      'managed target payload must not include a local password'
    )
    assert.equal(
      payload.admin_permissions,
      undefined,
      'managed target payload must not include a local permission matrix'
    )
    // Non-authority fields still flow through.
    assert.equal(payload.username, 'target')
    assert.equal(payload.id, 42)
    assert.equal(payload.group, 'default')
  })

  test('an explicit legacy-owned target keeps password and permission matrix', () => {
    const payload = transformFormDataToPayload(ADMIN_FORM, 42, CATALOG, {
      targetIdentityManaged: false,
    })
    assert.equal(payload.password, 'sup3r-secret')
    assert.deepEqual(payload.admin_permissions, { channel: { read: true } })
  })

  test('the default path (no managed flag) keeps the pre-wire payload', () => {
    const payload = transformFormDataToPayload(ADMIN_FORM, 42, CATALOG)
    assert.equal(payload.password, 'sup3r-secret')
    assert.deepEqual(payload.admin_permissions, { channel: { read: true } })
  })

  test('create payloads are unaffected by the managed flag (no target yet)', () => {
    const payload = transformFormDataToPayload(ADMIN_FORM, undefined, CATALOG, {
      targetIdentityManaged: true,
    })
    assert.equal(payload.password, undefined)
    // Create still sends the chosen local role for the new account; the flag
    // only strips authority for EXISTING managed targets.
    assert.equal(payload.role, ROLE.ADMIN)
  })
})
