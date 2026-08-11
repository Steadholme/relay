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
import { readdirSync, readFileSync } from 'node:fs'
import { extname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  SCOPE_REQUIREMENTS,
  SURFACE_REQUIREMENTS,
  type CapabilityRequirement,
  type SurfaceSpec,
} from '@/lib/surface-requirements'

const TEST_DIR = fileURLToPath(new URL('.', import.meta.url))
const SRC_DIR = resolve(TEST_DIR, '..', '..')
const REGISTRY_FILE = join(SRC_DIR, 'lib', 'surface-requirements.ts')
// The caller manifest quotes capability keys as route-binding data; its own
// parity suite proves every quoted key against the artifact.
const MANIFEST_FILE = join(SRC_DIR, 'lib', 'caller-manifest.ts')
// The backend-authoritative capability list for the newapi.* namespace. The
// cpa.* namespace is governed by the CPA service and projected into the
// session by the governance plane; it is intentionally not in this file.
const BACKEND_PERMISSIONS_FILE = resolve(
  SRC_DIR,
  '..',
  '..',
  'router',
  'enterprise_permissions.json'
)

const CAPABILITY_LITERAL =
  /['"`]((?:newapi|cpa)\.[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+)['"`]/

function listSourceFiles(dir: string): string[] {
  const files: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === '__tests__' || entry.name === 'node_modules') continue
      files.push(...listSourceFiles(path))
      continue
    }
    const name = entry.name
    if (!['.ts', '.tsx'].includes(extname(name))) continue
    if (name.endsWith('.test.ts') || name.endsWith('.test.tsx')) continue
    files.push(path)
  }
  return files
}

function collectRequirements(spec: SurfaceSpec): CapabilityRequirement[] {
  const requirements = [spec.managed]
  for (const nested of [
    ...Object.values(spec.queries ?? {}),
    ...Object.values(spec.actions ?? {}),
  ]) {
    requirements.push(...collectRequirements(nested))
  }
  return requirements
}

function registrySurfaces(): Array<[string, SurfaceSpec]> {
  const surfaces: Array<[string, SurfaceSpec]> =
    Object.entries(SURFACE_REQUIREMENTS)
  for (const [name, scope] of Object.entries(SCOPE_REQUIREMENTS)) {
    surfaces.push([`${name}.all`, scope.all], [`${name}.self`, scope.self])
  }
  return surfaces
}

function flattenSurfaces(
  name: string,
  spec: SurfaceSpec
): Array<[string, SurfaceSpec]> {
  const surfaces: Array<[string, SurfaceSpec]> = [[name, spec]]
  for (const [queryName, query] of Object.entries(spec.queries ?? {})) {
    surfaces.push(...flattenSurfaces(`${name}.queries.${queryName}`, query))
  }
  for (const [actionName, action] of Object.entries(spec.actions ?? {})) {
    surfaces.push(...flattenSurfaces(`${name}.actions.${actionName}`, action))
  }
  return surfaces
}

function allRegistrySurfaces(): Array<[string, SurfaceSpec]> {
  return registrySurfaces().flatMap(([name, spec]) =>
    flattenSurfaces(name, spec)
  )
}

describe('surface registry parity', () => {
  test('no bare capability string literal appears outside the registry', () => {
    const offenders: string[] = []
    for (const file of listSourceFiles(SRC_DIR)) {
      if (file === REGISTRY_FILE || file === MANIFEST_FILE) continue
      const lines = readFileSync(file, 'utf8').split('\n')
      lines.forEach((line, index) => {
        const trimmed = line.trimStart()
        // Documentation may quote a key; executable code may not.
        if (
          trimmed.startsWith('//') ||
          trimmed.startsWith('*') ||
          trimmed.startsWith('/*')
        ) {
          return
        }
        if (CAPABILITY_LITERAL.test(line)) {
          offenders.push(`${file}:${index + 1}: ${trimmed.slice(0, 120)}`)
        }
      })
    }
    assert.deepEqual(
      offenders,
      [],
      `capability keys must be declared only in surface-requirements.ts:\n${offenders.join('\n')}`
    )
  })

  test('every registry surface has a non-empty managed requirement and a legacy rule', () => {
    for (const [name, spec] of registrySurfaces()) {
      assert.ok(spec.managed, `${name} is missing a managed requirement`)
      assert.ok(spec.legacy?.kind, `${name} is missing a legacy requirement`)
      for (const requirement of collectRequirements(spec)) {
        const keys = [
          ...(requirement.allOf ?? []),
          ...(requirement.anyOf ?? []),
        ]
        assert.ok(keys.length > 0, `${name} declares an empty requirement`)
        for (const key of keys) {
          assert.match(
            key,
            /^(newapi|cpa)\.[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$/,
            `${name} references a malformed capability key: ${key}`
          )
        }
      }
    }
  })

  test('every newapi.* registry key exists in the backend permission contract', () => {
    const contract = JSON.parse(
      readFileSync(BACKEND_PERMISSIONS_FILE, 'utf8')
    ) as {
      permissions: Array<{ key: string }>
    }
    const backendKeys = new Set(contract.permissions.map((p) => p.key))

    const registryKeys = new Set<string>()
    for (const [, spec] of registrySurfaces()) {
      for (const requirement of collectRequirements(spec)) {
        for (const key of [
          ...(requirement.allOf ?? []),
          ...(requirement.anyOf ?? []),
        ]) {
          registryKeys.add(key)
        }
      }
    }

    const unknown = [...registryKeys].filter(
      (key) => key.startsWith('newapi.') && !backendKeys.has(key)
    )
    assert.deepEqual(
      unknown,
      [],
      `registry keys missing from router/enterprise_permissions.json: ${unknown.join(', ')}`
    )
  })

  test('every declared frontend route binding matches the backend method/path permission', () => {
    const contract = JSON.parse(
      readFileSync(BACKEND_PERMISSIONS_FILE, 'utf8')
    ) as {
      route_groups: Array<{
        base_path: string
        routes: Array<{ method: string; path: string; permission: string }>
      }>
    }

    const backendRoutes = new Map<string, string>()
    for (const group of contract.route_groups) {
      for (const backendRoute of group.routes) {
        const routeKey = `${backendRoute.method.toUpperCase()} ${group.base_path}${backendRoute.path}`
        assert.equal(
          backendRoutes.has(routeKey),
          false,
          `duplicate backend method/path binding: ${routeKey}`
        )
        backendRoutes.set(routeKey, backendRoute.permission)
      }
    }

    // backendRoutes are caller-owned: a surface declares them only when a real
    // browser caller binds through it (caller-manifest-parity.test.ts proves
    // declared === claimed and covers the artifact closure). Surfaces without
    // callers are affordance-only and keep just their managed gate, so this
    // test asserts binding correctness, not presence.
    for (const [surfaceName, spec] of allRegistrySurfaces()) {
      const requiredKeys = new Set([
        ...(spec.managed.allOf ?? []),
        ...(spec.managed.anyOf ?? []),
      ])

      for (const binding of spec.backendRoutes ?? []) {
        assert.ok(
          requiredKeys.has(binding.capability),
          `${surfaceName} route ${binding.method} ${binding.path} references ${binding.capability}, which is not in its managed requirement`
        )
        const routeKey = `${binding.method.toUpperCase()} ${binding.path}`
        assert.equal(
          backendRoutes.get(routeKey),
          binding.capability,
          `${surfaceName} expects ${routeKey} to require ${binding.capability}`
        )
      }
    }
  })
})
