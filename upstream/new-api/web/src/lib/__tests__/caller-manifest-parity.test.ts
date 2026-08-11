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
  CALLER_EXEMPTIONS,
  CALLER_MANIFEST,
  TRANSPORT_COMPUTED_ALLOWANCES,
  UNEXPOSED_BACKEND_ROUTES,
  normalizeCallerPath,
  type ArtifactRouteTable,
  type CallerBinding,
  type CallerExemption,
} from '@/lib/caller-manifest'
import {
  SCOPE_REQUIREMENTS,
  SURFACE_REQUIREMENTS,
  type SurfaceSpec,
} from '@/lib/surface-requirements'

const TEST_DIR = fileURLToPath(new URL('.', import.meta.url))
const SRC_DIR = resolve(TEST_DIR, '..', '..')
const MANIFEST_FILE = join(SRC_DIR, 'lib', 'caller-manifest.ts')
const REGISTRY_FILE = join(SRC_DIR, 'lib', 'surface-requirements.ts')
const BACKEND_PERMISSIONS_FILE = resolve(
  SRC_DIR,
  '..',
  '..',
  'router',
  'enterprise_permissions.json'
)

// ===========================================================================
// Source scanner — the test-side proof that CALLER_MANIFEST is exactly the
// set of request primitives in src/. Mirrors the generator's tokenizer:
// strings/comments are masked, primitives are api.*/authClient calls, fetch,
// SSE constructors, and DOM URL sinks (string literals resolving to a
// governed GET route).
// ===========================================================================

interface ScannedString {
  end: number
  raw: string
}

interface MaskedSource {
  masked: string
  strings: Map<number, ScannedString>
  comments: Array<[number, number]>
}

function maskCode(text: string): MaskedSource {
  const masked = text.split('')
  const strings = new Map<number, ScannedString>()
  const comments: Array<[number, number]> = []
  let i = 0
  while (i < text.length) {
    const c = text[i]
    if (c === '/' && text[i + 1] === '/') {
      let j = text.indexOf('\n', i)
      if (j === -1) j = text.length
      for (let k = i; k < j; k++) masked[k] = ' '
      comments.push([i, j])
      i = j
      continue
    }
    if (c === '/' && text[i + 1] === '*') {
      let j = text.indexOf('*/', i + 2)
      j = j === -1 ? text.length : j + 2
      for (let k = i; k < j; k++) if (masked[k] !== '\n') masked[k] = ' '
      comments.push([i, j])
      i = j
      continue
    }
    if (c === "'" || c === '"' || c === '`') {
      const quote = c
      const start = i
      let j = i + 1
      let depth = 0
      while (j < text.length) {
        const ch = text[j]
        if (ch === '\\') {
          j += 2
          continue
        }
        if (quote === '`' && ch === '$' && text[j + 1] === '{') {
          depth += 1
          j += 2
          continue
        }
        if (depth > 0) {
          if (ch === '{') depth += 1
          else if (ch === '}') depth -= 1
          j += 1
          continue
        }
        if (ch === quote) {
          j += 1
          break
        }
        j += 1
      }
      strings.set(start, { end: j, raw: text.slice(start, j) })
      for (let k = start; k < j; k++) if (masked[k] !== '\n') masked[k] = ' '
      i = j
      continue
    }
    i += 1
  }
  return { masked: masked.join(''), strings, comments }
}

const WS = new Set([' ', '\t', '\n', '\r'])

function skipGenerics(masked: string, i: number): number {
  while (i < masked.length && WS.has(masked[i])) i += 1
  if (masked[i] !== '<') return i
  let depth = 0
  let j = i
  while (j < masked.length) {
    const c = masked[j]
    if (c === '<') depth += 1
    else if (c === '>') {
      depth -= 1
      if (depth === 0) {
        j += 1
        while (j < masked.length && WS.has(masked[j])) j += 1
        return j
      }
    }
    j += 1
  }
  return i
}

type FirstArg =
  | { kind: 'literal' | 'template'; raw: string }
  | { kind: 'computed' }

function firstArg(
  text: string,
  source: MaskedSource,
  callOpen: number
): FirstArg | null {
  let i = callOpen + 1
  while (i < text.length) {
    if (WS.has(text[i])) {
      i += 1
      continue
    }
    const comment = source.comments.find(([start]) => start === i)
    if (comment) {
      i = comment[1]
      continue
    }
    break
  }
  if (i >= text.length) return null
  const str = source.strings.get(i)
  if (str) {
    return {
      kind: str.raw.startsWith('`') ? 'template' : 'literal',
      raw: str.raw,
    }
  }
  return { kind: 'computed' }
}

const CALL_RE =
  /\b(api|authClient)\s*\.\s*(get|post|put|delete|patch|request)\b/g
const FETCH_RE = /\bfetch\s*\(/g
const SSE_RE = /\bnew\s+(SSE|EventSource)\b/g
const EXPORT_RE =
  /^export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z0-9_$]+)|^export\s+default\s+(?:async\s+)?function\s+([A-Za-z0-9_$]+)/gm

function callerIdOf(text: string, offset: number): string {
  EXPORT_RE.lastIndex = 0
  let best: string | null = null
  for (const match of text.slice(0, offset).matchAll(EXPORT_RE)) {
    best = match[1] ?? match[2] ?? best
  }
  return best ?? 'MODULE'
}

const API_METHODS: Record<string, string> = {
  get: 'GET',
  post: 'POST',
  put: 'PUT',
  delete: 'DELETE',
  patch: 'PATCH',
}

interface ScannedRow {
  file: string
  line: number
  // 'request' for api/authClient/fetch/SSE calls; 'dom-sink' for URL strings
  // handed to the DOM.
  kind: 'request' | 'dom-sink'
  primitive: string
  arg: FirstArg
  caller: string
}

function scanFile(rel: string, text: string): ScannedRow[] {
  const source = maskCode(text)
  const rows: ScannedRow[] = []
  const argStarts = new Set<number>()
  const primitives: Array<{ start: number; open: number; name: string }> = []

  for (const match of source.masked.matchAll(CALL_RE)) {
    const open = skipGenerics(source.masked, match.index + match[0].length)
    if (source.masked[open] !== '(') continue
    primitives.push({
      start: match.index,
      open,
      name: `${match[1]}.${match[2]}`,
    })
  }
  for (const match of source.masked.matchAll(FETCH_RE)) {
    primitives.push({
      start: match.index,
      open: match.index + match[0].length - 1,
      name: 'fetch',
    })
  }
  for (const match of source.masked.matchAll(SSE_RE)) {
    let open = match.index + match[0].length
    while (open < source.masked.length && WS.has(source.masked[open])) open += 1
    if (source.masked[open] !== '(') continue
    primitives.push({ start: match.index, open, name: 'sse' })
  }

  const lineOf = (idx: number) => text.slice(0, idx).split('\n').length

  for (const { start, open, name } of primitives) {
    const arg = firstArg(text, source, open)
    if (!arg) continue
    if (arg.kind !== 'computed') {
      // record the string start so the sink scan skips it
      let s = open + 1
      while (s < text.length && WS.has(text[s])) s += 1
      argStarts.add(s)
    }
    rows.push({
      file: rel,
      line: lineOf(start),
      kind: 'request',
      primitive: name,
      arg,
      caller: callerIdOf(text, start),
    })
  }

  // DOM URL sinks: string literals carrying a governed absolute path that are
  // not already a call's first argument.
  for (const [start, str] of source.strings) {
    if (argStarts.has(start)) continue
    const inner = str.raw.slice(1, -1)
    if (!/^\/(api|v1|pg|internal)(\/|$)/.test(inner)) continue
    rows.push({
      file: rel,
      line: lineOf(start),
      kind: 'dom-sink',
      primitive: 'sink',
      arg: {
        kind: str.raw.startsWith('`') ? 'template' : 'literal',
        raw: str.raw,
      },
      caller: callerIdOf(text, start),
    })
  }
  return rows
}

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

interface ArtifactContract {
  route_groups: Array<{
    base_path: string
    routes: Array<{ method: string; path: string; permission: string }>
  }>
  exemptions: Array<{ method: string; path: string; reason: string }>
  machine_data_plane: Array<{ prefix: string }>
}

function loadArtifact(): {
  contract: ArtifactContract
  table: ArtifactRouteTable
} {
  const contract = JSON.parse(
    readFileSync(BACKEND_PERMISSIONS_FILE, 'utf8')
  ) as ArtifactContract
  const table: ArtifactRouteTable = {
    governed: contract.route_groups.flatMap((group) =>
      group.routes.map((route) => ({
        method: route.method.toUpperCase(),
        path: `${group.base_path}${route.path}`,
        permission: route.permission,
      }))
    ),
    exemptions: contract.exemptions.map((exemption) => ({
      method: exemption.method.toUpperCase(),
      path: exemption.path,
      reason: exemption.reason,
    })),
    machinePrefixes: contract.machine_data_plane.map((m) => m.prefix),
  }
  return { contract, table }
}

interface ResolvedRow extends ScannedRow {
  id: string
  method: string
  resolution: ReturnType<typeof normalizeCallerPath> | null
}

// resolveRow normalizes a scanned primitive to its artifact route. fetch/SSE
// rows probe GET first, then POST (the ollama stream fetch posts explicitly).
function resolveRows(
  rows: ScannedRow[],
  table: ArtifactRouteTable
): ResolvedRow[] {
  const resolved: Array<Omit<ResolvedRow, 'id'>> = []
  const idCount = new Map<string, number>()

  for (const row of rows) {
    if (row.arg.kind === 'computed') {
      resolved.push({ ...row, method: '', resolution: null })
      continue
    }
    const inner = row.arg.raw.slice(1, -1)
    const candidates =
      row.primitive === 'fetch' || row.primitive === 'sse'
        ? ['GET', 'POST']
        : row.primitive === 'sink'
          ? ['GET']
          : [API_METHODS[row.primitive.split('.')[1]] ?? 'GET']
    let method = candidates[0]
    let resolution = normalizeCallerPath(method, inner, table)
    if (
      candidates.length > 1 &&
      (resolution.type === 'unmatched' || resolution.type === 'ambiguous')
    ) {
      method = candidates[1]
      resolution = normalizeCallerPath(method, inner, table)
    }
    // Sinks only become callers when they resolve governed uniquely. Bare
    // strings carrying exemption paths are wire-protocol data (e.g. the
    // ratio-sync endpoint presets the backend fetches), not browser callers;
    // real exemption requests are scanned as api/fetch/SSE primitives.
    if (row.kind === 'dom-sink' && resolution.type !== 'governed') {
      continue
    }
    resolved.push({ ...row, method, resolution })
    if (resolution.type === 'governed' || resolution.type === 'exemption') {
      const key = `${row.file}#${row.caller}`
      idCount.set(key, (idCount.get(key) ?? 0) + 1)
    }
  }

  return resolved.map((row) => {
    const base = `${row.file}#${row.caller}`
    const countable =
      row.resolution?.type === 'governed' ||
      row.resolution?.type === 'exemption'
    const canonical =
      row.resolution?.type === 'governed' ||
      row.resolution?.type === 'exemption'
        ? row.resolution.path
        : ''
    const id =
      countable && (idCount.get(base) ?? 0) > 1
        ? `${base}:${row.method}:${canonical}`
        : base
    return { ...row, id }
  })
}

function scanAll(table: ArtifactRouteTable): ResolvedRow[] {
  const rows: ScannedRow[] = []
  for (const file of listSourceFiles(SRC_DIR)) {
    if (file === MANIFEST_FILE || file === REGISTRY_FILE) continue
    const rel = file.slice(SRC_DIR.length + 1)
    rows.push(...scanFile(rel, readFileSync(file, 'utf8')))
  }
  return resolveRows(rows, table)
}

// ===========================================================================
// Registry flattening (surface path -> spec)
// ===========================================================================

function allRegistrySurfaces(): Map<string, SurfaceSpec> {
  const map = new Map<string, SurfaceSpec>()
  const walk = (spec: SurfaceSpec, path: string) => {
    map.set(path, spec)
    for (const [name, query] of Object.entries(spec.queries ?? {})) {
      walk(query, `${path}.queries.${name}`)
    }
    for (const [name, action] of Object.entries(spec.actions ?? {})) {
      walk(action, `${path}.actions.${name}`)
    }
  }
  for (const [name, spec] of Object.entries(SURFACE_REQUIREMENTS)) {
    walk(spec, name)
  }
  for (const [name, scope] of Object.entries(SCOPE_REQUIREMENTS)) {
    walk(scope.all, `scope:${name}.all`)
    walk(scope.self, `scope:${name}.self`)
  }
  return map
}

const routeKey = (method: string, path: string) =>
  `${method.toUpperCase()} ${path}`

// ===========================================================================
// The five-way closure
// ===========================================================================

describe('caller manifest parity', () => {
  const { table } = loadArtifact()
  const scanned = scanAll(table)
  const registry = allRegistrySurfaces()

  test('A+B: manifest, exemptions, and allowances are exactly the source callers', () => {
    const manifestById = new Map<string, CallerBinding>(
      CALLER_MANIFEST.map((e) => [e.id, e])
    )
    const exemptionById = new Map<string, CallerExemption>(
      CALLER_EXEMPTIONS.map((e) => [e.id, e])
    )
    const allowanceFiles = new Set(
      TRANSPORT_COMPUTED_ALLOWANCES.map((a) => a.id.split('#')[0])
    )
    const allowanceUsed = new Set<string>()

    const problems: string[] = []
    const seenGoverned = new Set<string>()
    const seenExemptions = new Set<string>()

    for (const row of scanned) {
      if (row.arg.kind === 'computed') {
        if (!allowanceFiles.has(row.file)) {
          problems.push(
            `computed request path without transport allowance: ${row.file}:${row.line} (${row.primitive})`
          )
        } else {
          allowanceUsed.add(row.file)
        }
        continue
      }
      const resolution = row.resolution
      if (!resolution) continue
      if (resolution.type === 'governed') {
        const entry = manifestById.get(row.id)
        if (!entry) {
          problems.push(
            `governed caller missing from manifest: ${row.id} ${row.method} ${resolution.path}`
          )
          continue
        }
        seenGoverned.add(row.id)
        if (
          entry.method !== row.method ||
          entry.path !== resolution.path ||
          entry.capability !== resolution.capability ||
          entry.kind !== row.kind
        ) {
          problems.push(
            `manifest entry drift at ${row.id}: manifest ${entry.method} ${entry.path} ${entry.capability} ${entry.kind} vs source ${row.method} ${resolution.path} ${resolution.capability} ${row.kind}`
          )
        }
        continue
      }
      if (resolution.type === 'exemption') {
        const entry = exemptionById.get(row.id)
        if (!entry) {
          problems.push(
            `exempt caller missing from manifest: ${row.id} ${row.method} ${resolution.path} (${resolution.reason})`
          )
          continue
        }
        seenExemptions.add(row.id)
        if (
          entry.method !== row.method ||
          entry.path !== resolution.path ||
          entry.artifactReason !== resolution.reason
        ) {
          problems.push(
            `exemption drift at ${row.id}: manifest ${entry.method} ${entry.path} ${entry.artifactReason} vs source ${row.method} ${resolution.path} ${resolution.reason}`
          )
        }
        continue
      }
      if (resolution.type === 'machine-plane') {
        problems.push(
          `browser caller targets machine data plane ${resolution.prefix}: ${row.id}`
        )
        continue
      }
      if (resolution.type === 'ambiguous') {
        problems.push(`caller path is ambiguous: ${row.id}`)
        continue
      }
      // unmatched: only an external-service exemption may cover it
      const external = exemptionById.get(row.id)
      if (!external || external.kind !== 'external-service') {
        problems.push(
          `unregistered caller (no manifest entry, no exemption): ${row.id} ${row.method} ${row.arg.raw.slice(0, 80)}`
        )
      } else {
        seenExemptions.add(row.id)
      }
    }

    for (const entry of CALLER_MANIFEST) {
      if (!seenGoverned.has(entry.id)) {
        problems.push(`manifest entry has no source caller: ${entry.id}`)
      }
    }
    for (const entry of CALLER_EXEMPTIONS) {
      if (!seenExemptions.has(entry.id)) {
        problems.push(`exemption has no source caller: ${entry.id}`)
      }
    }
    for (const file of allowanceFiles) {
      if (!allowanceUsed.has(file)) {
        problems.push(`transport allowance is stale (no computed row): ${file}`)
      }
    }

    assert.deepEqual(problems, [], problems.join('\n'))
  })

  test('C: every manifest entry binds its capability through a claimed surface', () => {
    const problems: string[] = []
    for (const entry of CALLER_MANIFEST) {
      assert.ok(entry.surfaces.length > 0, `${entry.id} claims no surface`)
      let bound = false
      for (const surfacePath of entry.surfaces) {
        const spec = registry.get(surfacePath)
        if (!spec) {
          problems.push(`${entry.id} claims unknown surface ${surfacePath}`)
          continue
        }
        const managedKeys = new Set([
          ...(spec.managed.allOf ?? []),
          ...(spec.managed.anyOf ?? []),
        ])
        const declaresRoute = (spec.backendRoutes ?? []).some(
          (binding) =>
            binding.method.toUpperCase() === entry.method &&
            binding.path === entry.path &&
            binding.capability === entry.capability
        )
        if (declaresRoute && managedKeys.has(entry.capability)) bound = true
      }
      if (!bound) {
        problems.push(
          `${entry.id}: no claimed surface declares ${entry.method} ${entry.path} with ${entry.capability} in its managed requirement`
        )
      }
    }
    assert.deepEqual(problems, [], problems.join('\n'))
  })

  test('D: manifest routes and exemption reasons match the artifact exactly', () => {
    const governed = new Map(
      table.governed.map((r) => [routeKey(r.method, r.path), r.permission])
    )
    const exemptions = new Map(
      table.exemptions.map((r) => [routeKey(r.method, r.path), r.reason])
    )
    const problems: string[] = []
    for (const entry of CALLER_MANIFEST) {
      const permission = governed.get(routeKey(entry.method, entry.path))
      if (permission !== entry.capability) {
        problems.push(
          `${entry.id}: ${routeKey(entry.method, entry.path)} is ${permission ?? 'absent'} in the artifact, manifest says ${entry.capability}`
        )
      }
    }
    for (const entry of CALLER_EXEMPTIONS as readonly CallerExemption[]) {
      if (entry.kind === 'external-service') {
        if (entry.artifactReason !== undefined) {
          problems.push(
            `${entry.id}: external-service must not carry an artifact reason`
          )
        }
        continue
      }
      const reason = exemptions.get(routeKey(entry.method, entry.path))
      if (reason !== entry.artifactReason) {
        problems.push(
          `${entry.id}: ${routeKey(entry.method, entry.path)} exemption reason is ${reason ?? 'absent'} in the artifact, manifest says ${entry.artifactReason}`
        )
      }
    }
    for (const route of UNEXPOSED_BACKEND_ROUTES) {
      const permission = governed.get(routeKey(route.method, route.path))
      if (permission !== route.capability) {
        problems.push(
          `UNEXPOSED ${routeKey(route.method, route.path)} is ${permission ?? 'absent'} in the artifact`
        )
      }
    }
    assert.deepEqual(problems, [], problems.join('\n'))
  })

  test("E1: every surface's declared backendRoutes equal its claiming callers' routes", () => {
    const claimed = new Map<string, Set<string>>()
    for (const entry of CALLER_MANIFEST) {
      for (const surfacePath of entry.surfaces) {
        if (!claimed.has(surfacePath)) claimed.set(surfacePath, new Set())
        claimed.get(surfacePath)?.add(routeKey(entry.method, entry.path))
      }
    }
    const problems: string[] = []
    for (const [surfacePath, spec] of registry) {
      const declared = new Set(
        (spec.backendRoutes ?? []).map((b) => routeKey(b.method, b.path))
      )
      const got = claimed.get(surfacePath) ?? new Set<string>()
      if (spec.backendRoutes === undefined) {
        if (got.size > 0) {
          problems.push(
            `${surfacePath} has claiming callers but declares no backendRoutes: ${[...got].join(', ')}`
          )
        }
        continue
      }
      const missing = [...declared].filter((key) => !got.has(key))
      const extra = [...got].filter((key) => !declared.has(key))
      if (missing.length || extra.length) {
        problems.push(
          `${surfacePath}: declared-not-claimed [${missing.join(', ')}] claimed-not-declared [${extra.join(', ')}]`
        )
      }
    }
    assert.deepEqual(problems, [], problems.join('\n'))
  })

  test('E2: artifact routes partition exactly into manifest callers plus UNEXPOSED', () => {
    const bound = new Set(
      CALLER_MANIFEST.map((entry) => routeKey(entry.method, entry.path))
    )
    const unexposed = new Set(
      UNEXPOSED_BACKEND_ROUTES.map((route) =>
        routeKey(route.method, route.path)
      )
    )
    const problems: string[] = []
    for (const route of table.governed) {
      const key = routeKey(route.method, route.path)
      if (bound.has(key) && unexposed.has(key)) {
        problems.push(`${key} is both caller-bound and unexposed`)
      }
      if (!bound.has(key) && !unexposed.has(key)) {
        problems.push(
          `${key} (${route.permission}) has no caller and is not declared UNEXPOSED`
        )
      }
    }
    for (const key of unexposed) {
      if (!table.governed.some((r) => routeKey(r.method, r.path) === key)) {
        problems.push(`UNEXPOSED ${key} does not exist in the artifact`)
      }
    }
    assert.deepEqual(problems, [], problems.join('\n'))
  })

  test('manifest ids are unique and capabilities stay in the newapi namespace', () => {
    const ids = new Set<string>()
    for (const entry of [...CALLER_MANIFEST, ...CALLER_EXEMPTIONS]) {
      assert.ok(!ids.has(entry.id), `duplicate caller id ${entry.id}`)
      ids.add(entry.id)
    }
    for (const entry of CALLER_MANIFEST) {
      assert.match(entry.capability, /^newapi\./, entry.id)
    }
  })
})

// ===========================================================================
// normalizeCallerPath units — the canonicalization ladder
// ===========================================================================

describe('normalizeCallerPath', () => {
  const table: ArtifactRouteTable = {
    governed: [
      { method: 'GET', path: '/api/log/', permission: 'newapi.log.read' },
      {
        method: 'GET',
        path: '/api/user/:id',
        permission: 'newapi.user.admin-read',
      },
      {
        method: 'POST',
        path: '/api/user/checkin',
        permission: 'newapi.checkin.write',
      },
      {
        method: 'GET',
        path: '/api/models',
        permission: 'newapi.model.catalog-read',
      },
      {
        method: 'GET',
        path: '/api/models/',
        permission: 'newapi.model.metadata-read',
      },
      { method: 'GET', path: '/api/dup/:a', permission: 'newapi.dup.one' },
      { method: 'GET', path: '/api/dup/:b', permission: 'newapi.dup.two' },
    ],
    exemptions: [
      { method: 'GET', path: '/api/status', reason: 'public-status' },
    ],
    machinePrefixes: ['/v1/', '/:mode/mj/'],
  }

  test('strips query and hash before matching', () => {
    assert.deepEqual(
      normalizeCallerPath('GET', '/api/log?p=1&page_size=20', table),
      {
        type: 'governed',
        path: '/api/log/',
        capability: 'newapi.log.read',
      }
    )
    assert.deepEqual(normalizeCallerPath('GET', '/api/log#frag', table), {
      type: 'governed',
      path: '/api/log/',
      capability: 'newapi.log.read',
    })
  })

  test('adopts artifact param names for full-segment template holes', () => {
    assert.deepEqual(normalizeCallerPath('GET', '/api/user/${userId}', table), {
      type: 'governed',
      path: '/api/user/:id',
      capability: 'newapi.user.admin-read',
    })
  })

  test('cuts query/suffix template holes', () => {
    assert.deepEqual(
      normalizeCallerPath(
        'POST',
        "/api/user/checkin${turnstileToken ? `?turnstile=${encodeURIComponent(turnstileToken)}` : ''}",
        table
      ),
      {
        type: 'governed',
        path: '/api/user/checkin',
        capability: 'newapi.checkin.write',
      }
    )
  })

  test('toggles the trailing slash to find the unique route', () => {
    const result = normalizeCallerPath('GET', '/api/log', table)
    assert.deepEqual(result, {
      type: 'governed',
      path: '/api/log/',
      capability: 'newapi.log.read',
    })
  })

  test('byte-exact match wins over param-shaped neighbors', () => {
    // /api/models and /api/models/ are distinct artifact routes; a param-free
    // caller must land byte-exact, never on the toggled sibling by accident.
    assert.deepEqual(normalizeCallerPath('GET', '/api/models', table), {
      type: 'governed',
      path: '/api/models',
      capability: 'newapi.model.catalog-read',
    })
    assert.deepEqual(normalizeCallerPath('GET', '/api/models/', table), {
      type: 'governed',
      path: '/api/models/',
      capability: 'newapi.model.metadata-read',
    })
  })

  test('multiple same-level candidates fail as ambiguous', () => {
    const result = normalizeCallerPath('GET', '/api/dup/${x}', table)
    assert.equal(result.type, 'ambiguous')
  })

  test('no candidate fails as unmatched', () => {
    assert.deepEqual(
      normalizeCallerPath('GET', '/api/definitely-not-a-route', table),
      {
        type: 'unmatched',
      }
    )
  })

  test('machine data plane prefixes reject browser callers', () => {
    assert.deepEqual(
      normalizeCallerPath('POST', '/v1/chat/completions', table),
      {
        type: 'machine-plane',
        prefix: '/v1/',
      }
    )
  })

  test('exemptions resolve through the same ladder', () => {
    assert.deepEqual(normalizeCallerPath('GET', '/api/status', table), {
      type: 'exemption',
      path: '/api/status',
      reason: 'public-status',
    })
  })
})
