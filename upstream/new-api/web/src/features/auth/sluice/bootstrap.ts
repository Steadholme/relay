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
import { applyAuthBundle, getStatus, isAuthBundle } from '@/lib/api'
import { useAuthStore, type AuthBundle } from '@/stores/auth-store'

import { requestSluiceExchange } from './api'
import {
  SLUICE_ATTEMPT_STORAGE_KEY,
  SLUICE_ATTEMPT_WINDOW_MS,
  SLUICE_MAX_AUTO_ATTEMPTS,
} from './constants'
import {
  isSsoOnlyStatus,
  runSluiceExchange,
  type SluiceExchangeOutcome,
} from './lib/exchange'
import { useSluiceStore } from './store'

// ---------------------------------------------------------------------------
// sso_only resolution
// ---------------------------------------------------------------------------

let ssoOnlyCache: boolean | null = null
let ssoOnlyPromise: Promise<boolean> | null = null

function readSsoOnlyFromStorage(): boolean {
  try {
    if (typeof window === 'undefined') return false
    const raw = window.localStorage.getItem('status')
    if (!raw) return false
    return isSsoOnlyStatus(JSON.parse(raw) as { sso_only?: unknown })
  } catch {
    return false
  }
}

/** Synchronous best-effort read for render-time decisions. */
export function getSsoOnly(): boolean {
  if (ssoOnlyCache !== null) return ssoOnlyCache
  return readSsoOnlyFromStorage()
}

/** Resolve `sso_only` from `/api/status` once and publish it to the store. */
export function loadSsoOnly(): Promise<boolean> {
  if (ssoOnlyCache !== null) return Promise.resolve(ssoOnlyCache)
  if (!ssoOnlyPromise) {
    ssoOnlyPromise = getStatus()
      .then((status) => {
        const value = isSsoOnlyStatus(status as { sso_only?: unknown } | null)
        ssoOnlyCache = value
        useSluiceStore.getState().setSsoOnly(value)
        return value
      })
      .catch(() => {
        const fallback = readSsoOnlyFromStorage()
        useSluiceStore.getState().setSsoOnly(fallback)
        return fallback
      })
      .finally(() => {
        ssoOnlyPromise = null
      })
  }
  return ssoOnlyPromise
}

// ---------------------------------------------------------------------------
// Loop guard
//
// A session-mismatch 401 triggers a full-page redirect back to /sign-in, which
// resets module state. The attempt budget therefore lives in sessionStorage and
// expires by time window rather than by success, so a "succeeds then is
// immediately rejected" cycle still converges to the error screen.
// ---------------------------------------------------------------------------

function recentAttemptCount(now: number): number {
  try {
    if (typeof window === 'undefined') return 0
    const raw = window.sessionStorage.getItem(SLUICE_ATTEMPT_STORAGE_KEY)
    if (!raw) return 0
    const parsed = JSON.parse(raw) as unknown
    if (!Array.isArray(parsed)) return 0
    return parsed.filter(
      (stamp) =>
        typeof stamp === 'number' && now - stamp < SLUICE_ATTEMPT_WINDOW_MS
    ).length
  } catch {
    return 0
  }
}

function recordAttempt(now: number): void {
  try {
    if (typeof window === 'undefined') return
    const raw = window.sessionStorage.getItem(SLUICE_ATTEMPT_STORAGE_KEY)
    const parsed = raw ? (JSON.parse(raw) as unknown) : []
    const stamps = (Array.isArray(parsed) ? parsed : []).filter(
      (stamp): stamp is number =>
        typeof stamp === 'number' && now - stamp < SLUICE_ATTEMPT_WINDOW_MS
    )
    stamps.push(now)
    window.sessionStorage.setItem(
      SLUICE_ATTEMPT_STORAGE_KEY,
      JSON.stringify(stamps)
    )
  } catch {
    // sessionStorage may be unavailable; in-memory guards still apply.
  }
}

// ---------------------------------------------------------------------------
// Exchange orchestration
// ---------------------------------------------------------------------------

let exchangePromise: Promise<SluiceExchangeOutcome> | null = null
let lastAutoOutcome: SluiceExchangeOutcome | null = null

export type SluiceEnsureOutcome = SluiceExchangeOutcome | { kind: 'skipped' }

interface EnsureOptions {
  /** Manual retry: ignore the loop guard and the cached auto outcome. */
  force?: boolean
}

function isAuthenticated(): boolean {
  const { auth } = useAuthStore.getState()
  return Boolean(auth.user && auth.accessToken)
}

function currentBundle(): AuthBundle | null {
  const { auth } = useAuthStore.getState()
  if (
    !auth.user ||
    !auth.accessToken ||
    !auth.accessExpiresAt ||
    !auth.session ||
    !auth.authorizationMode
  ) {
    // A stored session without a declared authorization mode is not a valid
    // bundle: fall through to a fresh, strictly validated exchange.
    return null
  }
  return {
    access_token: auth.accessToken,
    token_type: 'Bearer',
    access_expires_at: auth.accessExpiresAt,
    authorization_mode: auth.authorizationMode,
    user: auth.user,
    session: auth.session,
  }
}

async function performExchange(): Promise<SluiceExchangeOutcome> {
  const store = useSluiceStore.getState()
  store.setPhase('exchanging')
  store.setError(null)
  recordAttempt(Date.now())

  const outcome = await runSluiceExchange({
    isAuthenticated,
    currentBundle,
    request: requestSluiceExchange,
    parseBundle: (value) => (isAuthBundle(value) ? value : null),
    acceptBundle: (bundle) => applyAuthBundle(bundle),
  })

  const next = useSluiceStore.getState()
  if (outcome.kind === 'authenticated') {
    next.setPhase('idle')
    next.setError(null)
  } else {
    next.setPhase('error')
    next.setError(outcome.message ?? null)
  }
  return outcome
}

/**
 * Ensure a Sluice session exists in `sso_only` mode. Safe to call from every
 * navigation: a no-op for non-SSO deployments and already-authenticated users,
 * it deduplicates concurrent calls and stops auto-retrying once the loop budget
 * is spent within the window. A manual `force` retry always attempts once more.
 */
export async function ensureSluiceSession(
  options: EnsureOptions = {}
): Promise<SluiceEnsureOutcome> {
  const { force = false } = options

  if (isAuthenticated()) {
    const bundle = currentBundle()
    if (bundle) return { kind: 'authenticated', bundle }
  }

  const ssoOnly = await loadSsoOnly()
  if (!ssoOnly) return { kind: 'skipped' }

  if (exchangePromise) return exchangePromise

  if (!force) {
    if (lastAutoOutcome) return lastAutoOutcome
    if (recentAttemptCount(Date.now()) >= SLUICE_MAX_AUTO_ATTEMPTS) {
      const guarded: SluiceExchangeOutcome = { kind: 'failed' }
      lastAutoOutcome = guarded
      const store = useSluiceStore.getState()
      store.setPhase('error')
      store.setError(null)
      return guarded
    }
  }

  exchangePromise = performExchange().finally(() => {
    exchangePromise = null
  })
  const outcome = await exchangePromise
  if (!force) lastAutoOutcome = outcome
  return outcome
}
