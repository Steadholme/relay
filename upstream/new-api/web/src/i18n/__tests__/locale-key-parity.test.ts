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
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const LOCALES_DIR = fileURLToPath(new URL('../locales', import.meta.url))
const LOCALE_IDS = ['en', 'zh', 'zh-TW', 'fr', 'ru', 'ja', 'vi'] as const

// The exact rendered recovery strings of the governed error pages
// (features/errors/forbidden.tsx and governed-access-error.tsx). Every locale
// must carry a real translation for each of them — the 403/503 UX is the
// fail-closed surface a managed session lands on, so a missing key would
// render raw English or an empty slot in an already-degraded moment.
const GOVERNED_RECOVERY_KEYS = [
  'Access Forbidden',
  'Your current account has not been granted access to this page.',
  'You can request access through the access console.',
  'Go Back',
  'Back to Home',
  'Request access',
  '(opens in a new tab)',
  'Administrative access temporarily unavailable',
  'Your administrative access is being provisioned. This usually resolves on its own in a few moments.',
  'Your administrative access is paused for now. Try again, or sign in again to refresh it.',
  'Your administrative access could not be verified. Sign in again to refresh it.',
  'Your administrative access is temporarily unavailable. Try again, or sign in again to refresh it.',
  'Try again',
  'Sign in again',
] as const

// First-iteration alternates the final components no longer render; they must
// not linger as dead entries.
const OBSOLETE_KEYS = [
  "You don't have permission to access this page.",
  'Contact your administrator to request access.',
] as const

function loadLocale(locale: string): Record<string, unknown> {
  const raw = readFileSync(join(LOCALES_DIR, `${locale}.json`), 'utf8')
  const parsed = JSON.parse(raw) as { translation?: Record<string, unknown> }
  assert.ok(
    parsed.translation && typeof parsed.translation === 'object',
    `${locale}.json must nest strings under "translation"`
  )
  return parsed.translation
}

describe('locale key parity', () => {
  test('every locale carries the exact governed recovery strings', () => {
    for (const locale of LOCALE_IDS) {
      const translation = loadLocale(locale)
      for (const key of GOVERNED_RECOVERY_KEYS) {
        const value = translation[key]
        assert.equal(
          typeof value,
          'string',
          `${locale}: missing governed recovery key "${key}"`
        )
        assert.ok(
          (value as string).trim().length > 0,
          `${locale}: empty governed recovery value for "${key}"`
        )
      }
    }
  })

  test('non-English locales translate the governed recovery strings', () => {
    for (const locale of LOCALE_IDS) {
      if (locale === 'en') continue
      const translation = loadLocale(locale)
      for (const key of GOVERNED_RECOVERY_KEYS) {
        // A value identical to the English source key is an untranslated
        // fallback, not a translation.
        assert.notEqual(
          translation[key],
          key,
          `${locale}: untranslated governed recovery string "${key}"`
        )
      }
    }
  })

  test('obsolete alternate error keys are gone from every locale', () => {
    for (const locale of LOCALE_IDS) {
      const translation = loadLocale(locale)
      for (const key of OBSOLETE_KEYS) {
        assert.equal(
          translation[key],
          undefined,
          `${locale}: obsolete key "${key}" still present`
        )
      }
    }
  })
})
