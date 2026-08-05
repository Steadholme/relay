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
import { useNavigate } from '@tanstack/react-router'
import { useCallback, useEffect, useState } from 'react'

import { useAuthStore } from '@/stores/auth-store'

import { AuthLayout } from '../../auth-layout'
import { sanitizeAuthRedirect } from '../../lib/auth-redirect'
import { ensureSluiceSession } from '../bootstrap'
import { SLUICE_DEFAULT_REDIRECT, SLUICE_LOGOUT_URL } from '../constants'
import { useSluiceStore } from '../store'
import { SluiceAuthPanel } from './sluice-auth-panel'

interface SluiceSignInProps {
  /** Post-login destination captured from the sign-in redirect search param. */
  redirectTo?: string
}

/**
 * SSO sign-in screen shown instead of the native form when `sso_only` is on.
 *
 * The startup exchange runs in the root loader, so reaching this screen means it
 * has not yet succeeded. It shows progress, and on failure lets the user retry
 * or leave for the Sluice estate logout — never the native login form.
 */
export function SluiceSignIn({ redirectTo }: SluiceSignInProps) {
  const navigate = useNavigate()
  const phase = useSluiceStore((state) => state.phase)
  const errorMessage = useSluiceStore((state) => state.errorMessage)
  const [busy, setBusy] = useState(false)

  const goToTarget = useCallback(() => {
    const target =
      sanitizeAuthRedirect(redirectTo, window.location.origin) ??
      SLUICE_DEFAULT_REDIRECT
    navigate({ href: target, replace: true })
  }, [navigate, redirectTo])

  const attempt = useCallback(
    async (force: boolean) => {
      setBusy(true)
      try {
        const outcome = await ensureSluiceSession({ force })
        if (outcome.kind === 'authenticated') goToTarget()
      } finally {
        setBusy(false)
      }
    },
    [goToTarget]
  )

  useEffect(() => {
    if (useAuthStore.getState().auth.user) {
      goToTarget()
      return
    }
    void attempt(false)
    // Run once on mount; deduplication lives in ensureSluiceSession.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <AuthLayout>
      <SluiceAuthPanel
        state={phase === 'error' && !busy ? 'error' : 'loading'}
        errorMessage={errorMessage}
        busy={busy}
        onRetry={() => void attempt(true)}
        onExit={() => window.location.assign(SLUICE_LOGOUT_URL)}
      />
    </AuthLayout>
  )
}
