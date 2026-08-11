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
import { ExternalLink } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import { ErrorPage } from '@/features/errors/error-page'
import { ACCESS_REQUEST_URL } from '@/lib/access-governance'
import { clearAuthentication, refreshAuthentication } from '@/lib/auth-session'
import { useAuthStore } from '@/stores/auth-store'

// GovernedAccessError is the 503-semantic page for managed sessions whose
// authority cannot be evaluated: the projection is missing, stale, invalid,
// or expired, or the backend never declared an authorization mode. It is NOT
// a no-permission page — an explicit managed deny lands on /403 instead. The
// copy stays free of capability keys, role names, package names, and policy
// evidence.
export function GovernedAccessError() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const authorizationMode = useAuthStore(
    (state) => state.auth.authorizationMode
  )
  const projection = useAuthStore((state) => state.auth.enterprise)

  const expired =
    projection?.status === 'ready' &&
    projection.expires_at !== null &&
    projection.expires_at <= Math.floor(Date.now() / 1000)

  let description: string
  if (projection?.status === 'missing') {
    description = t(
      'Your administrative access is being provisioned. This usually resolves on its own in a few moments.'
    )
  } else if (projection?.status === 'stale' || expired) {
    description = t(
      'Your administrative access is paused for now. Try again, or sign in again to refresh it.'
    )
  } else if (
    projection?.status === 'invalid' ||
    authorizationMode !== 'managed'
  ) {
    description = t(
      'Your administrative access could not be verified. Sign in again to refresh it.'
    )
  } else {
    description = t(
      'Your administrative access is temporarily unavailable. Try again, or sign in again to refresh it.'
    )
  }

  const handleRetry = () => {
    void refreshAuthentication().finally(() => window.location.reload())
  }

  const handleSignInAgain = () => {
    clearAuthentication(false)
    void navigate({ to: '/sign-in', replace: true })
  }

  return (
    <ErrorPage
      code='503'
      title={t('Administrative access temporarily unavailable')}
      description={description}
      actions={
        <>
          <Button onClick={handleRetry}>{t('Try again')}</Button>
          <Button variant='outline' onClick={handleSignInAgain}>
            {t('Sign in again')}
          </Button>
          <Button variant='outline' onClick={() => navigate({ to: '/' })}>
            {t('Back to Home')}
          </Button>
          <Button
            variant='outline'
            render={
              <a
                href={ACCESS_REQUEST_URL}
                target='_blank'
                rel='noopener noreferrer'
              />
            }
          >
            <ExternalLink data-icon='inline-start' />
            {t('Request access')}
            <span className='sr-only'>{t('(opens in a new tab)')}</span>
          </Button>
        </>
      }
    />
  )
}
