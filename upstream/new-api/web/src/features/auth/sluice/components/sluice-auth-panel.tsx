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
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'

export interface SluiceAuthPanelProps {
  /** `loading` while an exchange is in flight, `error` when it failed. */
  state: 'loading' | 'error'
  /** Failure reason shown in the error state. */
  errorMessage?: string | null
  /** Disables the actions while a retry is in flight. */
  busy?: boolean
  /** Retry the exchange. */
  onRetry: () => void
  /** Leave for the Sluice estate logout. */
  onExit: () => void
}

/**
 * Presentational Sluice SSO panel. Deliberately renders no native credential
 * inputs — in `sso_only` mode the browser has already authenticated with the
 * proxy, so this only surfaces progress, failures, and recovery actions.
 */
export function SluiceAuthPanel({
  state,
  errorMessage,
  busy = false,
  onRetry,
  onExit,
}: SluiceAuthPanelProps) {
  const { t } = useTranslation()

  return (
    <div className='w-full space-y-6'>
      <div className='space-y-2'>
        <h2 className='text-center text-2xl font-semibold tracking-tight sm:text-left'>
          {t('Signing you in')}
        </h2>
        <p className='text-muted-foreground text-left text-sm sm:text-base'>
          {t('Completing single sign-on, this only takes a moment.')}
        </p>
      </div>

      {state === 'loading' ? (
        <div
          className='text-muted-foreground flex items-center gap-3 text-sm'
          role='status'
        >
          <Spinner className='size-5' />
          <span>{t('Connecting to single sign-on.')}</span>
        </div>
      ) : (
        <div className='space-y-4'>
          <p className='text-destructive text-sm' role='alert'>
            {errorMessage || t('We could not complete single sign-on.')}
          </p>
          <div className='flex flex-col gap-2 sm:flex-row'>
            <Button
              type='button'
              onClick={onRetry}
              disabled={busy}
              className='sm:flex-1'
            >
              {busy ? <Spinner className='mr-2 size-4' /> : null}
              {t('Try again')}
            </Button>
            <Button
              type='button'
              variant='outline'
              onClick={onExit}
              disabled={busy}
              className='sm:flex-1'
            >
              {t('Sign out')}
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}
