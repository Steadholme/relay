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
import { useNavigate, useRouter } from '@tanstack/react-router'
import { ExternalLink } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import { ErrorPage } from '@/features/errors/error-page'
import { ACCESS_REQUEST_URL } from '@/lib/access-governance'

export function ForbiddenError() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { history } = useRouter()
  return (
    <ErrorPage
      code='403'
      title={t('Access Forbidden')}
      description={
        <>
          {t('Your current account has not been granted access to this page.')}{' '}
          <br />
          {t('You can request access through the access console.')}
        </>
      }
      actions={
        <>
          <Button variant='outline' onClick={() => history.go(-1)}>
            {t('Go Back')}
          </Button>
          <Button variant='outline' onClick={() => navigate({ to: '/' })}>
            {t('Back to Home')}
          </Button>
          <Button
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
