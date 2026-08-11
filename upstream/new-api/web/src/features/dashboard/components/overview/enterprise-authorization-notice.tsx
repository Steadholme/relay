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
import { ShieldAlert, ShieldX } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import {
  Card,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { IconBadge } from '@/components/ui/icon-badge'
import { useEnterpriseProjection } from '@/lib/use-enterprise-capabilities'

// A restrained treatment for a managed session whose governed access could not
// be refreshed (stale) or verified (invalid). It renders next to the operator
// surface only, stays informational rather than alarming, and deliberately
// reveals no resource, role, or capability names — nothing is disclosed to a
// user who never held the underlying permission.
export function EnterpriseAuthorizationNotice() {
  const { t } = useTranslation()
  const projection = useEnterpriseProjection()
  const status = projection?.status

  if (status !== 'stale' && status !== 'invalid') {
    return null
  }

  const isInvalid = status === 'invalid'

  return (
    <Card size='sm' role='status' aria-live='polite' className='shadow-xs'>
      <CardHeader>
        <div className='flex min-w-0 items-center gap-2'>
          <IconBadge tone={isInvalid ? 'destructive' : 'warning'} size='sm'>
            {isInvalid ? <ShieldX /> : <ShieldAlert />}
          </IconBadge>
          <CardTitle className='truncate'>
            {t('Administrative access needs revalidation')}
          </CardTitle>
        </div>
        <CardDescription>
          {isInvalid
            ? t(
                'Your governed access could not be verified and is withheld for now. It returns once the directory confirms your access.'
              )
            : t(
                'Your governed access could not be refreshed and is paused for now. It returns once the directory reconnects.'
              )}
        </CardDescription>
      </CardHeader>
    </Card>
  )
}
