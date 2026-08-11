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
import { ExternalLink, KeyRound, ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { IconBadge } from '@/components/ui/icon-badge'
import { useSurfaceAllowed } from '@/hooks/use-route-access'
import { SURFACE_REQUIREMENTS } from '@/lib/surface-requirements'

const CPA_CONSOLE_URL = 'https://cpa.w33d.xyz'

// Entry to the CPA operator console is gated on the managed capability
// projection via the surface registry (cpa.console.enter) — never from local
// role, group, username, Root, or the legacy infra_admin flag.
export function OperatorConsoleCard() {
  const { t } = useTranslation()
  const canEnterCpaConsole = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.integrations.actions.cpaConsole
  )

  if (!canEnterCpaConsole) {
    return null
  }

  return (
    <Card size='sm' className='shadow-xs'>
      <CardHeader>
        <div className='flex min-w-0 items-center gap-2'>
          <IconBadge tone='info' size='sm'>
            <KeyRound />
          </IconBadge>
          <CardTitle className='truncate'>{t('CPA console')}</CardTitle>
        </div>
        <CardDescription>
          {t('Manage provider subscription credentials for the AI gateway.')}
        </CardDescription>
      </CardHeader>
      <CardContent className='flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between'>
        <p className='text-muted-foreground flex items-center gap-1.5 text-xs'>
          <ShieldCheck className='size-3.5 shrink-0' aria-hidden='true' />
          <span>{t('Requires WireGuard network access.')}</span>
        </p>
        <Button
          className='h-11 w-full sm:w-auto'
          render={
            <a
              href={CPA_CONSOLE_URL}
              target='_blank'
              rel='noopener noreferrer'
            />
          }
        >
          <ExternalLink data-icon='inline-start' />
          {t('Open CPA console')}
          <span className='sr-only'>{t('(opens in a new tab)')}</span>
        </Button>
      </CardContent>
    </Card>
  )
}
