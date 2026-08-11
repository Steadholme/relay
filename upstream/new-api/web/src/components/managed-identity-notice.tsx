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
import { Info } from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { cn } from '@/lib/utils'

type ManagedIdentityNoticeProps = {
  className?: string
}

// Shown wherever a managed (SSO-governed) identity would otherwise see local
// credential or local-authority controls. The notice is display-only: it never
// drives an authorization decision, and the copy never names capability keys,
// roles, or packages.
export function ManagedIdentityNotice(props: ManagedIdentityNoticeProps) {
  const { t } = useTranslation()

  return (
    <div
      role='note'
      className={cn(
        'text-muted-foreground flex items-start gap-2 rounded-md border border-dashed p-3 text-xs',
        props.className
      )}
    >
      <Info className='mt-0.5 size-3.5 shrink-0' aria-hidden='true' />
      <p>
        {t(
          "This account is managed by your organization's identity platform. Its role and permissions are governed there and cannot be edited here."
        )}
      </p>
    </div>
  )
}
