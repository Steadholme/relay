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
import { ExternalLink } from 'lucide-react'
import { useId, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'

import { ACCESS_REQUEST_URL } from '@/lib/access-governance'

type WriteActionGateProps = {
  // Whether the session may perform the wrapped write action.
  allowed: boolean
  children: ReactNode
}

// WriteActionGate implements the Disabled pattern for read-held /
// write-missing forms: the control stays visible but inert (aria-disabled,
// never the `disabled` attribute, removed from tab order via `inert`), with a
// neutral explanation and a Request access entry next to it. The copy never
// names capability keys, roles, or packages.
//
// Use this ONLY when the user can read the form but lacks the write
// capability. Everything else (navigation, destructive actions, secrets)
// stays Hidden.
export function WriteActionGate(props: WriteActionGateProps) {
  const { t } = useTranslation()
  const noteId = useId()

  if (props.allowed) {
    return props.children
  }

  return (
    <div className='flex flex-col gap-1.5'>
      <div
        aria-disabled='true'
        aria-describedby={noteId}
        inert
        className='pointer-events-none opacity-60 select-none'
      >
        {props.children}
      </div>
      <p id={noteId} className='text-muted-foreground text-xs'>
        {t('Your current access does not include this action.')}{' '}
        <a
          href={ACCESS_REQUEST_URL}
          target='_blank'
          rel='noopener noreferrer'
          className='underline-offset-4 hover:underline'
        >
          {t('Request access')}
          <span className='sr-only'>{t('(opens in a new tab)')}</span>
          <ExternalLink
            className='ml-0.5 inline-block size-3 align-[-0.125em]'
            aria-hidden='true'
          />
        </a>
      </p>
    </div>
  )
}
