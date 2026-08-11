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
import { useEffect, useRef, type ReactNode } from 'react'

type ErrorPageProps = {
  code: string
  title: string
  description: ReactNode
  actions: ReactNode
}

export function ErrorPage(props: ErrorPageProps) {
  const headingRef = useRef<HTMLHeadingElement>(null)

  // Move focus to the heading on route entry so screen readers announce the
  // status exactly once; no aria-live region is needed for static content.
  useEffect(() => {
    headingRef.current?.focus()
  }, [])

  return (
    <main className='h-svh w-full'>
      <div className='m-auto flex h-full w-full flex-col items-center justify-center gap-2 px-4'>
        <h1
          ref={headingRef}
          tabIndex={-1}
          className='flex flex-col items-center'
        >
          <span className='text-[7rem] leading-tight font-bold'>
            {props.code}
          </span>
          <span className='text-base font-medium'>{props.title}</span>
        </h1>
        <p className='text-muted-foreground text-center'>{props.description}</p>
        <div className='mt-6 flex flex-wrap justify-center gap-4'>
          {props.actions}
        </div>
      </div>
    </main>
  )
}
