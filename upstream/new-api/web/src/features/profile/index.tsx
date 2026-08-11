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
import { Main } from '@/components/layout'
import { ManagedIdentityNotice } from '@/components/managed-identity-notice'
import {
  CardStaggerContainer,
  CardStaggerItem,
} from '@/components/page-transition'
import {
  useIsManagedSession,
  useSurfaceAllowed,
} from '@/hooks/use-route-access'
import { useStatus } from '@/hooks/use-status'
import { SURFACE_REQUIREMENTS } from '@/lib/surface-requirements'
import { useAuthStore } from '@/stores/auth-store'

import { CheckinCalendarCard } from './components/checkin-calendar-card'
import { LanguagePreferencesCard } from './components/language-preferences-card'
import { LoginSessionsCard } from './components/login-sessions-card'
import { PasskeyCard } from './components/passkey-card'
import { ProfileHeader } from './components/profile-header'
import { ProfileSecurityCard } from './components/profile-security-card'
import { ProfileSettingsCard } from './components/profile-settings-card'
import { SidebarModulesCard } from './components/sidebar-modules-card'
import { TwoFACard } from './components/two-fa-card'
import { useProfile } from './hooks'

export function Profile() {
  const { profile, loading, refreshProfile } = useProfile()
  const { status } = useStatus()
  const permissions = useAuthStore((s) => s.auth.user?.permissions)
  // Managed identities own password / sessions / passkeys / 2FA / bindings in
  // the identity platform; those blocks are legacy-only surfaces, so managed
  // sessions never mount them — even with every capability granted.
  const isManaged = useIsManagedSession()
  const canUseProfileSecurity = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.profileSecurity
  )
  const canReadSessions = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.profileSecurity.queries.sessions
  )
  const canUsePasskey = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.profileSecurity.queries.passkeyStatus
  )
  const canUseTwoFA = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.profileSecurity.queries.twoFAStatus
  )
  const canReadCheckin = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.profile.queries.checkin
  )
  // Sidebar modules persist through PUT /api/user/self: the legacy
  // sidebar_settings flag alone never enables the editor for a managed
  // session — the exact self-write capability is required too.
  const canWriteSelf = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.profile.actions.selfWrite
  )

  const checkinEnabled = status?.checkin_enabled === true
  const turnstileEnabled = !!(
    status?.turnstile_check && status?.turnstile_site_key
  )
  const turnstileSiteKey = status?.turnstile_site_key || ''
  const canConfigureSidebar =
    permissions?.sidebar_settings !== false && canWriteSelf

  return (
    <Main>
      <div className='min-h-0 flex-1 overflow-auto px-3 py-3 sm:px-4 sm:py-6'>
        <CardStaggerContainer className='mx-auto flex w-full max-w-7xl flex-col gap-4 sm:gap-6'>
          <CardStaggerItem>
            <ProfileHeader profile={profile} loading={loading} />
          </CardStaggerItem>

          {isManaged && (
            <CardStaggerItem>
              <ManagedIdentityNotice />
            </CardStaggerItem>
          )}

          <CardStaggerItem>
            <div className='grid gap-4 sm:gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(360px,0.46fr)] xl:items-start'>
              <div className='space-y-4 sm:space-y-6'>
                <ProfileSettingsCard
                  profile={profile}
                  loading={loading}
                  onProfileUpdate={refreshProfile}
                />
                <LanguagePreferencesCard
                  profile={profile}
                  onProfileUpdate={refreshProfile}
                />
                {canUseProfileSecurity && (
                  <ProfileSecurityCard profile={profile} loading={loading} />
                )}
                {canReadSessions && <LoginSessionsCard />}
              </div>

              <div className='space-y-4 sm:space-y-6 xl:sticky xl:top-6'>
                {checkinEnabled && canReadCheckin && (
                  <CheckinCalendarCard
                    checkinEnabled={checkinEnabled}
                    turnstileEnabled={turnstileEnabled}
                    turnstileSiteKey={turnstileSiteKey}
                  />
                )}
                {canConfigureSidebar && <SidebarModulesCard />}
                {canUsePasskey && <PasskeyCard loading={loading} />}
                {canUseTwoFA && <TwoFACard loading={loading} />}
              </div>
            </div>
          </CardStaggerItem>
        </CardStaggerContainer>
      </div>
    </Main>
  )
}
