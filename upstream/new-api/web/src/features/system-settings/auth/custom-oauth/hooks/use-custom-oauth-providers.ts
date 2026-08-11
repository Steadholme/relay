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
import { useQuery } from '@tanstack/react-query'

import { useSurfaceAllowed } from '@/hooks/use-route-access'
import { SURFACE_REQUIREMENTS } from '@/lib/surface-requirements'

import { getCustomOAuthProviders } from '../api'

export function useCustomOAuthProviders() {
  const canReadProviders = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.systemSettingsOAuth
  )
  return useQuery({
    queryKey: ['custom-oauth-providers'],
    queryFn: async () => {
      const res = await getCustomOAuthProviders()
      return res.data ?? []
    },
    enabled: canReadProviders,
  })
}
