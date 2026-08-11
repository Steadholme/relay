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
import { t } from 'i18next'

import { fetchTokenKey, getApiKeys } from '@/features/keys/api'
import { API_KEY_STATUS } from '@/features/keys/constants'
import { useSurfaceAllowed } from '@/hooks/use-route-access'
import {
  buildAccessContext,
  evaluateSurface,
} from '@/lib/enterprise-route-guard'
import { SURFACE_REQUIREMENTS } from '@/lib/surface-requirements'
import { useAuthStore } from '@/stores/auth-store'

// Chat key access resolves through the central chat surface: a managed
// session needs BOTH newapi.token.read (list keys) and newapi.token.key-view
// (reveal one); an explicit legacy session keeps the pre-wire behavior.
function chatKeyAccessAllowed(): boolean {
  const { auth } = useAuthStore.getState()
  return (
    evaluateSurface(
      SURFACE_REQUIREMENTS.chat,
      buildAccessContext(auth),
      auth.user
    ) === 'allow'
  )
}

export async function fetchActiveChatKey() {
  // Fail closed even when a caller forgets the UI gate: without the exact
  // capabilities neither the list nor the reveal request may fire.
  if (!chatKeyAccessAllowed()) {
    throw new Error(t('Your current access does not include this action.'))
  }

  const result = await getApiKeys({ p: 1, size: 50 })
  if (!result.success) {
    throw new Error(result.message || 'Failed to load API keys')
  }

  const items = result.data?.items ?? []
  const active = items.find((item) => item.status === API_KEY_STATUS.ENABLED)
  if (!active) {
    throw new Error('No enabled API keys found. Create or enable one first.')
  }

  const keyResult = await fetchTokenKey(active.id)
  if (!keyResult.success || !keyResult.data?.key) {
    throw new Error(keyResult.message || 'Failed to load API key')
  }

  return `sk-${keyResult.data.key}`
}

/**
 * Get the currently active API key for chat links
 */
export function useActiveChatKey(enabled: boolean) {
  const userId = useAuthStore((state) => state.auth.user?.id)
  // The query stays inert unless the session resolves the exact chat surface,
  // so a managed session without token read+reveal never issues the requests.
  const canUseChatKey = useSurfaceAllowed(SURFACE_REQUIREMENTS.chat)

  return useQuery({
    queryKey: ['chat-active-key', userId],
    queryFn: fetchActiveChatKey,
    enabled: enabled && canUseChatKey && Boolean(userId),
    staleTime: 5 * 60 * 1000,
    gcTime: 10 * 60 * 1000,
  })
}
