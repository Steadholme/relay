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
/* eslint-disable react-refresh/only-export-components */
import { createContext, useContext, useState, type ReactNode } from 'react'

import { useScopeAccess, useSurfaceAllowed } from '@/hooks/use-route-access'
import {
  SCOPE_REQUIREMENTS,
  SURFACE_REQUIREMENTS,
  type ScopeSpec,
} from '@/lib/surface-requirements'

import type { ChannelAffinityInfo, LogCategory } from '../types'

export type LogsViewScope = 'all' | 'self'

// Per-category all/self data scopes. Managed sessions resolve these against
// the capability projection (e.g. newapi.log.read vs newapi.log.self-read);
// legacy sessions resolve all-scope to role >= ADMIN, preserving the pre-wire
// behavior exactly.
const LOG_CATEGORY_SCOPES: Record<LogCategory, ScopeSpec> = {
  common: SCOPE_REQUIREMENTS.usageLogs,
  drawing: SCOPE_REQUIREMENTS.midjourneyLogs,
  task: SCOPE_REQUIREMENTS.taskLogs,
}

interface UsageLogsContextValue {
  selectedUserId: number | null
  setSelectedUserId: (userId: number | null) => void
  userInfoDialogOpen: boolean
  setUserInfoDialogOpen: (open: boolean) => void
  affinityTarget: ChannelAffinityInfo | null
  setAffinityTarget: (target: ChannelAffinityInfo | null) => void
  affinityDialogOpen: boolean
  setAffinityDialogOpen: (open: boolean) => void
  sensitiveVisible: boolean
  setSensitiveVisible: (visible: boolean) => void
  viewScope: LogsViewScope
  setViewScope: (scope: LogsViewScope) => void
  // Admin user-detail drill-in (GET /api/user/:id): denied sessions render
  // usernames as plain text and the dialog fires no request.
  canViewUserDetail: boolean
}

const UsageLogsContext = createContext<UsageLogsContextValue | undefined>(
  undefined
)

export function UsageLogsProvider({ children }: { children: ReactNode }) {
  const [selectedUserId, setSelectedUserId] = useState<number | null>(null)
  const [userInfoDialogOpen, setUserInfoDialogOpen] = useState(false)
  const [affinityTarget, setAffinityTarget] =
    useState<ChannelAffinityInfo | null>(null)
  const [affinityDialogOpen, setAffinityDialogOpen] = useState(false)
  const [sensitiveVisible, setSensitiveVisible] = useState(true)
  const [viewScope, setViewScope] = useState<LogsViewScope>('all')
  const canViewUserDetail = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.usageLogUserDetail
  )

  return (
    <UsageLogsContext.Provider
      value={{
        selectedUserId,
        setSelectedUserId,
        userInfoDialogOpen,
        setUserInfoDialogOpen,
        affinityTarget,
        setAffinityTarget,
        affinityDialogOpen,
        setAffinityDialogOpen,
        sensitiveVisible,
        setSensitiveVisible,
        viewScope,
        setViewScope,
        canViewUserDetail,
      }}
    >
      {children}
    </UsageLogsContext.Provider>
  )
}

export function useUsageLogsContext() {
  const context = useContext(UsageLogsContext)
  if (!context) {
    throw new Error('useUsageLogsContext must be used within UsageLogsProvider')
  }
  return context
}

/**
 * Resolves the effective admin scope for a usage-log category: whether the
 * current session is allowed to view all users' logs (`canManageScope`), and
 * whether their current view preference (`viewScope`) has that scope active
 * (`isAdminView`). Data fetching and admin-only UI should key off
 * `isAdminView` rather than raw role, so a session that switches to "only
 * mine" is treated exactly like a regular user for that view.
 *
 * `canSelfScope` tracks the exact self-read capability; a session with
 * neither all- nor self-scope must never issue a log request.
 */
export function useLogsViewScope(logCategory: LogCategory) {
  const { canAll, canSelf } = useScopeAccess(LOG_CATEGORY_SCOPES[logCategory])
  const { viewScope, setViewScope } = useUsageLogsContext()

  return {
    canManageScope: canAll,
    canSelfScope: canSelf,
    viewScope,
    setViewScope,
    isAdminView: canAll && viewScope === 'all',
  }
}
