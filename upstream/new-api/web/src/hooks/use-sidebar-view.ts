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
import { useLocation } from '@tanstack/react-router'
import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'

import { resolveSidebarView } from '@/components/layout/lib/sidebar-view-registry'
import type {
  NavGroup,
  NavItem,
  ResolvedSidebarView,
} from '@/components/layout/types'
import { evaluateSurface } from '@/lib/enterprise-route-guard'
import { useAuthStore } from '@/stores/auth-store'

import { useAccessContext } from './use-route-access'
import { useSidebarConfig } from './use-sidebar-config'
import { useSidebarData } from './use-sidebar-data'

/** Sentinel key used for the root navigation in animation `key=` props */
const ROOT_VIEW_KEY = '__root'

/**
 * Resolve the active sidebar view for the current location.
 *
 * - Returns the matching nested {@link SidebarView} (with its nav
 *   groups) when the URL belongs to a registered drill-in workspace.
 * - Otherwise returns the root navigation, narrowed by:
 *     · per-item surface gating via SURFACE_REQUIREMENTS (managed sessions
 *       resolve against the capability projection, legacy sessions against
 *       the surface's legacy role/matrix requirement);
 *     · `useSidebarConfig` (admin × user `sidebar_modules` overlay).
 *
 * Groups whose items are all gated away are hidden entirely.
 *
 * Nested views are intentionally NOT passed through `useSidebarConfig`
 * — those filters target known dashboard URLs only, and gating is
 * already enforced at the route level (`beforeLoad` redirects).
 */
export function useSidebarView(): ResolvedSidebarView {
  const { t } = useTranslation()
  const pathname = useLocation({ select: (l) => l.pathname })
  const user = useAuthStore((s) => s.auth.user)
  const accessContext = useAccessContext()
  const rootSidebarData = useSidebarData()
  const configFilteredRoot = useSidebarConfig(rootSidebarData.navGroups)

  const rootNavGroups = useMemo<NavGroup[]>(() => {
    return configFilteredRoot
      .map((group) => {
        const items = group.items.filter((item) => {
          if (item.surface) {
            return (
              evaluateSurface(item.surface, accessContext, user) === 'allow'
            )
          }
          // A root item with no surface binding has no managed authority
          // source: only an explicit legacy session keeps its pre-wire
          // visibility. Managed, undeclared, checking, and expired sessions
          // must not default-allow it.
          return accessContext.authorizationMode === 'legacy'
        })
        return items.length === group.items.length ? group : { ...group, items }
      })
      .filter((group) => group.items.length > 0)
  }, [configFilteredRoot, accessContext, user])

  const view = resolveSidebarView(pathname)

  if (view) {
    // Nested views filter their sub-items by surface the same way the root
    // nav does: a sub-item is hidden unless its surface resolves to `allow`,
    // collapsible parents with no visible sub-items are dropped, and groups
    // left empty disappear entirely. Legacy sessions resolve against each
    // surface's legacy requirement, so pre-wire visibility is unchanged.
    const nestedNavGroups = view
      .getNavGroups(t)
      .map((group) => {
        const items = group.items
          .map((item): NavItem | null => {
            if (
              item.surface &&
              evaluateSurface(item.surface, accessContext, user) !== 'allow'
            ) {
              return null
            }
            if (!('items' in item) || !item.items) {
              return item
            }
            const subItems = item.items.filter(
              (subItem) =>
                !subItem.surface ||
                evaluateSurface(subItem.surface, accessContext, user) ===
                  'allow'
            )
            if (subItems.length === 0) return null
            return subItems.length === item.items.length
              ? item
              : { ...item, items: subItems }
          })
          .filter((item): item is NavItem => item !== null)
        return items.length === group.items.length ? group : { ...group, items }
      })
      .filter((group) => group.items.length > 0)
    return {
      key: view.id,
      view,
      navGroups: nestedNavGroups,
    }
  }

  return {
    key: ROOT_VIEW_KEY,
    view: null,
    navGroups: rootNavGroups,
  }
}
