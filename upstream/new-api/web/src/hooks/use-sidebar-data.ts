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
import {
  Activity,
  Box,
  CreditCard,
  FileText,
  FlaskConical,
  Key,
  LayoutDashboard,
  ListTodo,
  MessageSquare,
  Radio,
  ServerCog,
  Settings,
  Ticket,
  User,
  Users,
  Wallet,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { type SidebarData } from '@/components/layout/types'
import { SURFACE_REQUIREMENTS } from '@/lib/surface-requirements'

/**
 * Root navigation groups for the application sidebar.
 *
 * These are shown when the URL does not match any nested sidebar view
 * registered in `layout/lib/sidebar-view-registry.ts`.
 */
export function useSidebarData(): SidebarData {
  const { t } = useTranslation()

  return {
    navGroups: [
      {
        id: 'chat',
        title: t('Chat'),
        items: [
          {
            title: t('Playground'),
            url: '/playground',
            icon: FlaskConical,
            surface: SURFACE_REQUIREMENTS.playground,
          },
          {
            title: t('Chat'),
            icon: MessageSquare,
            type: 'chat-presets',
            surface: SURFACE_REQUIREMENTS.chat,
          },
        ],
      },
      {
        id: 'general',
        title: t('General'),
        items: [
          {
            title: t('Overview'),
            url: '/dashboard/overview',
            icon: Activity,
            surface: SURFACE_REQUIREMENTS.overview,
          },
          {
            title: t('Dashboard'),
            url: '/dashboard/models',
            icon: LayoutDashboard,
            surface: SURFACE_REQUIREMENTS.dashboard,
          },
          {
            title: t('API Keys'),
            url: '/keys',
            icon: Key,
            surface: SURFACE_REQUIREMENTS.apiKeys,
          },
          {
            title: t('Usage Logs'),
            url: '/usage-logs/common',
            icon: FileText,
            surface: SURFACE_REQUIREMENTS.usageLogsEntry,
          },
          {
            title: t('Task Logs'),
            url: '/usage-logs/task',
            activeUrls: ['/usage-logs/drawing'],
            configUrls: ['/usage-logs/drawing', '/usage-logs/task'],
            icon: ListTodo,
            surface: SURFACE_REQUIREMENTS.taskLogsEntry,
          },
        ],
      },
      {
        id: 'personal',
        title: t('Personal'),
        items: [
          {
            title: t('Wallet'),
            url: '/wallet',
            icon: Wallet,
            surface: SURFACE_REQUIREMENTS.wallet,
          },
          {
            title: t('Profile'),
            url: '/profile',
            icon: User,
            surface: SURFACE_REQUIREMENTS.profile,
          },
        ],
      },
      {
        id: 'admin',
        title: t('Admin'),
        items: [
          {
            title: t('Channels'),
            url: '/channels',
            icon: Radio,
            surface: SURFACE_REQUIREMENTS.channels,
          },
          {
            title: t('Models'),
            url: '/models',
            icon: Box,
            surface: SURFACE_REQUIREMENTS.models,
          },
          {
            title: t('Users'),
            url: '/users',
            icon: Users,
            surface: SURFACE_REQUIREMENTS.users,
          },
          {
            title: t('Redemption Codes'),
            url: '/redemption-codes',
            icon: Ticket,
            surface: SURFACE_REQUIREMENTS.redemptionCodes,
          },
          {
            title: t('Subscriptions'),
            url: '/subscriptions',
            icon: CreditCard,
            surface: SURFACE_REQUIREMENTS.subscriptions,
          },
          {
            title: t('System Info'),
            url: '/system-info',
            icon: ServerCog,
            surface: SURFACE_REQUIREMENTS.systemInfo,
          },
          {
            title: t('System Settings'),
            url: '/system-settings/site',
            activeUrls: ['/system-settings'],
            icon: Settings,
            surface: SURFACE_REQUIREMENTS.systemSettings,
          },
        ],
      },
    ],
  }
}
