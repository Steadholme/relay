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
import { api } from '@/lib/api'

import { buildQueryParams } from './lib/utils'
import type {
  GetLogsParams,
  GetLogsResponse,
  GetLogStatsParams,
  GetLogStatsResponse,
  GetMidjourneyLogsParams,
  GetTaskLogsParams,
  UserInfo,
} from './types'

// ============================================================================
// Generic API Helpers
// ============================================================================

function logQuery<T>(params: T): string {
  const paramRecord = params as unknown as Record<string, unknown>
  return buildQueryParams({
    p: paramRecord.p || 1,
    page_size: paramRecord.page_size || 20,
    ...params,
  }).toString()
}

function statsQuery<T>(params: T): string {
  return buildQueryParams(
    params as unknown as Record<string, unknown>
  ).toString()
}

// ============================================================================
// Common Log APIs
// ============================================================================

export const getAllLogs = async (
  params: GetLogsParams = {}
): Promise<GetLogsResponse> => {
  const res = await api.get(`/api/log?${logQuery(params)}`)
  return res.data
}

export const getUserLogs = async (
  params: Omit<GetLogsParams, 'username' | 'channel'> = {}
): Promise<GetLogsResponse> => {
  const res = await api.get(`/api/log/self?${logQuery(params)}`)
  return res.data
}

export const getLogStats = async (
  params: GetLogStatsParams = {}
): Promise<GetLogStatsResponse> => {
  const res = await api.get(`/api/log/stat?${statsQuery(params)}`)
  return res.data
}

export const getUserLogStats = async (
  params: Omit<GetLogStatsParams, 'username' | 'channel'> = {}
): Promise<GetLogStatsResponse> => {
  const res = await api.get(`/api/log/self/stat?${statsQuery(params)}`)
  return res.data
}

export async function getUserInfo(
  userId: number
): Promise<{ success: boolean; message?: string; data?: UserInfo }> {
  const res = await api.get(`/api/user/${userId}`)
  return res.data
}

// ============================================================================
// MjProxy (Drawing) Logs API
// ============================================================================

export const getAllMidjourneyLogs = async (
  params: GetMidjourneyLogsParams
): Promise<GetLogsResponse> => {
  const res = await api.get(`/api/mj?${logQuery(params)}`)
  return res.data
}

export const getUserMidjourneyLogs = async (
  params: GetMidjourneyLogsParams
): Promise<GetLogsResponse> => {
  const res = await api.get(`/api/mj/self?${logQuery(params)}`)
  return res.data
}

// ============================================================================
// Task Logs API
// ============================================================================

export const getAllTaskLogs = async (
  params: GetTaskLogsParams
): Promise<GetLogsResponse> => {
  const res = await api.get(`/api/task?${logQuery(params)}`)
  return res.data
}

export const getUserTaskLogs = async (
  params: GetTaskLogsParams
): Promise<GetLogsResponse> => {
  const res = await api.get(`/api/task/self?${logQuery(params)}`)
  return res.data
}
