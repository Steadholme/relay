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
  Plus,
  MoreHorizontal,
  RefreshCw,
  List,
  Building2,
  AlertCircle,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'

import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useSurfaceAllowed } from '@/hooks/use-route-access'
import { SURFACE_REQUIREMENTS } from '@/lib/surface-requirements'

import { useModels } from './models-provider'

export function ModelsPrimaryButtons() {
  const { t } = useTranslation()
  const { setOpen, setCurrentRow } = useModels()
  const canCreateModel = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.modelsMetadata.actions.create
  )
  const canPreviewUpstream = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.modelsMetadata.actions.upstreamPreview
  )
  const canSyncUpstream = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.modelsMetadata.actions.upstreamSync
  )
  const canReadMissing = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.modelsMetadata.queries.missing
  )
  const canReadPrefillGroups = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.prefillGroups
  )
  const canManageVendors = useSurfaceAllowed(
    SURFACE_REQUIREMENTS.models.actions.vendorManage
  )
  const showUpstreamItems =
    canPreviewUpstream || canSyncUpstream || canReadMissing
  const showConfigItems = canReadPrefillGroups || canManageVendors
  const showMenu = showUpstreamItems || showConfigItems

  const handleCreateModel = () => {
    if (!canCreateModel) return
    setCurrentRow(null)
    setOpen('create-model')
  }

  const handleMissingModels = () => {
    if (!canReadMissing) return
    setOpen('missing-models')
  }

  const handleSync = () => {
    if (!canSyncUpstream) return
    setOpen('sync-wizard')
  }

  const handlePrefillGroups = () => {
    if (!canReadPrefillGroups) return
    setOpen('prefill-groups')
  }

  const handleManageVendors = () => {
    if (!canManageVendors) return
    setOpen('create-vendor') // Will be a separate vendors management dialog
  }

  return (
    <div className='flex items-center gap-2'>
      {/* Create Model */}
      {canCreateModel && (
        <Button onClick={handleCreateModel} size='sm'>
          <Plus className='h-4 w-4' />
          {t('Add Model')}
        </Button>
      )}

      {/* More Actions */}
      {showMenu && (
        <DropdownMenu>
          <DropdownMenuTrigger render={<Button variant='outline' size='sm' />}>
            <MoreHorizontal className='h-4 w-4' />
          </DropdownMenuTrigger>
          <DropdownMenuContent align='end' className='w-56'>
            {canReadMissing && (
              <DropdownMenuItem onClick={handleMissingModels}>
                {t('Missing Models')}
                <DropdownMenuShortcut>
                  <AlertCircle className='h-4 w-4' />
                </DropdownMenuShortcut>
              </DropdownMenuItem>
            )}

            {canSyncUpstream && (
              <DropdownMenuItem onClick={handleSync}>
                {t('Sync Upstream')}
                <DropdownMenuShortcut>
                  <RefreshCw className='h-4 w-4' />
                </DropdownMenuShortcut>
              </DropdownMenuItem>
            )}

            {showUpstreamItems && showConfigItems && <DropdownMenuSeparator />}

            {canReadPrefillGroups && (
              <DropdownMenuItem onClick={handlePrefillGroups}>
                {t('Prefill Groups')}
                <DropdownMenuShortcut>
                  <List className='h-4 w-4' />
                </DropdownMenuShortcut>
              </DropdownMenuItem>
            )}

            {canManageVendors && (
              <DropdownMenuItem onClick={handleManageVendors}>
                {t('Manage Vendors')}
                <DropdownMenuShortcut>
                  <Building2 className='h-4 w-4' />
                </DropdownMenuShortcut>
              </DropdownMenuItem>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </div>
  )
}
