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
  buildAccessContext,
  evaluateSurface,
} from '@/lib/enterprise-route-guard'
import {
  SURFACE_REQUIREMENTS,
  type SurfaceSpec,
} from '@/lib/surface-requirements'
import { useAuthStore } from '@/stores/auth-store'

import {
  MODELS_DEFAULT_SECTION,
  type ModelsSectionId,
} from '../section-registry'

// Section-level surfaces for /models/$section. The parent /models surface is
// the anyOf of these; each section route enforces its own spec so a managed
// session holding only one section's capability cannot open the other.
export const SECTION_SURFACES: Record<ModelsSectionId, SurfaceSpec> = {
  metadata: SURFACE_REQUIREMENTS.modelsMetadata,
  deployments: SURFACE_REQUIREMENTS.modelsDeployments,
}

export function modelsSectionSurface(section: string): SurfaceSpec | null {
  return SECTION_SURFACES[section as ModelsSectionId] ?? null
}

// firstAccessibleModelsSection picks the landing section for /models. The
// parent guard has already allowed entry, so at least one section passes;
// metadata is the fallback for legacy parity.
export function firstAccessibleModelsSection(): ModelsSectionId {
  const { auth } = useAuthStore.getState()
  const context = buildAccessContext(auth)
  for (const [section, spec] of Object.entries(SECTION_SURFACES)) {
    if (evaluateSurface(spec, context, auth.user) === 'allow') {
      return section as ModelsSectionId
    }
  }
  return MODELS_DEFAULT_SECTION
}
