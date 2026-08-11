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
// ===========================================================================
// CALLER_MANIFEST — the enumerable inventory of browser request callers.
//
// Every governed request primitive in src/ (api.get/post/put/delete/patch,
// authClient, fetch, SSE, and DOM URL sinks) is declared exactly once here
// with its stable caller identity, HTTP method, canonical artifact path
// (':param' form, query/hash stripped), exact newapi.* capability, and the
// registry surfaces the caller serves. Pre-auth / public-content / external
// callers are typed exemptions in CALLER_EXEMPTIONS; the three transport
// funnels whose URL is computed by the *caller of the wrapper* (and thus
// scanned at the wrapper's own call site) are TRANSPORT_COMPUTED_ALLOWANCES.
//
// The parity suite (lib/__tests__/caller-manifest-parity.test.ts) proves the
// five-way closure between this manifest, the source scan,
// SURFACE_REQUIREMENTS / SCOPE_REQUIREMENTS, and
// router/enterprise_permissions.json. Do not hand-edit entries without
// re-running the parity suite.
// ===========================================================================

// 'request' fires an HTTP call through the API client (or fetch/SSE);
// 'dom-sink' hands a governed URL to the DOM (e.g. an <a href>) where the
// browser issues the request on navigation.
export type CallerKind = 'request' | 'dom-sink'

export interface CallerBinding {
  // Stable identity: <source file>#<nearest exported symbol>, suffixed with
  // :METHOD:path only when one symbol holds several call sites.
  id: string
  kind: CallerKind
  method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH'
  // Canonical artifact path (':param' form); never carries query or hash.
  path: string
  // Exact newapi.* capability key from router/enterprise_permissions.json.
  capability: string
  // Dot paths into SURFACE_REQUIREMENTS (or scope:<name>.<all|self> into
  // SCOPE_REQUIREMENTS) whose backendRoutes this caller proves.
  surfaces: readonly string[]
}

export type ExemptionKind = 'pre-auth' | 'public-content' | 'external-service'

export interface CallerExemption {
  id: string
  kind: ExemptionKind
  method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH'
  path: string
  // Exact artifact exemption reason; present for every artifact-backed
  // exemption, absent only for external-service URLs.
  artifactReason?: string
}

// A transport funnel whose path argument is computed by its own caller: the
// wrapper's call sites are scanned individually, so the funnel itself binds
// no route.
export interface TransportComputedAllowance {
  id: string
  reason: string
}

export const CALLER_MANIFEST = [
  {
    id: 'components/language-switcher.tsx#LanguageSwitcher',
    kind: 'request',
    method: 'PUT',
    path: '/api/user/self',
    capability: 'newapi.user.self-write',
    surfaces: ['profile.actions.selfWrite'],
  },
  {
    id: 'features/auth/api.ts#bindEmail',
    kind: 'request',
    method: 'POST',
    path: '/api/oauth/email/bind',
    capability: 'newapi.oauth.self-bind',
    surfaces: ['profileSecurity.actions.selfBind'],
  },
  {
    id: 'features/auth/passkey/api.ts#beginPasskeyRegistration',
    kind: 'request',
    method: 'POST',
    path: '/api/user/passkey/register/begin',
    capability: 'newapi.user.passkey-write',
    surfaces: ['profileSecurity.actions.passkeyWrite'],
  },
  {
    id: 'features/auth/passkey/api.ts#beginPasskeyVerification',
    kind: 'request',
    method: 'POST',
    path: '/api/user/passkey/verify/begin',
    capability: 'newapi.user.passkey-write',
    surfaces: ['profileSecurity.actions.passkeyWrite'],
  },
  {
    id: 'features/auth/passkey/api.ts#deletePasskey',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/passkey',
    capability: 'newapi.user.passkey-write',
    surfaces: ['profileSecurity.actions.passkeyWrite'],
  },
  {
    id: 'features/auth/passkey/api.ts#finishPasskeyRegistration',
    kind: 'request',
    method: 'POST',
    path: '/api/user/passkey/register/finish',
    capability: 'newapi.user.passkey-write',
    surfaces: ['profileSecurity.actions.passkeyWrite'],
  },
  {
    id: 'features/auth/passkey/api.ts#finishPasskeyVerification',
    kind: 'request',
    method: 'POST',
    path: '/api/user/passkey/verify/finish',
    capability: 'newapi.user.passkey-write',
    surfaces: ['profileSecurity.actions.passkeyWrite'],
  },
  {
    id: 'features/auth/passkey/api.ts#getPasskeyStatus',
    kind: 'request',
    method: 'GET',
    path: '/api/user/passkey',
    capability: 'newapi.user.passkey-read',
    surfaces: ['profileSecurity.queries.passkeyStatus'],
  },
  {
    id: 'features/auth/secure-verification/api.ts#verify',
    kind: 'request',
    method: 'POST',
    path: '/api/verify',
    capability: 'newapi.user.security-verify',
    surfaces: ['profileSecurity.actions.securityVerify'],
  },
  {
    id: 'features/channels/api.ts#batchDeleteChannels',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/batch',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#batchSetChannelTag',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/batch/tag',
    capability: 'newapi.channel.write',
    surfaces: ['channels.actions.write'],
  },
  {
    id: 'features/channels/api.ts#batchUpdateChannelStatus',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/status/batch',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#copyChannel',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/copy/:id',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#createChannel',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#deleteChannel',
    kind: 'request',
    method: 'DELETE',
    path: '/api/channel/:id',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#deleteDisabledChannels',
    kind: 'request',
    method: 'DELETE',
    path: '/api/channel/disabled',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#deleteOllamaModel',
    kind: 'request',
    method: 'DELETE',
    path: '/api/channel/ollama/delete',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#disableTagChannels',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/tag/disabled',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#editTagChannels',
    kind: 'request',
    method: 'PUT',
    path: '/api/channel/tag',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#enableTagChannels',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/tag/enabled',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#fetchModels',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/fetch_models',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#fetchUpstreamModels',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/fetch_models/:id',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#fixChannelAbilities',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/fix',
    capability: 'newapi.ability.repair',
    surfaces: ['channels.actions.abilityRepair'],
  },
  {
    id: 'features/channels/api.ts#getAllModels',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/models',
    capability: 'newapi.model.channel-read',
    surfaces: ['channels.queries.channelModels'],
  },
  {
    id: 'features/channels/api.ts#getChannel',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/:id',
    capability: 'newapi.channel.read',
    surfaces: ['channels'],
  },
  {
    id: 'features/channels/api.ts#getChannelKey',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/:id/key',
    capability: 'newapi.channel.secret-view',
    surfaces: ['channels.actions.secretView'],
  },
  {
    id: 'features/channels/api.ts#getChannelOps',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/ops',
    capability: 'newapi.channel.read',
    surfaces: ['channels'],
  },
  {
    id: 'features/channels/api.ts#getChannels',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/',
    capability: 'newapi.channel.read',
    surfaces: ['channels'],
  },
  {
    id: 'features/channels/api.ts#getCodexResetCredits',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/:id/codex/usage/reset-credits',
    capability: 'newapi.channel.read',
    surfaces: ['channels'],
  },
  {
    id: 'features/channels/api.ts#getCodexUsage',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/:id/codex/usage',
    capability: 'newapi.channel.read',
    surfaces: ['channels'],
  },
  {
    id: 'features/channels/api.ts#getEnabledModels',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/models_enabled',
    capability: 'newapi.ability.read',
    surfaces: ['channels.queries.modelsEnabled'],
  },
  {
    id: 'features/channels/api.ts#getOllamaVersion',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/ollama/version/:id',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#getPrefillGroups',
    kind: 'request',
    method: 'GET',
    path: '/api/prefill_group/',
    capability: 'newapi.group.read',
    surfaces: ['prefillGroups'],
  },
  {
    id: 'features/channels/api.ts#getTagModels',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/tag/models',
    capability: 'newapi.channel.read',
    surfaces: ['channels'],
  },
  {
    id: 'features/channels/api.ts#manageMultiKeys',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/multi_key/manage',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#refreshCodexCredential',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/:id/codex/refresh',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#resetCodexUsage',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/:id/codex/usage/reset',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#searchChannels',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/search',
    capability: 'newapi.channel.read',
    surfaces: ['channels'],
  },
  {
    id: 'features/channels/api.ts#testAllChannels',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/test',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#testChannel',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/test/:id',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#updateAllChannelsBalance',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/update_balance',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#updateChannel',
    kind: 'request',
    method: 'PUT',
    path: '/api/channel/',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/api.ts#updateChannelBalance',
    kind: 'request',
    method: 'GET',
    path: '/api/channel/update_balance/:id',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/api.ts#updateChannelStatus',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/:id/status',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/components/dialogs/ollama-models-dialog.tsx#OllamaModelsDialog',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/ollama/pull/stream',
    capability: 'newapi.channel.sensitive-write',
    surfaces: ['channels.actions.sensitiveWrite'],
  },
  {
    id: 'features/channels/hooks/use-channel-upstream-updates.ts#useChannelUpstreamUpdates:POST:/api/channel/upstream_updates/apply',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/upstream_updates/apply',
    capability: 'newapi.channel.write',
    surfaces: ['channels.actions.write'],
  },
  {
    id: 'features/channels/hooks/use-channel-upstream-updates.ts#useChannelUpstreamUpdates:POST:/api/channel/upstream_updates/apply_all',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/upstream_updates/apply_all',
    capability: 'newapi.channel.write',
    surfaces: ['channels.actions.write'],
  },
  {
    id: 'features/channels/hooks/use-channel-upstream-updates.ts#useChannelUpstreamUpdates:POST:/api/channel/upstream_updates/detect',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/upstream_updates/detect',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/channels/hooks/use-channel-upstream-updates.ts#useChannelUpstreamUpdates:POST:/api/channel/upstream_updates/detect_all',
    kind: 'request',
    method: 'POST',
    path: '/api/channel/upstream_updates/detect_all',
    capability: 'newapi.channel.operate',
    surfaces: ['channels.actions.operate'],
  },
  {
    id: 'features/dashboard/api.ts#getFlowQuotaDates:GET:/api/data/flow',
    kind: 'request',
    method: 'GET',
    path: '/api/data/flow',
    capability: 'newapi.quota.flow-read',
    surfaces: ['scope:dashboardFlow.all'],
  },
  {
    id: 'features/dashboard/api.ts#getFlowQuotaDates:GET:/api/data/flow/self',
    kind: 'request',
    method: 'GET',
    path: '/api/data/flow/self',
    capability: 'newapi.quota.self-read',
    surfaces: ['scope:dashboardFlow.self'],
  },
  {
    id: 'features/dashboard/api.ts#getUserQuotaDataByUsers',
    kind: 'request',
    method: 'GET',
    path: '/api/data/users',
    capability: 'newapi.quota.user-read',
    surfaces: [
      'dashboard.queries.usersData',
      'dashboard.queries.modelFilterUsername',
    ],
  },
  {
    id: 'features/dashboard/api.ts#getUserQuotaDates:GET:/api/data/',
    kind: 'request',
    method: 'GET',
    path: '/api/data/',
    capability: 'newapi.quota.read',
    surfaces: ['scope:dashboardQuota.all'],
  },
  {
    id: 'features/dashboard/api.ts#getUserQuotaDates:GET:/api/data/self',
    kind: 'request',
    method: 'GET',
    path: '/api/data/self',
    capability: 'newapi.quota.self-read',
    surfaces: ['dashboard', 'overview', 'scope:dashboardQuota.self'],
  },
  {
    id: 'features/keys/api.ts#batchDeleteApiKeys',
    kind: 'request',
    method: 'POST',
    path: '/api/token/batch',
    capability: 'newapi.token.batch-delete',
    surfaces: ['apiKeys.actions.batchDelete'],
  },
  {
    id: 'features/keys/api.ts#createApiKey',
    kind: 'request',
    method: 'POST',
    path: '/api/token/',
    capability: 'newapi.token.create',
    surfaces: ['apiKeys.actions.create'],
  },
  {
    id: 'features/keys/api.ts#deleteApiKey',
    kind: 'request',
    method: 'DELETE',
    path: '/api/token/:id',
    capability: 'newapi.token.delete',
    surfaces: ['apiKeys.actions.delete'],
  },
  {
    id: 'features/keys/api.ts#fetchTokenKey',
    kind: 'request',
    method: 'POST',
    path: '/api/token/:id/key',
    capability: 'newapi.token.key-view',
    surfaces: ['apiKeys.actions.keyView', 'chat'],
  },
  {
    id: 'features/keys/api.ts#fetchTokenKeysBatch',
    kind: 'request',
    method: 'POST',
    path: '/api/token/batch/keys',
    capability: 'newapi.token.batch-key-view',
    surfaces: ['apiKeys.actions.batchKeyView'],
  },
  {
    id: 'features/keys/api.ts#getApiKey',
    kind: 'request',
    method: 'GET',
    path: '/api/token/:id',
    capability: 'newapi.token.read',
    surfaces: ['apiKeys'],
  },
  {
    id: 'features/keys/api.ts#getApiKeys',
    kind: 'request',
    method: 'GET',
    path: '/api/token/',
    capability: 'newapi.token.read',
    surfaces: ['apiKeys', 'overview.queries.apiKeys', 'chat'],
  },
  {
    id: 'features/keys/api.ts#getTokenAutoGroups',
    kind: 'request',
    method: 'GET',
    path: '/api/token/auto-groups',
    capability: 'newapi.token.auto-group-read',
    surfaces: ['apiKeys.queries.autoGroups'],
  },
  {
    id: 'features/keys/api.ts#searchApiKeys',
    kind: 'request',
    method: 'GET',
    path: '/api/token/search',
    capability: 'newapi.token.read',
    surfaces: ['apiKeys'],
  },
  {
    id: 'features/keys/api.ts#updateApiKey',
    kind: 'request',
    method: 'PUT',
    path: '/api/token/',
    capability: 'newapi.token.write',
    surfaces: ['apiKeys.actions.write'],
  },
  {
    id: 'features/keys/api.ts#updateApiKeyStatus',
    kind: 'request',
    method: 'PUT',
    path: '/api/token/',
    capability: 'newapi.token.write',
    surfaces: ['apiKeys.actions.write'],
  },
  {
    id: 'features/models/api.ts#checkClusterNameAvailability',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/check-name',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments'],
  },
  {
    id: 'features/models/api.ts#createDeployment',
    kind: 'request',
    method: 'POST',
    path: '/api/deployments/',
    capability: 'newapi.deployment.create',
    surfaces: ['modelsDeployments.actions.create'],
  },
  {
    id: 'features/models/api.ts#createModel',
    kind: 'request',
    method: 'POST',
    path: '/api/models/',
    capability: 'newapi.model.metadata-create',
    surfaces: ['modelsMetadata.actions.create'],
  },
  {
    id: 'features/models/api.ts#createPrefillGroup',
    kind: 'request',
    method: 'POST',
    path: '/api/prefill_group/',
    capability: 'newapi.group.create',
    surfaces: ['prefillGroups.actions.create'],
  },
  {
    id: 'features/models/api.ts#createVendor',
    kind: 'request',
    method: 'POST',
    path: '/api/vendors/',
    capability: 'newapi.vendor.create',
    surfaces: ['models.actions.vendorCreate'],
  },
  {
    id: 'features/models/api.ts#deleteDeployment',
    kind: 'request',
    method: 'DELETE',
    path: '/api/deployments/:id',
    capability: 'newapi.deployment.delete',
    surfaces: ['modelsDeployments.actions.delete'],
  },
  {
    id: 'features/models/api.ts#deleteModel',
    kind: 'request',
    method: 'DELETE',
    path: '/api/models/:id',
    capability: 'newapi.model.metadata-delete',
    surfaces: ['modelsMetadata.actions.delete'],
  },
  {
    id: 'features/models/api.ts#deletePrefillGroup',
    kind: 'request',
    method: 'DELETE',
    path: '/api/prefill_group/:id',
    capability: 'newapi.group.delete',
    surfaces: ['prefillGroups.actions.delete'],
  },
  {
    id: 'features/models/api.ts#deleteVendor',
    kind: 'request',
    method: 'DELETE',
    path: '/api/vendors/:id',
    capability: 'newapi.vendor.delete',
    surfaces: ['models.actions.vendorDelete'],
  },
  {
    id: 'features/models/api.ts#estimatePrice',
    kind: 'request',
    method: 'POST',
    path: '/api/deployments/price-estimation',
    capability: 'newapi.pricing.payment-quote',
    surfaces: ['modelsDeployments.actions.extendQuote'],
  },
  {
    id: 'features/models/api.ts#extendDeployment',
    kind: 'request',
    method: 'POST',
    path: '/api/deployments/:id/extend',
    capability: 'newapi.finance.payment-create',
    surfaces: ['modelsDeployments.actions.extendSubmit'],
  },
  {
    id: 'features/models/api.ts#getAvailableReplicas',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/available-replicas',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments'],
  },
  {
    id: 'features/models/api.ts#getDeployment',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/:id',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments'],
  },
  {
    id: 'features/models/api.ts#getDeploymentContainerDetails',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/:id/containers/:container_id',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments.queries.containers'],
  },
  {
    id: 'features/models/api.ts#getDeploymentLocations',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/locations',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments'],
  },
  {
    id: 'features/models/api.ts#getDeploymentLogs',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/:id/logs',
    capability: 'newapi.deployment.log-read',
    surfaces: ['modelsDeployments.actions.logRead'],
  },
  {
    id: 'features/models/api.ts#getDeploymentSettings',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/settings',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments.queries.settings'],
  },
  {
    id: 'features/models/api.ts#getHardwareTypes',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/hardware-types',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments'],
  },
  {
    id: 'features/models/api.ts#getMissingModels',
    kind: 'request',
    method: 'GET',
    path: '/api/models/missing',
    capability: 'newapi.model.missing-read',
    surfaces: ['modelsMetadata.queries.missing'],
  },
  {
    id: 'features/models/api.ts#getModel',
    kind: 'request',
    method: 'GET',
    path: '/api/models/:id',
    capability: 'newapi.model.metadata-read',
    surfaces: ['modelsMetadata'],
  },
  {
    id: 'features/models/api.ts#getModels',
    kind: 'request',
    method: 'GET',
    path: '/api/models/',
    capability: 'newapi.model.metadata-read',
    surfaces: ['models', 'modelsMetadata'],
  },
  {
    id: 'features/models/api.ts#getPrefillGroups',
    kind: 'request',
    method: 'GET',
    path: '/api/prefill_group/',
    capability: 'newapi.group.read',
    surfaces: ['prefillGroups'],
  },
  {
    id: 'features/models/api.ts#getVendor',
    kind: 'request',
    method: 'GET',
    path: '/api/vendors/:id',
    capability: 'newapi.vendor.read',
    surfaces: ['models.queries.vendors'],
  },
  {
    id: 'features/models/api.ts#getVendors',
    kind: 'request',
    method: 'GET',
    path: '/api/vendors/',
    capability: 'newapi.vendor.read',
    surfaces: ['models.queries.vendors'],
  },
  {
    id: 'features/models/api.ts#listDeploymentContainers',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/:id/containers',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments.queries.containers'],
  },
  {
    id: 'features/models/api.ts#listDeployments',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/',
    capability: 'newapi.deployment.read',
    surfaces: ['models', 'modelsDeployments'],
  },
  {
    id: 'features/models/api.ts#previewUpstreamDiff',
    kind: 'request',
    method: 'GET',
    path: '/api/models/sync_upstream/preview',
    capability: 'newapi.model.upstream-preview',
    surfaces: ['modelsMetadata.actions.upstreamPreview'],
  },
  {
    id: 'features/models/api.ts#searchDeployments',
    kind: 'request',
    method: 'GET',
    path: '/api/deployments/search',
    capability: 'newapi.deployment.read',
    surfaces: ['modelsDeployments'],
  },
  {
    id: 'features/models/api.ts#searchModels',
    kind: 'request',
    method: 'GET',
    path: '/api/models/search',
    capability: 'newapi.model.metadata-read',
    surfaces: ['modelsMetadata'],
  },
  {
    id: 'features/models/api.ts#searchVendors',
    kind: 'request',
    method: 'GET',
    path: '/api/vendors/search',
    capability: 'newapi.vendor.read',
    surfaces: ['models.queries.vendors'],
  },
  {
    id: 'features/models/api.ts#syncUpstream',
    kind: 'request',
    method: 'POST',
    path: '/api/models/sync_upstream',
    capability: 'newapi.model.upstream-sync',
    surfaces: ['modelsMetadata.actions.upstreamSync'],
  },
  {
    id: 'features/models/api.ts#testDeploymentConnection',
    kind: 'request',
    method: 'POST',
    path: '/api/deployments/settings/test-connection',
    capability: 'newapi.deployment.test',
    surfaces: ['modelsDeployments.actions.test'],
  },
  {
    id: 'features/models/api.ts#testDeploymentConnectionWithKey',
    kind: 'request',
    method: 'POST',
    path: '/api/deployments/settings/test-connection',
    capability: 'newapi.deployment.test',
    surfaces: ['modelsDeployments.actions.test'],
  },
  {
    id: 'features/models/api.ts#updateDeployment',
    kind: 'request',
    method: 'PUT',
    path: '/api/deployments/:id',
    capability: 'newapi.deployment.write',
    surfaces: ['modelsDeployments.actions.write'],
  },
  {
    id: 'features/models/api.ts#updateDeploymentName',
    kind: 'request',
    method: 'PUT',
    path: '/api/deployments/:id/name',
    capability: 'newapi.deployment.write',
    surfaces: ['modelsDeployments.actions.write'],
  },
  {
    id: 'features/models/api.ts#updateModel',
    kind: 'request',
    method: 'PUT',
    path: '/api/models/',
    capability: 'newapi.model.metadata-write',
    surfaces: ['modelsMetadata.actions.write'],
  },
  {
    id: 'features/models/api.ts#updateModelStatus',
    kind: 'request',
    method: 'PUT',
    path: '/api/models/',
    capability: 'newapi.model.metadata-write',
    surfaces: ['modelsMetadata.actions.write'],
  },
  {
    id: 'features/models/api.ts#updatePrefillGroup',
    kind: 'request',
    method: 'PUT',
    path: '/api/prefill_group/',
    capability: 'newapi.group.write',
    surfaces: ['prefillGroups.actions.write'],
  },
  {
    id: 'features/models/api.ts#updateVendor',
    kind: 'request',
    method: 'PUT',
    path: '/api/vendors/',
    capability: 'newapi.vendor.write',
    surfaces: ['models.actions.vendorWrite'],
  },
  {
    id: 'features/playground/api.ts#getUserGroups',
    kind: 'request',
    method: 'GET',
    path: '/api/user/self/groups',
    capability: 'newapi.group.self-read',
    surfaces: ['playground.queries.userGroups'],
  },
  {
    id: 'features/playground/api.ts#getUserModels',
    kind: 'request',
    method: 'GET',
    path: '/api/user/models',
    capability: 'newapi.model.self-read',
    surfaces: ['playground.queries.userModels'],
  },
  {
    id: 'features/playground/api.ts#sendChatCompletion',
    kind: 'request',
    method: 'POST',
    path: '/pg/chat/completions',
    capability: 'newapi.model.playground-use',
    surfaces: ['playground'],
  },
  {
    id: 'features/playground/hooks/use-stream-request.ts#useStreamRequest',
    kind: 'request',
    method: 'POST',
    path: '/pg/chat/completions',
    capability: 'newapi.model.playground-use',
    surfaces: ['playground'],
  },
  {
    id: 'features/profile/api.ts#bindEmail',
    kind: 'request',
    method: 'POST',
    path: '/api/oauth/email/bind',
    capability: 'newapi.oauth.self-bind',
    surfaces: ['profileSecurity.actions.selfBind'],
  },
  {
    id: 'features/profile/api.ts#bindWeChat',
    kind: 'request',
    method: 'POST',
    path: '/api/oauth/wechat/bind',
    capability: 'newapi.oauth.self-bind',
    surfaces: ['profileSecurity.actions.selfBind'],
  },
  {
    id: 'features/profile/api.ts#deleteUserAccount',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/self',
    capability: 'newapi.user.self-delete',
    surfaces: ['profileSecurity.actions.selfDelete'],
  },
  {
    id: 'features/profile/api.ts#generateAccessToken',
    kind: 'request',
    method: 'GET',
    path: '/api/user/token',
    capability: 'newapi.user.access-token-rotate',
    surfaces: ['profileSecurity.actions.tokenRotate'],
  },
  {
    id: 'features/profile/api.ts#getCheckinStatus',
    kind: 'request',
    method: 'GET',
    path: '/api/user/checkin',
    capability: 'newapi.checkin.read',
    surfaces: ['profile.queries.checkin'],
  },
  {
    id: 'features/profile/api.ts#getLoginSessions',
    kind: 'request',
    method: 'GET',
    path: '/api/user/sessions',
    capability: 'newapi.user.session-read',
    surfaces: ['profileSecurity.queries.sessions'],
  },
  {
    id: 'features/profile/api.ts#getSelfOAuthBindings',
    kind: 'request',
    method: 'GET',
    path: '/api/user/oauth/bindings',
    capability: 'newapi.oauth.binding-read',
    surfaces: ['profile.queries.bindingsRead'],
  },
  {
    id: 'features/profile/api.ts#getUserProfile',
    kind: 'request',
    method: 'GET',
    path: '/api/user/self',
    capability: 'newapi.user.self-read',
    surfaces: ['profile'],
  },
  {
    id: 'features/profile/api.ts#performCheckin',
    kind: 'request',
    method: 'POST',
    path: '/api/user/checkin',
    capability: 'newapi.checkin.write',
    surfaces: ['profile.actions.checkin'],
  },
  {
    id: 'features/profile/api.ts#revokeLoginSession',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/sessions/:sid',
    capability: 'newapi.user.session-revoke',
    surfaces: ['profileSecurity.actions.sessionRevoke'],
  },
  {
    id: 'features/profile/api.ts#revokeOtherLoginSessions',
    kind: 'request',
    method: 'POST',
    path: '/api/user/sessions/revoke-others',
    capability: 'newapi.user.session-revoke',
    surfaces: ['profileSecurity.actions.sessionRevoke'],
  },
  {
    id: 'features/profile/api.ts#startTelegramBind',
    kind: 'request',
    method: 'POST',
    path: '/api/oauth/telegram/bind/start',
    capability: 'newapi.oauth.self-bind',
    surfaces: ['profileSecurity.actions.selfBind'],
  },
  {
    id: 'features/profile/api.ts#unbindCustomOAuth',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/oauth/bindings/:provider_id',
    capability: 'newapi.oauth.binding-delete',
    surfaces: ['profile.actions.bindingDelete'],
  },
  {
    id: 'features/profile/api.ts#updateUserLanguage',
    kind: 'request',
    method: 'PUT',
    path: '/api/user/self',
    capability: 'newapi.user.self-write',
    surfaces: ['profile.actions.selfWrite'],
  },
  {
    id: 'features/profile/api.ts#updateUserProfile',
    kind: 'request',
    method: 'PUT',
    path: '/api/user/self',
    capability: 'newapi.user.self-write',
    surfaces: ['profile.actions.selfWrite'],
  },
  {
    id: 'features/profile/api.ts#updateUserSettings',
    kind: 'request',
    method: 'PUT',
    path: '/api/user/setting',
    capability: 'newapi.setting.self-write',
    surfaces: ['profile.actions.settingSelfWrite'],
  },
  {
    id: 'features/profile/components/sidebar-modules-card.tsx#SidebarModulesCard:GET:/api/user/self',
    kind: 'request',
    method: 'GET',
    path: '/api/user/self',
    capability: 'newapi.user.self-read',
    surfaces: ['profile'],
  },
  {
    id: 'features/profile/components/sidebar-modules-card.tsx#SidebarModulesCard:PUT:/api/user/self',
    kind: 'request',
    method: 'PUT',
    path: '/api/user/self',
    capability: 'newapi.user.self-write',
    surfaces: ['profile.actions.selfWrite'],
  },
  {
    id: 'features/redemption-codes/api.ts#createRedemption',
    kind: 'request',
    method: 'POST',
    path: '/api/redemption/',
    capability: 'newapi.redemption.create',
    surfaces: ['redemptionCodes.actions.create'],
  },
  {
    id: 'features/redemption-codes/api.ts#deleteInvalidRedemptions',
    kind: 'request',
    method: 'DELETE',
    path: '/api/redemption/invalid',
    capability: 'newapi.redemption.delete',
    surfaces: ['redemptionCodes.actions.delete'],
  },
  {
    id: 'features/redemption-codes/api.ts#deleteRedemption',
    kind: 'request',
    method: 'DELETE',
    path: '/api/redemption/:id',
    capability: 'newapi.redemption.delete',
    surfaces: ['redemptionCodes.actions.delete'],
  },
  {
    id: 'features/redemption-codes/api.ts#getRedemption',
    kind: 'request',
    method: 'GET',
    path: '/api/redemption/:id',
    capability: 'newapi.redemption.read',
    surfaces: ['redemptionCodes'],
  },
  {
    id: 'features/redemption-codes/api.ts#getRedemptions',
    kind: 'request',
    method: 'GET',
    path: '/api/redemption/',
    capability: 'newapi.redemption.read',
    surfaces: ['redemptionCodes'],
  },
  {
    id: 'features/redemption-codes/api.ts#searchRedemptions',
    kind: 'request',
    method: 'GET',
    path: '/api/redemption/search',
    capability: 'newapi.redemption.read',
    surfaces: ['redemptionCodes'],
  },
  {
    id: 'features/redemption-codes/api.ts#updateRedemption',
    kind: 'request',
    method: 'PUT',
    path: '/api/redemption/',
    capability: 'newapi.redemption.write',
    surfaces: ['redemptionCodes.actions.write'],
  },
  {
    id: 'features/redemption-codes/api.ts#updateRedemptionStatus',
    kind: 'request',
    method: 'PUT',
    path: '/api/redemption/',
    capability: 'newapi.redemption.write',
    surfaces: ['redemptionCodes.actions.write'],
  },
  {
    id: 'features/subscriptions/api.ts#createPlan',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/admin/plans',
    capability: 'newapi.subscription.plan-create',
    surfaces: ['subscriptions.actions.planCreate'],
  },
  {
    id: 'features/subscriptions/api.ts#createUserSubscription',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/admin/users/:id/subscriptions',
    capability: 'newapi.subscription.user-create',
    surfaces: ['subscriptions.actions.userCreate'],
  },
  {
    id: 'features/subscriptions/api.ts#createWaffoPancakeSubscriptionProduct',
    kind: 'request',
    method: 'POST',
    path: '/api/option/waffo-pancake/subscription-product',
    capability: 'newapi.finance.provider-write',
    surfaces: ['subscriptions.actions.subscriptionProductWrite'],
  },
  {
    id: 'features/subscriptions/api.ts#deleteUserSubscription',
    kind: 'request',
    method: 'DELETE',
    path: '/api/subscription/admin/user_subscriptions/:id',
    capability: 'newapi.subscription.delete',
    surfaces: ['subscriptions.actions.delete'],
  },
  {
    id: 'features/subscriptions/api.ts#getAdminPlans',
    kind: 'request',
    method: 'GET',
    path: '/api/subscription/admin/plans',
    capability: 'newapi.subscription.plan-read',
    surfaces: ['subscriptions', 'subscriptions.queries.plans'],
  },
  {
    id: 'features/subscriptions/api.ts#getGroups',
    kind: 'request',
    method: 'GET',
    path: '/api/group/',
    capability: 'newapi.group.read',
    surfaces: ['groupOptions'],
  },
  {
    id: 'features/subscriptions/api.ts#getPublicPlans',
    kind: 'request',
    method: 'GET',
    path: '/api/subscription/plans',
    capability: 'newapi.pricing.subscription-read',
    surfaces: ['wallet.queries.subscriptionPlans'],
  },
  {
    id: 'features/subscriptions/api.ts#getSelfSubscriptionFull',
    kind: 'request',
    method: 'GET',
    path: '/api/subscription/self',
    capability: 'newapi.subscription.self-read',
    surfaces: ['wallet.queries.subscriptionSelf'],
  },
  {
    id: 'features/subscriptions/api.ts#getSelfSubscriptions',
    kind: 'request',
    method: 'GET',
    path: '/api/subscription/self',
    capability: 'newapi.subscription.self-read',
    surfaces: ['wallet.queries.subscriptionSelf'],
  },
  {
    id: 'features/subscriptions/api.ts#getUserSubscriptions',
    kind: 'request',
    method: 'GET',
    path: '/api/subscription/admin/users/:id/subscriptions',
    capability: 'newapi.subscription.user-read',
    surfaces: ['subscriptions', 'users.actions.subscriptions'],
  },
  {
    id: 'features/subscriptions/api.ts#invalidateUserSubscription',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/admin/user_subscriptions/:id/invalidate',
    capability: 'newapi.subscription.invalidate',
    surfaces: ['subscriptions.actions.invalidate'],
  },
  {
    id: 'features/subscriptions/api.ts#listWaffoPancakeSubscriptionProductOptions',
    kind: 'request',
    method: 'GET',
    path: '/api/option/waffo-pancake/subscription-product-options',
    capability: 'newapi.pricing.read',
    surfaces: ['subscriptions.actions.subscriptionProductOptions'],
  },
  {
    id: 'features/subscriptions/api.ts#patchPlanStatus',
    kind: 'request',
    method: 'PATCH',
    path: '/api/subscription/admin/plans/:id',
    capability: 'newapi.subscription.plan-write',
    surfaces: ['subscriptions.actions.planWrite'],
  },
  {
    id: 'features/subscriptions/api.ts#paySubscriptionBalance',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/balance/pay',
    capability: 'newapi.finance.subscription-purchase',
    surfaces: ['wallet.actions.subscriptionPurchase'],
  },
  {
    id: 'features/subscriptions/api.ts#paySubscriptionCreem',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/creem/pay',
    capability: 'newapi.finance.subscription-purchase',
    surfaces: ['wallet.actions.subscriptionPurchase'],
  },
  {
    id: 'features/subscriptions/api.ts#paySubscriptionEpay',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/epay/pay',
    capability: 'newapi.finance.subscription-purchase',
    surfaces: ['wallet.actions.subscriptionPurchase'],
  },
  {
    id: 'features/subscriptions/api.ts#paySubscriptionStripe',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/stripe/pay',
    capability: 'newapi.finance.subscription-purchase',
    surfaces: ['wallet.actions.subscriptionPurchase'],
  },
  {
    id: 'features/subscriptions/api.ts#paySubscriptionWaffoPancake',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/waffo-pancake/pay',
    capability: 'newapi.finance.subscription-purchase',
    surfaces: ['wallet.actions.subscriptionPurchase'],
  },
  {
    id: 'features/subscriptions/api.ts#resetPlanSubscriptions',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/admin/plans/:id/subscriptions/reset',
    capability: 'newapi.subscription.user-reset',
    surfaces: ['subscriptions.actions.userReset'],
  },
  {
    id: 'features/subscriptions/api.ts#resetUserSubscriptionsByPlan',
    kind: 'request',
    method: 'POST',
    path: '/api/subscription/admin/users/:id/subscriptions/reset',
    capability: 'newapi.subscription.user-reset',
    surfaces: ['subscriptions.actions.userReset'],
  },
  {
    id: 'features/subscriptions/api.ts#updateBillingPreference',
    kind: 'request',
    method: 'PUT',
    path: '/api/subscription/self/preference',
    capability: 'newapi.subscription.self-write',
    surfaces: ['wallet.actions.subscriptionSelfWrite'],
  },
  {
    id: 'features/subscriptions/api.ts#updatePlan',
    kind: 'request',
    method: 'PUT',
    path: '/api/subscription/admin/plans/:id',
    capability: 'newapi.subscription.plan-write',
    surfaces: ['subscriptions.actions.planWrite'],
  },
  {
    id: 'features/system-info/api.ts#deleteStaleSystemInstance',
    kind: 'request',
    method: 'DELETE',
    path: '/api/system-info/instances/:node_name',
    capability: 'newapi.system.instance-delete',
    surfaces: ['systemInfo.actions.deleteInstance'],
  },
  {
    id: 'features/system-info/api.ts#deleteStaleSystemInstances',
    kind: 'request',
    method: 'DELETE',
    path: '/api/system-info/stale-instances',
    capability: 'newapi.system.instance-delete',
    surfaces: ['systemInfo.actions.deleteInstance'],
  },
  {
    id: 'features/system-info/api.ts#listSystemInstances',
    kind: 'request',
    method: 'GET',
    path: '/api/system-info/instances',
    capability: 'newapi.system.instance-read',
    surfaces: ['systemInfo'],
  },
  {
    id: 'features/system-settings/api.ts#confirmPaymentCompliance',
    kind: 'request',
    method: 'POST',
    path: '/api/option/payment_compliance',
    capability: 'newapi.finance.compliance-write',
    surfaces: ['systemSettingsPayment.actions.complianceWrite'],
  },
  {
    id: 'features/system-settings/api.ts#fetchUpstreamRatios',
    kind: 'request',
    method: 'POST',
    path: '/api/ratio_sync/fetch',
    capability: 'newapi.pricing.sync',
    surfaces: ['systemSettingsPricing.actions.sync'],
  },
  {
    id: 'features/system-settings/api.ts#getCurrentLogCleanupTask',
    kind: 'request',
    method: 'GET',
    path: '/api/system-task/current',
    capability: 'newapi.system.task-read',
    surfaces: ['systemSettingsPerformance.queries.cleanupTask'],
  },
  {
    id: 'features/system-settings/api.ts#getSystemOptions',
    kind: 'request',
    method: 'GET',
    path: '/api/option/',
    capability: 'newapi.setting.read',
    surfaces: [
      'systemSettings',
      'systemSettingsPayment',
      'subscriptions.queries.options',
      'modelsMetadata.queries.options',
    ],
  },
  {
    id: 'features/system-settings/api.ts#getSystemTask',
    kind: 'request',
    method: 'GET',
    path: '/api/system-task/:task_id',
    capability: 'newapi.system.task-read',
    surfaces: ['systemSettingsPerformance.queries.cleanupTask'],
  },
  {
    id: 'features/system-settings/api.ts#getUpstreamChannels',
    kind: 'request',
    method: 'GET',
    path: '/api/ratio_sync/channels',
    capability: 'newapi.pricing.sync',
    surfaces: ['systemSettingsPricing.actions.sync'],
  },
  {
    id: 'features/system-settings/api.ts#listSystemTasks',
    kind: 'request',
    method: 'GET',
    path: '/api/system-task/list',
    capability: 'newapi.system.task-read',
    surfaces: ['systemInfo'],
  },
  {
    id: 'features/system-settings/api.ts#resetModelRatios',
    kind: 'request',
    method: 'POST',
    path: '/api/option/rest_model_ratio',
    capability: 'newapi.pricing.write',
    surfaces: ['systemSettingsPricing.actions.write'],
  },
  {
    id: 'features/system-settings/api.ts#startLogCleanupTask',
    kind: 'request',
    method: 'POST',
    path: '/api/system-task/log-cleanup',
    capability: 'newapi.log.cleanup',
    surfaces: ['systemSettingsPerformance.actions.logCleanup'],
  },
  {
    id: 'features/system-settings/api.ts#updateSystemOption',
    kind: 'request',
    method: 'PUT',
    path: '/api/option/',
    capability: 'newapi.setting.write',
    surfaces: ['systemSettings.actions.write'],
  },
  {
    id: 'features/system-settings/auth/custom-oauth/api.ts#createCustomOAuthProvider',
    kind: 'request',
    method: 'POST',
    path: '/api/custom-oauth-provider/',
    capability: 'newapi.oauth.provider-create',
    surfaces: ['systemSettingsOAuth.actions.providerCreate'],
  },
  {
    id: 'features/system-settings/auth/custom-oauth/api.ts#deleteCustomOAuthProvider',
    kind: 'request',
    method: 'DELETE',
    path: '/api/custom-oauth-provider/:id',
    capability: 'newapi.oauth.provider-delete',
    surfaces: ['systemSettingsOAuth.actions.providerDelete'],
  },
  {
    id: 'features/system-settings/auth/custom-oauth/api.ts#discoverOIDCEndpoints',
    kind: 'request',
    method: 'POST',
    path: '/api/custom-oauth-provider/discovery',
    capability: 'newapi.oauth.provider-discover',
    surfaces: ['systemSettingsOAuth.actions.providerDiscover'],
  },
  {
    id: 'features/system-settings/auth/custom-oauth/api.ts#getCustomOAuthProvider',
    kind: 'request',
    method: 'GET',
    path: '/api/custom-oauth-provider/:id',
    capability: 'newapi.oauth.provider-read',
    surfaces: ['systemSettingsOAuth'],
  },
  {
    id: 'features/system-settings/auth/custom-oauth/api.ts#getCustomOAuthProviders',
    kind: 'request',
    method: 'GET',
    path: '/api/custom-oauth-provider/',
    capability: 'newapi.oauth.provider-read',
    surfaces: ['systemSettingsOAuth'],
  },
  {
    id: 'features/system-settings/auth/custom-oauth/api.ts#updateCustomOAuthProvider',
    kind: 'request',
    method: 'PUT',
    path: '/api/custom-oauth-provider/:id',
    capability: 'newapi.oauth.provider-write',
    surfaces: ['systemSettingsOAuth.actions.providerWrite'],
  },
  {
    id: 'features/system-settings/general/channel-affinity/api.ts#clearAllCache',
    kind: 'request',
    method: 'DELETE',
    path: '/api/option/channel_affinity_cache',
    capability: 'newapi.system.cache-manage',
    surfaces: ['systemSettingsCache.actions.manage'],
  },
  {
    id: 'features/system-settings/general/channel-affinity/api.ts#clearRuleCache',
    kind: 'request',
    method: 'DELETE',
    path: '/api/option/channel_affinity_cache',
    capability: 'newapi.system.cache-manage',
    surfaces: ['systemSettingsCache.actions.manage'],
  },
  {
    id: 'features/system-settings/general/channel-affinity/api.ts#getAffinityUsageCache',
    kind: 'request',
    method: 'GET',
    path: '/api/log/channel_affinity_usage_cache',
    capability: 'newapi.log.affinity-read',
    surfaces: ['usageLogAffinity'],
  },
  {
    id: 'features/system-settings/general/channel-affinity/api.ts#getCacheStats',
    kind: 'request',
    method: 'GET',
    path: '/api/option/channel_affinity_cache',
    capability: 'newapi.system.cache-read',
    surfaces: ['systemSettingsCache'],
  },
  {
    id: 'features/system-settings/integrations/waffo-pancake-api.ts#createWaffoPancakePair',
    kind: 'request',
    method: 'POST',
    path: '/api/option/waffo-pancake/pair',
    capability: 'newapi.finance.provider-write',
    surfaces: ['systemSettingsPayment.actions.providerWrite'],
  },
  {
    id: 'features/system-settings/integrations/waffo-pancake-api.ts#listWaffoPancakeCatalog',
    kind: 'request',
    method: 'GET',
    path: '/api/option/waffo-pancake/catalog',
    capability: 'newapi.pricing.read',
    surfaces: ['systemSettingsPricing'],
  },
  {
    id: 'features/system-settings/integrations/waffo-pancake-api.ts#saveWaffoPancakeConfig',
    kind: 'request',
    method: 'POST',
    path: '/api/option/waffo-pancake/save',
    capability: 'newapi.finance.provider-write',
    surfaces: ['systemSettingsPayment.actions.providerWrite'],
  },
  {
    id: 'features/system-settings/maintenance/log-settings-section.tsx#LogSettingsSection:DELETE:/api/performance/logs',
    kind: 'request',
    method: 'DELETE',
    path: '/api/performance/logs',
    capability: 'newapi.performance.log-delete',
    surfaces: ['systemSettingsPerformance.actions.logDelete'],
  },
  {
    id: 'features/system-settings/maintenance/log-settings-section.tsx#LogSettingsSection:GET:/api/performance/logs',
    kind: 'request',
    method: 'GET',
    path: '/api/performance/logs',
    capability: 'newapi.performance.log-read',
    surfaces: ['systemSettingsPerformance.actions.logRead'],
  },
  {
    id: 'features/system-settings/maintenance/performance-section.tsx#PerformanceSection:DELETE:/api/performance/disk_cache',
    kind: 'request',
    method: 'DELETE',
    path: '/api/performance/disk_cache',
    capability: 'newapi.performance.manage',
    surfaces: ['systemSettingsPerformance.actions.manage'],
  },
  {
    id: 'features/system-settings/maintenance/performance-section.tsx#PerformanceSection:GET:/api/performance/stats',
    kind: 'request',
    method: 'GET',
    path: '/api/performance/stats',
    capability: 'newapi.performance.read',
    surfaces: ['systemSettingsPerformance'],
  },
  {
    id: 'features/system-settings/maintenance/performance-section.tsx#PerformanceSection:POST:/api/performance/gc',
    kind: 'request',
    method: 'POST',
    path: '/api/performance/gc',
    capability: 'newapi.performance.manage',
    surfaces: ['systemSettingsPerformance.actions.manage'],
  },
  {
    id: 'features/system-settings/maintenance/performance-section.tsx#PerformanceSection:POST:/api/performance/reset_stats',
    kind: 'request',
    method: 'POST',
    path: '/api/performance/reset_stats',
    capability: 'newapi.performance.manage',
    surfaces: ['systemSettingsPerformance.actions.manage'],
  },
  {
    id: 'features/usage-logs/api.ts#getAllLogs',
    kind: 'request',
    method: 'GET',
    path: '/api/log/',
    capability: 'newapi.log.read',
    surfaces: ['usageLogsEntry', 'scope:usageLogs.all'],
  },
  {
    id: 'features/usage-logs/api.ts#getAllMidjourneyLogs',
    kind: 'request',
    method: 'GET',
    path: '/api/mj/',
    capability: 'newapi.midjourney.read',
    surfaces: ['taskLogsEntry', 'drawingLogsEntry', 'scope:midjourneyLogs.all'],
  },
  {
    id: 'features/usage-logs/api.ts#getAllTaskLogs',
    kind: 'request',
    method: 'GET',
    path: '/api/task/',
    capability: 'newapi.task.read',
    surfaces: ['taskLogsEntry', 'taskLogsSectionEntry', 'scope:taskLogs.all'],
  },
  {
    id: 'features/usage-logs/api.ts#getLogStats',
    kind: 'request',
    method: 'GET',
    path: '/api/log/stat',
    capability: 'newapi.log.stat-read',
    surfaces: ['scope:usageLogStats.all'],
  },
  {
    id: 'features/usage-logs/api.ts#getUserInfo',
    kind: 'request',
    method: 'GET',
    path: '/api/user/:id',
    capability: 'newapi.user.admin-read',
    surfaces: ['usageLogUserDetail'],
  },
  {
    id: 'features/usage-logs/api.ts#getUserLogStats',
    kind: 'request',
    method: 'GET',
    path: '/api/log/self/stat',
    capability: 'newapi.log.self-read',
    surfaces: ['scope:usageLogStats.self'],
  },
  {
    id: 'features/usage-logs/api.ts#getUserLogs',
    kind: 'request',
    method: 'GET',
    path: '/api/log/self',
    capability: 'newapi.log.self-read',
    surfaces: ['usageLogsEntry', 'scope:usageLogs.self'],
  },
  {
    id: 'features/usage-logs/api.ts#getUserMidjourneyLogs',
    kind: 'request',
    method: 'GET',
    path: '/api/mj/self',
    capability: 'newapi.midjourney.self-read',
    surfaces: [
      'taskLogsEntry',
      'drawingLogsEntry',
      'scope:midjourneyLogs.self',
    ],
  },
  {
    id: 'features/usage-logs/api.ts#getUserTaskLogs',
    kind: 'request',
    method: 'GET',
    path: '/api/task/self',
    capability: 'newapi.task.self-read',
    surfaces: ['taskLogsEntry', 'taskLogsSectionEntry', 'scope:taskLogs.self'],
  },
  {
    id: 'features/usage-logs/components/columns/task-logs-columns.tsx#useTaskLogsColumns',
    kind: 'dom-sink',
    method: 'GET',
    path: '/v1/videos/:task_id/content',
    capability: 'newapi.task.content-read',
    surfaces: ['taskContent'],
  },
  {
    id: 'features/users/api.ts#adjustUserQuota',
    kind: 'request',
    method: 'POST',
    path: '/api/user/manage',
    capability: 'newapi.user.admin-manage',
    surfaces: ['users.actions.manage'],
  },
  {
    id: 'features/users/api.ts#adminClearUserBinding',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/:id/bindings/:binding_type',
    capability: 'newapi.user.binding-delete',
    surfaces: ['users.actions.bindingDeleteBuiltin'],
  },
  {
    id: 'features/users/api.ts#adminUnbindCustomOAuth',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/:id/oauth/bindings/:provider_id',
    capability: 'newapi.oauth.binding-delete',
    surfaces: ['users.actions.bindingDeleteCustom'],
  },
  {
    id: 'features/users/api.ts#createUser',
    kind: 'request',
    method: 'POST',
    path: '/api/user/',
    capability: 'newapi.user.admin-create',
    surfaces: ['users.actions.create'],
  },
  {
    id: 'features/users/api.ts#deleteUser',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/:id',
    capability: 'newapi.user.admin-delete',
    surfaces: ['users.actions.delete'],
  },
  {
    id: 'features/users/api.ts#getGroups',
    kind: 'request',
    method: 'GET',
    path: '/api/group/',
    capability: 'newapi.group.read',
    surfaces: ['groupOptions'],
  },
  {
    id: 'features/users/api.ts#getPermissionCatalog',
    kind: 'request',
    method: 'GET',
    path: '/api/authz/catalog',
    capability: 'newapi.permission.catalog-read',
    surfaces: ['users.queries.permissionCatalog'],
  },
  {
    id: 'features/users/api.ts#getUser',
    kind: 'request',
    method: 'GET',
    path: '/api/user/:id',
    capability: 'newapi.user.admin-read',
    surfaces: ['users'],
  },
  {
    id: 'features/users/api.ts#getUserOAuthBindings',
    kind: 'request',
    method: 'GET',
    path: '/api/user/:id/oauth/bindings',
    capability: 'newapi.oauth.binding-read',
    surfaces: ['users.actions.bindingsRead'],
  },
  {
    id: 'features/users/api.ts#getUsers',
    kind: 'request',
    method: 'GET',
    path: '/api/user/',
    capability: 'newapi.user.admin-read',
    surfaces: ['users'],
  },
  {
    id: 'features/users/api.ts#manageUser',
    kind: 'request',
    method: 'POST',
    path: '/api/user/manage',
    capability: 'newapi.user.admin-manage',
    surfaces: ['users.actions.manage'],
  },
  {
    id: 'features/users/api.ts#resetUserPasskey',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/:id/reset_passkey',
    capability: 'newapi.user.security-reset',
    surfaces: ['users.actions.securityReset'],
  },
  {
    id: 'features/users/api.ts#resetUserTwoFA',
    kind: 'request',
    method: 'DELETE',
    path: '/api/user/:id/2fa',
    capability: 'newapi.user.security-reset',
    surfaces: ['users.actions.securityReset'],
  },
  {
    id: 'features/users/api.ts#searchUsers',
    kind: 'request',
    method: 'GET',
    path: '/api/user/search',
    capability: 'newapi.user.admin-read',
    surfaces: ['users'],
  },
  {
    id: 'features/users/api.ts#updateUser',
    kind: 'request',
    method: 'PUT',
    path: '/api/user/',
    capability: 'newapi.user.admin-write',
    surfaces: ['users.actions.write'],
  },
  {
    id: 'features/wallet/api.ts#calculateAmount',
    kind: 'request',
    method: 'POST',
    path: '/api/user/amount',
    capability: 'newapi.pricing.payment-quote',
    surfaces: ['wallet.queries.paymentQuote'],
  },
  {
    id: 'features/wallet/api.ts#calculateStripeAmount',
    kind: 'request',
    method: 'POST',
    path: '/api/user/stripe/amount',
    capability: 'newapi.pricing.payment-quote',
    surfaces: ['wallet.queries.paymentQuote'],
  },
  {
    id: 'features/wallet/api.ts#calculateWaffoAmount',
    kind: 'request',
    method: 'POST',
    path: '/api/user/waffo/amount',
    capability: 'newapi.pricing.payment-quote',
    surfaces: ['wallet.queries.paymentQuote'],
  },
  {
    id: 'features/wallet/api.ts#calculateWaffoPancakeAmount',
    kind: 'request',
    method: 'POST',
    path: '/api/user/waffo-pancake/amount',
    capability: 'newapi.pricing.payment-quote',
    surfaces: ['wallet.queries.paymentQuote'],
  },
  {
    id: 'features/wallet/api.ts#completeOrder',
    kind: 'request',
    method: 'POST',
    path: '/api/user/topup/complete',
    capability: 'newapi.finance.topup-complete',
    surfaces: ['wallet.actions.complete'],
  },
  {
    id: 'features/wallet/api.ts#getAffiliateCode',
    kind: 'request',
    method: 'GET',
    path: '/api/user/aff',
    capability: 'newapi.user.affiliation-read',
    surfaces: ['wallet.queries.affiliation'],
  },
  {
    id: 'features/wallet/api.ts#getAllBillingHistory',
    kind: 'request',
    method: 'GET',
    path: '/api/user/topup',
    capability: 'newapi.finance.topup-read-all',
    surfaces: ['scope:walletBilling.all'],
  },
  {
    id: 'features/wallet/api.ts#getTopupInfo',
    kind: 'request',
    method: 'GET',
    path: '/api/user/topup/info',
    capability: 'newapi.pricing.read',
    surfaces: ['wallet.queries.topupInfo'],
  },
  {
    id: 'features/wallet/api.ts#getUserBillingHistory',
    kind: 'request',
    method: 'GET',
    path: '/api/user/topup/self',
    capability: 'newapi.finance.topup-read',
    surfaces: ['scope:walletBilling.self'],
  },
  {
    id: 'features/wallet/api.ts#redeemTopupCode',
    kind: 'request',
    method: 'POST',
    path: '/api/user/topup',
    capability: 'newapi.finance.topup-create',
    surfaces: ['wallet.actions.topupCreate'],
  },
  {
    id: 'features/wallet/api.ts#requestCreemPayment',
    kind: 'request',
    method: 'POST',
    path: '/api/user/creem/pay',
    capability: 'newapi.finance.payment-create',
    surfaces: ['wallet.actions.paymentCreate'],
  },
  {
    id: 'features/wallet/api.ts#requestPayment',
    kind: 'request',
    method: 'POST',
    path: '/api/user/pay',
    capability: 'newapi.finance.payment-create',
    surfaces: ['wallet.actions.paymentCreate'],
  },
  {
    id: 'features/wallet/api.ts#requestStripePayment',
    kind: 'request',
    method: 'POST',
    path: '/api/user/stripe/pay',
    capability: 'newapi.finance.payment-create',
    surfaces: ['wallet.actions.paymentCreate'],
  },
  {
    id: 'features/wallet/api.ts#requestWaffoPancakePayment',
    kind: 'request',
    method: 'POST',
    path: '/api/user/waffo-pancake/pay',
    capability: 'newapi.finance.payment-create',
    surfaces: ['wallet.actions.paymentCreate'],
  },
  {
    id: 'features/wallet/api.ts#requestWaffoPayment',
    kind: 'request',
    method: 'POST',
    path: '/api/user/waffo/pay',
    capability: 'newapi.finance.payment-create',
    surfaces: ['wallet.actions.paymentCreate'],
  },
  {
    id: 'features/wallet/api.ts#transferAffiliateQuota',
    kind: 'request',
    method: 'POST',
    path: '/api/user/aff_transfer',
    capability: 'newapi.quota.affiliation-transfer',
    surfaces: ['wallet.actions.affiliationTransfer'],
  },
  {
    id: 'lib/api.ts#disable2FA',
    kind: 'request',
    method: 'POST',
    path: '/api/user/2fa/disable',
    capability: 'newapi.user.twofa-write',
    surfaces: ['profileSecurity.actions.twoFAWrite'],
  },
  {
    id: 'lib/api.ts#enable2FA',
    kind: 'request',
    method: 'POST',
    path: '/api/user/2fa/enable',
    capability: 'newapi.user.twofa-write',
    surfaces: ['profileSecurity.actions.twoFAWrite'],
  },
  {
    id: 'lib/api.ts#get2FAStatus',
    kind: 'request',
    method: 'GET',
    path: '/api/user/2fa/status',
    capability: 'newapi.user.twofa-read',
    surfaces: ['profileSecurity.queries.twoFAStatus'],
  },
  {
    id: 'lib/api.ts#getSelf',
    kind: 'request',
    method: 'GET',
    path: '/api/user/self',
    capability: 'newapi.user.self-read',
    surfaces: ['profile'],
  },
  {
    id: 'lib/api.ts#getUserGroups',
    kind: 'request',
    method: 'GET',
    path: '/api/user/self/groups',
    capability: 'newapi.group.self-read',
    surfaces: ['apiKeys.queries.selfGroups', 'playground.queries.userGroups'],
  },
  {
    id: 'lib/api.ts#getUserModels',
    kind: 'request',
    method: 'GET',
    path: '/api/user/models',
    capability: 'newapi.model.self-read',
    surfaces: [
      'apiKeys.queries.userModels',
      'overview.queries.userModels',
      'playground.queries.userModels',
    ],
  },
  {
    id: 'lib/api.ts#regenerate2FABackupCodes',
    kind: 'request',
    method: 'POST',
    path: '/api/user/2fa/backup_codes',
    capability: 'newapi.user.twofa-write',
    surfaces: ['profileSecurity.actions.twoFAWrite'],
  },
  {
    id: 'lib/api.ts#setup2FA',
    kind: 'request',
    method: 'POST',
    path: '/api/user/2fa/setup',
    capability: 'newapi.user.twofa-write',
    surfaces: ['profileSecurity.actions.twoFAWrite'],
  },
] as const satisfies readonly CallerBinding[]

export const CALLER_EXEMPTIONS = [
  {
    id: 'features/about/api.ts#getAboutContent',
    kind: 'public-content',
    method: 'GET',
    path: '/api/about',
    artifactReason: 'public-content',
  },
  {
    id: 'features/auth/api.ts#createOAuthFlow',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/oauth/state',
    artifactReason: 'oauth-callback-flow',
  },
  {
    id: 'features/auth/api.ts#login',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/login',
    artifactReason: 'login',
  },
  {
    id: 'features/auth/api.ts#login2fa',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/login/2fa',
    artifactReason: 'login',
  },
  {
    id: 'features/auth/api.ts#logout',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/auth/logout',
    artifactReason: 'logout',
  },
  {
    id: 'features/auth/api.ts#register',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/register',
    artifactReason: 'anonymous-auth-flow',
  },
  {
    id: 'features/auth/api.ts#sendEmailVerification',
    kind: 'pre-auth',
    method: 'GET',
    path: '/api/verification',
    artifactReason: 'anonymous-auth-flow',
  },
  {
    id: 'features/auth/api.ts#sendPasswordResetEmail',
    kind: 'pre-auth',
    method: 'GET',
    path: '/api/reset_password',
    artifactReason: 'anonymous-auth-flow',
  },
  {
    id: 'features/auth/api.ts#telegramLogin',
    kind: 'pre-auth',
    method: 'GET',
    path: '/api/oauth/telegram/login',
    artifactReason: 'oauth-callback-flow',
  },
  {
    id: 'features/auth/api.ts#wechatLoginByCode',
    kind: 'pre-auth',
    method: 'GET',
    path: '/api/oauth/wechat',
    artifactReason: 'oauth-callback-flow',
  },
  {
    id: 'features/auth/passkey/api.ts#beginPasskeyLogin',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/passkey/login/begin',
    artifactReason: 'login',
  },
  {
    id: 'features/auth/passkey/api.ts#finishPasskeyLogin',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/passkey/login/finish',
    artifactReason: 'login',
  },
  {
    id: 'features/auth/reset-password-confirm/index.tsx#ResetPasswordConfirm',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/reset',
    artifactReason: 'anonymous-auth-flow',
  },
  {
    id: 'features/auth/sluice/api.ts#requestSluiceExchange',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/auth/sluice',
    artifactReason: 'login',
  },
  {
    id: 'features/dashboard/api.ts#getUptimeStatus',
    kind: 'public-content',
    method: 'GET',
    path: '/api/uptime/status',
    artifactReason: 'public-status',
  },
  {
    id: 'features/home/api.ts#getHomePageContent',
    kind: 'public-content',
    method: 'GET',
    path: '/api/home_page_content',
    artifactReason: 'public-content',
  },
  {
    id: 'features/legal/api.ts#getPrivacyPolicy',
    kind: 'public-content',
    method: 'GET',
    path: '/api/privacy-policy',
    artifactReason: 'public-content',
  },
  {
    id: 'features/legal/api.ts#getUserAgreement',
    kind: 'public-content',
    method: 'GET',
    path: '/api/user-agreement',
    artifactReason: 'public-content',
  },
  {
    id: 'features/performance-metrics/api.ts#getPerfMetrics',
    kind: 'public-content',
    method: 'GET',
    path: '/api/perf-metrics',
    artifactReason: 'public-or-config-authenticated-content',
  },
  {
    id: 'features/performance-metrics/api.ts#getPerfMetricsSummary',
    kind: 'public-content',
    method: 'GET',
    path: '/api/perf-metrics/summary',
    artifactReason: 'public-or-config-authenticated-content',
  },
  {
    id: 'features/pricing/api.ts#getPricing',
    kind: 'public-content',
    method: 'GET',
    path: '/api/pricing',
    artifactReason: 'public-or-config-authenticated-content',
  },
  {
    id: 'features/profile/api.ts#sendEmailVerification',
    kind: 'pre-auth',
    method: 'GET',
    path: '/api/verification',
    artifactReason: 'anonymous-auth-flow',
  },
  {
    id: 'features/profile/components/tabs/account-bindings-tab.tsx#AccountBindingsTab',
    kind: 'pre-auth',
    method: 'GET',
    path: '/api/oauth/:provider',
    artifactReason: 'oauth-callback-flow',
  },
  {
    id: 'features/rankings/api.ts#getRankings',
    kind: 'public-content',
    method: 'GET',
    path: '/api/rankings',
    artifactReason: 'public-or-config-authenticated-content',
  },
  {
    id: 'features/setup/api.ts#getSetupStatus',
    kind: 'pre-auth',
    method: 'GET',
    path: '/api/setup',
    artifactReason: 'bootstrap',
  },
  {
    id: 'features/setup/api.ts#submitSetup',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/setup',
    artifactReason: 'bootstrap',
  },
  {
    id: 'features/system-settings/maintenance/update-checker-section.tsx#UpdateCheckerSection',
    kind: 'external-service',
    method: 'GET',
    path: 'https://api.github.com/repos/Calcium-Ion/new-api/releases/latest',
  },
  {
    id: 'features/users/components/dialogs/user-binding-dialog.tsx#UserBindingDialog',
    kind: 'public-content',
    method: 'GET',
    path: '/api/status',
    artifactReason: 'public-status',
  },
  {
    id: 'hooks/use-system-config.ts#mapStatusDataToConfig',
    kind: 'public-content',
    method: 'GET',
    path: '/api/status',
    artifactReason: 'public-status',
  },
  {
    id: 'lib/api.ts#getNotice',
    kind: 'public-content',
    method: 'GET',
    path: '/api/notice',
    artifactReason: 'public-content',
  },
  {
    id: 'lib/api.ts#getStatus',
    kind: 'public-content',
    method: 'GET',
    path: '/api/status',
    artifactReason: 'public-status',
  },
  {
    id: 'lib/auth-session.ts#createRefreshRunner',
    kind: 'pre-auth',
    method: 'POST',
    path: '/api/user/auth/refresh',
    artifactReason: 'session-refresh',
  },
  {
    id: 'routes/oauth/$provider.tsx#MODULE',
    kind: 'pre-auth',
    method: 'GET',
    path: '/api/oauth/:provider',
    artifactReason: 'oauth-callback-flow',
  },
] as const satisfies readonly CallerExemption[]

export const TRANSPORT_COMPUTED_ALLOWANCES = [
  {
    id: 'lib/http-client.ts#request',
    reason:
      'Transport funnel: api.get/post/put/delete/patch build the config and ' +
      'pass the literal path declared at their own call sites, which are ' +
      'scanned and bound individually.',
  },
  {
    id: 'components/ai-elements/prompt-input.tsx#PromptInput',
    reason:
      'fetch(url) reads a browser-local blob: URL for an attached file; no ' +
      'backend route is involved.',
  },
  {
    id: 'features/dashboard/lib/api-info.ts#testUrlLatency',
    reason:
      'fetch(url, HEAD, no-cors) probes latency of a user-supplied upstream ' +
      'URL, not a governed backend route.',
  },
] as const satisfies readonly TransportComputedAllowance[]

// Governed artifact routes with no browser caller. Exact set — no wildcards.
// The parity suite proves artifact = manifest ∪ UNEXPOSED per (method, path).
export const UNEXPOSED_BACKEND_ROUTES = [
  {
    method: 'POST',
    path: '/api/channel/ollama/pull',
    capability: 'newapi.channel.sensitive-write',
  },
  {
    method: 'POST',
    path: '/api/deployments/test-connection',
    capability: 'newapi.deployment.test',
  },
  { method: 'GET', path: '/api/log/search', capability: 'newapi.log.read' },
  {
    method: 'GET',
    path: '/api/log/self/search',
    capability: 'newapi.log.self-read',
  },
  {
    method: 'GET',
    path: '/api/models',
    capability: 'newapi.model.catalog-read',
  },
  {
    method: 'GET',
    path: '/api/status/test',
    capability: 'newapi.system.status-test',
  },
  {
    method: 'POST',
    path: '/api/subscription/admin/bind',
    capability: 'newapi.subscription.bind',
  },
  {
    method: 'GET',
    path: '/api/user/2fa/stats',
    capability: 'newapi.user.security-read',
  },
] as const

// ---------------------------------------------------------------------------
// normalizeCallerPath — canonicalize a raw source path to its unique artifact
// route. Ladder: strip query/hash → byte-exact (param-free) →
// segment-structural unique-min-param → trailing-slash toggle → exemptions →
// machine-plane reject. Ambiguity or no match returns null; callers fail.
// ---------------------------------------------------------------------------

export interface ArtifactRouteTable {
  governed: readonly { method: string; path: string; permission: string }[]
  exemptions: readonly { method: string; path: string; reason: string }[]
  machinePrefixes: readonly string[]
}

export type NormalizedCaller =
  | { type: 'governed'; path: string; capability: string }
  | { type: 'exemption'; path: string; reason: string }
  | { type: 'machine-plane'; prefix: string }
  | { type: 'unmatched' }
  | { type: 'ambiguous'; candidates: readonly string[] }

const pathSegments = (path: string): string[] =>
  path.split('/').filter((seg) => seg !== '')

// Structural match of caller segments ('${}' = path-param hole) against an
// artifact route (':param'). Returns the number of artifact params used, or
// null when the shapes differ.
function matchLevel(
  callerSegs: readonly string[],
  routeSegs: readonly string[]
): number | null {
  if (callerSegs.length !== routeSegs.length) return null
  let params = 0
  for (let i = 0; i < callerSegs.length; i++) {
    const caller = callerSegs[i]
    const route = routeSegs[i]
    if (route.startsWith(':')) {
      params += 1
      continue
    }
    if (caller.startsWith('${')) return null
    if (caller !== route) return null
  }
  return params
}

interface TableRow {
  method: string
  path: string
  value: string
}

function resolveTable(
  method: string,
  base: string,
  table: readonly TableRow[]
): { winner: TableRow | null; ambiguous: boolean } {
  const hasParam = base.includes('${')
  if (!hasParam) {
    const exact = table.filter((r) => r.method === method && r.path === base)
    if (exact.length === 1) return { winner: exact[0], ambiguous: false }
    if (exact.length > 1) return { winner: null, ambiguous: true }
  }
  const callerSegs = pathSegments(base)
  const scored: { level: number; row: TableRow }[] = []
  for (const row of table) {
    if (row.method !== method) continue
    const level = matchLevel(callerSegs, pathSegments(row.path))
    if (level !== null) scored.push({ level, row })
  }
  if (scored.length === 0) return { winner: null, ambiguous: false }
  scored.sort((a, b) => a.level - b.level)
  const best = scored.filter((s) => s.level === scored[0].level)
  if (best.length === 1) return { winner: best[0].row, ambiguous: false }
  return { winner: null, ambiguous: true }
}

const trailingVariants = (path: string): string[] =>
  path.endsWith('/') ? [path, path.slice(0, -1)] : [path, `${path}/`]

// Strip query/hash from a raw literal path, or normalize a template literal:
// a '${}' hole spanning a full segment stays as a param hole; any other hole
// (query/suffix interpolation) cuts the remainder.
export function stripToBasePath(raw: string): string {
  let out = ''
  let i = 0
  while (i < raw.length) {
    const c = raw[i]
    if (c === '?' || c === '#') break
    if (c === '$' && raw[i + 1] === '{') {
      let depth = 1
      let j = i + 2
      while (j < raw.length && depth > 0) {
        if (raw[j] === '\\') j += 1
        else if (raw[j] === '{') depth += 1
        else if (raw[j] === '}') depth -= 1
        j += 1
      }
      const preceded = out === '' || out.endsWith('/')
      const followed = j >= raw.length || raw[j] === '/'
      if (preceded && followed) {
        out += '${}'
        i = j
        continue
      }
      break
    }
    out += c
    i += 1
  }
  return out
}

export function normalizeCallerPath(
  method: string,
  rawPath: string,
  table: ArtifactRouteTable
): NormalizedCaller {
  const upper = method.toUpperCase()
  const base = stripToBasePath(rawPath)
  const governedTable: TableRow[] = table.governed.map((r) => ({
    method: r.method.toUpperCase(),
    path: r.path,
    value: r.permission,
  }))
  const exemptionTable: TableRow[] = table.exemptions.map((r) => ({
    method: r.method.toUpperCase(),
    path: r.path,
    value: r.reason,
  }))
  for (const candidate of trailingVariants(base)) {
    const { winner, ambiguous } = resolveTable(upper, candidate, governedTable)
    if (ambiguous) {
      return { type: 'ambiguous', candidates: [candidate] }
    }
    if (winner) {
      return { type: 'governed', path: winner.path, capability: winner.value }
    }
  }
  for (const candidate of trailingVariants(base)) {
    const { winner, ambiguous } = resolveTable(upper, candidate, exemptionTable)
    if (ambiguous) {
      return { type: 'ambiguous', candidates: [candidate] }
    }
    if (winner) {
      return { type: 'exemption', path: winner.path, reason: winner.value }
    }
  }
  for (const prefix of table.machinePrefixes) {
    if (prefix.startsWith(':')) continue
    const trimmed = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix
    if (base === trimmed || base.startsWith(`${trimmed}/`)) {
      return { type: 'machine-plane', prefix }
    }
  }
  return { type: 'unmatched' }
}
