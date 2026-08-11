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
import { ROLE } from '@/lib/roles'

// ===========================================================================
// SURFACE_REQUIREMENTS — the single typed authorization registry.
//
// Every governed UI surface (route, sidebar entry, query, button, data scope)
// is declared exactly once here, pairing the managed capability requirement
// (enterprise projection keys) with the legacy requirement (numeric role /
// local admin-permission matrix) that preserves pre-governance behavior.
//
// Capability keys are the backend-authoritative keys from
// router/enterprise_permissions.json; they MUST NOT be re-declared as bare
// string literals anywhere else in the app. Consumers reference surfaces via
// this registry and evaluate them through `decideAccess` /
// `evaluateSurface` (see lib/enterprise-route-guard.ts) or the hooks in
// hooks/use-route-access.ts.
// ===========================================================================

// A managed capability requirement. `allOf` requires every key to be
// effectively granted; `anyOf` requires at least one. When both are present,
// both clauses must pass. An empty requirement is malformed and fails closed.
export interface CapabilityRequirement {
  allOf?: readonly string[]
  anyOf?: readonly string[]
}

// A concrete backend route whose permission must match this surface. Keeping
// method/path bindings beside the UI requirement lets the parity suite prove
// that a capability is attached to the API call the surface can actually
// issue, rather than merely existing somewhere in the backend catalog.
export interface BackendRouteBinding {
  method: string
  path: string
  capability: string
}

// The legacy (pre-governance) requirement for a surface. This reproduces the
// exact pre-wire behavior so legacy deployments are bit-for-bit unaffected.
export type LegacyRequirement =
  // Numeric role floor (e.g. role >= ADMIN).
  | { kind: 'min-role'; role: number }
  // Exact numeric role (e.g. the SUPER_ADMIN-only pages).
  | { kind: 'exact-role'; role: number }
  // Local admin-permission matrix cell, with the SUPER_ADMIN bypass that the
  // pre-wire hasPermission applied.
  | { kind: 'admin-permission'; resource: string; action: string }
  // Any authenticated session (self-scope surfaces open to every user).
  | { kind: 'authenticated' }
  // Never available in legacy mode (managed-only affordances).
  | { kind: 'never' }

// One governed surface. `managed` is evaluated against the enterprise
// capability projection; `legacy` against the local session user. Subordinate
// `queries` (data fetches the page may fire) and `actions` (mutations /
// affordances) are full surfaces so each can narrow the parent's requirement.
// `availability: 'legacy-only'` marks flows the backend keeps on legacy
// session semantics: managed sessions deny them regardless of granted
// capabilities, legacy sessions keep the declared legacy rule, and unknown
// authority (bootstrapping / stale projection) fails closed as usual.
export interface SurfaceSpec {
  managed: CapabilityRequirement
  legacy: LegacyRequirement
  availability?: 'legacy-only'
  backendRoutes?: readonly BackendRouteBinding[]
  queries?: Record<string, SurfaceSpec>
  actions?: Record<string, SurfaceSpec>
}

// An all-vs-self data scope (e.g. usage logs, wallet billing history, quota
// dashboards). `all` is the fleet-wide view; `self` is the own-data view.
export interface ScopeSpec {
  all: SurfaceSpec
  self: SurfaceSpec
}

const allOf = (...keys: readonly string[]): CapabilityRequirement => ({
  allOf: keys,
})

const anyOf = (...keys: readonly string[]): CapabilityRequirement => ({
  anyOf: keys,
})

const route = (
  capability: string,
  method: string,
  path: string
): BackendRouteBinding => ({ capability, method, path })

const minRole = (role: number): LegacyRequirement => ({
  kind: 'min-role',
  role,
})
const exactRole = (role: number): LegacyRequirement => ({
  kind: 'exact-role',
  role,
})
const adminPermission = (
  resource: string,
  action: string
): LegacyRequirement => ({ kind: 'admin-permission', resource, action })
const AUTHENTICATED: LegacyRequirement = { kind: 'authenticated' }
const NEVER: LegacyRequirement = { kind: 'never' }

const ADMIN = minRole(ROLE.ADMIN)
const SUPER_ADMIN = exactRole(ROLE.SUPER_ADMIN)

export const SURFACE_REQUIREMENTS = {
  // GET /api/group — group options fetched by channel/user/subscription-plan
  // forms. Shared because several features' drawers load the same list.
  groupOptions: {
    managed: allOf('newapi.group.read'),
    legacy: ADMIN,
    backendRoutes: [route('newapi.group.read', 'GET', '/api/group/')],
  },

  // ---------------------------------------------------------------------
  // Admin routes
  // ---------------------------------------------------------------------
  channels: {
    managed: allOf('newapi.channel.read'),
    legacy: ADMIN,
    backendRoutes: [
      route('newapi.channel.read', 'GET', '/api/channel/'),
      route('newapi.channel.read', 'GET', '/api/channel/:id'),
      route('newapi.channel.read', 'GET', '/api/channel/ops'),
      route('newapi.channel.read', 'GET', '/api/channel/search'),
      route('newapi.channel.read', 'GET', '/api/channel/tag/models'),
      route('newapi.channel.read', 'GET', '/api/channel/:id/codex/usage'),
      route(
        'newapi.channel.read',
        'GET',
        '/api/channel/:id/codex/usage/reset-credits'
      ),
    ],
    queries: {
      // GET /api/channel/models — model options fetched by channel forms.
      channelModels: {
        managed: allOf('newapi.model.channel-read'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.model.channel-read', 'GET', '/api/channel/models'),
        ],
      },
      // GET /api/channel/models_enabled — enabled-model options fetched by
      // the model-ratio form (system-settings/models).
      modelsEnabled: {
        managed: allOf('newapi.ability.read'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.ability.read', 'GET', '/api/channel/models_enabled'),
        ],
      },
    },
    actions: {
      // test / enable-disable / balance / tag toggle / codex-usage reset /
      // upstream-update detect / upstream-model fetch
      operate: {
        managed: allOf('newapi.channel.operate'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.channel.operate', 'GET', '/api/channel/test'),
          route('newapi.channel.operate', 'GET', '/api/channel/test/:id'),
          route('newapi.channel.operate', 'POST', '/api/channel/:id/status'),
          route('newapi.channel.operate', 'POST', '/api/channel/status/batch'),
          route('newapi.channel.operate', 'GET', '/api/channel/update_balance'),
          route(
            'newapi.channel.operate',
            'GET',
            '/api/channel/update_balance/:id'
          ),
          route(
            'newapi.channel.operate',
            'POST',
            '/api/channel/:id/codex/usage/reset'
          ),
          route('newapi.channel.operate', 'POST', '/api/channel/tag/enabled'),
          route('newapi.channel.operate', 'POST', '/api/channel/tag/disabled'),
          route(
            'newapi.channel.operate',
            'POST',
            '/api/channel/upstream_updates/detect'
          ),
          route(
            'newapi.channel.operate',
            'POST',
            '/api/channel/upstream_updates/detect_all'
          ),
          route(
            'newapi.channel.operate',
            'GET',
            '/api/channel/fetch_models/:id'
          ),
        ],
      },
      // batch tag, upstream-update apply
      write: {
        managed: allOf('newapi.channel.write'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.channel.write', 'POST', '/api/channel/batch/tag'),
          route(
            'newapi.channel.write',
            'POST',
            '/api/channel/upstream_updates/apply'
          ),
          route(
            'newapi.channel.write',
            'POST',
            '/api/channel/upstream_updates/apply_all'
          ),
        ],
      },
      // create / edit / delete / copy / batch-delete / multi-key manage /
      // fetch-models POST / delete-disabled / tag edit / ollama + codex
      // credential management — everything that mutates channel configuration.
      sensitiveWrite: {
        managed: allOf('newapi.channel.sensitive-write'),
        legacy: adminPermission('channel', 'sensitive_write'),
        backendRoutes: [
          route('newapi.channel.sensitive-write', 'POST', '/api/channel/'),
          route('newapi.channel.sensitive-write', 'PUT', '/api/channel/'),
          route('newapi.channel.sensitive-write', 'DELETE', '/api/channel/:id'),
          route(
            'newapi.channel.sensitive-write',
            'POST',
            '/api/channel/copy/:id'
          ),
          route('newapi.channel.sensitive-write', 'POST', '/api/channel/batch'),
          route(
            'newapi.channel.sensitive-write',
            'DELETE',
            '/api/channel/disabled'
          ),
          route(
            'newapi.channel.sensitive-write',
            'POST',
            '/api/channel/fetch_models'
          ),
          route(
            'newapi.channel.sensitive-write',
            'POST',
            '/api/channel/multi_key/manage'
          ),
          route('newapi.channel.sensitive-write', 'PUT', '/api/channel/tag'),
          route(
            'newapi.channel.sensitive-write',
            'DELETE',
            '/api/channel/ollama/delete'
          ),
          route(
            'newapi.channel.sensitive-write',
            'GET',
            '/api/channel/ollama/version/:id'
          ),
          route(
            'newapi.channel.sensitive-write',
            'POST',
            '/api/channel/:id/codex/refresh'
          ),
          route(
            'newapi.channel.sensitive-write',
            'POST',
            '/api/channel/ollama/pull/stream'
          ),
        ],
      },
      // reveal/copy a channel key (POST /api/channel/:id/key)
      secretView: {
        managed: allOf('newapi.channel.secret-view'),
        legacy: adminPermission('channel', 'secret_view'),
        backendRoutes: [
          route('newapi.channel.secret-view', 'POST', '/api/channel/:id/key'),
        ],
      },
      // POST /api/channel/fix — rebuild channel abilities
      abilityRepair: {
        managed: allOf('newapi.ability.repair'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.ability.repair', 'POST', '/api/channel/fix'),
        ],
      },
      // Retry-settings affordance linking into system-settings routing
      // reliability (pre-wire gated on isRoot). Fires no request of its own;
      // the newapi.setting.read binding is proven by systemSettings callers.
      viewRetrySettings: {
        managed: allOf('newapi.setting.read'),
        legacy: SUPER_ADMIN,
      },
    },
  },

  users: {
    managed: allOf('newapi.user.admin-read'),
    legacy: ADMIN,
    backendRoutes: [
      route('newapi.user.admin-read', 'GET', '/api/user/'),
      route('newapi.user.admin-read', 'GET', '/api/user/search'),
      route('newapi.user.admin-read', 'GET', '/api/user/:id'),
    ],
    queries: {
      // GET /api/authz/catalog — fetched when the local authority editor opens.
      permissionCatalog: {
        managed: allOf('newapi.permission.catalog-read'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.permission.catalog-read', 'GET', '/api/authz/catalog'),
        ],
      },
    },
    actions: {
      create: {
        managed: allOf('newapi.user.admin-create'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.user.admin-create', 'POST', '/api/user/'),
        ],
      },
      write: {
        managed: allOf('newapi.user.admin-write'),
        legacy: ADMIN,
        backendRoutes: [route('newapi.user.admin-write', 'PUT', '/api/user/')],
      },
      // POST /api/user/manage — enable/disable/promote/demote AND quota adjust.
      manage: {
        managed: allOf('newapi.user.admin-manage'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.user.admin-manage', 'POST', '/api/user/manage'),
        ],
      },
      delete: {
        managed: allOf('newapi.user.admin-delete'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.user.admin-delete', 'DELETE', '/api/user/:id'),
        ],
      },
      // reset passkey / reset 2FA
      securityReset: {
        managed: allOf('newapi.user.security-reset'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.user.security-reset',
            'DELETE',
            '/api/user/:id/reset_passkey'
          ),
          route('newapi.user.security-reset', 'DELETE', '/api/user/:id/2fa'),
        ],
      },
      // Manage Bindings dialog (GET /api/oauth/binding/admin)
      bindingsRead: {
        managed: allOf('newapi.oauth.binding-read'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.oauth.binding-read',
            'GET',
            '/api/user/:id/oauth/bindings'
          ),
        ],
      },
      // Built-in binding removal (DELETE /api/user/:id/bindings/:type)
      bindingDeleteBuiltin: {
        managed: allOf('newapi.user.binding-delete'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.user.binding-delete',
            'DELETE',
            '/api/user/:id/bindings/:binding_type'
          ),
        ],
      },
      // Custom OAuth provider unbind (DELETE /api/user/:id/oauth/bindings/:id)
      bindingDeleteCustom: {
        managed: allOf('newapi.oauth.binding-delete'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.oauth.binding-delete',
            'DELETE',
            '/api/user/:id/oauth/bindings/:provider_id'
          ),
        ],
      },
      // Manage Subscriptions dialog (GET /api/subscription/admin/users/:id/...)
      subscriptions: {
        managed: allOf('newapi.subscription.user-read'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.subscription.user-read',
            'GET',
            '/api/subscription/admin/users/:id/subscriptions'
          ),
        ],
      },
      // Editing a target's local role / admin-permission matrix. Inert for
      // managed targets regardless of capability. Fires no request of its
      // own; the route bindings are proven by the write / permissionCatalog
      // surfaces.
      localAuthorityEdit: {
        managed: allOf(
          'newapi.user.admin-write',
          'newapi.permission.catalog-read'
        ),
        legacy: adminPermission('user', 'sensitive_write'),
      },
    },
  },

  redemptionCodes: {
    managed: allOf('newapi.redemption.read'),
    legacy: ADMIN,
    backendRoutes: [
      route('newapi.redemption.read', 'GET', '/api/redemption/'),
      route('newapi.redemption.read', 'GET', '/api/redemption/search'),
      route('newapi.redemption.read', 'GET', '/api/redemption/:id'),
    ],
    actions: {
      create: {
        managed: allOf('newapi.redemption.create'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.redemption.create', 'POST', '/api/redemption/'),
        ],
      },
      // status toggle / invalidation
      write: {
        managed: allOf('newapi.redemption.write'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.redemption.write', 'PUT', '/api/redemption/'),
        ],
      },
      delete: {
        managed: allOf('newapi.redemption.delete'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.redemption.delete', 'DELETE', '/api/redemption/:id'),
          route(
            'newapi.redemption.delete',
            'DELETE',
            '/api/redemption/invalid'
          ),
        ],
      },
    },
  },

  subscriptions: {
    managed: anyOf(
      'newapi.subscription.plan-read',
      'newapi.subscription.user-read'
    ),
    legacy: ADMIN,
    backendRoutes: [
      route(
        'newapi.subscription.plan-read',
        'GET',
        '/api/subscription/admin/plans'
      ),
      route(
        'newapi.subscription.user-read',
        'GET',
        '/api/subscription/admin/users/:id/subscriptions'
      ),
    ],
    queries: {
      // GET /api/subscription/admin/plans
      plans: {
        managed: allOf('newapi.subscription.plan-read'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.subscription.plan-read',
            'GET',
            '/api/subscription/admin/plans'
          ),
        ],
      },
      // GET /api/option/ for the compliance flag on this page (pre-wire: any
      // admin on the page fired it).
      options: {
        managed: allOf('newapi.setting.read'),
        legacy: ADMIN,
        backendRoutes: [route('newapi.setting.read', 'GET', '/api/option/')],
      },
    },
    actions: {
      planCreate: {
        managed: allOf('newapi.subscription.plan-create'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.subscription.plan-create',
            'POST',
            '/api/subscription/admin/plans'
          ),
        ],
      },
      planWrite: {
        managed: allOf('newapi.subscription.plan-write'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.subscription.plan-write',
            'PUT',
            '/api/subscription/admin/plans/:id'
          ),
          route(
            'newapi.subscription.plan-write',
            'PATCH',
            '/api/subscription/admin/plans/:id'
          ),
        ],
      },
      userCreate: {
        managed: allOf('newapi.subscription.user-create'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.subscription.user-create',
            'POST',
            '/api/subscription/admin/users/:id/subscriptions'
          ),
        ],
      },
      userReset: {
        managed: allOf('newapi.subscription.user-reset'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.subscription.user-reset',
            'POST',
            '/api/subscription/admin/users/:id/subscriptions/reset'
          ),
          route(
            'newapi.subscription.user-reset',
            'POST',
            '/api/subscription/admin/plans/:id/subscriptions/reset'
          ),
        ],
      },
      // Admin bind route has no browser caller today; the surface stays as a
      // managed gate only (no backendRoutes to prove against).
      bind: {
        managed: allOf('newapi.subscription.bind'),
        legacy: ADMIN,
      },
      // Waffo-pancake subscription-product sync inside the plan mutate
      // drawer (POST /api/option/waffo-pancake/subscription-product).
      subscriptionProductWrite: {
        managed: allOf('newapi.finance.provider-write'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.finance.provider-write',
            'POST',
            '/api/option/waffo-pancake/subscription-product'
          ),
        ],
      },
      // Product options fetched into the plan mutate drawer
      // (GET /api/option/waffo-pancake/subscription-product-options).
      subscriptionProductOptions: {
        managed: allOf('newapi.pricing.read'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.pricing.read',
            'GET',
            '/api/option/waffo-pancake/subscription-product-options'
          ),
        ],
      },
      invalidate: {
        managed: allOf('newapi.subscription.invalidate'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.subscription.invalidate',
            'POST',
            '/api/subscription/admin/user_subscriptions/:id/invalidate'
          ),
        ],
      },
      delete: {
        managed: allOf('newapi.subscription.delete'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.subscription.delete',
            'DELETE',
            '/api/subscription/admin/user_subscriptions/:id'
          ),
        ],
      },
    },
  },

  models: {
    managed: anyOf('newapi.model.metadata-read', 'newapi.deployment.read'),
    legacy: ADMIN,
    backendRoutes: [
      route('newapi.model.metadata-read', 'GET', '/api/models/'),
      route('newapi.deployment.read', 'GET', '/api/deployments/'),
    ],
    queries: {
      // GET /api/vendors/ (+ search / :id) — vendor name lookup for the
      // models table + drawer and the vendor management dialog.
      vendors: {
        managed: allOf('newapi.vendor.read'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.vendor.read', 'GET', '/api/vendors/'),
          route('newapi.vendor.read', 'GET', '/api/vendors/search'),
          route('newapi.vendor.read', 'GET', '/api/vendors/:id'),
        ],
      },
    },
    actions: {
      // Vendor management dialog entry (any vendor write capability). Fires
      // no request of its own; the route bindings are proven by the
      // vendorCreate / vendorWrite / vendorDelete surfaces below.
      vendorManage: {
        managed: anyOf('newapi.vendor.create', 'newapi.vendor.write'),
        legacy: ADMIN,
      },
      vendorCreate: {
        managed: allOf('newapi.vendor.create'),
        legacy: ADMIN,
        backendRoutes: [route('newapi.vendor.create', 'POST', '/api/vendors/')],
      },
      vendorWrite: {
        managed: allOf('newapi.vendor.write'),
        legacy: ADMIN,
        backendRoutes: [route('newapi.vendor.write', 'PUT', '/api/vendors/')],
      },
      vendorDelete: {
        managed: allOf('newapi.vendor.delete'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.vendor.delete', 'DELETE', '/api/vendors/:id'),
        ],
      },
    },
  },

  modelsMetadata: {
    managed: allOf('newapi.model.metadata-read'),
    legacy: ADMIN,
    backendRoutes: [
      route('newapi.model.metadata-read', 'GET', '/api/models/'),
      route('newapi.model.metadata-read', 'GET', '/api/models/search'),
      route('newapi.model.metadata-read', 'GET', '/api/models/:id'),
    ],
    queries: {
      // GET /api/option/ for the ratio configuration read into the mutate
      // drawer's pricing section.
      options: {
        managed: allOf('newapi.setting.read'),
        legacy: ADMIN,
        backendRoutes: [route('newapi.setting.read', 'GET', '/api/option/')],
      },
      // GET /api/models/missing — used-but-unconfigured models dialog.
      missing: {
        managed: allOf('newapi.model.missing-read'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.model.missing-read', 'GET', '/api/models/missing'),
        ],
      },
    },
    actions: {
      create: {
        managed: allOf('newapi.model.metadata-create'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.model.metadata-create', 'POST', '/api/models/'),
        ],
      },
      write: {
        managed: allOf('newapi.model.metadata-write'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.model.metadata-write', 'PUT', '/api/models/'),
        ],
      },
      delete: {
        managed: allOf('newapi.model.metadata-delete'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.model.metadata-delete', 'DELETE', '/api/models/:id'),
        ],
      },
      upstreamPreview: {
        managed: allOf('newapi.model.upstream-preview'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.model.upstream-preview',
            'GET',
            '/api/models/sync_upstream/preview'
          ),
        ],
      },
      upstreamSync: {
        managed: allOf('newapi.model.upstream-sync'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.model.upstream-sync',
            'POST',
            '/api/models/sync_upstream'
          ),
        ],
      },
    },
  },

  // Prefill (model) groups: GET/POST/PUT/DELETE /api/prefill_group/. These are
  // group resources — NOT model metadata — so they resolve against the
  // newapi.group.* keys, never newapi.model.metadata-*.
  prefillGroups: {
    managed: allOf('newapi.group.read'),
    legacy: ADMIN,
    backendRoutes: [route('newapi.group.read', 'GET', '/api/prefill_group/')],
    actions: {
      create: {
        managed: allOf('newapi.group.create'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.group.create', 'POST', '/api/prefill_group/'),
        ],
      },
      write: {
        managed: allOf('newapi.group.write'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.group.write', 'PUT', '/api/prefill_group/'),
        ],
      },
      delete: {
        managed: allOf('newapi.group.delete'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.group.delete', 'DELETE', '/api/prefill_group/:id'),
        ],
      },
    },
  },

  modelsDeployments: {
    managed: allOf('newapi.deployment.read'),
    legacy: ADMIN,
    backendRoutes: [
      route('newapi.deployment.read', 'GET', '/api/deployments/'),
      route('newapi.deployment.read', 'GET', '/api/deployments/:id'),
      route('newapi.deployment.read', 'GET', '/api/deployments/search'),
      route('newapi.deployment.read', 'GET', '/api/deployments/check-name'),
      route(
        'newapi.deployment.read',
        'GET',
        '/api/deployments/available-replicas'
      ),
      route('newapi.deployment.read', 'GET', '/api/deployments/locations'),
      route('newapi.deployment.read', 'GET', '/api/deployments/hardware-types'),
    ],
    queries: {
      // GET /api/deployments/settings — deployment settings read, gated
      // separately from the connection test below.
      settings: {
        managed: allOf('newapi.deployment.read'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.deployment.read', 'GET', '/api/deployments/settings'),
        ],
      },
      // GET /api/deployments/:id/containers (+ /:container_id) — container
      // list loaded by the view-logs dialog before any log request.
      containers: {
        managed: allOf('newapi.deployment.read'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.deployment.read',
            'GET',
            '/api/deployments/:id/containers'
          ),
          route(
            'newapi.deployment.read',
            'GET',
            '/api/deployments/:id/containers/:container_id'
          ),
        ],
      },
    },
    actions: {
      create: {
        managed: allOf('newapi.deployment.create'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.deployment.create', 'POST', '/api/deployments/'),
        ],
      },
      write: {
        managed: allOf('newapi.deployment.write'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.deployment.write', 'PUT', '/api/deployments/:id'),
          route('newapi.deployment.write', 'PUT', '/api/deployments/:id/name'),
        ],
      },
      delete: {
        managed: allOf('newapi.deployment.delete'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.deployment.delete', 'DELETE', '/api/deployments/:id'),
        ],
      },
      // POST /api/deployments/settings/test-connection — connection test on
      // the deployment settings form, gated separately from the settings
      // read. (POST /api/deployments/test-connection has no browser caller
      // and stays unexposed.)
      test: {
        managed: allOf('newapi.deployment.test'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.deployment.test',
            'POST',
            '/api/deployments/settings/test-connection'
          ),
        ],
      },
      // GET /api/deployments/:id/logs — the view-logs action. The dialog
      // loads containers (deployment.read) before any log request, so the
      // action requires both capabilities end-to-end.
      logRead: {
        managed: allOf('newapi.deployment.log-read', 'newapi.deployment.read'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.deployment.log-read',
            'GET',
            '/api/deployments/:id/logs'
          ),
        ],
      },
      // Extend dialog: POST /api/deployments/price-estimation (quote load).
      // Deployment extension is a payment flow, not a deployment write.
      extendQuote: {
        managed: allOf('newapi.pricing.payment-quote'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.pricing.payment-quote',
            'POST',
            '/api/deployments/price-estimation'
          ),
        ],
      },
      // Extend submit: POST /api/deployments/:id/extend.
      extendSubmit: {
        managed: allOf('newapi.finance.payment-create'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.finance.payment-create',
            'POST',
            '/api/deployments/:id/extend'
          ),
        ],
      },
    },
  },

  systemInfo: {
    managed: allOf('newapi.system.instance-read', 'newapi.system.task-read'),
    legacy: SUPER_ADMIN,
    backendRoutes: [
      route('newapi.system.instance-read', 'GET', '/api/system-info/instances'),
      route('newapi.system.task-read', 'GET', '/api/system-task/list'),
    ],
    actions: {
      deleteInstance: {
        managed: allOf('newapi.system.instance-delete'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.system.instance-delete',
            'DELETE',
            '/api/system-info/instances/:node_name'
          ),
          route(
            'newapi.system.instance-delete',
            'DELETE',
            '/api/system-info/stale-instances'
          ),
        ],
      },
      // GET /api/status/test has no browser caller today; the surface stays
      // as a managed gate only (no backendRoutes to prove against).
      statusTest: {
        managed: allOf('newapi.system.status-test'),
        legacy: SUPER_ADMIN,
      },
    },
  },

  systemSettings: {
    managed: allOf('newapi.setting.read'),
    legacy: SUPER_ADMIN,
    backendRoutes: [route('newapi.setting.read', 'GET', '/api/option/')],
    actions: {
      // Generic option writes (PUT /api/option/) across settings sections.
      write: {
        managed: allOf('newapi.setting.write'),
        legacy: SUPER_ADMIN,
        backendRoutes: [route('newapi.setting.write', 'PUT', '/api/option/')],
      },
    },
  },

  // Custom OAuth provider management inside system-settings/auth.
  systemSettingsOAuth: {
    managed: allOf('newapi.oauth.provider-read'),
    legacy: SUPER_ADMIN,
    backendRoutes: [
      route('newapi.oauth.provider-read', 'GET', '/api/custom-oauth-provider/'),
      route(
        'newapi.oauth.provider-read',
        'GET',
        '/api/custom-oauth-provider/:id'
      ),
    ],
    actions: {
      providerCreate: {
        managed: allOf('newapi.oauth.provider-create'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.oauth.provider-create',
            'POST',
            '/api/custom-oauth-provider/'
          ),
        ],
      },
      providerWrite: {
        managed: allOf('newapi.oauth.provider-write'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.oauth.provider-write',
            'PUT',
            '/api/custom-oauth-provider/:id'
          ),
        ],
      },
      providerDelete: {
        managed: allOf('newapi.oauth.provider-delete'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.oauth.provider-delete',
            'DELETE',
            '/api/custom-oauth-provider/:id'
          ),
        ],
      },
      providerDiscover: {
        managed: allOf('newapi.oauth.provider-discover'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.oauth.provider-discover',
            'POST',
            '/api/custom-oauth-provider/discovery'
          ),
        ],
      },
    },
  },

  // Channel affinity cache inside system-settings/general.
  systemSettingsCache: {
    managed: allOf('newapi.system.cache-read'),
    legacy: SUPER_ADMIN,
    backendRoutes: [
      route(
        'newapi.system.cache-read',
        'GET',
        '/api/option/channel_affinity_cache'
      ),
    ],
    actions: {
      manage: {
        managed: allOf('newapi.system.cache-manage'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.system.cache-manage',
            'DELETE',
            '/api/option/channel_affinity_cache'
          ),
        ],
      },
    },
  },

  // Model pricing / ratio management inside system-settings/billing.
  systemSettingsPricing: {
    managed: allOf('newapi.pricing.read'),
    legacy: SUPER_ADMIN,
    backendRoutes: [
      route('newapi.pricing.read', 'GET', '/api/option/waffo-pancake/catalog'),
    ],
    actions: {
      write: {
        managed: allOf('newapi.pricing.write'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route('newapi.pricing.write', 'POST', '/api/option/rest_model_ratio'),
        ],
      },
      sync: {
        managed: allOf('newapi.pricing.sync'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route('newapi.pricing.sync', 'POST', '/api/ratio_sync/fetch'),
          route('newapi.pricing.sync', 'GET', '/api/ratio_sync/channels'),
        ],
      },
    },
  },

  // Payment provider configuration inside system-settings/integrations.
  systemSettingsPayment: {
    managed: allOf('newapi.setting.read'),
    legacy: SUPER_ADMIN,
    backendRoutes: [route('newapi.setting.read', 'GET', '/api/option/')],
    actions: {
      providerWrite: {
        managed: allOf('newapi.finance.provider-write'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.finance.provider-write',
            'POST',
            '/api/option/waffo-pancake/save'
          ),
          route(
            'newapi.finance.provider-write',
            'POST',
            '/api/option/waffo-pancake/pair'
          ),
        ],
      },
      complianceWrite: {
        managed: allOf('newapi.finance.compliance-write'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.finance.compliance-write',
            'POST',
            '/api/option/payment_compliance'
          ),
        ],
      },
    },
  },

  // Performance panel + performance logs inside system-settings/maintenance.
  systemSettingsPerformance: {
    managed: allOf('newapi.performance.read'),
    legacy: SUPER_ADMIN,
    backendRoutes: [
      route('newapi.performance.read', 'GET', '/api/performance/stats'),
    ],
    queries: {
      // GET /api/system-task/current + /:task_id — log-cleanup task state
      // polled by the log-maintenance section.
      cleanupTask: {
        managed: allOf('newapi.system.task-read'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route('newapi.system.task-read', 'GET', '/api/system-task/current'),
          route('newapi.system.task-read', 'GET', '/api/system-task/:task_id'),
        ],
      },
    },
    actions: {
      // DELETE disk_cache, POST reset_stats, POST gc
      manage: {
        managed: allOf('newapi.performance.manage'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route('newapi.performance.manage', 'POST', '/api/performance/gc'),
          route(
            'newapi.performance.manage',
            'POST',
            '/api/performance/reset_stats'
          ),
          route(
            'newapi.performance.manage',
            'DELETE',
            '/api/performance/disk_cache'
          ),
        ],
      },
      logRead: {
        managed: allOf('newapi.performance.log-read'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route('newapi.performance.log-read', 'GET', '/api/performance/logs'),
        ],
      },
      logDelete: {
        managed: allOf('newapi.performance.log-delete'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route(
            'newapi.performance.log-delete',
            'DELETE',
            '/api/performance/logs'
          ),
        ],
      },
      // POST /api/system-task/log-cleanup
      logCleanup: {
        managed: allOf('newapi.log.cleanup'),
        legacy: SUPER_ADMIN,
        backendRoutes: [
          route('newapi.log.cleanup', 'POST', '/api/system-task/log-cleanup'),
        ],
      },
    },
  },

  // ---------------------------------------------------------------------
  // Dashboard (authenticated users; scope surfaces carry all/self variants)
  // ---------------------------------------------------------------------
  dashboard: {
    managed: allOf('newapi.quota.self-read'),
    legacy: AUTHENTICATED,
    backendRoutes: [route('newapi.quota.self-read', 'GET', '/api/data/self')],
    queries: {
      // GET /api/data/users — per-user quota table on the users tab.
      usersData: {
        managed: allOf('newapi.quota.user-read'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.quota.user-read', 'GET', '/api/data/users'),
        ],
      },
      // GET /api/performance/stats — performance health panel. Visibility
      // gate only: the dashboard reads fleet health from /api/status, so the
      // performance.read binding is proven by the system-settings caller.
      performance: {
        managed: allOf('newapi.performance.read'),
        legacy: ADMIN,
      },
      // Username filter field on the models dashboard (all-scope only).
      modelFilterUsername: {
        managed: allOf('newapi.quota.user-read'),
        legacy: ADMIN,
        backendRoutes: [
          route('newapi.quota.user-read', 'GET', '/api/data/users'),
        ],
      },
    },
  },

  overview: {
    managed: allOf('newapi.quota.self-read'),
    legacy: AUTHENTICATED,
    backendRoutes: [route('newapi.quota.self-read', 'GET', '/api/data/self')],
    queries: {
      // GET /api/token/ — pre-wire: every user lists their own tokens.
      apiKeys: {
        managed: allOf('newapi.token.read'),
        legacy: AUTHENTICATED,
        backendRoutes: [route('newapi.token.read', 'GET', '/api/token/')],
      },
      // GET /api/user/models — own available models.
      userModels: {
        managed: allOf('newapi.model.self-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.model.self-read', 'GET', '/api/user/models'),
        ],
      },
    },
  },

  // ---------------------------------------------------------------------
  // API Keys (/keys) — token self-service
  // ---------------------------------------------------------------------
  apiKeys: {
    managed: allOf('newapi.token.read'),
    legacy: AUTHENTICATED,
    backendRoutes: [
      route('newapi.token.read', 'GET', '/api/token/'),
      route('newapi.token.read', 'GET', '/api/token/search'),
      route('newapi.token.read', 'GET', '/api/token/:id'),
    ],
    queries: {
      // GET /api/token/auto-groups — global auto-order + per-token limit.
      autoGroups: {
        managed: allOf('newapi.token.auto-group-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route(
            'newapi.token.auto-group-read',
            'GET',
            '/api/token/auto-groups'
          ),
        ],
      },
      // GET /api/user/self/groups — group options in the mutate drawer.
      selfGroups: {
        managed: allOf('newapi.group.self-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.group.self-read', 'GET', '/api/user/self/groups'),
        ],
      },
      // GET /api/user/models — model options in the mutate drawer.
      userModels: {
        managed: allOf('newapi.model.self-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.model.self-read', 'GET', '/api/user/models'),
        ],
      },
    },
    actions: {
      create: {
        managed: allOf('newapi.token.create'),
        legacy: AUTHENTICATED,
        backendRoutes: [route('newapi.token.create', 'POST', '/api/token/')],
      },
      // PUT /api/token/ — edit and enable/disable (status_only) both map here.
      write: {
        managed: allOf('newapi.token.write'),
        legacy: AUTHENTICATED,
        backendRoutes: [route('newapi.token.write', 'PUT', '/api/token/')],
      },
      delete: {
        managed: allOf('newapi.token.delete'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.token.delete', 'DELETE', '/api/token/:id'),
        ],
      },
      // POST /api/token/:id/key — reveal/copy the real key; also gates the
      // copy/connection-info/CC-Switch/chat-preset affordances that need it.
      keyView: {
        managed: allOf('newapi.token.key-view'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.token.key-view', 'POST', '/api/token/:id/key'),
        ],
      },
      // POST /api/token/batch
      batchDelete: {
        managed: allOf('newapi.token.batch-delete'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.token.batch-delete', 'POST', '/api/token/batch'),
        ],
      },
      // POST /api/token/batch/keys
      batchKeyView: {
        managed: allOf('newapi.token.batch-key-view'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.token.batch-key-view', 'POST', '/api/token/batch/keys'),
        ],
      },
    },
  },

  // ---------------------------------------------------------------------
  // Wallet (authenticated users)
  // ---------------------------------------------------------------------
  wallet: {
    managed: allOf('newapi.quota.self-read'),
    legacy: AUTHENTICATED,
    // The wallet page fires no /api/data/self request of its own (balance
    // comes from the profile payload); the quota.self-read binding is proven
    // by the dashboard/overview callers.
    queries: {
      // GET /api/user/topup/info — topup options/rates.
      topupInfo: {
        managed: allOf('newapi.pricing.read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.pricing.read', 'GET', '/api/user/topup/info'),
        ],
      },
      // POST /api/user/amount (+stripe/waffo variants) — payment amount quote.
      paymentQuote: {
        managed: allOf('newapi.pricing.payment-quote'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.pricing.payment-quote', 'POST', '/api/user/amount'),
          route(
            'newapi.pricing.payment-quote',
            'POST',
            '/api/user/stripe/amount'
          ),
          route(
            'newapi.pricing.payment-quote',
            'POST',
            '/api/user/waffo/amount'
          ),
          route(
            'newapi.pricing.payment-quote',
            'POST',
            '/api/user/waffo-pancake/amount'
          ),
        ],
      },
      // GET /api/subscription/plans — public subscription catalog.
      subscriptionPlans: {
        managed: allOf('newapi.pricing.subscription-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route(
            'newapi.pricing.subscription-read',
            'GET',
            '/api/subscription/plans'
          ),
        ],
      },
      // GET /api/subscription/self — own active subscription.
      subscriptionSelf: {
        managed: allOf('newapi.subscription.self-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route(
            'newapi.subscription.self-read',
            'GET',
            '/api/subscription/self'
          ),
        ],
      },
      // GET /api/user/aff — own affiliate summary.
      affiliation: {
        managed: allOf('newapi.user.affiliation-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.user.affiliation-read', 'GET', '/api/user/aff'),
        ],
      },
    },
    actions: {
      // POST /api/user/topup — redeem a topup code.
      topupCreate: {
        managed: allOf('newapi.finance.topup-create'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.finance.topup-create', 'POST', '/api/user/topup'),
        ],
      },
      // POST /api/user/pay (+stripe/creem/waffo variants) — online payment.
      paymentCreate: {
        managed: allOf('newapi.finance.payment-create'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.finance.payment-create', 'POST', '/api/user/pay'),
          route(
            'newapi.finance.payment-create',
            'POST',
            '/api/user/stripe/pay'
          ),
          route('newapi.finance.payment-create', 'POST', '/api/user/creem/pay'),
          route('newapi.finance.payment-create', 'POST', '/api/user/waffo/pay'),
          route(
            'newapi.finance.payment-create',
            'POST',
            '/api/user/waffo-pancake/pay'
          ),
        ],
      },
      // POST /api/user/topup/complete — admin marks an order paid.
      complete: {
        managed: allOf('newapi.finance.topup-complete'),
        legacy: ADMIN,
        backendRoutes: [
          route(
            'newapi.finance.topup-complete',
            'POST',
            '/api/user/topup/complete'
          ),
        ],
      },
      // POST /api/subscription/*/pay — purchase a subscription plan.
      subscriptionPurchase: {
        managed: allOf('newapi.finance.subscription-purchase'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route(
            'newapi.finance.subscription-purchase',
            'POST',
            '/api/subscription/balance/pay'
          ),
          route(
            'newapi.finance.subscription-purchase',
            'POST',
            '/api/subscription/epay/pay'
          ),
          route(
            'newapi.finance.subscription-purchase',
            'POST',
            '/api/subscription/stripe/pay'
          ),
          route(
            'newapi.finance.subscription-purchase',
            'POST',
            '/api/subscription/creem/pay'
          ),
          route(
            'newapi.finance.subscription-purchase',
            'POST',
            '/api/subscription/waffo-pancake/pay'
          ),
        ],
      },
      // PUT /api/subscription/self/preference — own billing preference.
      subscriptionSelfWrite: {
        managed: allOf('newapi.subscription.self-write'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route(
            'newapi.subscription.self-write',
            'PUT',
            '/api/subscription/self/preference'
          ),
        ],
      },
      // POST /api/user/aff_transfer — transfer affiliate quota.
      affiliationTransfer: {
        managed: allOf('newapi.quota.affiliation-transfer'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route(
            'newapi.quota.affiliation-transfer',
            'POST',
            '/api/user/aff_transfer'
          ),
        ],
      },
    },
  },

  // ---------------------------------------------------------------------
  // Profile (authenticated users)
  // ---------------------------------------------------------------------
  profile: {
    managed: allOf('newapi.user.self-read'),
    legacy: AUTHENTICATED,
    backendRoutes: [route('newapi.user.self-read', 'GET', '/api/user/self')],
    queries: {
      // GET /api/user/checkin — check-in calendar (feature flag stays an
      // orthogonal display gate on top).
      checkin: {
        managed: allOf('newapi.checkin.read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.checkin.read', 'GET', '/api/user/checkin'),
        ],
      },
      // GET /api/user/oauth/bindings — own custom OAuth bindings list.
      bindingsRead: {
        managed: allOf('newapi.oauth.binding-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.oauth.binding-read', 'GET', '/api/user/oauth/bindings'),
        ],
      },
    },
    actions: {
      // POST /api/user/checkin
      checkin: {
        managed: allOf('newapi.checkin.write'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.checkin.write', 'POST', '/api/user/checkin'),
        ],
      },
      // PUT /api/user/self (profile settings, display name)
      selfWrite: {
        managed: allOf('newapi.user.self-write'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.user.self-write', 'PUT', '/api/user/self'),
        ],
      },
      // PUT /api/user/setting (notification preferences)
      settingSelfWrite: {
        managed: allOf('newapi.setting.self-write'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.setting.self-write', 'PUT', '/api/user/setting'),
        ],
      },
      // DELETE /api/user/oauth/bindings/:id — unbind a custom OAuth provider.
      bindingDelete: {
        managed: allOf('newapi.oauth.binding-delete'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route(
            'newapi.oauth.binding-delete',
            'DELETE',
            '/api/user/oauth/bindings/:provider_id'
          ),
        ],
      },
      // Admin notification toggles inside the notification tab. Fires no
      // request of its own; the setting.read/write bindings are proven by
      // the systemSettings callers.
      notificationAdmin: {
        managed: allOf('newapi.setting.read', 'newapi.setting.write'),
        legacy: ADMIN,
      },
    },
  },

  // ---------------------------------------------------------------------
  // Profile security cards — sessions / passkey / 2FA / self-delete /
  // token-rotate / self-bind / security-verify. The backend keeps these
  // flows on legacy session semantics, so every surface here is
  // legacy-only: a managed session denies them even with every capability
  // granted, and the cards must not mount or fire requests.
  // ---------------------------------------------------------------------
  profileSecurity: {
    managed: allOf('newapi.user.self-read'),
    legacy: AUTHENTICATED,
    availability: 'legacy-only',
    queries: {
      // GET /api/user/sessions — login-session list card.
      sessions: {
        managed: allOf('newapi.user.session-read'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route('newapi.user.session-read', 'GET', '/api/user/sessions'),
        ],
      },
      // GET /api/user/passkey — passkey status card.
      passkeyStatus: {
        managed: allOf('newapi.user.passkey-read'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route('newapi.user.passkey-read', 'GET', '/api/user/passkey'),
        ],
      },
      // GET /api/user/2fa/status — two-factor card.
      twoFAStatus: {
        managed: allOf('newapi.user.twofa-read'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route('newapi.user.twofa-read', 'GET', '/api/user/2fa/status'),
        ],
      },
    },
    actions: {
      // DELETE /api/user/sessions/:sid + POST revoke-others.
      sessionRevoke: {
        managed: allOf('newapi.user.session-revoke'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route(
            'newapi.user.session-revoke',
            'DELETE',
            '/api/user/sessions/:sid'
          ),
          route(
            'newapi.user.session-revoke',
            'POST',
            '/api/user/sessions/revoke-others'
          ),
        ],
      },
      // Passkey register/verify ceremonies + deletion.
      passkeyWrite: {
        managed: allOf('newapi.user.passkey-write'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route(
            'newapi.user.passkey-write',
            'POST',
            '/api/user/passkey/register/begin'
          ),
          route(
            'newapi.user.passkey-write',
            'POST',
            '/api/user/passkey/register/finish'
          ),
          route(
            'newapi.user.passkey-write',
            'POST',
            '/api/user/passkey/verify/begin'
          ),
          route(
            'newapi.user.passkey-write',
            'POST',
            '/api/user/passkey/verify/finish'
          ),
          route('newapi.user.passkey-write', 'DELETE', '/api/user/passkey'),
        ],
      },
      // 2FA setup / enable / disable / backup codes.
      twoFAWrite: {
        managed: allOf('newapi.user.twofa-write'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route('newapi.user.twofa-write', 'POST', '/api/user/2fa/setup'),
          route('newapi.user.twofa-write', 'POST', '/api/user/2fa/enable'),
          route('newapi.user.twofa-write', 'POST', '/api/user/2fa/disable'),
          route(
            'newapi.user.twofa-write',
            'POST',
            '/api/user/2fa/backup_codes'
          ),
        ],
      },
      // DELETE /api/user/self — account self-deletion.
      selfDelete: {
        managed: allOf('newapi.user.self-delete'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route('newapi.user.self-delete', 'DELETE', '/api/user/self'),
        ],
      },
      // GET /api/user/token — access-token rotation.
      tokenRotate: {
        managed: allOf('newapi.user.access-token-rotate'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route('newapi.user.access-token-rotate', 'GET', '/api/user/token'),
        ],
      },
      // OAuth self-bind starts (email / WeChat / Telegram).
      selfBind: {
        managed: allOf('newapi.oauth.self-bind'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route('newapi.oauth.self-bind', 'POST', '/api/oauth/email/bind'),
          route('newapi.oauth.self-bind', 'POST', '/api/oauth/wechat/bind'),
          route(
            'newapi.oauth.self-bind',
            'POST',
            '/api/oauth/telegram/bind/start'
          ),
        ],
      },
      // POST /api/verify — secure verification before sensitive operations.
      securityVerify: {
        managed: allOf('newapi.user.security-verify'),
        legacy: AUTHENTICATED,
        availability: 'legacy-only',
        backendRoutes: [
          route('newapi.user.security-verify', 'POST', '/api/verify'),
        ],
      },
    },
  },

  // Admin drill-in from a usage-log username cell: GET /api/user/:id.
  // Denied sessions render the username as plain text and fire no request.
  usageLogUserDetail: {
    managed: allOf('newapi.user.admin-read'),
    legacy: ADMIN,
    backendRoutes: [route('newapi.user.admin-read', 'GET', '/api/user/:id')],
  },

  // ---------------------------------------------------------------------
  // Chat presets (sidebar entry, /chat2link redirect, /chat/$chatId embed).
  // A key-requiring preset fundamentally needs BOTH the token list (to locate
  // an enabled key: GET /api/token/) and the single-key reveal (to embed it:
  // POST /api/token/:id/key), so the managed entry is an explicit all-of
  // surface. Managed sessions without both capabilities lose the sidebar
  // entry, the routes fail closed, and no token request may fire.
  // ---------------------------------------------------------------------
  chat: {
    managed: allOf('newapi.token.read', 'newapi.token.key-view'),
    legacy: AUTHENTICATED,
    backendRoutes: [
      route('newapi.token.read', 'GET', '/api/token/'),
      route('newapi.token.key-view', 'POST', '/api/token/:id/key'),
    ],
  },

  // ---------------------------------------------------------------------
  // Playground. A usable playground session needs the chat-completions
  // capability AND the option fetches the page fires on mount (own models +
  // own groups), so the managed entry is an explicit all-of surface: denied
  // sessions fire zero requests.
  // ---------------------------------------------------------------------
  playground: {
    managed: allOf(
      'newapi.model.playground-use',
      'newapi.model.self-read',
      'newapi.group.self-read'
    ),
    legacy: AUTHENTICATED,
    backendRoutes: [
      route('newapi.model.playground-use', 'POST', '/pg/chat/completions'),
    ],
    queries: {
      // GET /api/user/models — model picker options.
      userModels: {
        managed: allOf('newapi.model.self-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.model.self-read', 'GET', '/api/user/models'),
        ],
      },
      // GET /api/user/self/groups — group filter options.
      userGroups: {
        managed: allOf('newapi.group.self-read'),
        legacy: AUTHENTICATED,
        backendRoutes: [
          route('newapi.group.self-read', 'GET', '/api/user/self/groups'),
        ],
      },
    },
    actions: {
      // "Fix it in model pricing settings" affordance on model-price errors
      // (pre-wire gated on role >= ADMIN). Navigation-only link: fires no
      // request of its own; the pricing.write binding is proven by the
      // systemSettingsPricing caller.
      pricingWrite: {
        managed: allOf('newapi.pricing.write'),
        legacy: ADMIN,
      },
    },
  },

  // Task-log video content preview (/v1/videos/:task_id/content). Pre-wire any
  // authenticated user could open the content URL for a visible log row.
  taskContent: {
    managed: allOf('newapi.task.content-read'),
    legacy: AUTHENTICATED,
    backendRoutes: [
      route('newapi.task.content-read', 'GET', '/v1/videos/:task_id/content'),
    ],
  },

  // Channel-affinity drill-in from the admin usage-logs channel cell
  // (GET /api/log/channel_affinity_usage_cache). Pre-wire: admin-view only.
  usageLogAffinity: {
    managed: allOf('newapi.log.affinity-read'),
    legacy: ADMIN,
    backendRoutes: [
      route(
        'newapi.log.affinity-read',
        'GET',
        '/api/log/channel_affinity_usage_cache'
      ),
    ],
  },

  // Root sidebar/command/route entries for the log pages. An entry stays
  // visible when the session can read either scope; each section page then
  // resolves its own all/self scope (SCOPE_REQUIREMENTS) and forces the self
  // endpoint when only the self capability is held.
  usageLogsEntry: {
    managed: anyOf('newapi.log.read', 'newapi.log.self-read'),
    legacy: AUTHENTICATED,
    backendRoutes: [
      route('newapi.log.read', 'GET', '/api/log/'),
      route('newapi.log.self-read', 'GET', '/api/log/self'),
    ],
  },
  taskLogsEntry: {
    managed: anyOf(
      'newapi.task.read',
      'newapi.task.self-read',
      'newapi.midjourney.read',
      'newapi.midjourney.self-read'
    ),
    legacy: AUTHENTICATED,
    backendRoutes: [
      route('newapi.task.read', 'GET', '/api/task/'),
      route('newapi.task.self-read', 'GET', '/api/task/self'),
      route('newapi.midjourney.read', 'GET', '/api/mj/'),
      route('newapi.midjourney.self-read', 'GET', '/api/mj/self'),
    ],
  },
  // Per-section route guards for /usage-logs/$section.
  taskLogsSectionEntry: {
    managed: anyOf('newapi.task.read', 'newapi.task.self-read'),
    legacy: AUTHENTICATED,
    backendRoutes: [
      route('newapi.task.read', 'GET', '/api/task/'),
      route('newapi.task.self-read', 'GET', '/api/task/self'),
    ],
  },
  drawingLogsEntry: {
    managed: anyOf('newapi.midjourney.read', 'newapi.midjourney.self-read'),
    legacy: AUTHENTICATED,
    backendRoutes: [
      route('newapi.midjourney.read', 'GET', '/api/mj/'),
      route('newapi.midjourney.self-read', 'GET', '/api/mj/self'),
    ],
  },

  // ---------------------------------------------------------------------
  // Integrations
  // ---------------------------------------------------------------------
  integrations: {
    managed: allOf('newapi.quota.self-read'),
    legacy: AUTHENTICATED,
    // The integrations entry fires no /api/data/self request of its own; the
    // quota.self-read binding is proven by the dashboard/overview callers.
    actions: {
      // CPA operator console entry card (managed-only affordance).
      cpaConsole: {
        managed: allOf('cpa.console.enter'),
        legacy: NEVER,
      },
    },
  },
} as const satisfies Record<string, SurfaceSpec>

// All-vs-self scope requirements. `all` is the fleet-wide view; `self` is the
// own-data view available to ordinary users.
export const SCOPE_REQUIREMENTS = {
  // Common (token) usage logs: GET /api/log/ vs /api/log/self
  usageLogs: {
    all: {
      managed: allOf('newapi.log.read'),
      legacy: ADMIN,
      backendRoutes: [route('newapi.log.read', 'GET', '/api/log/')],
    },
    self: {
      managed: allOf('newapi.log.self-read'),
      legacy: AUTHENTICATED,
      backendRoutes: [route('newapi.log.self-read', 'GET', '/api/log/self')],
    },
  },
  // Usage statistics: GET /api/log/stat vs /api/log/self/stat
  usageLogStats: {
    all: {
      managed: allOf('newapi.log.stat-read'),
      legacy: ADMIN,
      backendRoutes: [route('newapi.log.stat-read', 'GET', '/api/log/stat')],
    },
    self: {
      managed: allOf('newapi.log.self-read'),
      legacy: AUTHENTICATED,
      backendRoutes: [
        route('newapi.log.self-read', 'GET', '/api/log/self/stat'),
      ],
    },
  },
  // Task logs: GET /api/task/ vs /api/task/self
  taskLogs: {
    all: {
      managed: allOf('newapi.task.read'),
      legacy: ADMIN,
      backendRoutes: [route('newapi.task.read', 'GET', '/api/task/')],
    },
    self: {
      managed: allOf('newapi.task.self-read'),
      legacy: AUTHENTICATED,
      backendRoutes: [route('newapi.task.self-read', 'GET', '/api/task/self')],
    },
  },
  // Midjourney logs: GET /api/mj/ vs /api/mj/self
  midjourneyLogs: {
    all: {
      managed: allOf('newapi.midjourney.read'),
      legacy: ADMIN,
      backendRoutes: [route('newapi.midjourney.read', 'GET', '/api/mj/')],
    },
    self: {
      managed: allOf('newapi.midjourney.self-read'),
      legacy: AUTHENTICATED,
      backendRoutes: [
        route('newapi.midjourney.self-read', 'GET', '/api/mj/self'),
      ],
    },
  },
  // Wallet billing history: GET /api/user/topup vs /api/user/topup/self
  walletBilling: {
    all: {
      managed: allOf('newapi.finance.topup-read-all'),
      legacy: ADMIN,
      backendRoutes: [
        route('newapi.finance.topup-read-all', 'GET', '/api/user/topup'),
      ],
    },
    self: {
      managed: allOf('newapi.finance.topup-read'),
      legacy: AUTHENTICATED,
      backendRoutes: [
        route('newapi.finance.topup-read', 'GET', '/api/user/topup/self'),
      ],
    },
  },
  // Dashboard quota time series: GET /api/data vs /api/data/self
  dashboardQuota: {
    all: {
      managed: allOf('newapi.quota.read'),
      legacy: ADMIN,
      backendRoutes: [route('newapi.quota.read', 'GET', '/api/data/')],
    },
    self: {
      managed: allOf('newapi.quota.self-read'),
      legacy: AUTHENTICATED,
      backendRoutes: [route('newapi.quota.self-read', 'GET', '/api/data/self')],
    },
  },
  // Dashboard flow time series: GET /api/data/flow vs /api/data/flow/self
  dashboardFlow: {
    all: {
      managed: allOf('newapi.quota.flow-read'),
      legacy: ADMIN,
      backendRoutes: [route('newapi.quota.flow-read', 'GET', '/api/data/flow')],
    },
    self: {
      managed: allOf('newapi.quota.self-read'),
      legacy: AUTHENTICATED,
      backendRoutes: [
        route('newapi.quota.self-read', 'GET', '/api/data/flow/self'),
      ],
    },
  },
} as const satisfies Record<string, ScopeSpec>
