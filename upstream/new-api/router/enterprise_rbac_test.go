package router

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/controller"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnterpriseManifestCoversEveryRegisteredControlAndDataPlaneRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previousJMLToken := common.JMLServiceToken
	common.JMLServiceToken = strings.Repeat("j", 32)
	t.Cleanup(func() { common.JMLServiceToken = previousJMLToken })
	engine := gin.New()
	engine.GET("/healthz", controller.Healthz)
	engine.GET("/readyz", controller.Readyz)
	SetInternalRouter(engine)
	SetApiRouter(engine)
	SetDashboardRouter(engine)
	SetRelayRouter(engine)
	SetVideoRouter(engine)

	registered := make(map[string]struct{})
	var missing []string
	prefixHits := make(map[string]int, len(enterpriseMachineDataPlanes))
	for _, route := range engine.Routes() {
		key := route.Method + " " + route.Path
		registered[key] = struct{}{}
		partition, _, classified := enterpriseRoutePartitionFor(route.Method, route.Path)
		if !classified {
			missing = append(missing, key)
		}
		if dataPlane, rawMatch := enterpriseRawMachineDataPlaneForPath(enterpriseMachineDataPlanes, route.Path); rawMatch {
			prefixHits[dataPlane.Prefix]++
			if humanRoute, mapped := enterpriseRoutes[key]; mapped {
				require.Equal(t, enterpriseHybridVideoAuth, humanRoute.Auth, "%s must explicitly declare its dual-auth adapter", key)
				require.Equal(t, enterprisePartitionHumanFunction, partition, "%s must not be swallowed by a data-plane prefix", key)
			} else {
				require.Equal(t, enterprisePartitionMachineData, partition, "%s must remain in the opaque-key data plane", key)
			}
		}
	}
	sort.Strings(missing)
	require.Empty(t, missing, "every registered route must have exactly one effective enterprise partition")

	var stale []string
	for key := range enterpriseRoutes {
		if _, ok := registered[key]; !ok {
			stale = append(stale, key)
		}
	}
	for key := range enterpriseMachineEndpoints {
		if _, ok := registered[key]; !ok {
			stale = append(stale, key)
		}
	}
	for key := range enterpriseExemptions {
		if _, ok := registered[key]; !ok {
			stale = append(stale, key)
		}
	}
	for _, dataPlane := range enterpriseMachineDataPlanes {
		if prefixHits[dataPlane.Prefix] == 0 {
			stale = append(stale, "PREFIX "+dataPlane.Prefix)
		}
	}
	sort.Strings(stale)
	require.Empty(t, stale, "manifest functions, machine endpoints, exemptions, and prefixes must match registered Gin paths")
}

func TestEnterpriseManifestPermissionsAreFrozenThreeSegmentKeys(t *testing.T) {
	seen := make(map[string]struct{}, len(loadedEnterpriseManifest.Permissions))
	for _, permission := range loadedEnterpriseManifest.Permissions {
		parts := strings.Split(permission.Key, ".")
		require.Len(t, parts, 3)
		assert.Equal(t, "newapi", parts[0])
		assert.NotContains(t, permission.Key, "_")
		assert.True(t, service.IsValidEnterprisePermission(permission.Key))
		assert.True(t, service.IsValidEnterpriseRisk(permission.Risk))
		assert.True(t, isEnterprisePrincipalClass(enterprisePermissionPrincipalClass(permission)))
		_, duplicate := seen[permission.Key]
		assert.False(t, duplicate)
		seen[permission.Key] = struct{}{}
	}
	assert.Contains(t, seen, "newapi.channel.secret-view")
	assert.Contains(t, seen, "newapi.channel.sensitive-write")
	assert.Contains(t, seen, "newapi.console.enter")
	assert.Contains(t, seen, "newapi.jml.apply")
	assert.Contains(t, seen, "newapi.permission.catalog-read")
}

func TestExactExemptionsContainNoAuthenticatedDashboardMutation(t *testing.T) {
	allowedMutationReasons := map[string]bool{
		"bootstrap":               true,
		"anonymous-auth-flow":     true,
		"oauth-callback-flow":     true,
		"login":                   true,
		"session-refresh":         true,
		"logout":                  true,
		"signed-provider-webhook": true,
		"provider-return":         true,
	}
	for _, exemption := range loadedEnterpriseManifest.Exemptions {
		require.NotEqual(t, "*", exemption.Method)
		require.NotContains(t, exemption.Path, "*")
		if exemption.Method == http.MethodGet {
			continue
		}
		require.Equal(t, http.MethodPost, exemption.Method, "PUT/PATCH/DELETE dashboard mutations may never be exempt")
		require.Truef(t, allowedMutationReasons[exemption.Reason], "%s %s is not an approved bootstrap/auth/provider callback mutation exemption", exemption.Method, exemption.Path)
	}
}

func TestMachineDataPlanePrefixesDoNotHideDashboardFunctions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	SetDashboardRouter(engine)
	SetRelayRouter(engine)
	SetVideoRouter(engine)

	for _, route := range engine.Routes() {
		partition, _, classified := enterpriseRoutePartitionFor(route.Method, route.Path)
		if !classified || partition != enterprisePartitionMachineData {
			continue
		}
		if strings.HasPrefix(route.Path, "/dashboard/billing/") || strings.HasPrefix(route.Path, "/v1/dashboard/billing/") {
			require.Equal(t, http.MethodGet, route.Method, "opaque-key billing compatibility endpoints must remain read-only")
		}
	}

	videoRoute, mapped := enterpriseRoutes[http.MethodGet+" /v1/videos/:task_id/content"]
	require.True(t, mapped, "dashboard-capable video content route must override the /v1 data-plane prefix")
	require.Equal(t, enterpriseHybridVideoAuth, videoRoute.Auth)
	_, exempt := enterpriseRouteExemptionReason(http.MethodGet, "/v1/videos/:task_id/content")
	require.False(t, exempt)
	_, machineData := enterpriseMachineDataPlaneForRoute(http.MethodGet, "/v1/videos/:task_id/content")
	require.False(t, machineData)
	partition, _, classified := enterpriseRoutePartitionFor(http.MethodGet, "/v1/videos/:task_id/content")
	require.True(t, classified)
	require.Equal(t, enterprisePartitionHumanFunction, partition)
}

func TestManifestSeparatesHumanEntryServiceJMLAndOpaqueKeyDataPlane(t *testing.T) {
	require.Len(t, loadedEnterpriseManifest.Entries, 1)
	entry := loadedEnterpriseManifest.Entries[0]
	require.Equal(t, "ai-console", entry.Name)
	require.Equal(t, "ai.w33d.xyz", entry.Host)
	require.Equal(t, "newapi.console.enter", entry.Permission)
	require.Equal(t, enterprisePrincipalHuman, entry.PrincipalClass)
	require.Equal(t, enterpriseSluiceSSOAuth, entry.Auth)

	endpoint, ok := enterpriseMachineEndpoints[http.MethodPost+" "+internalJMLPath]
	require.True(t, ok)
	require.Equal(t, "newapi.jml.apply", endpoint.Permission)
	require.Equal(t, enterprisePrincipalService, endpoint.PrincipalClass)
	require.Equal(t, enterpriseServiceTokenAuth, endpoint.Auth)
	require.True(t, endpoint.Audit)
	partition, _, classified := enterpriseRoutePartitionFor(http.MethodPost, internalJMLPath)
	require.True(t, classified)
	require.Equal(t, enterprisePartitionMachineEndpoint, partition)
	_, exempt := enterpriseRouteExemptionReason(http.MethodPost, internalJMLPath)
	require.False(t, exempt)

	for key, route := range enterpriseRoutes {
		partition, _, classified := enterpriseRoutePartitionFor(route.Method, route.Path)
		require.True(t, classified, key)
		require.Equal(t, enterprisePartitionHumanFunction, partition, key)
		_, underMachinePrefix := enterpriseRawMachineDataPlaneForPath(enterpriseMachineDataPlanes, route.Path)
		if underMachinePrefix {
			require.Equal(t, http.MethodGet+" /v1/videos/:task_id/content", key)
			require.Equal(t, enterpriseHybridVideoAuth, route.Auth)
		} else {
			require.Equal(t, enterpriseDashboardSessionAuth, route.Auth)
		}
	}

	for _, dataPlane := range enterpriseMachineDataPlanes {
		require.Equal(t, enterprisePrincipalMachine, dataPlane.PrincipalClass)
		require.Equal(t, enterpriseOpaqueAPIKeyAuth, dataPlane.Auth)
		require.NotContains(t, dataPlane.Prefix, "*")
		require.Greater(t, dataPlane.ExpiresAt, dataPlane.IssuedAt)
	}
}

func TestManifestValidationRejectsAmbiguousRoutePartitions(t *testing.T) {
	t.Run("wildcard exemption", func(t *testing.T) {
		manifest := loadedEnterpriseManifest
		manifest.Exemptions = append([]enterpriseRouteExemption(nil), manifest.Exemptions...)
		manifest.Exemptions[0].Method = "*"
		require.Error(t, validateEnterprisePermissionManifest(manifest))
	})

	t.Run("service endpoint duplicated as exemption", func(t *testing.T) {
		manifest := loadedEnterpriseManifest
		manifest.Exemptions = append([]enterpriseRouteExemption(nil), manifest.Exemptions...)
		manifest.Exemptions = append(manifest.Exemptions, enterpriseRouteExemption{
			Method: http.MethodPost, Path: internalJMLPath, Reason: "incorrect-service-exemption",
		})
		require.Error(t, validateEnterprisePermissionManifest(manifest))
	})

	t.Run("human route implicitly overlaps machine prefix", func(t *testing.T) {
		manifest := loadedEnterpriseManifest
		manifest.RouteGroups = append([]enterpriseRouteGroup(nil), manifest.RouteGroups...)
		last := len(manifest.RouteGroups) - 1
		group := manifest.RouteGroups[last]
		group.Routes = append([]enterpriseManifestRoute(nil), group.Routes...)
		group.Routes[0].Auth = ""
		manifest.RouteGroups[last] = group
		require.Error(t, validateEnterprisePermissionManifest(manifest))
	})

	t.Run("data plane uses dashboard authority", func(t *testing.T) {
		manifest := loadedEnterpriseManifest
		manifest.MachineDataPlane = append([]enterpriseMachineDataPlane(nil), manifest.MachineDataPlane...)
		manifest.MachineDataPlane[0].Auth = enterpriseDashboardSessionAuth
		require.Error(t, validateEnterprisePermissionManifest(manifest))
	})
}

func TestEnterpriseResourceResolversFailClosedOnMalformedIDs(t *testing.T) {
	gin.SetMode(gin.TestMode)

	pathRoute := enterpriseRoutes[http.MethodGet+" /api/channel/:id"]
	context, _ := gin.CreateTestContext(nil)
	context.Params = gin.Params{{Key: "id", Value: "https://example.com/42"}}
	_, err := routePolicy(pathRoute).Resource(context)
	require.Error(t, err)

	context.Params = gin.Params{{Key: "id", Value: "42"}}
	resource, err := routePolicy(pathRoute).Resource(context)
	require.NoError(t, err)
	assert.Equal(t, service.EnterpriseResource{Type: "channel", ID: "42"}, resource)

	collectionRoute := enterpriseRoutes[http.MethodGet+" /api/channel/"]
	resource, err = routePolicy(collectionRoute).Resource(context)
	require.NoError(t, err)
	assert.Equal(t, service.EnterpriseResource{Type: "channel", ID: "*"}, resource)
}

func TestEnterpriseBodyResourceResolverPreservesBodyForController(t *testing.T) {
	gin.SetMode(gin.TestMode)
	context, _ := gin.CreateTestContext(httptest.NewRecorder())
	context.Request = httptest.NewRequest(http.MethodPut, "/api/token/", bytes.NewBufferString(`{"id":42,"name":"safe"}`))
	context.Request.Header.Set("Content-Type", "application/json")

	route := enterpriseRoutes[http.MethodPut+" /api/token/"]
	resource, err := routePolicy(route).Resource(context)
	require.NoError(t, err)
	require.Equal(t, service.EnterpriseResource{Type: "token", ID: "42"}, resource)

	var controllerBody map[string]any
	require.NoError(t, common.UnmarshalBodyReusable(context, &controllerBody))
	require.EqualValues(t, 42, controllerBody["id"])
	require.Equal(t, "safe", controllerBody["name"])
	common.CleanupBodyStorage(context)
}

func TestDualAuthVideoRouteSkipsPEPOnlyForValidatedOpaqueTokenBranch(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name       string
		identity   gin.HandlerFunc
		wantStatus int
	}{
		{
			name: "opaque API key context",
			identity: func(c *gin.Context) {
				c.Set("token_id", 17)
				c.Next()
			},
			wantStatus: http.StatusNoContent,
		},
		{
			name: "managed dashboard context",
			identity: func(c *gin.Context) {
				c.Set("id", 42)
				c.Set("dashboard_principal", middleware.DashboardPrincipal{UserID: 42, Subject: "user:alice", Managed: true})
				c.Next()
			},
			wantStatus: http.StatusServiceUnavailable,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/v1/videos/:task_id/content", test.identity, requireDashboardOrTokenEnterpriseRoutePermission(), func(c *gin.Context) {
				c.Status(http.StatusNoContent)
			})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/videos/task-1/content", nil))
			require.Equal(t, test.wantStatus, response.Code)
		})
	}
}

func TestManifestLegacyCallbacksPreserveUnmanagedRoleAndCasbinBehavior(t *testing.T) {
	gin.SetMode(gin.TestMode)
	context, _ := gin.CreateTestContext(httptest.NewRecorder())
	context.Set("id", 42)

	adminPolicy := routePolicy(enterpriseRoutes[http.MethodGet+" /api/user/"])
	context.Set("role", common.RoleCommonUser)
	require.False(t, adminPolicy.Legacy(context))
	context.Set("role", common.RoleAdminUser)
	require.True(t, adminPolicy.Legacy(context))

	rootCasbinPolicy := routePolicy(enterpriseRoutes[http.MethodGet+" /api/channel/"])
	context.Set("role", common.RoleCommonUser)
	require.False(t, rootCasbinPolicy.Legacy(context))
	context.Set("role", common.RoleRootUser)
	require.True(t, rootCasbinPolicy.Legacy(context))

	selfPolicy := routePolicy(enterpriseRoutes[http.MethodGet+" /api/user/self"])
	context.Set("role", common.RoleCommonUser)
	require.True(t, selfPolicy.Legacy(context))
}

func TestManifestMiddlewareNeverFallsBackToLocalRootForManagedPrincipal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name       string
		principal  middleware.DashboardPrincipal
		wantStatus int
	}{
		{name: "unmanaged legacy root", principal: middleware.DashboardPrincipal{UserID: 42}, wantStatus: http.StatusNoContent},
		{name: "managed local root", principal: middleware.DashboardPrincipal{UserID: 42, Subject: "user:alice", Managed: true}, wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/api/channel/:id",
				func(c *gin.Context) {
					c.Set("dashboard_principal", test.principal)
					c.Set("id", test.principal.UserID)
					c.Set("role", common.RoleRootUser)
					c.Next()
				},
				requireEnterpriseRoutePermission(),
				func(c *gin.Context) { c.Status(http.StatusNoContent) },
			)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/channel/42", nil))
			require.Equal(t, test.wantStatus, response.Code)
		})
	}
}
