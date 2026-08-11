package middleware

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/service/authz"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func enterprisePrincipalMiddleware(principal DashboardPrincipal, role int) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(dashboardPrincipalContextKey, principal)
		c.Set("id", principal.UserID)
		c.Set("role", role)
		c.Next()
	}
}

func channelRoutePolicy(legacy func(*gin.Context) bool) RoutePolicy {
	return RoutePolicy{
		Permission: "newapi.channel.read",
		Risk:       service.EnterpriseRiskLow,
		Resource: func(*gin.Context) (service.EnterpriseResource, error) {
			return service.EnterpriseResource{Type: "channel", ID: "42"}, nil
		},
		Legacy: legacy,
	}
}

func replaceEnterprisePermissionChecker(t *testing.T, checker func(context.Context, service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error)) {
	t.Helper()
	previous := enterprisePermissionChecker
	enterprisePermissionChecker = checker
	t.Cleanup(func() { enterprisePermissionChecker = previous })
}

func replaceEnterpriseAuditRecorder(t *testing.T, recorder func(enterpriseAuthorizationAuditEvent)) {
	t.Helper()
	previous := enterpriseAuthorizationAuditRecorder
	enterpriseAuthorizationAuditRecorder = recorder
	t.Cleanup(func() { enterpriseAuthorizationAuditRecorder = previous })
}

func TestManagedEnterpriseDenyCannotBeBypassedByLocalAdminOrRoot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	replaceEnterprisePermissionChecker(t, func(_ context.Context, _ service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
		return service.EnterpriseAuthorizationResult{Decision: service.EnterpriseDecisionDeny, PolicyEpoch: 7}, nil
	})

	for _, role := range []int{common.RoleAdminUser, common.RoleRootUser} {
		t.Run(strconv.Itoa(role), func(t *testing.T) {
			var handlerCalls atomic.Int32
			router := gin.New()
			router.GET("/protected",
				enterprisePrincipalMiddleware(DashboardPrincipal{UserID: 42, Subject: "user:alice", Managed: true}, role),
				RequireEnterprisePermission(channelRoutePolicy(nil)),
				func(c *gin.Context) {
					handlerCalls.Add(1)
					c.Status(http.StatusNoContent)
				},
			)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/protected", nil))
			require.Equal(t, http.StatusForbidden, response.Code)
			require.Contains(t, response.Body.String(), "AUTHZ_DENIED")
			require.Zero(t, handlerCalls.Load())
		})
	}
}

func TestManagedEnterpriseIndeterminateFailuresReturn503WithoutHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, failure := range []service.EnterpriseSnapshotError{
		{Status: service.EnterpriseCapabilityMissing, Reason: "authority-unavailable"},
		{Status: service.EnterpriseCapabilityInvalid, Reason: "response-malformed"},
		{Status: service.EnterpriseCapabilityStale, Reason: "snapshot-expired"},
		{Status: service.EnterpriseCapabilityInvalid, Reason: "snapshot-epoch-mixed"},
	} {
		t.Run(failure.Reason, func(t *testing.T) {
			replaceEnterprisePermissionChecker(t, func(_ context.Context, _ service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
				return service.EnterpriseAuthorizationResult{}, &failure
			})
			var handlerCalls atomic.Int32
			router := gin.New()
			router.GET("/protected",
				enterprisePrincipalMiddleware(DashboardPrincipal{UserID: 42, Subject: "user:alice", Managed: true}, common.RoleRootUser),
				RequireEnterprisePermission(channelRoutePolicy(nil)),
				func(c *gin.Context) {
					handlerCalls.Add(1)
					c.Status(http.StatusNoContent)
				},
			)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/protected", nil))
			require.Equal(t, http.StatusServiceUnavailable, response.Code)
			require.Equal(t, "1", response.Header().Get("Retry-After"))
			require.Contains(t, response.Body.String(), "AUTHZ_INDETERMINATE")
			require.Zero(t, handlerCalls.Load())
		})
	}
}

func TestManagedPrincipalCannotEnterLegacyCasbinPermission(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/legacy",
		enterprisePrincipalMiddleware(DashboardPrincipal{UserID: 42, Subject: "user:alice", Managed: true}, common.RoleRootUser),
		RequirePermission(authz.ChannelRead),
		func(c *gin.Context) { c.Status(http.StatusNoContent) },
	)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/legacy", nil))
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.Contains(t, response.Body.String(), "AUTHZ_POLICY_UNMAPPED")
}

func TestManagedEnterpriseAllowCarriesExactSubjectPermissionAndResource(t *testing.T) {
	gin.SetMode(gin.TestMode)
	replaceEnterprisePermissionChecker(t, func(_ context.Context, request service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
		require.Equal(t, "user:alice", request.Subject)
		require.Equal(t, "newapi.channel.read", request.Permission)
		require.Equal(t, service.EnterpriseResource{Type: "channel", ID: "42"}, request.Resource)
		require.Equal(t, service.EnterpriseRiskLow, request.Risk)
		require.Equal(t, service.EnterpriseConditionContext{RequestID: "request-id-1"}, request.Context)
		return service.EnterpriseAuthorizationResult{Decision: service.EnterpriseDecisionAllow, PolicyEpoch: 7}, nil
	})
	router := gin.New()
	router.GET("/protected",
		func(c *gin.Context) {
			c.Set(common.RequestIdKey, "request-id-1")
			c.Next()
		},
		enterprisePrincipalMiddleware(DashboardPrincipal{UserID: 42, Subject: "user:alice", Managed: true}, common.RoleCommonUser),
		RequireEnterprisePermission(channelRoutePolicy(nil)),
		func(c *gin.Context) {
			require.Equal(t, "newapi.channel.read", c.GetString("enterprise_permission"))
			require.Equal(t, int64(7), c.GetInt64("enterprise_policy_epoch"))
			c.Status(http.StatusNoContent)
		},
	)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/protected", nil))
	require.Equal(t, http.StatusNoContent, response.Code)
}

func TestCriticalEnterpriseMutationAuditsEveryAuthorizationDecision(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name         string
		result       service.EnterpriseAuthorizationResult
		err          error
		decision     string
		wantStatus   int
		handlerCalls int32
	}{
		{name: "allow", result: service.EnterpriseAuthorizationResult{Decision: service.EnterpriseDecisionAllow, PolicyEpoch: 9}, decision: "allow", wantStatus: http.StatusNoContent, handlerCalls: 1},
		{name: "deny", result: service.EnterpriseAuthorizationResult{Decision: service.EnterpriseDecisionDeny, PolicyEpoch: 9}, decision: "deny", wantStatus: http.StatusForbidden},
		{name: "indeterminate", err: &service.EnterpriseSnapshotError{Status: service.EnterpriseCapabilityMissing, Reason: "authority-unavailable"}, decision: "indeterminate", wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			replaceEnterprisePermissionChecker(t, func(_ context.Context, _ service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
				return test.result, test.err
			})
			var events []enterpriseAuthorizationAuditEvent
			replaceEnterpriseAuditRecorder(t, func(event enterpriseAuthorizationAuditEvent) {
				events = append(events, event)
			})
			var handlerCalls atomic.Int32
			router := gin.New()
			router.POST("/channels/:id",
				func(c *gin.Context) {
					c.Set(common.RequestIdKey, "correlation-123")
					c.Set("username", "alice")
					common.SetContextKey(c, constant.ContextKeyAuditLogged, true)
					c.Next()
				},
				enterprisePrincipalMiddleware(DashboardPrincipal{UserID: 42, Subject: "user:alice", Managed: true, LoginMethod: "sso:sluice"}, common.RoleCommonUser),
				RequireEnterprisePermission(RoutePolicy{
					Permission: "newapi.channel.sensitive-write",
					Risk:       service.EnterpriseRiskCritical,
					Resource: func(c *gin.Context) (service.EnterpriseResource, error) {
						return service.EnterpriseResource{Type: "channel", ID: c.Param("id")}, nil
					},
					Audit: true,
				}),
				func(c *gin.Context) {
					handlerCalls.Add(1)
					c.Status(http.StatusNoContent)
				},
			)
			request := httptest.NewRequest(http.MethodPost, "/channels/42", nil)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			require.Equal(t, test.wantStatus, response.Code)
			require.Equal(t, test.handlerCalls, handlerCalls.Load())
			require.Len(t, events, 1)
			event := events[0]
			require.Equal(t, "user:alice", event.Actor)
			require.Equal(t, "newapi.channel.sensitive-write", event.Permission)
			require.Equal(t, service.EnterpriseResource{Type: "channel", ID: "42"}, event.Resource)
			require.Equal(t, test.decision, event.Decision)
			require.Equal(t, "correlation-123", event.CorrelationID)
			require.Equal(t, "POST", event.Method)
			require.Equal(t, "/channels/:id", event.Route)
		})
	}
}

func TestUnmanagedEnterpriseRouteUsesOnlyExplicitLegacyCallback(t *testing.T) {
	gin.SetMode(gin.TestMode)
	replaceEnterprisePermissionChecker(t, func(_ context.Context, _ service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
		require.FailNow(t, "managed authority must not be called for an unmanaged principal")
		return service.EnterpriseAuthorizationResult{}, errors.New("unexpected")
	})

	for _, test := range []struct {
		name       string
		legacy     func(*gin.Context) bool
		wantStatus int
	}{
		{name: "legacy allow", legacy: func(*gin.Context) bool { return true }, wantStatus: http.StatusNoContent},
		{name: "legacy deny", legacy: func(*gin.Context) bool { return false }, wantStatus: http.StatusForbidden},
		{name: "legacy unmapped", legacy: nil, wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/protected",
				enterprisePrincipalMiddleware(DashboardPrincipal{UserID: 42}, common.RoleRootUser),
				RequireEnterprisePermission(channelRoutePolicy(test.legacy)),
				func(c *gin.Context) { c.Status(http.StatusNoContent) },
			)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/protected", nil))
			require.Equal(t, test.wantStatus, response.Code)
		})
	}
}

func signManagedGatewayHeaders(request *http.Request, key, subject, groups string) {
	minute := time.Now().Unix() / 60
	message := subject + "\n" + groups + "\n" + strconv.FormatInt(minute, 10)
	signature := hex.EncodeToString(common.HmacSha256Raw([]byte(message), []byte(key)))
	request.Header.Set("X-Auth-Subject", subject)
	request.Header.Set("X-Auth-Groups", groups)
	request.Header.Set("X-Auth-Sig", signature)
}

func setupManagedDashboardAccessToken(t *testing.T, loginMethod string) string {
	t.Helper()
	setupDashboardAuthMiddlewareTest(t)
	previousMode := common.SSOOnlyMode
	previousKey := common.GatewayHMACKey
	common.SSOOnlyMode = true
	common.GatewayHMACKey = "managed-auth-test-gateway-key"
	t.Cleanup(func() {
		common.SSOOnlyMode = previousMode
		common.GatewayHMACKey = previousKey
	})
	user := &model.User{
		Username: "managed-user", Password: "unused", Role: common.RoleAdminUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1,
		AffCode: "managed-auth-aff-code",
	}
	require.NoError(t, model.DB.Create(user).Error)
	require.NoError(t, model.DB.Create(&model.ExternalIdentityClaim{
		Provider: model.ExternalIdentityProviderSluice,
		Subject:  "alice",
		UserId:   user.Id,
	}).Error)
	now := time.Now().Unix()
	session := &model.UserSession{
		SID: "managed-session", UserID: user.Id, Version: 1, UserAuthVersion: user.AuthVersion,
		Status: model.UserSessionStatusActive, RefreshHash: "managed-refresh-hash",
		LoginMethod: loginMethod, CreatedAt: now, LastActiveAt: now, ExpiresAt: now + 3_600,
	}
	require.NoError(t, model.CreateUserSession(session))
	token, _, err := service.IssueAccessToken(service.AuthIdentity{
		UserID: user.Id, SessionID: session.SID, UserAuthVersion: session.UserAuthVersion, SessionVersion: session.Version,
	})
	require.NoError(t, err)
	return token
}

func TestManagedSessionCannotUseUnmappedAdminOrRootAuth(t *testing.T) {
	token := setupManagedDashboardAccessToken(t, "sso:sluice")
	for _, test := range []struct {
		name       string
		middleware gin.HandlerFunc
	}{
		{name: "admin", middleware: AdminAuth()},
		{name: "root", middleware: RootAuth()},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/protected", test.middleware, func(c *gin.Context) { c.Status(http.StatusNoContent) })
			request := httptest.NewRequest(http.MethodGet, "/protected", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			signManagedGatewayHeaders(request, common.GatewayHMACKey, "alice", "admins")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			require.Equal(t, http.StatusServiceUnavailable, response.Code)
			require.Contains(t, response.Body.String(), "AUTHZ_POLICY_UNMAPPED")
		})
	}
}

func TestSSOOnlySessionMustHaveSluiceLoginMethod(t *testing.T) {
	token := setupManagedDashboardAccessToken(t, "password")
	router := gin.New()
	router.GET("/user", UserAuth(), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	request := httptest.NewRequest(http.MethodGet, "/user", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	signManagedGatewayHeaders(request, common.GatewayHMACKey, "alice", "admins")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusUnauthorized, response.Code)
	require.Contains(t, response.Body.String(), "AUTH_UNAUTHORIZED")
}

func TestManagedNonSluiceSessionCannotFallBackToLocalAuthority(t *testing.T) {
	token := setupManagedDashboardAccessToken(t, "passkey")
	common.SSOOnlyMode = false
	router := gin.New()
	router.GET("/user", UserAuth(), func(c *gin.Context) {
		principal, ok := GetDashboardPrincipal(c)
		require.True(t, ok)
		require.True(t, principal.Managed)
		require.Equal(t, "passkey", principal.LoginMethod)
		c.Status(http.StatusNoContent)
	})

	unsigned := httptest.NewRequest(http.MethodGet, "/user", nil)
	unsigned.Header.Set("Authorization", "Bearer "+token)
	unsignedResponse := httptest.NewRecorder()
	router.ServeHTTP(unsignedResponse, unsigned)
	require.Equal(t, http.StatusUnauthorized, unsignedResponse.Code)

	signed := httptest.NewRequest(http.MethodGet, "/user", nil)
	signed.Header.Set("Authorization", "Bearer "+token)
	signManagedGatewayHeaders(signed, common.GatewayHMACKey, "alice", "admins")
	signedResponse := httptest.NewRecorder()
	router.ServeHTTP(signedResponse, signed)
	require.Equal(t, http.StatusNoContent, signedResponse.Code)
}

func TestManagedDashboardPATCannotFallBackToLocalAuthority(t *testing.T) {
	setupDashboardAuthMiddlewareTest(t)
	previousMode := common.SSOOnlyMode
	common.SSOOnlyMode = false
	t.Cleanup(func() { common.SSOOnlyMode = previousMode })
	user, created, err := model.ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: "managed-pat-user"})
	require.NoError(t, err)
	require.True(t, created)
	const pat = "managed-dashboard-pat"
	require.NoError(t, model.DB.Model(&model.User{}).Where("id = ?", user.Id).Update("access_token", pat).Error)

	router := gin.New()
	router.GET("/user", UserAuth(), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	request := httptest.NewRequest(http.MethodGet, "/user", nil)
	request.Header.Set("Authorization", "Bearer "+pat)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusUnauthorized, response.Code)
	require.Contains(t, response.Body.String(), "AUTH_UNAUTHORIZED")
}

func TestTokenOrUserAuthBindsDashboardJWTToCurrentSluiceIdentity(t *testing.T) {
	token := setupManagedDashboardAccessToken(t, "sso:sluice")
	router := gin.New()
	router.GET("/v1/videos/task/content", TokenOrUserAuth(), func(c *gin.Context) {
		principal, ok := GetDashboardPrincipal(c)
		require.True(t, ok)
		require.True(t, principal.Managed)
		require.Equal(t, "user:alice", principal.Subject)
		c.Status(http.StatusNoContent)
	})

	unsigned := httptest.NewRequest(http.MethodGet, "/v1/videos/task/content", nil)
	unsigned.Header.Set("Authorization", "Bearer "+token)
	unsignedResponse := httptest.NewRecorder()
	router.ServeHTTP(unsignedResponse, unsigned)
	require.Equal(t, http.StatusUnauthorized, unsignedResponse.Code)

	signed := httptest.NewRequest(http.MethodGet, "/v1/videos/task/content", nil)
	signed.Header.Set("Authorization", "Bearer "+token)
	signManagedGatewayHeaders(signed, common.GatewayHMACKey, "alice", "admins")
	signedResponse := httptest.NewRecorder()
	router.ServeHTTP(signedResponse, signed)
	require.Equal(t, http.StatusNoContent, signedResponse.Code)
}

func TestManagedDashboardRoutesPreserveTrustedMFAErrorTaxonomy(t *testing.T) {
	token := setupManagedDashboardAccessToken(t, "sso:sluice")
	setupTrustedMFAGlobals(t, true)

	for _, route := range []struct {
		name       string
		middleware gin.HandlerFunc
	}{
		{name: "playground UserAuth", middleware: UserAuth()},
		{name: "video TokenOrUserAuth", middleware: TokenOrUserAuth()},
	} {
		t.Run(route.name+" invalid assertion", func(t *testing.T) {
			var handlerCalls atomic.Int32
			router := gin.New()
			router.GET("/protected", route.middleware, func(c *gin.Context) {
				handlerCalls.Add(1)
				c.Status(http.StatusNoContent)
			})
			request := httptest.NewRequest(http.MethodGet, "/protected", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			signManagedGatewayHeaders(request, common.GatewayHMACKey, "alice", "admins")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			require.Equal(t, http.StatusForbidden, response.Code)
			require.Contains(t, response.Body.String(), "MFA_ASSERTION_INVALID")
			require.Equal(t, "private, no-store", response.Header().Get("Cache-Control"))
			require.Zero(t, handlerCalls.Load())
		})

		t.Run(route.name+" verifier unavailable", func(t *testing.T) {
			previousKey := common.MFAAssertionHMACKey
			common.MFAAssertionHMACKey = "short"
			t.Cleanup(func() { common.MFAAssertionHMACKey = previousKey })
			var handlerCalls atomic.Int32
			router := gin.New()
			router.GET("/protected", route.middleware, func(c *gin.Context) {
				handlerCalls.Add(1)
				c.Status(http.StatusNoContent)
			})
			request := httptest.NewRequest(http.MethodGet, "/protected", nil)
			request.Header.Set("Authorization", "Bearer "+token)
			signManagedGatewayHeaders(request, common.GatewayHMACKey, "alice", "admins")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			require.Equal(t, http.StatusServiceUnavailable, response.Code)
			require.Contains(t, response.Body.String(), "MFA_VERIFIER_UNAVAILABLE")
			require.Equal(t, "5", response.Header().Get("Retry-After"))
			require.Equal(t, "private, no-store", response.Header().Get("Cache-Control"))
			require.Zero(t, handlerCalls.Load())
		})
	}
}

func TestManagedDashboardLifecycleGuardFailsClosedWhenDatabaseIsUnavailable(t *testing.T) {
	token := setupManagedDashboardAccessToken(t, "sso:sluice")
	_, _, err := model.ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: "alice"})
	require.NoError(t, err)
	useDashboardAuthMiniRedis(t)
	identity, internal, err := service.ParseDashboardAccessToken(token)
	require.NoError(t, err)
	require.True(t, internal)
	_, err = model.GetUserSessionCached(identity.SessionID)
	require.NoError(t, err)
	_, err = model.GetUserCache(identity.UserID)
	require.NoError(t, err)
	sqlDB, err := model.DB.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	router := gin.New()
	router.GET("/user", UserAuth(), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	request := httptest.NewRequest(http.MethodGet, "/user", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	signManagedGatewayHeaders(request, common.GatewayHMACKey, "alice", "admins")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.Equal(t, "1", response.Header().Get("Retry-After"))
	require.Contains(t, response.Body.String(), "AUTH_STATE_UNAVAILABLE")
}

func TestTokenOrUserAuthKeepsOpaqueRelayAPIKeySemanticsInSSOOnlyMode(t *testing.T) {
	setupDashboardAuthMiddlewareTest(t)
	previousMode := common.SSOOnlyMode
	common.SSOOnlyMode = true
	t.Cleanup(func() { common.SSOOnlyMode = previousMode })
	user := createMiddlewarePATUser(t, "relay-api-user", "dashboard-pat")
	token := &model.Token{
		UserId: user.Id, Key: "relay-api-key", Name: "relay-api-key",
		Status: common.TokenStatusEnabled, ExpiredTime: -1, UnlimitedQuota: true,
	}
	require.NoError(t, model.DB.Create(token).Error)

	router := gin.New()
	router.GET("/v1/videos/task/content", TokenOrUserAuth(), func(c *gin.Context) {
		require.Equal(t, token.Id, c.GetInt("token_id"))
		_, managed := GetDashboardPrincipal(c)
		require.False(t, managed, "relay API keys are not dashboard principals")
		c.Status(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/v1/videos/task/content", nil)
	request.Header.Set("Authorization", "Bearer sk-relay-api-key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusNoContent, response.Code)
}
