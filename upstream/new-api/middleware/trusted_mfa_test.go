package middleware

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

const (
	trustedMFATestGatewayKey = "trusted-mfa-gateway-identity-key"
	trustedMFATestCurrentKey = "trusted-mfa-assertion-current-key-0123456789"
	trustedMFATestRoute      = "newapi-console"
	trustedMFATestAudience   = "newapi"
)

func setupTrustedMFAGlobals(t *testing.T, enabled bool) {
	t.Helper()
	previousEnabled := common.TrustedMFAEnabled
	previousGatewayKey := common.GatewayHMACKey
	previousCurrentKey := common.MFAAssertionHMACKey
	previousPreviousKey := common.MFAAssertionPreviousHMACKey
	previousRoute := common.MFAAssertionRoute
	previousAudience := common.MFAAssertionAudience
	t.Cleanup(func() {
		common.TrustedMFAEnabled = previousEnabled
		common.GatewayHMACKey = previousGatewayKey
		common.MFAAssertionHMACKey = previousCurrentKey
		common.MFAAssertionPreviousHMACKey = previousPreviousKey
		common.MFAAssertionRoute = previousRoute
		common.MFAAssertionAudience = previousAudience
	})

	common.TrustedMFAEnabled = enabled
	common.GatewayHMACKey = trustedMFATestGatewayKey
	common.MFAAssertionHMACKey = trustedMFATestCurrentKey
	common.MFAAssertionPreviousHMACKey = ""
	common.MFAAssertionRoute = trustedMFATestRoute
	common.MFAAssertionAudience = trustedMFATestAudience
}

func replaceTrustedMFATestChecker(t *testing.T, checker func(context.Context, service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error)) {
	t.Helper()
	previous := enterprisePermissionChecker
	enterprisePermissionChecker = checker
	t.Cleanup(func() { enterprisePermissionChecker = previous })
}

func newTrustedMFAPEPTestRouter(handler gin.HandlerFunc) *gin.Engine {
	router := gin.New()
	router.GET(
		"/protected",
		RequireSluiceIdentity(),
		func(c *gin.Context) {
			c.Set(dashboardPrincipalContextKey, DashboardPrincipal{
				UserID:      42,
				Subject:     "user:alice",
				Managed:     true,
				LoginMethod: "sso:sluice",
			})
			c.Next()
		},
		RequireEnterprisePermission(RoutePolicy{
			Permission: "newapi.channel.read",
			Risk:       service.EnterpriseRiskLow,
			Resource: func(*gin.Context) (service.EnterpriseResource, error) {
				return service.EnterpriseResource{Type: "channel", ID: "42"}, nil
			},
		}),
		handler,
	)
	return router
}

func setTrustedMFATestIdentityHeaders(request *http.Request, subject, groups string) {
	minute := time.Now().Unix() / 60
	message := strings.Join([]string{subject, groups, strconv.FormatInt(minute, 10)}, "\n")
	signature := hex.EncodeToString(common.HmacSha256Raw([]byte(message), []byte(common.GatewayHMACKey)))
	request.Header.Set("X-Auth-Subject", subject)
	request.Header.Set("X-Auth-Groups", groups)
	request.Header.Set("X-Auth-Sig", signature)
}

func trustedMFATestHeaders(key, subject, aal string, authTime int64, route, audience string) http.Header {
	uv := "0"
	sessionBinding := ""
	factorEpoch := "0"
	if aal == common.GatewayMFAAALStrong {
		uv = "1"
		sessionBinding = strings.Repeat("a", 64)
		factorEpoch = "7"
	}
	header := http.Header{
		common.GatewayMFAHeaderSubject:        []string{subject},
		common.GatewayMFAHeaderAAL:            []string{aal},
		common.GatewayMFAHeaderUV:             []string{uv},
		common.GatewayMFAHeaderAuthTime:       []string{strconv.FormatInt(authTime, 10)},
		common.GatewayMFAHeaderSessionBinding: []string{sessionBinding},
		common.GatewayMFAHeaderFactorEpoch:    []string{factorEpoch},
		common.GatewayMFAHeaderRoute:          []string{route},
		common.GatewayMFAHeaderAudience:       []string{audience},
		common.GatewayMFAHeaderTimestamp:      []string{strconv.FormatInt(time.Now().Unix(), 10)},
	}

	evidencePreimage := strings.Join([]string{
		common.GatewayMFAEvidenceDomain,
		header.Get(common.GatewayMFAHeaderSubject),
		header.Get(common.GatewayMFAHeaderAAL),
		header.Get(common.GatewayMFAHeaderUV),
		header.Get(common.GatewayMFAHeaderAuthTime),
		header.Get(common.GatewayMFAHeaderSessionBinding),
		header.Get(common.GatewayMFAHeaderFactorEpoch),
	}, "\n")
	evidence := sha256.Sum256([]byte(evidencePreimage))
	header.Set(common.GatewayMFAHeaderEvidence, hex.EncodeToString(evidence[:]))

	canonical := strings.Join([]string{
		common.GatewayMFAAssertionDomain,
		header.Get(common.GatewayMFAHeaderSubject),
		header.Get(common.GatewayMFAHeaderAAL),
		header.Get(common.GatewayMFAHeaderUV),
		header.Get(common.GatewayMFAHeaderAuthTime),
		header.Get(common.GatewayMFAHeaderSessionBinding),
		header.Get(common.GatewayMFAHeaderFactorEpoch),
		header.Get(common.GatewayMFAHeaderRoute),
		header.Get(common.GatewayMFAHeaderAudience),
		header.Get(common.GatewayMFAHeaderEvidence),
		header.Get(common.GatewayMFAHeaderTimestamp),
	}, "\n")
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(canonical))
	header.Set(common.GatewayMFAHeaderSignature, hex.EncodeToString(mac.Sum(nil)))
	return header
}

func TestTrustedMFAFeatureOffPreservesIdentityAndPEPBehavior(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupTrustedMFAGlobals(t, false)

	var checkerCalls atomic.Int32
	var observedMFA bool
	replaceTrustedMFATestChecker(t, func(_ context.Context, request service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
		checkerCalls.Add(1)
		observedMFA = request.Context.MFA
		return service.EnterpriseAuthorizationResult{Decision: service.EnterpriseDecisionAllow, PolicyEpoch: 7}, nil
	})

	var handlerCalls atomic.Int32
	router := newTrustedMFAPEPTestRouter(func(c *gin.Context) {
		handlerCalls.Add(1)
		_, hasAssertion := GetSluiceMFAAssertion(c)
		require.False(t, hasAssertion)
		c.Status(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	setTrustedMFATestIdentityHeaders(request, "alice", "users")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusNoContent, response.Code)
	require.Equal(t, int32(1), checkerCalls.Load())
	require.Equal(t, int32(1), handlerCalls.Load())
	require.False(t, observedMFA)
}

func TestTrustedMFAAALIsProjectedOnlyFromVerifiedAssertion(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name    string
		aal     string
		wantMFA bool
	}{
		{name: "canonical AAL_NONE", aal: common.GatewayMFAAALNone, wantMFA: false},
		{name: "dynamic MFA_STRONG", aal: common.GatewayMFAAALStrong, wantMFA: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			setupTrustedMFAGlobals(t, true)
			var observedMFA bool
			replaceTrustedMFATestChecker(t, func(_ context.Context, request service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
				observedMFA = request.Context.MFA
				return service.EnterpriseAuthorizationResult{Decision: service.EnterpriseDecisionAllow, PolicyEpoch: 8}, nil
			})

			router := newTrustedMFAPEPTestRouter(func(c *gin.Context) {
				assertion, ok := GetSluiceMFAAssertion(c)
				require.True(t, ok)
				require.Equal(t, test.aal, assertion.AAL)
				if test.wantMFA {
					require.True(t, assertion.UV)
					require.Positive(t, assertion.AuthTime)
					require.Len(t, assertion.SessionBinding, 64)
					require.Equal(t, int64(7), assertion.FactorEpoch)
				} else {
					require.False(t, assertion.UV)
					require.Zero(t, assertion.AuthTime)
					require.Empty(t, assertion.SessionBinding)
					require.Zero(t, assertion.FactorEpoch)
				}
				c.Status(http.StatusNoContent)
			})
			authTime := int64(0)
			if test.wantMFA {
				authTime = time.Now().Unix()
			}
			request := httptest.NewRequest(http.MethodGet, "/protected", nil)
			request.Header = trustedMFATestHeaders(
				trustedMFATestCurrentKey,
				"alice",
				test.aal,
				authTime,
				trustedMFATestRoute,
				trustedMFATestAudience,
			)
			setTrustedMFATestIdentityHeaders(request, "alice", "users")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			require.Equal(t, http.StatusNoContent, response.Code)
			require.Equal(t, test.wantMFA, observedMFA)
		})
	}
}

func TestTrustedMFAInvalidAssertionsFailClosedBeforePEP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name    string
		headers func() http.Header
	}{
		{
			name: "missing field",
			headers: func() http.Header {
				headers := trustedMFATestHeaders(trustedMFATestCurrentKey, "alice", common.GatewayMFAAALStrong, time.Now().Unix(), trustedMFATestRoute, trustedMFATestAudience)
				headers.Del(common.GatewayMFAHeaderEvidence)
				return headers
			},
		},
		{
			name: "tampered signature",
			headers: func() http.Header {
				headers := trustedMFATestHeaders(trustedMFATestCurrentKey, "alice", common.GatewayMFAAALStrong, time.Now().Unix(), trustedMFATestRoute, trustedMFATestAudience)
				headers.Set(common.GatewayMFAHeaderSignature, strings.Repeat("0", 64))
				return headers
			},
		},
		{
			name: "subject mismatch",
			headers: func() http.Header {
				return trustedMFATestHeaders(trustedMFATestCurrentKey, "mallory", common.GatewayMFAAALStrong, time.Now().Unix(), trustedMFATestRoute, trustedMFATestAudience)
			},
		},
		{
			name: "route mismatch",
			headers: func() http.Header {
				return trustedMFATestHeaders(trustedMFATestCurrentKey, "alice", common.GatewayMFAAALStrong, time.Now().Unix(), "other-route", trustedMFATestAudience)
			},
		},
		{
			name: "audience mismatch",
			headers: func() http.Header {
				return trustedMFATestHeaders(trustedMFATestCurrentKey, "alice", common.GatewayMFAAALStrong, time.Now().Unix(), trustedMFATestRoute, "other-service")
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			setupTrustedMFAGlobals(t, true)
			var checkerCalls atomic.Int32
			replaceTrustedMFATestChecker(t, func(_ context.Context, _ service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
				checkerCalls.Add(1)
				return service.EnterpriseAuthorizationResult{Decision: service.EnterpriseDecisionAllow}, nil
			})

			var handlerCalls atomic.Int32
			router := newTrustedMFAPEPTestRouter(func(c *gin.Context) {
				handlerCalls.Add(1)
				c.Status(http.StatusNoContent)
			})
			request := httptest.NewRequest(http.MethodGet, "/protected", nil)
			request.Header = test.headers()
			setTrustedMFATestIdentityHeaders(request, "alice", "users")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			require.Equal(t, http.StatusForbidden, response.Code)
			require.Equal(t, "private, no-store", response.Header().Get("Cache-Control"))
			require.Empty(t, response.Header().Get("Retry-After"))
			require.Contains(t, response.Body.String(), "MFA_ASSERTION_INVALID")
			require.Zero(t, checkerCalls.Load())
			require.Zero(t, handlerCalls.Load())
		})
	}
}

func TestTrustedMFAUnavailableCurrentKeyReturnsRetryable503(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		name string
		key  string
	}{
		{name: "missing", key: ""},
		{name: "invalid", key: strings.Repeat("k", 31)},
	} {
		t.Run(test.name, func(t *testing.T) {
			setupTrustedMFAGlobals(t, true)
			common.MFAAssertionHMACKey = test.key

			var handlerCalls atomic.Int32
			router := gin.New()
			router.GET("/protected", RequireSluiceIdentity(), func(c *gin.Context) {
				handlerCalls.Add(1)
				c.Status(http.StatusNoContent)
			})
			request := httptest.NewRequest(http.MethodGet, "/protected", nil)
			request.Header = trustedMFATestHeaders(trustedMFATestCurrentKey, "alice", common.GatewayMFAAALStrong, time.Now().Unix(), trustedMFATestRoute, trustedMFATestAudience)
			setTrustedMFATestIdentityHeaders(request, "alice", "users")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			require.Equal(t, http.StatusServiceUnavailable, response.Code)
			require.Equal(t, "private, no-store", response.Header().Get("Cache-Control"))
			require.Equal(t, "5", response.Header().Get("Retry-After"))
			require.Contains(t, response.Body.String(), "MFA_VERIFIER_UNAVAILABLE")
			require.Zero(t, handlerCalls.Load())
		})
	}
}

func TestTrustedMFAPEPRechecksFreshnessAfterVerification(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupTrustedMFAGlobals(t, true)

	currentUnix := time.Now().Unix()
	authTime := currentUnix - common.GatewayMFAFreshnessSeconds - 1
	headers := trustedMFATestHeaders(
		trustedMFATestCurrentKey,
		"alice",
		common.GatewayMFAAALStrong,
		authTime,
		trustedMFATestRoute,
		trustedMFATestAudience,
	)
	verificationBoundary := time.Unix(authTime+common.GatewayMFAFreshnessSeconds, 0)
	assertion, err := common.VerifyGatewayMFAHeaders(
		headers,
		trustedMFATestCurrentKey,
		"",
		"alice",
		trustedMFATestRoute,
		trustedMFATestAudience,
		verificationBoundary,
	)
	require.NoError(t, err, "an assertion exactly 300 seconds old remains acceptable")
	require.True(t, assertion.IsStrongAt("alice", verificationBoundary))

	var observedMFA bool
	replaceTrustedMFATestChecker(t, func(_ context.Context, request service.EnterpriseAuthorizationRequest) (service.EnterpriseAuthorizationResult, error) {
		observedMFA = request.Context.MFA
		return service.EnterpriseAuthorizationResult{Decision: service.EnterpriseDecisionAllow, PolicyEpoch: 9}, nil
	})
	router := gin.New()
	router.GET(
		"/protected",
		func(c *gin.Context) {
			c.Set(sluiceIdentityContextKey, common.GatewayIdentity{Subject: "alice"})
			c.Set(sluiceMFAContextKey, assertion)
			c.Set(dashboardPrincipalContextKey, DashboardPrincipal{UserID: 42, Subject: "user:alice", Managed: true})
			c.Next()
		},
		RequireEnterprisePermission(RoutePolicy{
			Permission: "newapi.channel.read",
			Risk:       service.EnterpriseRiskLow,
			Resource: func(*gin.Context) (service.EnterpriseResource, error) {
				return service.EnterpriseResource{Type: "channel", ID: "42"}, nil
			},
		}),
		func(c *gin.Context) { c.Status(http.StatusNoContent) },
	)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/protected", nil))

	require.Equal(t, http.StatusNoContent, response.Code)
	require.False(t, observedMFA, "the PEP must downgrade the same assertion after 301 seconds")
}

func TestTrustedMFACachedIdentityCannotBypassMissingAssertion(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupTrustedMFAGlobals(t, true)

	var handlerCalls atomic.Int32
	router := gin.New()
	router.GET(
		"/protected",
		func(c *gin.Context) {
			c.Set(sluiceIdentityContextKey, common.GatewayIdentity{Subject: "alice"})
			c.Next()
		},
		RequireSluiceIdentity(),
		func(c *gin.Context) {
			handlerCalls.Add(1)
			c.Status(http.StatusNoContent)
		},
	)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/protected", nil))

	require.Equal(t, http.StatusForbidden, response.Code)
	require.Equal(t, "private, no-store", response.Header().Get("Cache-Control"))
	require.Contains(t, response.Body.String(), "MFA_ASSERTION_INVALID")
	require.Zero(t, handlerCalls.Load())
}

func TestTrustedMFARejectsDuplicateClientHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupTrustedMFAGlobals(t, true)

	var handlerCalls atomic.Int32
	router := gin.New()
	router.GET("/protected", RequireSluiceIdentity(), func(c *gin.Context) {
		handlerCalls.Add(1)
		c.Status(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header = trustedMFATestHeaders(trustedMFATestCurrentKey, "alice", common.GatewayMFAAALStrong, time.Now().Unix(), trustedMFATestRoute, trustedMFATestAudience)
	request.Header.Add(common.GatewayMFAHeaderSubject, "alice")
	setTrustedMFATestIdentityHeaders(request, "alice", "users")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusForbidden, response.Code)
	require.Equal(t, "private, no-store", response.Header().Get("Cache-Control"))
	require.Contains(t, response.Body.String(), "MFA_ASSERTION_INVALID")
	require.Zero(t, handlerCalls.Load())
}
