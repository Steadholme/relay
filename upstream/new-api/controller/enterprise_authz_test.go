package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAttachEnterpriseProjectionKeepsManagedFailureExplicit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	previousMode := common.SSOOnlyMode
	previousKey := common.GatewayHMACKey
	previousURL := common.AccessGovernanceURL
	previousToken := common.AccessGovernanceServiceToken
	previousTimeout := common.AccessGovernanceTimeout
	common.SSOOnlyMode = true
	common.GatewayHMACKey = "test-gateway-key-with-at-least-32-bytes"
	common.AccessGovernanceURL = server.URL
	common.AccessGovernanceServiceToken = "test-service-token"
	common.AccessGovernanceTimeout = time.Second
	t.Cleanup(func() {
		common.SSOOnlyMode = previousMode
		common.GatewayHMACKey = previousKey
		common.AccessGovernanceURL = previousURL
		common.AccessGovernanceServiceToken = previousToken
		common.AccessGovernanceTimeout = previousTimeout
	})

	context := gatewayBundleContext(t, "users", true)
	bundle := &service.AuthBundle{Session: service.LoginSessionView{SID: "sid", LoginMethod: "sso:sluice"}}
	attachEnterpriseProjection(context, bundle)
	require.Equal(t, service.AuthorizationModeManaged, bundle.AuthorizationMode)
	require.NotNil(t, bundle.Enterprise)
	require.Equal(t, service.EnterpriseCapabilityMissing, bundle.Enterprise.Status)
	require.NotNil(t, bundle.Enterprise.Capabilities)
	require.Empty(t, bundle.Enterprise.Capabilities)
}

func TestAuthRotationWireUsesExplicitLegacyModeAndClearsOldProjection(t *testing.T) {
	previousMode := common.SSOOnlyMode
	common.SSOOnlyMode = false
	t.Cleanup(func() { common.SSOOnlyMode = previousMode })

	context, _ := gin.CreateTestContext(httptest.NewRecorder())
	context.Request = httptest.NewRequest(http.MethodPost, "/api/user/auth/refresh", nil)
	stale := service.EnterpriseFailureProjection(service.ErrAuthTokenInvalid)
	bundle := &service.AuthBundle{
		Session:    service.LoginSessionView{SID: "legacy-sid", LoginMethod: "password"},
		Enterprise: stale,
	}
	data := authRotationData(context, bundle)
	require.Equal(t, service.AuthorizationModeLegacy, data["authorization_mode"])
	require.Nil(t, data["enterprise"])
	require.Equal(t, service.AuthorizationModeLegacy, bundle.AuthorizationMode)
	require.Nil(t, bundle.Enterprise)
}

func TestAuthRotationWireReplacesManagedProjection(t *testing.T) {
	now := time.Now()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls++
		epoch := int64(calls)
		revision := fmt.Sprintf("revision-%d", calls)
		writer.Header().Set("Content-Type", "application/json")
		payload, err := common.Marshal(gin.H{
			"data": gin.H{
				"status":       "ready",
				"revision":     revision,
				"policy_epoch": epoch,
				"generated_at": now.Unix(),
				"expires_at":   now.Add(time.Minute).Unix(),
				"source":       "access-governance",
				"entries":      []any{},
				"capabilities": map[string]bool{},
			},
		})
		require.NoError(t, err)
		_, err = writer.Write(payload)
		require.NoError(t, err)
	}))
	t.Cleanup(server.Close)

	previousMode := common.SSOOnlyMode
	previousKey := common.GatewayHMACKey
	previousURL := common.AccessGovernanceURL
	previousToken := common.AccessGovernanceServiceToken
	previousTimeout := common.AccessGovernanceTimeout
	common.SSOOnlyMode = true
	common.GatewayHMACKey = "test-gateway-key-with-at-least-32-bytes"
	common.AccessGovernanceURL = server.URL
	common.AccessGovernanceServiceToken = "test-service-token"
	common.AccessGovernanceTimeout = time.Second
	t.Cleanup(func() {
		common.SSOOnlyMode = previousMode
		common.GatewayHMACKey = previousKey
		common.AccessGovernanceURL = previousURL
		common.AccessGovernanceServiceToken = previousToken
		common.AccessGovernanceTimeout = previousTimeout
	})

	context := gatewayBundleContext(t, "users", true)
	bundle := &service.AuthBundle{Session: service.LoginSessionView{SID: "sid", LoginMethod: "sso:sluice"}}
	first := authRotationData(context, bundle)
	firstProjection := first["enterprise"].(*service.EnterpriseCapabilityProjection)
	require.NotNil(t, firstProjection.Revision)
	require.Equal(t, "revision-1", *firstProjection.Revision)
	require.Equal(t, service.AuthorizationModeManaged, first["authorization_mode"])

	second := authRotationData(context, bundle)
	secondProjection := second["enterprise"].(*service.EnterpriseCapabilityProjection)
	require.NotNil(t, secondProjection.Revision)
	require.Equal(t, "revision-2", *secondProjection.Revision)
	require.NotSame(t, firstProjection, secondProjection)
	require.Equal(t, 2, calls)
}
