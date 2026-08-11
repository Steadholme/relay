package router

import (
	"bytes"
	_ "embed"
	"net/http"
	"testing"

	"github.com/QuantumNous/new-api/service"
	"github.com/stretchr/testify/require"
)

//go:embed newapi-authz-v1.json
var embeddedNewAPIAuthzArtifact []byte

func TestNewAPIAuthzArtifactIsDeterministicAndComplete(t *testing.T) {
	generated, err := GenerateNewAPIAuthzArtifact()
	require.NoError(t, err)
	require.True(t, bytes.Equal(embeddedNewAPIAuthzArtifact, generated), "run the deterministic NewAPI authz generator and review the manifest diff")

	artifact, err := buildNewAPIAuthzArtifact(loadedEnterpriseManifest)
	require.NoError(t, err)
	require.Equal(t, len(loadedEnterpriseManifest.Permissions), len(artifact.Permissions))
	require.Equal(t, len(loadedEnterpriseManifest.Entries), len(artifact.Entries))
	require.Equal(t, len(enterpriseRoutes), len(artifact.Functions))
	require.Equal(t, len(enterpriseMachineEndpoints), len(artifact.MachineEndpoints))
	require.Equal(t, len(enterpriseMachineDataPlanes), len(artifact.MachineDataPlane))
	require.Equal(t, len(enterpriseExemptions), len(artifact.Exemptions))

	permissionKeys := make(map[string]struct{}, len(artifact.Permissions))
	permissionRisks := make(map[string]service.EnterpriseRisk, len(artifact.Permissions))
	for _, permission := range artifact.Permissions {
		require.Equal(t, newAPIAuthzOwnerSub, permission.OwnerSub)
		require.Contains(t, []string{enterprisePrincipalHuman, enterprisePrincipalService}, permission.PrincipalClass)
		require.GreaterOrEqual(t, permission.Approval.MinimumApprovals, 1)
		require.LessOrEqual(t, permission.Approval.MinimumApprovals, 4)
		require.GreaterOrEqual(t, permission.Recertification.IntervalDays, 1)
		require.LessOrEqual(t, permission.Recertification.IntervalDays, 365)
		_, duplicate := permissionKeys[permission.Key]
		require.False(t, duplicate)
		permissionKeys[permission.Key] = struct{}{}
		permissionRisks[permission.Key] = permission.Risk
	}

	functionKeys := make(map[string]struct{}, len(artifact.Functions))
	hybridFunctions := 0
	for _, function := range artifact.Functions {
		key := function.Method + " " + function.Path
		_, mapped := enterpriseRoutes[key]
		require.True(t, mapped, key)
		_, duplicate := functionKeys[key]
		require.False(t, duplicate, key)
		functionKeys[key] = struct{}{}
		require.Equal(t, "pre-handler", function.Resource.Resolution)
		require.Equal(t, "browser-safe", function.Plane)
		require.NotNil(t, function.Legacy)
		require.False(t, function.Legacy.Authorizing)
		runtimeRoute := enterpriseRoutes[key]
		if runtimeRoute.Auth == enterpriseHybridVideoAuth {
			hybridFunctions++
			require.Equal(t, http.MethodGet+" /v1/videos/:task_id/content", key)
			require.Equal(t, "dashboard-or-token", function.Auth)
		} else {
			require.Empty(t, function.Auth, key)
		}
	}
	require.Equal(t, 1, hybridFunctions)

	for _, endpoint := range artifact.MachineEndpoints {
		_, mapped := enterpriseMachineEndpoints[endpoint.Method+" "+endpoint.Path]
		require.True(t, mapped)
		require.Equal(t, "machine", endpoint.Plane)
		require.Equal(t, service.EnterpriseRiskCritical, permissionRisks[endpoint.Permission])
	}
}
