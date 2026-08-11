package controller

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func signGatewayIdentityForBundleTest(key, subject, groups string, minute int64) string {
	message := subject + "\n" + groups + "\n" + strconv.FormatInt(minute, 10)
	return hex.EncodeToString(common.HmacSha256Raw([]byte(message), []byte(key)))
}

func TestManagedUserDirectoryProjectionHidesLocalAuthority(t *testing.T) {
	db := setupManageUserTestDB(t)
	users := []*model.User{
		{Username: "managed-target", Password: "password", Role: common.RoleRootUser, AffCode: "managed-target", AdminPermissions: map[string]map[string]bool{"channel": {"sensitive_write": true}}},
		{Username: "legacy-target", Password: "password", Role: common.RoleAdminUser, AffCode: "legacy-target"},
	}
	for _, user := range users {
		require.NoError(t, db.Create(user).Error)
	}
	require.NoError(t, db.Create(&model.ExternalIdentityClaim{
		Provider: model.ExternalIdentityProviderSluice,
		Subject:  "user:managed-target",
		UserId:   users[0].Id,
	}).Error)

	require.NoError(t, applyTargetUserIdentityAuthority(users))
	require.True(t, users[0].IdentityManaged)
	require.Equal(t, model.ExternalIdentityProviderSluice, users[0].AuthSource)
	require.Equal(t, common.RoleCommonUser, users[0].Role)
	require.Empty(t, users[0].AdminPermissions)
	require.False(t, users[1].IdentityManaged)
	require.Equal(t, model.UserAuthSourceLocal, users[1].AuthSource)
	require.Equal(t, common.RoleAdminUser, users[1].Role)
}

func TestGetAllUsersReturnsPerTargetManagedAuthority(t *testing.T) {
	db := setupManageUserTestDB(t)
	managed := &model.User{Username: "directory-managed", Password: "password", Role: common.RoleRootUser, AffCode: "directory-managed"}
	legacy := &model.User{Username: "directory-legacy", Password: "password", Role: common.RoleAdminUser, AffCode: "directory-legacy"}
	require.NoError(t, db.Create(managed).Error)
	require.NoError(t, db.Create(legacy).Error)
	require.NoError(t, db.Create(&model.ExternalIdentityClaim{
		Provider: model.ExternalIdentityProviderSluice,
		Subject:  "user:directory-managed",
		UserId:   managed.Id,
	}).Error)

	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodGet, "/api/user/?p=1&page_size=10", nil)
	GetAllUsers(context)
	require.Equal(t, http.StatusOK, recorder.Code)
	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Items []model.User `json:"items"`
		} `json:"data"`
	}
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	require.True(t, response.Success)
	require.Len(t, response.Data.Items, 2)
	byUsername := make(map[string]model.User, len(response.Data.Items))
	for _, user := range response.Data.Items {
		byUsername[user.Username] = user
	}
	require.True(t, byUsername[managed.Username].IdentityManaged)
	require.Equal(t, model.ExternalIdentityProviderSluice, byUsername[managed.Username].AuthSource)
	require.Equal(t, common.RoleCommonUser, byUsername[managed.Username].Role)
	require.False(t, byUsername[legacy.Username].IdentityManaged)
	require.Equal(t, model.UserAuthSourceLocal, byUsername[legacy.Username].AuthSource)
	require.Equal(t, common.RoleAdminUser, byUsername[legacy.Username].Role)
}

func TestGetUserReturnsManagedAuthorityAndInertLocalRole(t *testing.T) {
	db := setupManageUserTestDB(t)
	target := &model.User{Username: "detail-managed", Password: "password", Role: common.RoleRootUser, AffCode: "detail-managed"}
	require.NoError(t, db.Create(target).Error)
	require.NoError(t, db.Create(&model.ExternalIdentityClaim{
		Provider: model.ExternalIdentityProviderSluice,
		Subject:  "user:detail-managed",
		UserId:   target.Id,
	}).Error)

	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodGet, "/api/user/1", nil)
	context.Params = gin.Params{{Key: "id", Value: strconv.Itoa(target.Id)}}
	context.Set("role", common.RoleRootUser)
	GetUser(context)
	require.Equal(t, http.StatusOK, recorder.Code)
	var response struct {
		Success bool       `json:"success"`
		Data    model.User `json:"data"`
	}
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	require.True(t, response.Success)
	require.True(t, response.Data.IdentityManaged)
	require.Equal(t, model.ExternalIdentityProviderSluice, response.Data.AuthSource)
	require.Equal(t, common.RoleCommonUser, response.Data.Role)
	require.Empty(t, response.Data.AdminPermissions)
}

func TestManagedPermissionCatalogDoesNotProjectLocalCasbinSchema(t *testing.T) {
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodGet, "/api/authz/catalog", nil)
	context.Set("dashboard_principal", middleware.DashboardPrincipal{UserID: 42, Subject: "user:operator", Managed: true})

	GetPermissionCatalog(context)
	require.Equal(t, http.StatusOK, recorder.Code)
	var response struct {
		Data struct {
			Resources []any `json:"resources"`
			Roles     []any `json:"roles"`
		} `json:"data"`
	}
	require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &response))
	require.Empty(t, response.Data.Resources)
	require.Empty(t, response.Data.Roles)
}

func gatewayBundleContext(t *testing.T, groups string, validSignature bool) *gin.Context {
	t.Helper()
	request := httptest.NewRequest("GET", "/api/user/self", nil)
	subject := "user-123"
	signature := signGatewayIdentityForBundleTest(common.GatewayHMACKey, subject, groups, time.Now().Unix()/60)
	if !validSignature {
		signature = "invalid"
	}
	request.Header.Set("X-Auth-Subject", subject)
	request.Header.Set("X-Auth-Groups", groups)
	request.Header.Set("X-Auth-Sig", signature)
	context, _ := gin.CreateTestContext(httptest.NewRecorder())
	context.Request = request
	return context
}

func TestBuildSelfUserDataForRequestDoesNotPromoteSignedGroupsToManagedAuthority(t *testing.T) {
	oldKey := common.GatewayHMACKey
	t.Cleanup(func() { common.GatewayHMACKey = oldKey })
	common.GatewayHMACKey = "test-gateway-key-with-at-least-32-bytes"
	user := &model.User{Id: 42, Username: "operator", Role: common.RoleAdminUser}

	tests := []struct {
		name           string
		groups         string
		validSignature bool
		want           bool
	}{
		{name: "infrastructure administrator", groups: "users,infra-admins", validSignature: true, want: false},
		{name: "application administrator", groups: "users,admins", validSignature: true, want: false},
		{name: "forged infrastructure group", groups: "infra-admins", validSignature: false, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := buildSelfUserDataForRequest(gatewayBundleContext(t, test.groups, test.validSignature), user)
			require.Equal(t, test.want, data["infra_admin"])
			if test.validSignature {
				permissions := data["permissions"].(map[string]interface{})
				require.False(t, permissions["sidebar_settings"].(bool))
				require.Empty(t, permissions["sidebar_modules"])
				require.Empty(t, permissions["admin_permissions"])
			}
		})
	}
}
