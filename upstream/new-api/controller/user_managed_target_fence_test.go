package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service/authz"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func performUpdateUserRequest(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPut, "/api/user/", strings.NewReader(body))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Set("id", 9999)
	context.Set("role", common.RoleRootUser)
	context.Set("username", "root-operator")
	UpdateUser(context)
	return recorder
}

func seedManagedTargetFenceUser(t *testing.T, db *gorm.DB, username string, role int) model.User {
	t.Helper()
	passwordHash, err := common.Password2Hash("ExistingPassword123")
	require.NoError(t, err)
	user := model.User{
		Username: username, Password: passwordHash, DisplayName: username, Role: role,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: username + "-aff",
	}
	require.NoError(t, db.Create(&user).Error)
	return user
}

func seedManagedTargetFenceClaim(t *testing.T, db *gorm.DB, userID int, subject string) {
	t.Helper()
	require.NoError(t, db.Create(&model.ExternalIdentityClaim{
		Provider: model.ExternalIdentityProviderSluice,
		Subject:  subject,
		UserId:   userID,
	}).Error)
}

func seedManagedTargetFenceSession(t *testing.T, db *gorm.DB, userID int, sid string) {
	t.Helper()
	now := time.Now().Unix()
	require.NoError(t, db.Create(&model.UserSession{
		SID: sid, UserID: userID, Version: 1, UserAuthVersion: 1,
		Status: model.UserSessionStatusActive, RefreshHash: "refresh-" + sid, LoginMethod: "password",
		LastActiveAt: now, ExpiresAt: now + 3600,
	}).Error)
}

func seedManagedTargetFenceRule(t *testing.T, db *gorm.DB, userID int) {
	t.Helper()
	require.NoError(t, db.Create(&model.CasbinRule{
		Ptype: "p", V0: authz.UserSubject(userID), V1: authz.ResourceChannel,
		V2: authz.ActionRead, V3: authz.EffectAllow,
	}).Error)
}

func loadManagedTargetFenceRules(t *testing.T, db *gorm.DB, userID int) []model.CasbinRule {
	t.Helper()
	var rules []model.CasbinRule
	require.NoError(t, db.Where("v0 = ?", authz.UserSubject(userID)).Order("id ASC").Find(&rules).Error)
	return rules
}

func requireManagedTargetFenceSessionActive(t *testing.T, db *gorm.DB, sid string) {
	t.Helper()
	var session model.UserSession
	require.NoError(t, db.First(&session, "sid = ?", sid).Error)
	require.Equal(t, model.UserSessionStatusActive, session.Status)
	require.Empty(t, session.RevokedReason)
}

func TestUpdateUserManagedTargetRejectsPasswordFromDurableClaim(t *testing.T) {
	db := setupManageUserTestDB(t)
	user := seedManagedTargetFenceUser(t, db, "managed-pass", common.RoleCommonUser)
	seedManagedTargetFenceClaim(t, db, user.Id, "user:managed-pass")
	seedManagedTargetFenceSession(t, db, user.Id, "managed-pass-session")

	recorder := performUpdateUserRequest(t, fmt.Sprintf(
		`{"id":%d,"username":"managed-pass","password":"Replacement123","display_name":"changed","role":%d,"group":"default","identity_managed":false,"auth_source":"local"}`,
		user.Id, common.RoleCommonUser,
	))
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Contains(t, recorder.Body.String(), `"success":false`)
	require.Contains(t, recorder.Body.String(), "disabled for managed identities")

	var unchanged model.User
	require.NoError(t, db.First(&unchanged, user.Id).Error)
	require.Equal(t, user.Password, unchanged.Password)
	require.EqualValues(t, user.AuthVersion, unchanged.AuthVersion)
	require.Equal(t, user.DisplayName, unchanged.DisplayName)
	requireManagedTargetFenceSessionActive(t, db, "managed-pass-session")
}

func TestUpdateUserManagedTargetRejectsAdminPermissionsAtomically(t *testing.T) {
	db := setupManageUserTestDB(t)
	user := seedManagedTargetFenceUser(t, db, "managed-admin", common.RoleAdminUser)
	seedManagedTargetFenceClaim(t, db, user.Id, "user:managed-admin")
	seedManagedTargetFenceRule(t, db, user.Id)
	rulesBefore := loadManagedTargetFenceRules(t, db, user.Id)

	recorder := performUpdateUserRequest(t, fmt.Sprintf(
		`{"id":%d,"username":"changed-admin","display_name":"changed","role":%d,"group":"default","admin_permissions":{"channel":{"read":false}},"identity_managed":false}`,
		user.Id, common.RoleAdminUser,
	))
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Contains(t, recorder.Body.String(), `"success":false`)

	var unchanged model.User
	require.NoError(t, db.First(&unchanged, user.Id).Error)
	require.Equal(t, user.Username, unchanged.Username)
	require.EqualValues(t, user.AuthVersion, unchanged.AuthVersion)
	require.Equal(t, rulesBefore, loadManagedTargetFenceRules(t, db, user.Id))
}

func TestUpdateUserManagedTargetProfileEditPreservesLocalAuthority(t *testing.T) {
	db := setupManageUserTestDB(t)
	user := seedManagedTargetFenceUser(t, db, "managed-profile", common.RoleCommonUser)
	seedManagedTargetFenceClaim(t, db, user.Id, "user:managed-profile")
	seedManagedTargetFenceSession(t, db, user.Id, "managed-profile-session")
	seedManagedTargetFenceRule(t, db, user.Id)
	rulesBefore := loadManagedTargetFenceRules(t, db, user.Id)

	recorder := performUpdateUserRequest(t, fmt.Sprintf(
		`{"id":%d,"username":"managed-profile","display_name":"Safe Profile","role":%d,"group":"default","remark":"profile only"}`,
		user.Id, common.RoleCommonUser,
	))
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Contains(t, recorder.Body.String(), `"success":true`)

	var updated model.User
	require.NoError(t, db.First(&updated, user.Id).Error)
	require.Equal(t, "Safe Profile", updated.DisplayName)
	require.Equal(t, "profile only", updated.Remark)
	require.Equal(t, user.Password, updated.Password)
	require.EqualValues(t, user.AuthVersion, updated.AuthVersion)
	require.Equal(t, rulesBefore, loadManagedTargetFenceRules(t, db, user.Id))
	requireManagedTargetFenceSessionActive(t, db, "managed-profile-session")
}

func TestManageUserManagedTargetRejectsRoleMutations(t *testing.T) {
	tests := []struct {
		name        string
		action      string
		initialRole int
	}{
		{name: "promote", action: "promote", initialRole: common.RoleCommonUser},
		{name: "demote", action: "demote", initialRole: common.RoleAdminUser},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := setupManageUserTestDB(t)
			username := "managed-" + test.action
			user := seedManagedTargetFenceUser(t, db, username, test.initialRole)
			seedManagedTargetFenceClaim(t, db, user.Id, "user:"+username)
			sid := username + "-session"
			seedManagedTargetFenceSession(t, db, user.Id, sid)
			seedManagedTargetFenceRule(t, db, user.Id)
			rulesBefore := loadManagedTargetFenceRules(t, db, user.Id)

			recorder := performManageUserRequest(t, fmt.Sprintf(
				`{"id":%d,"action":%q,"identity_managed":false}`, user.Id, test.action,
			))
			require.Equal(t, http.StatusOK, recorder.Code)
			require.Contains(t, recorder.Body.String(), `"success":false`)

			var unchanged model.User
			require.NoError(t, db.First(&unchanged, user.Id).Error)
			require.Equal(t, test.initialRole, unchanged.Role)
			require.EqualValues(t, user.AuthVersion, unchanged.AuthVersion)
			requireManagedTargetFenceSessionActive(t, db, sid)
			require.Equal(t, rulesBefore, loadManagedTargetFenceRules(t, db, user.Id))
		})
	}
}

func TestManagedTargetLookupErrorsFailClosed(t *testing.T) {
	t.Run("update user", func(t *testing.T) {
		db := setupManageUserTestDB(t)
		user := seedManagedTargetFenceUser(t, db, "lookup-update", common.RoleCommonUser)
		seedManagedTargetFenceSession(t, db, user.Id, "lookup-update-session")
		require.NoError(t, db.Migrator().DropTable(&model.ExternalIdentityClaim{}))

		recorder := performUpdateUserRequest(t, fmt.Sprintf(
			`{"id":%d,"username":"lookup-update","password":"Replacement123","display_name":"changed","role":%d,"group":"default"}`,
			user.Id, common.RoleCommonUser,
		))
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Contains(t, recorder.Body.String(), `"success":false`)

		var unchanged model.User
		require.NoError(t, db.First(&unchanged, user.Id).Error)
		require.Equal(t, user.Password, unchanged.Password)
		require.EqualValues(t, user.AuthVersion, unchanged.AuthVersion)
		require.Equal(t, user.DisplayName, unchanged.DisplayName)
		requireManagedTargetFenceSessionActive(t, db, "lookup-update-session")
	})

	t.Run("manage user", func(t *testing.T) {
		db := setupManageUserTestDB(t)
		user := seedManagedTargetFenceUser(t, db, "lookup-manage", common.RoleCommonUser)
		seedManagedTargetFenceSession(t, db, user.Id, "lookup-manage-session")
		require.NoError(t, db.Migrator().DropTable(&model.ExternalIdentityClaim{}))

		recorder := performManageUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"promote"}`, user.Id))
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Contains(t, recorder.Body.String(), `"success":false`)

		var unchanged model.User
		require.NoError(t, db.First(&unchanged, user.Id).Error)
		require.Equal(t, common.RoleCommonUser, unchanged.Role)
		require.EqualValues(t, user.AuthVersion, unchanged.AuthVersion)
		requireManagedTargetFenceSessionActive(t, db, "lookup-manage-session")
	})
}

func TestManagedTargetFencePreservesLegacyLocalTargetBehavior(t *testing.T) {
	t.Run("password update", func(t *testing.T) {
		db := setupManageUserTestDB(t)
		user := seedManagedTargetFenceUser(t, db, "legacy-update", common.RoleAdminUser)
		seedManagedTargetFenceSession(t, db, user.Id, "legacy-update-session")

		recorder := performUpdateUserRequest(t, fmt.Sprintf(
			`{"id":%d,"username":"legacy-update","password":"Replacement123","display_name":"Legacy Updated","role":%d,"group":"default","identity_managed":true,"auth_source":"sluice"}`,
			user.Id, common.RoleAdminUser,
		))
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Contains(t, recorder.Body.String(), `"success":true`)

		var updated model.User
		require.NoError(t, db.First(&updated, user.Id).Error)
		require.True(t, common.ValidatePasswordAndHash("Replacement123", updated.Password))
		require.EqualValues(t, user.AuthVersion+1, updated.AuthVersion)
		var session model.UserSession
		require.NoError(t, db.First(&session, "sid = ?", "legacy-update-session").Error)
		require.Equal(t, model.UserSessionStatusRevoked, session.Status)
	})

	t.Run("admin permission update", func(t *testing.T) {
		db := setupManageUserTestDB(t)
		previousMaster := common.IsMasterNode
		common.IsMasterNode = false
		t.Cleanup(func() { common.IsMasterNode = previousMaster })
		require.NoError(t, authz.Init(db))
		user := seedManagedTargetFenceUser(t, db, "legacy-admin", common.RoleAdminUser)

		recorder := performUpdateUserRequest(t, fmt.Sprintf(
			`{"id":%d,"username":"legacy-admin","display_name":"Legacy Admin","role":%d,"group":"default","admin_permissions":{"channel":{"read":true}},"identity_managed":true}`,
			user.Id, common.RoleAdminUser,
		))
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Contains(t, recorder.Body.String(), `"success":true`)

		rules := loadManagedTargetFenceRules(t, db, user.Id)
		require.Len(t, rules, 1)
		require.Equal(t, authz.ResourceChannel, rules[0].V1)
		require.Equal(t, authz.ActionRead, rules[0].V2)
		require.Equal(t, authz.EffectAllow, rules[0].V3)
	})

	t.Run("role promotion", func(t *testing.T) {
		db := setupManageUserTestDB(t)
		user := seedManagedTargetFenceUser(t, db, "legacy-promote", common.RoleCommonUser)
		seedManagedTargetFenceSession(t, db, user.Id, "legacy-promote-session")

		recorder := performManageUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"promote"}`, user.Id))
		require.Equal(t, http.StatusOK, recorder.Code)
		require.Contains(t, recorder.Body.String(), `"success":true`)

		var updated model.User
		require.NoError(t, db.First(&updated, user.Id).Error)
		require.Equal(t, common.RoleAdminUser, updated.Role)
		require.EqualValues(t, user.AuthVersion+1, updated.AuthVersion)
		var session model.UserSession
		require.NoError(t, db.First(&session, "sid = ?", "legacy-promote-session").Error)
		require.Equal(t, model.UserSessionStatusRevoked, session.Status)
	})
}
