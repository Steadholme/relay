package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service/authz"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupManageUserTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	previousDB, previousLogDB := model.DB, model.LOG_DB
	previousRedisEnabled := common.RedisEnabled
	previousMainDatabaseType, previousLogDatabaseType := common.MainDatabaseType(), common.LogDatabaseType()
	common.RedisEnabled = false
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	model.DB, model.LOG_DB = db, db
	require.NoError(t, db.AutoMigrate(
		&model.User{}, &model.UserSession{}, &model.Token{}, &model.ExternalIdentityClaim{},
		&model.SluiceSubjectLifecycle{}, &model.Log{}, &model.CasbinRule{}, &model.AuthzRole{},
	))

	t.Cleanup(func() {
		model.DB, model.LOG_DB = previousDB, previousLogDB
		common.RedisEnabled = previousRedisEnabled
		common.SetDatabaseTypes(previousMainDatabaseType, previousLogDatabaseType)
		sqlDB, err := db.DB()
		if err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func performManageUserRequest(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/user/manage", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("id", 9999)
	c.Set("role", common.RoleRootUser)
	c.Set("username", "root-operator")
	ManageUser(c)
	return recorder
}

func performManagedEnterpriseUserRequest(t *testing.T, body string, targetID int) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/user/manage", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("id", 9999)
	c.Set("role", common.RoleCommonUser)
	c.Set("username", "enterprise-operator")
	c.Set("dashboard_principal", middleware.DashboardPrincipal{UserID: 9999, Subject: "user:operator", Managed: true})
	c.Set("enterprise_permission", "newapi.user.admin-manage")
	c.Set("enterprise_resource_type", "user")
	c.Set("enterprise_resource_id", fmt.Sprintf("%d", targetID))
	ManageUser(c)
	return recorder
}

func TestManageUserDisableAdvancesAuthVersionOnceAndRevokesSession(t *testing.T) {
	db := setupManageUserTestDB(t)
	now := time.Now().Unix()
	user := model.User{
		Username: "managed-disable-user", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1,
	}
	require.NoError(t, db.Create(&user).Error)
	require.NoError(t, db.Create(&model.UserSession{
		SID: "managed-disable-session", UserID: user.Id, Version: 1, UserAuthVersion: 1,
		Status: model.UserSessionStatusActive, RefreshHash: "refresh-hash", LoginMethod: "password",
		LastActiveAt: now, ExpiresAt: now + 3600,
	}).Error)

	recorder := performManageUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"disable"}`, user.Id))
	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Contains(t, recorder.Body.String(), `"success":true`)

	var updated model.User
	require.NoError(t, db.First(&updated, user.Id).Error)
	assert.Equal(t, common.UserStatusDisabled, updated.Status)
	assert.EqualValues(t, 2, updated.AuthVersion)
	var session model.UserSession
	require.NoError(t, db.First(&session, "sid = ?", "managed-disable-session").Error)
	assert.Equal(t, model.UserSessionStatusRevoked, session.Status)
}

func TestManageUserDisableTakesManualOwnershipFromFrozenLifecycle(t *testing.T) {
	db := setupManageUserTestDB(t)
	const subject = "keystone-manage-user-manual-disable"
	user := model.User{
		Username: "managed-lifecycle-disabled-user", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1,
	}
	require.NoError(t, db.Create(&user).Error)
	require.NoError(t, db.Create(&model.ExternalIdentityClaim{
		Provider: model.ExternalIdentityProviderSluice, Subject: subject, UserId: user.Id,
	}).Error)

	_, err := model.ApplySluiceLifecycleEvent(model.SluiceLifecycleEvent{
		Subject: subject, State: model.SluiceLifecycleStateFrozen,
		SourceEventID: "evt-manage-freeze", SourceVersion: 1, CorrelationID: "corr-manage-freeze",
	})
	require.NoError(t, err)
	var row model.SluiceSubjectLifecycle
	require.NoError(t, db.First(&row, "subject = ?", subject).Error)
	require.True(t, row.DisabledByLifecycle)

	recorder := performManageUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"disable"}`, user.Id))
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Contains(t, recorder.Body.String(), `"success":true`)
	require.NoError(t, db.First(&row, "subject = ?", subject).Error)
	require.False(t, row.DisabledByLifecycle, "manual disable must own the already-disabled state")

	_, err = model.ApplySluiceLifecycleEvent(model.SluiceLifecycleEvent{
		Subject: subject, State: model.SluiceLifecycleStateActive,
		SourceEventID: "evt-manage-active", SourceVersion: 2, CorrelationID: "corr-manage-active",
	})
	require.NoError(t, err)
	var persisted model.User
	require.NoError(t, db.First(&persisted, user.Id).Error)
	require.Equal(t, common.UserStatusDisabled, persisted.Status)
	require.NoError(t, db.First(&row, "subject = ?", subject).Error)
	require.Equal(t, model.SluiceLifecycleStateActive, row.State)
	require.False(t, row.DisabledByLifecycle)
}

func TestManageUserDemoteAdvancesAuthVersionAndRevokesSessionsOnce(t *testing.T) {
	db := setupManageUserTestDB(t)
	previousMaster := common.IsMasterNode
	common.IsMasterNode = false
	t.Cleanup(func() { common.IsMasterNode = previousMaster })
	require.NoError(t, authz.Init(db))

	now := time.Now().Unix()
	user := model.User{
		Username: "managed-demote-user", Password: "password", Role: common.RoleAdminUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1,
	}
	require.NoError(t, db.Create(&user).Error)
	for _, sid := range []string{"managed-demote-session-one", "managed-demote-session-two"} {
		require.NoError(t, db.Create(&model.UserSession{
			SID: sid, UserID: user.Id, Version: 1, UserAuthVersion: 1,
			Status: model.UserSessionStatusActive, RefreshHash: "refresh-" + sid, LoginMethod: "password",
			LastActiveAt: now, ExpiresAt: now + 3600,
		}).Error)
	}

	sessionUpdateCount := 0
	require.NoError(t, db.Callback().Update().Before("gorm:update").Register("test:count_demote_session_updates", func(tx *gorm.DB) {
		if tx.Statement != nil && tx.Statement.Table == "user_sessions" {
			sessionUpdateCount++
		}
	}))

	recorder := performManageUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"demote"}`, user.Id))
	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Contains(t, recorder.Body.String(), `"success":true`)

	var updated model.User
	require.NoError(t, db.First(&updated, user.Id).Error)
	assert.Equal(t, common.RoleCommonUser, updated.Role)
	assert.EqualValues(t, 2, updated.AuthVersion)
	var sessions []model.UserSession
	require.NoError(t, db.Where("user_id = ?", user.Id).Order("sid asc").Find(&sessions).Error)
	require.Len(t, sessions, 2)
	for _, session := range sessions {
		assert.Equal(t, model.UserSessionStatusRevoked, session.Status)
		assert.Equal(t, "admin_demote", session.RevokedReason)
	}
	assert.Equal(t, 1, sessionUpdateCount)
}

func TestManageUserDeleteReturnsImmediatelyAndUnknownActionFails(t *testing.T) {
	db := setupManageUserTestDB(t)
	deleted := model.User{
		Username: "managed-delete-user", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "delete-aff",
	}
	require.NoError(t, db.Create(&deleted).Error)

	recorder := performManageUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"delete"}`, deleted.Id))
	assert.Contains(t, recorder.Body.String(), `"success":true`)
	var deletedCount int64
	require.NoError(t, db.Unscoped().Model(&model.User{}).Where("id = ? AND deleted_at IS NOT NULL", deleted.Id).Count(&deletedCount).Error)
	assert.EqualValues(t, 1, deletedCount)

	unchanged := model.User{
		Username: "managed-unknown-user", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "unknown-aff",
	}
	require.NoError(t, db.Create(&unchanged).Error)
	recorder = performManageUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"unknown"}`, unchanged.Id))
	assert.Contains(t, recorder.Body.String(), `"success":false`)
	require.NoError(t, db.First(&unchanged, unchanged.Id).Error)
	assert.EqualValues(t, 1, unchanged.AuthVersion)
	assert.Equal(t, common.UserStatusEnabled, unchanged.Status)
}

func TestManagedEnterpriseUserCapabilityDoesNotDependOnLocalRoleHierarchy(t *testing.T) {
	db := setupManageUserTestDB(t)
	target := model.User{
		Username: "enterprise-root-target", Password: "password", Role: common.RoleRootUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "enterprise-root",
	}
	require.NoError(t, db.Create(&target).Error)

	recorder := performManagedEnterpriseUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"disable"}`, target.Id), target.Id)
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Contains(t, recorder.Body.String(), `"success":true`)

	var updated model.User
	require.NoError(t, db.First(&updated, target.Id).Error)
	assert.Equal(t, common.UserStatusDisabled, updated.Status)
}

func TestManagedEnterpriseRequestCannotCreateLocalCasbinAuthority(t *testing.T) {
	db := setupManageUserTestDB(t)
	context, _ := gin.CreateTestContext(httptest.NewRecorder())
	context.Set("id", 9999)
	context.Set("role", common.RoleRootUser)
	context.Set("dashboard_principal", middleware.DashboardPrincipal{UserID: 9999, Subject: "user:operator", Managed: true})
	context.Set("enterprise_permission", "newapi.user.admin-write")
	context.Set("enterprise_resource_type", "user")
	context.Set("enterprise_resource_id", "42")

	var touched bool
	err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		touched, err = updateAdminPermissionsForUserInTx(context, tx, 42, common.RoleAdminUser, map[string]map[string]bool{
			"channel": {"read": true},
		})
		return err
	})
	require.ErrorContains(t, err, "disabled for managed identities")
	require.False(t, touched)
	var count int64
	require.NoError(t, db.Model(&model.CasbinRule{}).Count(&count).Error)
	require.Zero(t, count)
}

func TestManagedEnterpriseRequestCannotMutateLocalRole(t *testing.T) {
	db := setupManageUserTestDB(t)
	target := model.User{
		Username: "enterprise-common-target", Password: "password", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1, AffCode: "enterprise-common-role",
	}
	require.NoError(t, db.Create(&target).Error)

	recorder := performManagedEnterpriseUserRequest(t, fmt.Sprintf(`{"id":%d,"action":"promote"}`, target.Id), target.Id)
	require.Equal(t, http.StatusOK, recorder.Code)
	require.Contains(t, recorder.Body.String(), `"success":false`)

	var unchanged model.User
	require.NoError(t, db.First(&unchanged, target.Id).Error)
	require.Equal(t, common.RoleCommonUser, unchanged.Role)
}
