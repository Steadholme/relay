package router

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const internalJMLPath = "/internal/v1/jml/subjects/lifecycle"

func setupInternalRouterJMLTest(t *testing.T) *gorm.DB {
	t.Helper()
	previousDB := model.DB
	previousRedis := common.RedisEnabled
	previousType := common.MainDatabaseType()
	previousToken := common.JMLServiceToken
	common.RedisEnabled = false
	common.SetMainDatabaseType(common.DatabaseTypeSQLite)
	common.JMLServiceToken = strings.Repeat("s", 32)

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&model.User{},
		&model.ExternalIdentityClaim{},
		&model.SluiceSubjectLifecycle{},
		&model.UserSession{},
		&model.Token{},
	))
	model.DB = db
	t.Cleanup(func() {
		model.DB = previousDB
		common.RedisEnabled = previousRedis
		common.SetMainDatabaseType(previousType)
		common.JMLServiceToken = previousToken
		sqlDB, err := db.DB()
		if err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func addJMLSubjectCredentials(t *testing.T, db *gorm.DB, subject string) *model.User {
	t.Helper()
	user, created, err := model.ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject, Email: "jml@example.test"})
	require.NoError(t, err)
	require.True(t, created)
	now := time.Now().Unix()
	for index, method := range []string{"passkey", "sso:sluice"} {
		sid := fmt.Sprintf("jml-session-%d", index)
		require.NoError(t, db.Create(&model.UserSession{
			SID: sid, UserID: user.Id, Version: 1, UserAuthVersion: user.AuthVersion,
			Status: model.UserSessionStatusActive, RefreshHash: strings.Repeat(string(rune('a'+index)), 64),
			LoginMethod: method, CreatedAt: now, LastActiveAt: now, ExpiresAt: now + 3_600,
		}).Error)
	}
	for index := range 2 {
		require.NoError(t, db.Create(&model.Token{
			UserId: user.Id, Key: fmt.Sprintf("jml-token-%d", index), Name: "jml token",
			Status: common.TokenStatusEnabled, CreatedTime: now, ExpiredTime: -1, UnlimitedQuota: true,
		}).Error)
	}
	return user
}

func lifecycleBody(subject, state, event string, version int64) string {
	return fmt.Sprintf(`{"subject":%q,"state":%q,"source_event_id":%q,"source_version":%d,"correlation_id":%q}`,
		subject, state, event, version, "corr-"+event)
}

func performJMLLifecycle(engine *gin.Engine, path, authorization, body, contentType string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	return response
}

func TestInternalJMLLifecycleRouteIsAbsentWhenTokenIsEmpty(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previous := common.JMLServiceToken
	common.JMLServiceToken = ""
	t.Cleanup(func() { common.JMLServiceToken = previous })

	engine := gin.New()
	SetInternalRouter(engine)
	require.Empty(t, engine.Routes())
	response := performJMLLifecycle(engine, internalJMLPath, "Bearer anything", lifecycleBody("alice", "frozen", "evt", 1), "application/json")
	require.Equal(t, http.StatusNotFound, response.Code)
}

func TestInternalJMLLifecycleAppliesReplaysConflictsAndRemovesOldRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := setupInternalRouterJMLTest(t)
	user := addJMLSubjectCredentials(t, db, "keystone:alice")
	engine := gin.New()
	SetInternalRouter(engine)
	authorization := "Bearer " + common.JMLServiceToken

	oldRoute := performJMLLifecycle(engine, "/internal/v1/jml/session-revocations", authorization, `{"subject":"keystone:alice"}`, "application/json")
	require.Equal(t, http.StatusNotFound, oldRoute.Code)
	wrong := performJMLLifecycle(engine, internalJMLPath, "Bearer wrong", lifecycleBody("keystone:alice", "frozen", "evt-1", 1), "application/json")
	require.Equal(t, http.StatusUnauthorized, wrong.Code)

	first := performJMLLifecycle(engine, internalJMLPath, authorization, lifecycleBody("keystone:alice", "frozen", "evt-1", 1), "application/json")
	require.Equal(t, http.StatusOK, first.Code)
	require.JSONEq(t, `{"subject":"keystone:alice","state":"frozen","source_version":1,"replayed":false,"user_found":true,"revoked_sessions":2,"revoked_tokens":2}`, first.Body.String())

	var persisted model.User
	require.NoError(t, db.First(&persisted, user.Id).Error)
	require.Equal(t, common.UserStatusDisabled, persisted.Status)
	var activeSessions, liveTokens int64
	require.NoError(t, db.Model(&model.UserSession{}).Where("user_id = ? AND status = ?", user.Id, model.UserSessionStatusActive).Count(&activeSessions).Error)
	require.NoError(t, db.Model(&model.Token{}).Where("user_id = ?", user.Id).Count(&liveTokens).Error)
	require.Zero(t, activeSessions)
	require.Zero(t, liveTokens)

	replay := performJMLLifecycle(engine, internalJMLPath, authorization, lifecycleBody("keystone:alice", "frozen", "evt-1", 1), "application/json")
	require.Equal(t, http.StatusOK, replay.Code)
	require.Contains(t, replay.Body.String(), `"replayed":true`)
	sameVersionConflict := performJMLLifecycle(engine, internalJMLPath, authorization, lifecycleBody("keystone:alice", "terminated", "evt-other", 1), "application/json")
	require.Equal(t, http.StatusConflict, sameVersionConflict.Code)

	rehire := performJMLLifecycle(engine, internalJMLPath, authorization, lifecycleBody("keystone:alice", "active", "evt-2", 2), "application/json")
	require.Equal(t, http.StatusOK, rehire.Code)
	require.Contains(t, rehire.Body.String(), `"revoked_tokens":0`)
	stale := performJMLLifecycle(engine, internalJMLPath, authorization, lifecycleBody("keystone:alice", "frozen", "evt-1", 1), "application/json")
	require.Equal(t, http.StatusConflict, stale.Code)
	missing := performJMLLifecycle(engine, internalJMLPath, authorization, lifecycleBody("keystone:missing", "terminated", "evt-missing", 1), "application/json")
	require.Equal(t, http.StatusOK, missing.Code)
	require.Contains(t, missing.Body.String(), `"user_found":false`)
}

func TestInternalJMLLifecycleRejectsAmbiguousOrMalformedRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupInternalRouterJMLTest(t)
	engine := gin.New()
	SetInternalRouter(engine)
	authorization := "Bearer " + common.JMLServiceToken
	valid := lifecycleBody("keystone:alice", "frozen", "evt", 1)

	for _, test := range []struct {
		name        string
		body        string
		contentType string
		want        int
	}{
		{name: "missing content type", body: valid, want: http.StatusBadRequest},
		{name: "prefixed subject", body: lifecycleBody("user:alice", "frozen", "evt", 1), contentType: "application/json", want: http.StatusBadRequest},
		{name: "trimmed subject", body: lifecycleBody(" alice ", "frozen", "evt", 1), contentType: "application/json", want: http.StatusBadRequest},
		{name: "control subject", body: `{"subject":"alice\u0001","state":"frozen","source_event_id":"evt","source_version":1,"correlation_id":"corr"}`, contentType: "application/json", want: http.StatusBadRequest},
		{name: "invalid state", body: lifecycleBody("alice", "disabled", "evt", 1), contentType: "application/json", want: http.StatusBadRequest},
		{name: "zero version", body: lifecycleBody("alice", "frozen", "evt", 0), contentType: "application/json", want: http.StatusBadRequest},
		{name: "overflow version", body: `{"subject":"alice","state":"frozen","source_event_id":"evt","source_version":9223372036854775808,"correlation_id":"corr"}`, contentType: "application/json", want: http.StatusBadRequest},
		{name: "duplicate subject", body: `{"subject":"alice","subject":"bob","state":"frozen","source_event_id":"evt","source_version":1,"correlation_id":"corr"}`, contentType: "application/json", want: http.StatusBadRequest},
		{name: "unknown field", body: `{"subject":"alice","state":"frozen","source_event_id":"evt","source_version":1,"correlation_id":"corr","user_id":1}`, contentType: "application/json", want: http.StatusBadRequest},
		{name: "missing field", body: `{"subject":"alice","state":"frozen","source_event_id":"evt","source_version":1}`, contentType: "application/json", want: http.StatusBadRequest},
		{name: "trailing json", body: valid + `{}`, contentType: "application/json", want: http.StatusBadRequest},
		{name: "oversized", body: valid + strings.Repeat(" ", 9*1024), contentType: "application/json", want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := performJMLLifecycle(engine, internalJMLPath, authorization, test.body, test.contentType)
			require.Equal(t, test.want, response.Code)
		})
	}

	request := httptest.NewRequest(http.MethodPost, internalJMLPath, strings.NewReader(valid))
	request.Header.Add("Authorization", authorization)
	request.Header.Add("Authorization", authorization)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	require.Equal(t, http.StatusUnauthorized, response.Code)
}

func TestInternalJMLLifecycleFailsClosedOnStoreError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := setupInternalRouterJMLTest(t)
	engine := gin.New()
	SetInternalRouter(engine)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	response := performJMLLifecycle(engine, internalJMLPath, "Bearer "+common.JMLServiceToken, lifecycleBody("keystone:alice", "frozen", "evt", 1), "application/json")
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.Equal(t, "1", response.Header().Get("Retry-After"))
}
