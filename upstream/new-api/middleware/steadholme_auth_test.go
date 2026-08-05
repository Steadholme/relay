package middleware

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestPresentedTokenCandidatesPreserveHyphenatedKey(t *testing.T) {
	candidates := presentedTokenCandidates("sk-relay-grimoire-abc123")
	require.Len(t, candidates, 3)
	require.Equal(t, "relay-grimoire-abc123", candidates[0].key)
	require.Empty(t, candidates[0].parts)
	require.Equal(t, "sk-relay-grimoire-abc123", candidates[1].key)
	require.Empty(t, candidates[1].parts)
	require.Equal(t, "relay", candidates[2].key)
	require.Equal(t, []string{"relay", "grimoire", "abc123"}, candidates[2].parts)
}

func setupPresentedTokenTest(t *testing.T) {
	t.Helper()
	previousDB := model.DB
	previousRedis := common.RedisEnabled
	previousLegacyCompat := common.LegacyTokenCompatEnabled
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Token{}))
	model.DB = db
	common.RedisEnabled = false
	common.LegacyTokenCompatEnabled = true
	t.Cleanup(func() {
		model.DB = previousDB
		common.RedisEnabled = previousRedis
		common.LegacyTokenCompatEnabled = previousLegacyCompat
	})
}

func TestResolvePresentedTokenUsesCompleteHyphenatedKeyBeforeChannelSyntax(t *testing.T) {
	setupPresentedTokenTest(t)
	token := model.Token{
		Key:            "relay-grimoire-abc123",
		Status:         common.TokenStatusEnabled,
		ExpiredTime:    -1,
		UnlimitedQuota: true,
	}
	require.NoError(t, model.DB.Create(&token).Error)

	resolved, parts, err := resolvePresentedToken("sk-relay-grimoire-abc123")
	require.NoError(t, err)
	require.Equal(t, token.Id, resolved.Id)
	require.Empty(t, parts)
}

func TestResolvePresentedTokenFallsBackToFullLegacyHash(t *testing.T) {
	setupPresentedTokenTest(t)
	raw := "sk-relay-grimoire-legacy123"
	legacyHash := hex.EncodeToString(common.Sha256Raw([]byte(raw)))
	token := model.Token{
		Key:            "legacy-placeholder",
		LegacyKeyHash:  &legacyHash,
		Status:         common.TokenStatusEnabled,
		ExpiredTime:    -1,
		UnlimitedQuota: true,
	}
	require.NoError(t, model.DB.Create(&token).Error)

	resolved, parts, err := resolvePresentedToken(raw)
	require.NoError(t, err)
	require.Equal(t, token.Id, resolved.Id)
	require.Equal(t, raw, resolved.Key)
	require.Empty(t, parts)
}

func TestSSOOnlyRouteGuardBlocksNativeLogin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldMode := common.SSOOnlyMode
	t.Cleanup(func() { common.SSOOnlyMode = oldMode })
	common.SSOOnlyMode = true

	router := gin.New()
	router.Use(SSOOnlyRouteGuard())
	router.POST("/api/user/login", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/user/login", nil)
	router.ServeHTTP(recorder, request)
	require.Equal(t, http.StatusNotFound, recorder.Code)
	require.Contains(t, recorder.Body.String(), "SSO_ONLY")
}

func TestSSOOnlyWebGuardRejectsUnsignedRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldMode := common.SSOOnlyMode
	oldKey := common.GatewayHMACKey
	t.Cleanup(func() {
		common.SSOOnlyMode = oldMode
		common.GatewayHMACKey = oldKey
	})
	common.SSOOnlyMode = true
	common.GatewayHMACKey = "test-gateway-key"

	router := gin.New()
	router.Use(RequireSluiceIdentityInSSOMode())
	router.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusUnauthorized, recorder.Code)
}
