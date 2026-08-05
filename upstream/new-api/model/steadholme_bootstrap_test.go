package model

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestBootstrapSteadholmeServiceTokensSupportsHyphensWithoutPlaintextStorage(t *testing.T) {
	previousDB := DB
	previousRedis := common.RedisEnabled
	previousCompat := common.LegacyTokenCompatEnabled
	t.Cleanup(func() {
		DB = previousDB
		common.RedisEnabled = previousRedis
		common.LegacyTokenCompatEnabled = previousCompat
	})

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&User{}, &Token{}))
	DB = db
	common.RedisEnabled = false
	common.LegacyTokenCompatEnabled = true
	initCol()

	const presentedKey = "sk-relay-grimoire-abc123"
	const canonicalKey = "relay-grimoire-abc123"
	t.Setenv("RELAY_SERVICE_KEYS", "grimoire="+presentedKey)

	require.NoError(t, bootstrapSteadholmeServiceTokens())
	require.NoError(t, bootstrapSteadholmeServiceTokens(), "重复启动必须保持幂等")

	var tokens []Token
	require.NoError(t, db.Find(&tokens).Error)
	require.Len(t, tokens, 1)
	require.NotEqual(t, presentedKey, tokens[0].Key)
	require.NotEqual(t, canonicalKey, tokens[0].Key)
	require.True(t, strings.HasPrefix(tokens[0].Key, "service_"))

	wantHash := hex.EncodeToString(common.Sha256Raw([]byte(canonicalKey)))
	require.NotNil(t, tokens[0].LegacyKeyHash)
	require.Equal(t, wantHash, *tokens[0].LegacyKeyHash)

	resolved, err := GetTokenByKey(canonicalKey, true)
	require.NoError(t, err)
	require.Equal(t, tokens[0].Id, resolved.Id)
}
