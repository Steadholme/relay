package common

import (
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func signGatewayIdentityForTest(key, subject, groups string, minute int64) string {
	message := subject + "\n" + groups + "\n" + strconv.FormatInt(minute, 10)
	return hex.EncodeToString(HmacSha256Raw([]byte(message), []byte(key)))
}

func TestVerifyGatewayIdentityExactContract(t *testing.T) {
	oldKey := GatewayHMACKey
	t.Cleanup(func() { GatewayHMACKey = oldKey })
	GatewayHMACKey = "test-gateway-key"
	now := time.Unix(1_800_000_030, 0)
	minute := now.Unix() / 60
	subject := "user-123"
	groups := "infra-admins, users"

	identity, err := VerifyGatewayIdentity(
		subject,
		" user@example.test ",
		groups,
		signGatewayIdentityForTest(GatewayHMACKey, subject, groups, minute),
		now,
	)
	require.NoError(t, err)
	require.Equal(t, groups, identity.GroupsRaw)
	require.Equal(t, []string{"infra-admins", "users"}, identity.Groups)
	require.Equal(t, "user@example.test", identity.Email)
	require.Equal(t, []string{"infra-admins", "users"}, identity.Groups)
}

func TestVerifyGatewayIdentityWindowAndRawGroups(t *testing.T) {
	oldKey := GatewayHMACKey
	t.Cleanup(func() { GatewayHMACKey = oldKey })
	GatewayHMACKey = "test-gateway-key"
	now := time.Unix(1_800_000_030, 0)
	minute := now.Unix() / 60

	previous := signGatewayIdentityForTest(GatewayHMACKey, "user-123", "users,admins", minute-1)
	_, err := VerifyGatewayIdentity("user-123", "", "users,admins", previous, now)
	require.NoError(t, err)

	_, err = VerifyGatewayIdentity("user-123", "", "admins,users", previous, now)
	require.ErrorIs(t, err, ErrGatewayIdentityInvalid)

	stale := signGatewayIdentityForTest(GatewayHMACKey, "user-123", "users,admins", minute-2)
	_, err = VerifyGatewayIdentity("user-123", "", "users,admins", stale, now)
	require.ErrorIs(t, err, ErrGatewayIdentityInvalid)

	upper := strings.ToUpper(signGatewayIdentityForTest(GatewayHMACKey, "user-123", "users,admins", minute))
	_, err = VerifyGatewayIdentity("user-123", "", "users,admins", upper, now)
	require.ErrorIs(t, err, ErrGatewayIdentityInvalid)
}
