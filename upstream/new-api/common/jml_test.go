package common

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInitJMLServiceSettingsIsOptionalAndAtomic(t *testing.T) {
	previous := JMLServiceToken
	t.Cleanup(func() { JMLServiceToken = previous })

	t.Setenv(jmlServiceTokenEnv, "")
	JMLServiceToken = "old-token"
	require.NoError(t, InitJMLServiceSettings())
	require.Empty(t, JMLServiceToken)

	valid := strings.Repeat("a", jmlServiceTokenMinLength)
	for _, accepted := range []string{
		valid,
		strings.Repeat("z", jmlServiceTokenMaxLength),
		strings.Repeat("!", jmlServiceTokenMinLength-1) + "~",
	} {
		t.Setenv(jmlServiceTokenEnv, accepted)
		require.NoError(t, InitJMLServiceSettings())
		require.Equal(t, accepted, JMLServiceToken)
	}
	t.Setenv(jmlServiceTokenEnv, valid)
	require.NoError(t, InitJMLServiceSettings())

	for _, invalid := range []string{
		"short",
		" " + valid,
		valid + "\n",
		valid + "\t" + valid,
		valid + " " + valid,
		valid + string([]byte{0xff}),
		strings.Repeat("b", jmlServiceTokenMaxLength+1),
	} {
		t.Setenv(jmlServiceTokenEnv, invalid)
		require.Error(t, InitJMLServiceSettings())
		require.Equal(t, valid, JMLServiceToken, "invalid configuration must not partially commit")
	}
}
