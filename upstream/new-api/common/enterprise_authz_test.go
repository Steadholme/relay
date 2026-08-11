package common

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func preserveEnterpriseAuthzSettings(t *testing.T) {
	t.Helper()
	previousMode := SSOOnlyMode
	previousURL := AccessGovernanceURL
	previousToken := AccessGovernanceServiceToken
	previousTimeout := AccessGovernanceTimeout
	t.Cleanup(func() {
		SSOOnlyMode = previousMode
		AccessGovernanceURL = previousURL
		AccessGovernanceServiceToken = previousToken
		AccessGovernanceTimeout = previousTimeout
	})
}

func TestInitEnterpriseAuthzSettingsRequiresAuthorityInSSOOnlyMode(t *testing.T) {
	preserveEnterpriseAuthzSettings(t)
	SSOOnlyMode = true
	t.Setenv("ACCESS_GOVERNANCE_URL", "")
	t.Setenv("ACCESS_GOVERNANCE_SERVICE_TOKEN", "")
	t.Setenv("ACCESS_GOVERNANCE_TIMEOUT_MS", "")

	err := InitEnterpriseAuthzSettings()
	require.ErrorContains(t, err, "SSO_ONLY_MODE requires")
}

func TestInitEnterpriseAuthzSettingsCommitsValidatedConfiguration(t *testing.T) {
	preserveEnterpriseAuthzSettings(t)
	SSOOnlyMode = true
	t.Setenv("ACCESS_GOVERNANCE_URL", "https://access.internal.example/base/")
	t.Setenv("ACCESS_GOVERNANCE_SERVICE_TOKEN", "service-token")
	t.Setenv("ACCESS_GOVERNANCE_TIMEOUT_MS", "750")

	require.NoError(t, InitEnterpriseAuthzSettings())
	require.Equal(t, "https://access.internal.example/base", AccessGovernanceURL)
	require.Equal(t, "service-token", AccessGovernanceServiceToken)
	require.Equal(t, 750*time.Millisecond, AccessGovernanceTimeout)
}

func TestInitEnterpriseAuthzSettingsRejectsPartialOrUnsafeConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		token   string
		timeout string
	}{
		{name: "url without token", url: "https://access.example"},
		{name: "token without url", token: "token"},
		{name: "credentials in url", url: "https://user:pass@access.example", token: "token"},
		{name: "query in url", url: "https://access.example?secret=value", token: "token"},
		{name: "header injection in token", url: "https://access.example", token: "token\r\nforged: yes"},
		{name: "timeout below minimum", url: "https://access.example", token: "token", timeout: "99"},
		{name: "timeout malformed", url: "https://access.example", token: "token", timeout: "soon"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			preserveEnterpriseAuthzSettings(t)
			SSOOnlyMode = false
			t.Setenv("ACCESS_GOVERNANCE_URL", test.url)
			t.Setenv("ACCESS_GOVERNANCE_SERVICE_TOKEN", test.token)
			t.Setenv("ACCESS_GOVERNANCE_TIMEOUT_MS", test.timeout)
			require.Error(t, InitEnterpriseAuthzSettings())
		})
	}
}

func TestInitEnterpriseAuthzSettingsAllowsExplicitUnmanagedMode(t *testing.T) {
	preserveEnterpriseAuthzSettings(t)
	SSOOnlyMode = false
	AccessGovernanceURL = "https://old.example"
	AccessGovernanceServiceToken = "old-token"
	t.Setenv("ACCESS_GOVERNANCE_URL", "")
	t.Setenv("ACCESS_GOVERNANCE_SERVICE_TOKEN", "")
	t.Setenv("ACCESS_GOVERNANCE_TIMEOUT_MS", "")

	require.NoError(t, InitEnterpriseAuthzSettings())
	require.Empty(t, AccessGovernanceURL)
	require.Empty(t, AccessGovernanceServiceToken)
	require.Equal(t, 2*time.Second, AccessGovernanceTimeout)
}
