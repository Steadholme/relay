package common

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func preserveTrustedMFAGlobals(t *testing.T) {
	t.Helper()
	oldMode := SSOOnlyMode
	oldGatewayKey := GatewayHMACKey
	oldSessionSecret := SessionSecret
	oldCryptoSecret := CryptoSecret
	oldAccessToken := AccessGovernanceServiceToken
	oldJMLToken := JMLServiceToken
	oldEnabled := TrustedMFAEnabled
	oldCurrent := MFAAssertionHMACKey
	oldPrevious := MFAAssertionPreviousHMACKey
	oldRoute := MFAAssertionRoute
	oldAudience := MFAAssertionAudience
	t.Cleanup(func() {
		SSOOnlyMode = oldMode
		GatewayHMACKey = oldGatewayKey
		SessionSecret = oldSessionSecret
		CryptoSecret = oldCryptoSecret
		AccessGovernanceServiceToken = oldAccessToken
		JMLServiceToken = oldJMLToken
		TrustedMFAEnabled = oldEnabled
		MFAAssertionHMACKey = oldCurrent
		MFAAssertionPreviousHMACKey = oldPrevious
		MFAAssertionRoute = oldRoute
		MFAAssertionAudience = oldAudience
	})
}

func setValidTrustedMFAEnv(t *testing.T) {
	t.Helper()
	t.Setenv("TRUSTED_MFA", "true")
	t.Setenv("MFA_ASSERTION_HMAC_KEY", strings.Repeat("c", 32))
	t.Setenv("MFA_ASSERTION_PREVIOUS_HMAC_KEY", strings.Repeat("p", 32))
	t.Setenv("MFA_ASSERTION_ROUTE", "ai-console")
	t.Setenv("MFA_ASSERTION_AUDIENCE", "newapi")
}

func TestInitTrustedMFASettings(t *testing.T) {
	preserveTrustedMFAGlobals(t)
	SSOOnlyMode = true
	GatewayHMACKey = strings.Repeat("g", 32)
	SessionSecret = strings.Repeat("s", 32)
	CryptoSecret = strings.Repeat("x", 32)
	AccessGovernanceServiceToken = strings.Repeat("a", 32)
	JMLServiceToken = strings.Repeat("j", 32)
	setValidTrustedMFAEnv(t)
	require.NoError(t, InitTrustedMFASettings())
	require.True(t, TrustedMFAEnabled)
	require.Equal(t, strings.Repeat("c", 32), MFAAssertionHMACKey)
	require.Equal(t, strings.Repeat("p", 32), MFAAssertionPreviousHMACKey)
	require.Equal(t, "ai-console", MFAAssertionRoute)
	require.Equal(t, "newapi", MFAAssertionAudience)
}

func TestInitTrustedMFASettingsDisabledIsBackwardCompatible(t *testing.T) {
	preserveTrustedMFAGlobals(t)
	t.Setenv("TRUSTED_MFA", "false")
	t.Setenv("MFA_ASSERTION_HMAC_KEY", "short")
	t.Setenv("MFA_ASSERTION_ROUTE", "INVALID ROUTE")
	require.NoError(t, InitTrustedMFASettings())
	require.False(t, TrustedMFAEnabled)
	require.Empty(t, MFAAssertionHMACKey)
	require.Empty(t, MFAAssertionRoute)
}

func TestSecurityBoundaryBooleansRejectNonCanonicalValues(t *testing.T) {
	for _, test := range []struct {
		name string
		env  string
	}{
		{name: "SSO only typo", env: "SSO_ONLY_MODE"},
		{name: "trusted MFA typo", env: "TRUSTED_MFA"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.env, "TRUE ")
			_, err := GetEnvOrDefaultBoolStrict(test.env, false)
			require.Error(t, err)
			require.Contains(t, err.Error(), test.env)
		})
	}

	t.Setenv("SSO_ONLY_MODE", "true")
	value, err := GetEnvOrDefaultBoolStrict("SSO_ONLY_MODE", false)
	require.NoError(t, err)
	require.True(t, value)
	t.Setenv("SSO_ONLY_MODE", "false")
	value, err = GetEnvOrDefaultBoolStrict("SSO_ONLY_MODE", true)
	require.NoError(t, err)
	require.False(t, value)
}

func TestInitTrustedMFASettingsRejectsInvalidFeatureSwitch(t *testing.T) {
	preserveTrustedMFAGlobals(t)
	t.Setenv("TRUSTED_MFA", "tru")
	require.Error(t, InitTrustedMFASettings())
}

func TestInitTrustedMFASettingsRejectsUnsafeConfiguration(t *testing.T) {
	for _, test := range []struct {
		name  string
		apply func(t *testing.T)
	}{
		{name: "requires SSO", apply: func(t *testing.T) { SSOOnlyMode = false }},
		{name: "short current key", apply: func(t *testing.T) { t.Setenv("MFA_ASSERTION_HMAC_KEY", "short") }},
		{name: "invalid previous key", apply: func(t *testing.T) { t.Setenv("MFA_ASSERTION_PREVIOUS_HMAC_KEY", strings.Repeat("p", 31)+" ") }},
		{name: "invalid route", apply: func(t *testing.T) { t.Setenv("MFA_ASSERTION_ROUTE", "AI Console") }},
		{name: "missing audience", apply: func(t *testing.T) { t.Setenv("MFA_ASSERTION_AUDIENCE", "") }},
		{name: "key reuse", apply: func(t *testing.T) { GatewayHMACKey = strings.Repeat("c", 32) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			preserveTrustedMFAGlobals(t)
			SSOOnlyMode = true
			GatewayHMACKey = strings.Repeat("g", 32)
			SessionSecret = strings.Repeat("s", 32)
			CryptoSecret = strings.Repeat("x", 32)
			AccessGovernanceServiceToken = strings.Repeat("a", 32)
			JMLServiceToken = strings.Repeat("j", 32)
			setValidTrustedMFAEnv(t)
			test.apply(t)
			require.Error(t, InitTrustedMFASettings())
		})
	}
}
