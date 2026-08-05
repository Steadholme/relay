package main

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCommandConfigDefaultsToDryRun(t *testing.T) {
	environment := map[string]string{
		legacyDSNEnv: "postgres://legacy.invalid/relay",
		targetDSNEnv: "postgres://newapi.invalid/newapi",
	}

	config, err := parseCommandConfig(nil, func(key string) string { return environment[key] })
	require.NoError(t, err)
	assert.False(t, config.apply)

	config, err = parseCommandConfig([]string{"--apply"}, func(key string) string { return environment[key] })
	require.NoError(t, err)
	assert.True(t, config.apply)
}

func TestParseCommandConfigRejectsIdenticalDSNs(t *testing.T) {
	_, err := parseCommandConfig(nil, func(string) string { return "postgres://database.invalid/shared" })
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "postgres://")
}

func TestValidateLegacyKeyNormalizesSHA256(t *testing.T) {
	key := legacyAPIKey{
		ID:           "legacy-key",
		KeyHash:      strings.Repeat("AB", 32),
		OwnerSubject: "sluice-subject",
		TokenQuota:   -1,
	}

	require.NoError(t, validateLegacyKey(&key))
	assert.Equal(t, strings.Repeat("ab", 32), key.KeyHash)
}

func TestValidateLegacyKeyRejectsAmbiguousIdentityAndBadHash(t *testing.T) {
	key := legacyAPIKey{
		ID:           "legacy-key",
		KeyHash:      strings.Repeat("ab", 32),
		OwnerSubject: " subject-with-space ",
		TokenQuota:   -1,
	}
	require.Error(t, validateLegacyKey(&key))

	key.OwnerSubject = "subject"
	key.KeyHash = strings.Repeat("z", 64)
	require.Error(t, validateLegacyKey(&key))
}

func TestSluiceUsernameMatchesJITContract(t *testing.T) {
	assert.Equal(t, "sso_71b35f96e0fe83c9", sluiceUsername("sluice-subject"))
}

func TestPlanTokenPreservesSpendAndExpirySemantics(t *testing.T) {
	now := time.Date(2026, time.August, 5, 0, 0, 0, 0, time.UTC).Unix()
	key := legacyAPIKey{
		TokenQuota: 1_000_000,
		BudgetUSD:  0.80,
		ExpiresAt:  now + 3600,
	}
	usage := legacyPeriodUsage{CostMicroUSD: 300_000}

	plan, err := planToken(key, usage, 500_000, now)
	require.NoError(t, err)
	assert.Equal(t, tokenStatusEnabled, plan.Status)
	assert.False(t, plan.UnlimitedQuota)
	assert.Equal(t, int64(250_000), plan.RemainQuota)
	assert.Equal(t, now+3600, plan.ExpiredTime)
	assert.Equal(t, "default", plan.Group)

	key.RevokedAt = now
	plan, err = planToken(key, usage, 500_000, now)
	require.NoError(t, err)
	assert.Equal(t, tokenStatusDisabled, plan.Status)

	key.RevokedAt = 0
	key.ExpiresAt = now
	plan, err = planToken(key, usage, 500_000, now)
	require.NoError(t, err)
	assert.Equal(t, tokenStatusExpired, plan.Status)
}

func TestPlanTokenUnlimitedAndExhausted(t *testing.T) {
	unlimited, err := planToken(legacyAPIKey{TokenQuota: -1}, legacyPeriodUsage{}, 500_000, 1)
	require.NoError(t, err)
	assert.True(t, unlimited.UnlimitedQuota)
	assert.Equal(t, int64(-1), unlimited.ExpiredTime)

	exhausted, err := planToken(legacyAPIKey{TokenQuota: 0}, legacyPeriodUsage{}, 500_000, 1)
	require.NoError(t, err)
	assert.False(t, exhausted.UnlimitedQuota)
	assert.Equal(t, tokenStatusExhausted, exhausted.Status)
}

func TestCanonicalLegacyCostPrefersIntegerMicroUSD(t *testing.T) {
	cost, err := canonicalLegacyCostMicroUSD(17, 99.0)
	require.NoError(t, err)
	assert.Equal(t, int64(17), cost)

	cost, err = canonicalLegacyCostMicroUSD(0, 0.1234567)
	require.NoError(t, err)
	assert.Equal(t, int64(123_457), cost)

	_, err = canonicalLegacyCostMicroUSD(-1, 0)
	require.Error(t, err)
	_, err = canonicalLegacyCostMicroUSD(0, math.NaN())
	require.Error(t, err)
}

func TestLegacyRequestIDIsStableAndFitsNewAPI(t *testing.T) {
	first := legacyRequestID("request-one")
	second := legacyRequestID("request-one")
	other := legacyRequestID("request-two")

	assert.Equal(t, first, second)
	assert.NotEqual(t, first, other)
	assert.True(t, strings.HasPrefix(first, "legacy-relay:"))
	assert.LessOrEqual(t, len(first), 64)
}

func TestMostRestrictiveExpiryNeverExtendsExistingToken(t *testing.T) {
	assert.Equal(t, int64(100), mostRestrictiveExpiry(100, 200))
	assert.Equal(t, int64(100), mostRestrictiveExpiry(100, -1))
	assert.Equal(t, int64(200), mostRestrictiveExpiry(-1, 200))
	assert.Equal(t, int64(-1), mostRestrictiveExpiry(-1, -1))
}

func TestMergeDesiredUserQuotaSaturates(t *testing.T) {
	assert.Equal(t, maxQuota, mergeDesiredUserQuota(1, tokenPlan{UnlimitedQuota: true}))
	assert.Equal(t, maxQuota, mergeDesiredUserQuota(maxQuota-1, tokenPlan{RemainQuota: 2}))
	assert.Equal(t, int64(12), mergeDesiredUserQuota(5, tokenPlan{RemainQuota: 7}))
}
