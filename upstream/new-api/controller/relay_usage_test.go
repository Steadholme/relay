package controller

import (
	"math"
	"testing"

	"github.com/QuantumNous/new-api/model"
	"github.com/stretchr/testify/assert"
)

func TestRelayUsageCostMicroUSDPreservesLegacyCost(t *testing.T) {
	rollup := model.TokenUsageRollup{
		Quota:              500_000,
		LegacyCostMicroUSD: 123_457,
	}

	assert.Equal(t, int64(1_123_457), relayUsageCostMicroUSD(rollup, 500_000))
}

func TestRelayUsageCostMicroUSDHandlesInvalidRatioAndSaturation(t *testing.T) {
	rollup := model.TokenUsageRollup{
		Quota:              math.MaxInt64,
		LegacyCostMicroUSD: 10,
	}

	assert.Equal(t, int64(10), relayUsageCostMicroUSD(rollup, 0))
	assert.Equal(t, int64(10), relayUsageCostMicroUSD(rollup, math.NaN()))
	assert.Equal(t, int64(math.MaxInt64), relayUsageCostMicroUSD(rollup, 0.000_001))
}
