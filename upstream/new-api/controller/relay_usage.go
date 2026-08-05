package controller

import (
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

func RelayUsage(c *gin.Context) {
	label, duration := relayUsageWindow(c.Query("window"))
	start := time.Now().Add(-duration).Unix()
	rollup, err := model.GetTokenUsageRollup(c.GetInt("token_id"), start)
	if err != nil {
		common.SysLog("relay usage rollup failed: " + err.Error())
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{"type": "internal_error", "message": "Usage rollup failed."},
		})
		return
	}
	totalTokens := rollup.PromptTokens + rollup.CompletionTokens
	costMicroUSD := relayUsageCostMicroUSD(rollup, common.QuotaPerUnit)
	costUSD := float64(costMicroUSD) / 1_000_000
	c.JSON(http.StatusOK, gin.H{
		"object":            "usage",
		"window":            label,
		"start":             start,
		"requests":          rollup.Requests,
		"prompt_tokens":     rollup.PromptTokens,
		"completion_tokens": rollup.CompletionTokens,
		"total_tokens":      totalTokens,
		"cost_micro_usd":    costMicroUSD,
		"cost_usd":          costUSD,
	})
}

func relayUsageCostMicroUSD(rollup model.TokenUsageRollup, quotaPerUnit float64) int64 {
	legacyCost := rollup.LegacyCostMicroUSD
	if legacyCost < 0 {
		legacyCost = 0
	}
	if rollup.Quota <= 0 || quotaPerUnit <= 0 || math.IsNaN(quotaPerUnit) || math.IsInf(quotaPerUnit, 0) {
		return legacyCost
	}

	quotaCost := math.Round(float64(rollup.Quota) * 1_000_000 / quotaPerUnit)
	maxAdditional := float64(math.MaxInt64 - legacyCost)
	if math.IsInf(quotaCost, 0) || quotaCost >= maxAdditional {
		return math.MaxInt64
	}
	if quotaCost <= 0 {
		return legacyCost
	}
	return legacyCost + int64(quotaCost)
}

func relayUsageWindow(value string) (string, time.Duration) {
	switch strings.TrimSpace(value) {
	case "24h", "1d":
		return "24h", 24 * time.Hour
	case "7d":
		return "7d", 7 * 24 * time.Hour
	default:
		return "30d", 30 * 24 * time.Hour
	}
}
