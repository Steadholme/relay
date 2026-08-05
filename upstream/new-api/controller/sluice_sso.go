package controller

import (
	"net/http"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

// SluiceLogin exchanges the already-authenticated gateway identity for a
// short-lived NewAPI dashboard session. It never redirects to or prompts for a
// second identity provider.
func SluiceLogin(c *gin.Context) {
	setAuthNoStore(c)
	identity, ok := middleware.GetSluiceIdentity(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"code":    "SSO_IDENTITY_INVALID",
			"message": "authenticated gateway identity is required",
		})
		return
	}
	user, _, err := model.ResolveOrCreateSluiceUser(identity)
	if err != nil {
		common.SysLog("Sluice JIT provisioning failed: " + err.Error())
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"code":    "SSO_PROVISIONING_FAILED",
			"message": "failed to provision the SSO account",
		})
		return
	}
	setupLogin(user, c)
}
