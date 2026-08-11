package controller

import (
	"errors"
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
		if errors.Is(err, model.ErrSluiceLifecycleInactive) {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"code":    "SSO_LIFECYCLE_INACTIVE",
				"message": "the SSO account is not active",
			})
			return
		}
		c.Header("Retry-After", "1")
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"code":    "SSO_PROVISIONING_UNAVAILABLE",
			"message": http.StatusText(http.StatusServiceUnavailable),
		})
		return
	}
	// Carry the JIT-observed version into Session creation. A freeze/rehire
	// transition between those operations advances auth_version, so this stale
	// login attempt cannot create a post-rehire Session.
	setupLoginAtAuthVersion(user, user.AuthVersion, c)
}
