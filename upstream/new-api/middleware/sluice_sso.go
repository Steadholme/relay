package middleware

import (
	"net/http"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/gin-gonic/gin"
)

const sluiceIdentityContextKey = "sluice_identity"

// SSOOnlyRouteGuard makes native NewAPI authentication surfaces disappear in
// SSO-only deployments. Relay token management under /api/token and token
// authentication under /v1 are deliberately unaffected.
func SSOOnlyRouteGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !common.SSOOnlyMode || !isNativeAuthRoute(c.Request.URL.Path) {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{
			"success": false,
			"code":    "SSO_ONLY",
			"message": "not found",
		})
	}
}

func isNativeAuthRoute(path string) bool {
	path = strings.TrimSuffix(path, "/")
	if path == "/api/setup" || path == "/api/verification" || path == "/api/reset_password" ||
		path == "/api/user/reset" || path == "/api/user/register" || path == "/api/user/login" ||
		path == "/api/user/login/2fa" || path == "/api/user/token" {
		return true
	}
	for _, prefix := range []string{
		"/api/oauth",
		"/api/user/passkey",
		"/api/user/oauth",
		"/api/user/2fa",
		"/api/custom-oauth-provider",
	} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func RequireSluiceIdentity() gin.HandlerFunc {
	return func(c *gin.Context) {
		identity, err := verifySluiceIdentity(c)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"code":    "SSO_IDENTITY_INVALID",
				"message": "authenticated gateway identity is required",
			})
			return
		}
		c.Set(sluiceIdentityContextKey, identity)
		c.Next()
	}
}

func RequireSluiceIdentityInSSOMode() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !common.SSOOnlyMode {
			c.Next()
			return
		}
		RequireSluiceIdentity()(c)
	}
}

func GetSluiceIdentity(c *gin.Context) (common.GatewayIdentity, bool) {
	if value, exists := c.Get(sluiceIdentityContextKey); exists {
		if identity, ok := value.(common.GatewayIdentity); ok {
			return identity, true
		}
	}
	identity, err := verifySluiceIdentity(c)
	if err != nil {
		return common.GatewayIdentity{}, false
	}
	c.Set(sluiceIdentityContextKey, identity)
	return identity, true
}

func verifySluiceIdentity(c *gin.Context) (common.GatewayIdentity, error) {
	return common.VerifyGatewayIdentity(
		c.GetHeader("X-Auth-Subject"),
		c.GetHeader("X-Auth-Email"),
		c.GetHeader("X-Auth-Groups"),
		c.GetHeader("X-Auth-Sig"),
		time.Now(),
	)
}
