package middleware

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/gin-gonic/gin"
)

const sluiceIdentityContextKey = "sluice_identity"
const sluiceMFAContextKey = "sluice_mfa_assertion"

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
		identity, err := resolveSluiceIdentity(c)
		if err != nil {
			writeSluiceIdentityError(c, err)
			return
		}
		_ = identity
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
	identity, err := resolveSluiceIdentity(c)
	if err != nil {
		return common.GatewayIdentity{}, false
	}
	return identity, true
}

func GetSluiceMFAAssertion(c *gin.Context) (common.GatewayMFAAssertion, bool) {
	value, exists := c.Get(sluiceMFAContextKey)
	if !exists {
		return common.GatewayMFAAssertion{}, false
	}
	assertion, ok := value.(common.GatewayMFAAssertion)
	return assertion, ok
}

func resolveSluiceIdentity(c *gin.Context) (common.GatewayIdentity, error) {
	var identity common.GatewayIdentity
	if value, exists := c.Get(sluiceIdentityContextKey); exists {
		if cached, ok := value.(common.GatewayIdentity); ok {
			identity = cached
		}
	}
	if identity.Subject == "" {
		verified, err := verifySluiceIdentity(c)
		if err != nil {
			return common.GatewayIdentity{}, err
		}
		identity = verified
	}
	if common.TrustedMFAEnabled {
		if _, ok := GetSluiceMFAAssertion(c); ok {
			return identity, nil
		}
		assertion, verifyErr := common.VerifyGatewayMFAHeaders(
			c.Request.Header,
			common.MFAAssertionHMACKey,
			common.MFAAssertionPreviousHMACKey,
			identity.Subject,
			common.MFAAssertionRoute,
			common.MFAAssertionAudience,
			time.Now(),
		)
		if verifyErr != nil {
			return common.GatewayIdentity{}, verifyErr
		}
		c.Set(sluiceMFAContextKey, assertion)
	}
	c.Set(sluiceIdentityContextKey, identity)
	return identity, nil
}

func writeSluiceIdentityError(c *gin.Context, err error) {
	c.Header("Cache-Control", "private, no-store")
	if errors.Is(err, common.ErrGatewayMFAKey) {
		c.Header("Retry-After", "5")
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"code":    "MFA_VERIFIER_UNAVAILABLE",
			"message": http.StatusText(http.StatusServiceUnavailable),
		})
		return
	}
	if errors.Is(err, common.ErrGatewayMFAInvalid) {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"success": false,
			"code":    "MFA_ASSERTION_INVALID",
			"message": http.StatusText(http.StatusForbidden),
		})
		return
	}
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"success": false,
		"code":    "SSO_IDENTITY_INVALID",
		"message": "authenticated gateway identity is required",
	})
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
