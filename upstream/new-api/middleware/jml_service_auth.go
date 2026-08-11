package middleware

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/gin-gonic/gin"
)

// JMLServiceAuth accepts exactly one dedicated Bearer credential. It never
// falls back to a dashboard session, Sluice groups, local role, Casbin, or an
// API relay key.
func JMLServiceAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		expected := common.JMLServiceToken
		if expected == "" {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		headers := c.Request.Header.Values("Authorization")
		if len(headers) != 1 {
			abortJMLServiceAuth(c)
			return
		}
		parts := strings.Fields(headers[0])
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
			abortJMLServiceAuth(c)
			return
		}
		providedDigest := sha256.Sum256([]byte(parts[1]))
		expectedDigest := sha256.Sum256([]byte(expected))
		if subtle.ConstantTimeCompare(providedDigest[:], expectedDigest[:]) != 1 {
			abortJMLServiceAuth(c)
			return
		}
		c.Next()
	}
}

func abortJMLServiceAuth(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("WWW-Authenticate", "Bearer")
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"success": false,
		"code":    "SERVICE_AUTH_REQUIRED",
		"message": http.StatusText(http.StatusUnauthorized),
	})
}
