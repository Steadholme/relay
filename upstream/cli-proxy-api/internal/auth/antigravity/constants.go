// Package antigravity provides OAuth2 authentication functionality for the Antigravity provider.
package antigravity

import (
	"fmt"
	"os"
	"strings"
)

const (
	oauthClientIDEnv     = "ANTIGRAVITY_OAUTH_CLIENT_ID"
	oauthClientSecretEnv = "ANTIGRAVITY_OAUTH_CLIENT_SECRET"
)

// OAuthClientCredentials loads the public installed-app credentials at runtime.
// They remain revocable Google credentials even though installed clients cannot
// keep a client secret confidential, so neither value may be embedded in source.
func OAuthClientCredentials() (string, string, error) {
	clientID := strings.TrimSpace(os.Getenv(oauthClientIDEnv))
	clientSecret := strings.TrimSpace(os.Getenv(oauthClientSecretEnv))
	if clientID == "" || clientSecret == "" {
		return "", "", fmt.Errorf("antigravity oauth credentials are not configured")
	}
	return clientID, clientSecret, nil
}

// OAuth configuration
const (
	CallbackPort = 51121
)

// Scopes defines the OAuth scopes required for Antigravity authentication
var Scopes = []string{
	"https://www.googleapis.com/auth/cloud-platform",
	"https://www.googleapis.com/auth/userinfo.email",
	"https://www.googleapis.com/auth/userinfo.profile",
	"https://www.googleapis.com/auth/cclog",
	"https://www.googleapis.com/auth/experimentsandconfigs",
}

// OAuth2 endpoints for Google authentication
const (
	TokenEndpoint    = "https://oauth2.googleapis.com/token"
	AuthEndpoint     = "https://accounts.google.com/o/oauth2/v2/auth"
	UserInfoEndpoint = "https://www.googleapis.com/oauth2/v2/userinfo?alt=json"
)

// Antigravity API configuration
const (
	APIEndpoint      = "https://cloudcode-pa.googleapis.com"
	DailyAPIEndpoint = "https://daily-cloudcode-pa.googleapis.com"
	APIVersion       = "v1internal"
)
