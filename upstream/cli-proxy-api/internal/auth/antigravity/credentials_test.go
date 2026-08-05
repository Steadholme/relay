package antigravity

import (
	"net/url"
	"strings"
	"testing"
)

func TestOAuthClientCredentialsFailClosed(t *testing.T) {
	t.Setenv(oauthClientIDEnv, "")
	t.Setenv(oauthClientSecretEnv, "")
	if _, _, err := OAuthClientCredentials(); err == nil {
		t.Fatal("OAuthClientCredentials() accepted missing credentials")
	}

	t.Setenv(oauthClientIDEnv, "client-id")
	if _, _, err := OAuthClientCredentials(); err == nil {
		t.Fatal("OAuthClientCredentials() accepted a missing client secret")
	}
}

func TestBuildAuthURLUsesRuntimeClientID(t *testing.T) {
	t.Setenv(oauthClientIDEnv, "runtime-client-id")
	t.Setenv(oauthClientSecretEnv, "runtime-client-secret")
	authURL, err := NewAntigravityAuth(nil, nil).BuildAuthURL("state", "http://localhost/callback")
	if err != nil {
		t.Fatalf("BuildAuthURL() error = %v", err)
	}
	parsed, errParse := url.Parse(authURL)
	if errParse != nil {
		t.Fatalf("parse auth URL: %v", errParse)
	}
	if got := parsed.Query().Get("client_id"); got != "runtime-client-id" {
		t.Fatalf("client_id = %q", got)
	}
	if strings.Contains(authURL, "runtime-client-secret") {
		t.Fatal("authorization URL exposed the client secret")
	}
}
