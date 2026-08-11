package management

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

type oauthCallbackAuthorizerFunc func(context.Context, http.Header, string, string) (oauthCallbackAuthorizationDecision, error)

func (f oauthCallbackAuthorizerFunc) Authorize(ctx context.Context, headers http.Header, state, provider string) (oauthCallbackAuthorizationDecision, error) {
	return f(ctx, headers, state, provider)
}

func signOAuthCallbackDelegation(headers http.Header, key, subject, state string, timestamp int64) {
	timestampRaw := strconv.FormatInt(timestamp, 10)
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(strings.Join([]string{oauthCallbackDelegationDomain, subject, state, timestampRaw}, "\n")))
	headers.Set(oauthCallbackSubjectHeader, subject)
	headers.Set(oauthCallbackStateHeader, state)
	headers.Set(oauthCallbackTimestampHeader, timestampRaw)
	headers.Set(oauthCallbackSignatureHeader, hex.EncodeToString(mac.Sum(nil)))
}

func allowOAuthCallbackForTest(t *testing.T) {
	t.Helper()
	restore := replaceOAuthCallbackAuthorizer(oauthCallbackAuthorizerFunc(func(context.Context, http.Header, string, string) (oauthCallbackAuthorizationDecision, error) {
		return oauthCallbackAuthorizationAllow, nil
	}))
	t.Cleanup(restore)
}

func TestParseOAuthSafeVerdictBodyRejectsFalseAllowAndInconsistentEvidence(t *testing.T) {
	tests := []struct {
		status int
		body   string
	}{
		{http.StatusOK, `{"decision":"Allow","reason":"deny-override","epoch":42,"evaluated_at":1800000030,"evidence":[]}`},
		{http.StatusOK, `{"decision":"Allow","reason":"allow-direct","epoch":42,"evaluated_at":1800000030,"evidence":[{"edge_id":"edge-deny","source_grant_id":"grant-deny","effect":"deny","path":[],"condition_result":"matched"}]}`},
		{http.StatusServiceUnavailable, `{"decision":"Indeterminate","reason":"store-unavailable","epoch":0,"evaluated_at":1800000030,"evidence":[{"edge_id":"edge-1","source_grant_id":"grant-1","effect":"allow","path":[],"condition_result":"matched"}]}`},
	}
	for _, test := range tests {
		if decision, err := parseOAuthSafeVerdictBody(test.status, []byte(test.body)); err == nil {
			t.Fatalf("inconsistent Verdict tuple accepted: %v", decision)
		}
	}
}

func TestPostOAuthCallbackCreatesMissingAuthDir(t *testing.T) {
	allowOAuthCallbackForTest(t)
	authDir := filepath.Join(t.TempDir(), "missing-auth")
	state := "test-antigravity-state"
	RegisterOAuthSession(state, "antigravity")
	defer CompleteOAuthSession(state)

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.POST("/v0/management/oauth-callback", h.PostOAuthCallback)

	body := `{"provider":"antigravity","redirect_url":"http://localhost:59788/oauth-callback?state=test-antigravity-state&code=test-code"}`
	req := httptest.NewRequest(http.MethodPost, "/v0/management/oauth-callback", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d with body %s", http.StatusOK, w.Code, w.Body.String())
	}

	callbackPath := filepath.Join(authDir, ".oauth-antigravity-"+state+".oauth")
	data, errRead := os.ReadFile(callbackPath)
	if errRead != nil {
		t.Fatalf("expected callback file to be written: %v", errRead)
	}

	var payload oauthCallbackFilePayload
	if errUnmarshal := json.Unmarshal(data, &payload); errUnmarshal != nil {
		t.Fatalf("failed to decode callback payload: %v", errUnmarshal)
	}
	if payload.State != state || payload.Code != "test-code" || payload.Error != "" {
		t.Fatalf("unexpected callback payload: %+v", payload)
	}
}

func TestGetOAuthCallbackWritesPluginProviderCallback(t *testing.T) {
	allowOAuthCallbackForTest(t)
	authDir := filepath.Join(t.TempDir(), "missing-auth")
	state := "test-geminicli-state"
	if errRegister := RegisterPluginOAuthSession(state, "gemini-cli", nil); errRegister != nil {
		t.Fatalf("register plugin oauth session: %v", errRegister)
	}
	defer CompleteOAuthSession(state)

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.GET("/v0/management/oauth-callback", h.GetOAuthCallback)

	req := httptest.NewRequest(http.MethodGet, "/v0/management/oauth-callback?state="+state+"&code=test-code", nil)
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d with body %s", http.StatusOK, w.Code, w.Body.String())
	}

	callbackPath := filepath.Join(authDir, ".oauth-gemini-cli-"+state+".oauth")
	data, errRead := os.ReadFile(callbackPath)
	if errRead != nil {
		t.Fatalf("expected callback file to be written: %v", errRead)
	}

	var payload oauthCallbackFilePayload
	if errUnmarshal := json.Unmarshal(data, &payload); errUnmarshal != nil {
		t.Fatalf("failed to decode callback payload: %v", errUnmarshal)
	}
	if payload.State != state || payload.Code != "test-code" || payload.Error != "" {
		t.Fatalf("unexpected callback payload: %+v", payload)
	}
}

func TestGetOAuthCallbackDoesNotAliasPluginProvider(t *testing.T) {
	allowOAuthCallbackForTest(t)
	authDir := filepath.Join(t.TempDir(), "missing-auth")
	state := "test-openai-plugin-state"
	if errRegister := RegisterPluginOAuthSession(state, "openai", nil); errRegister != nil {
		t.Fatalf("register plugin oauth session: %v", errRegister)
	}
	defer CompleteOAuthSession(state)

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.GET("/v0/management/oauth-callback", h.GetOAuthCallback)

	req := httptest.NewRequest(http.MethodGet, "/v0/management/oauth-callback?state="+state+"&code=test-code", nil)
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d with body %s", http.StatusOK, w.Code, w.Body.String())
	}

	callbackPath := filepath.Join(authDir, ".oauth-openai-"+state+".oauth")
	if _, errRead := os.ReadFile(callbackPath); errRead != nil {
		t.Fatalf("expected plugin callback provider to stay openai: %v", errRead)
	}
	if _, errRead := os.ReadFile(filepath.Join(authDir, ".oauth-codex-"+state+".oauth")); errRead == nil {
		t.Fatal("unexpected codex callback file for openai plugin provider")
	}
}

func TestWriteOAuthCallbackFileForPendingSessionCreatesMissingAuthDirForCallbackProviders(t *testing.T) {
	// xAI uses device-code flow and no longer writes callback files.
	providers := []string{"anthropic", "codex", "gemini", "antigravity"}
	for _, provider := range providers {
		t.Run(provider, func(t *testing.T) {
			authDir := filepath.Join(t.TempDir(), "missing-auth")
			state := provider + "-state"
			RegisterOAuthSession(state, provider)
			defer CompleteOAuthSession(state)

			path, errWrite := WriteOAuthCallbackFileForPendingSession(authDir, provider, state, "code-"+provider, "")
			if errWrite != nil {
				t.Fatalf("expected callback file write to succeed: %v", errWrite)
			}

			data, errRead := os.ReadFile(path)
			if errRead != nil {
				t.Fatalf("expected callback file to be written: %v", errRead)
			}

			var payload oauthCallbackFilePayload
			if errUnmarshal := json.Unmarshal(data, &payload); errUnmarshal != nil {
				t.Fatalf("failed to decode callback payload: %v", errUnmarshal)
			}
			if payload.State != state || payload.Code != "code-"+provider || payload.Error != "" {
				t.Fatalf("unexpected callback payload: %+v", payload)
			}
		})
	}
}

func TestOAuthCallbackRequiresBothTypedVerdictAllowsBeforeWrite(t *testing.T) {
	const delegationKey = "callback-delegation-test-key-0123456789"
	now := time.Unix(1_800_000_030, 0)
	checks := make([]oauthCallbackPEPCheck, 0, 2)
	verdict := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer decision-token" {
			t.Fatalf("unexpected Verdict authorization header")
		}
		var check oauthCallbackPEPCheck
		if errDecode := json.NewDecoder(request.Body).Decode(&check); errDecode != nil {
			t.Fatalf("decode Verdict check: %v", errDecode)
		}
		checks = append(checks, check)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"decision":"Allow","reason":"allow-direct","epoch":42,"evaluated_at":1800000030,"evidence":[{"edge_id":"edge-1","source_grant_id":"grant-1","effect":"allow","path":[],"condition_result":null}]}`))
	}))
	defer verdict.Close()
	authorizer, errAuthorizer := newVerdictOAuthCallbackAuthorizer(verdict.URL, "decision-token", delegationKey)
	if errAuthorizer != nil {
		t.Fatal(errAuthorizer)
	}
	authorizer.now = func() time.Time { return now }
	restore := replaceOAuthCallbackAuthorizer(authorizer)
	t.Cleanup(restore)

	authDir := t.TempDir()
	state := "dual-allow-state"
	RegisterOAuthSession(state, "codex")
	defer CompleteOAuthSession(state)
	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.POST("/oauth-callback", handler.PostOAuthCallback)
	request := httptest.NewRequest(http.MethodPost, "/oauth-callback", strings.NewReader(`{"provider":"codex","state":"dual-allow-state","code":"code"}`))
	request.Header.Set("Content-Type", "application/json")
	signOAuthCallbackDelegation(request.Header, delegationKey, "user:alice", state, now.Unix())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("callback status=%d body=%s", response.Code, response.Body.String())
	}
	if len(checks) != 2 {
		t.Fatalf("Verdict check count=%d, want 2", len(checks))
	}
	if checks[0].Permission != "cpa.oauth.callback" || checks[0].Resource.Type != "cpa-oauth-session" || checks[0].Resource.ID != state {
		t.Fatalf("unexpected callback check: %#v", checks[0])
	}
	if checks[1].Permission != "cpa.account.create" || checks[1].Resource.Type != "cpa-account" || checks[1].Resource.ID != "codex" {
		t.Fatalf("unexpected account-create check: %#v", checks[1])
	}
	if checks[0].Subject != "user:alice" || checks[1].Subject != "user:alice" || checks[0].Risk != "critical" || checks[1].Risk != "critical" {
		t.Fatalf("callback checks lost subject/risk binding: %#v", checks)
	}
	if _, errRead := os.Stat(filepath.Join(authDir, ".oauth-codex-"+state+".oauth")); errRead != nil {
		t.Fatalf("authorized callback was not persisted: %v", errRead)
	}
}

func TestOAuthCallbackAccountCreateDenyPreventsWrite(t *testing.T) {
	const delegationKey = "callback-delegation-test-key-0123456789"
	now := time.Unix(1_800_000_030, 0)
	call := 0
	verdict := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		call++
		decision, reason := "Allow", "allow-direct"
		if call == 2 {
			decision, reason = "Deny", "no-grant-path"
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(writer, `{"decision":%q,"reason":%q,"epoch":42,"evaluated_at":1800000030,"evidence":[]}`, decision, reason)
	}))
	defer verdict.Close()
	authorizer, errAuthorizer := newVerdictOAuthCallbackAuthorizer(verdict.URL, "decision-token", delegationKey)
	if errAuthorizer != nil {
		t.Fatal(errAuthorizer)
	}
	authorizer.now = func() time.Time { return now }
	restore := replaceOAuthCallbackAuthorizer(authorizer)
	t.Cleanup(restore)

	authDir := t.TempDir()
	state := "account-deny-state"
	RegisterOAuthSession(state, "codex")
	defer CompleteOAuthSession(state)
	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.POST("/oauth-callback", handler.PostOAuthCallback)
	request := httptest.NewRequest(http.MethodPost, "/oauth-callback", strings.NewReader(`{"provider":"codex","state":"account-deny-state","code":"code"}`))
	request.Header.Set("Content-Type", "application/json")
	signOAuthCallbackDelegation(request.Header, delegationKey, "user:alice", state, now.Unix())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden || call != 2 {
		t.Fatalf("callback status=%d calls=%d body=%s", response.Code, call, response.Body.String())
	}
	if _, errRead := os.Stat(filepath.Join(authDir, ".oauth-codex-"+state+".oauth")); !os.IsNotExist(errRead) {
		t.Fatalf("denied callback wrote a file: %v", errRead)
	}
}

func TestOAuthCallbackAuthorizationUnavailablePreventsWrite(t *testing.T) {
	restore := replaceOAuthCallbackAuthorizer(unavailableOAuthCallbackAuthorizer{})
	t.Cleanup(restore)
	authDir := t.TempDir()
	state := "unavailable-state"
	RegisterOAuthSession(state, "codex")
	defer CompleteOAuthSession(state)
	handler := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	router := gin.New()
	router.POST("/oauth-callback", handler.PostOAuthCallback)
	request := httptest.NewRequest(http.MethodPost, "/oauth-callback", strings.NewReader(`{"provider":"codex","state":"unavailable-state","code":"code"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "5" {
		t.Fatalf("callback status=%d retry-after=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
	if _, errRead := os.Stat(filepath.Join(authDir, ".oauth-codex-"+state+".oauth")); !os.IsNotExist(errRead) {
		t.Fatalf("unavailable callback authorization wrote a file: %v", errRead)
	}
}
