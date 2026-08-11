package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type recordingPEPChecker struct {
	checks    []PEPCheck
	decisions map[string]PEPDecision
	errors    map[string]error
}

func (r *recordingPEPChecker) Check(_ context.Context, check PEPCheck) (PEPResult, error) {
	r.checks = append(r.checks, check)
	key := check.Resource.Type + ":" + check.Resource.ID
	decision := DecisionAllow
	if configured, ok := r.decisions[key]; ok {
		decision = configured
	}
	return PEPResult{
		Decision:    decision,
		Reason:      "allow-direct",
		Epoch:       42,
		EvaluatedAt: 1_800_000_030,
	}, r.errors[key]
}

func TestOAuthSessionPEPUsesExactQueryStateBeforeUpstream(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	checker := &recordingPEPChecker{}
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		upstreamCalls++
		if request.URL.Query().Get("state") != "st-7Gh2Kp90qLxA" {
			t.Fatalf("upstream state=%q", request.URL.Query().Get("state"))
		}
		writer.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	cfg := testProxyConfig(upstreamURL)
	cfg.pep = checker
	handler, err := newProxyHandler(cfg, &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, signedRequest(http.MethodDelete, "/v0/management/oauth-session?state=st-7Gh2Kp90qLxA", now))
	if response.Code != http.StatusOK || upstreamCalls != 1 {
		t.Fatalf("status=%d upstream_calls=%d body=%s", response.Code, upstreamCalls, response.Body.String())
	}
	if len(checker.checks) != 1 {
		t.Fatalf("PEP checks=%d, want 1", len(checker.checks))
	}
	check := checker.checks[0]
	if check.Subject != "user:user-123" || check.Permission != "cpa.account.delete" || check.Resource.Type != "cpa-oauth-session" || check.Resource.ID != "st-7Gh2Kp90qLxA" || check.Risk != "critical" {
		t.Fatalf("unexpected oauth-session PEP check: %#v", check)
	}

	for _, target := range []string{
		"/v0/management/oauth-session",
		"/v0/management/oauth-session?state=one&state=two",
		"/v0/management/oauth-session?state=bad/state",
		"/v0/management/oauth-session?state=valid&provider=codex",
	} {
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, signedRequest(http.MethodDelete, target, now))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("target=%s status=%d, want 400", target, response.Code)
		}
	}
	if upstreamCalls != 1 || len(checker.checks) != 1 {
		t.Fatalf("invalid state reached PEP/upstream: checks=%d upstream=%d", len(checker.checks), upstreamCalls)
	}
}

func TestAuthFileBatchDeleteAuthorizesEveryItemAndDenyOverrides(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	checker := &recordingPEPChecker{decisions: map[string]PEPDecision{
		"cpa-account:beta.json": DecisionDeny,
	}}
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		upstreamCalls++
		writer.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	cfg := testProxyConfig(upstreamURL)
	cfg.pep = checker
	handler, err := newProxyHandler(cfg, &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, signedJSONRequest(http.MethodDelete, "/v0/management/auth-files", `{"names":["alpha.json","beta.json","gamma.json"]}`, now))
	if response.Code != http.StatusForbidden || upstreamCalls != 0 {
		t.Fatalf("status=%d upstream_calls=%d body=%s", response.Code, upstreamCalls, response.Body.String())
	}
	if len(checker.checks) != 3 {
		t.Fatalf("PEP checks=%d, want every batch item checked", len(checker.checks))
	}
	for index, name := range []string{"alpha.json", "beta.json", "gamma.json"} {
		check := checker.checks[index]
		if check.Permission != "cpa.account.delete" || check.Resource.Type != "cpa-account" || check.Resource.ID != name || check.Risk != "critical" {
			t.Fatalf("check[%d]=%#v", index, check)
		}
	}
}

func TestAuthFileBatchDeleteIndeterminateIs503AndZeroDelete(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	checker := &recordingPEPChecker{decisions: map[string]PEPDecision{
		"cpa-account:beta.json": DecisionIndeterminate,
	}}
	upstreamCalls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		upstreamCalls++
		writer.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	cfg := testProxyConfig(upstreamURL)
	cfg.pep = checker
	handler, err := newProxyHandler(cfg, &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, signedJSONRequest(http.MethodDelete, "/v0/management/auth-files", `{"names":["alpha.json","beta.json"]}`, now))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "5" || upstreamCalls != 0 || len(checker.checks) != 2 {
		t.Fatalf("status=%d retry=%q upstream=%d checks=%d body=%s", response.Code, response.Header().Get("Retry-After"), upstreamCalls, len(checker.checks), response.Body.String())
	}
}

func TestManagementAuthorizationMappingMatchesCPAArtifact(t *testing.T) {
	tests := []struct {
		method, target, body       string
		permission, risk, resource string
		callbackState              string
	}{
		{http.MethodGet, "/v0/management/get-auth-status", "", "cpa.account.read", "medium", "cpa-account:*", ""},
		{http.MethodGet, "/v0/management/auth-files", "", "cpa.account.read", "medium", "cpa-account:*", ""},
		{http.MethodGet, "/v0/management/auth-files/models", "", "cpa.account.read", "medium", "cpa-account:*", ""},
		{http.MethodPatch, "/v0/management/auth-files/status", `{"name":"codex.json","disabled":true}`, "cpa.account.disable", "high", "cpa-account:codex.json", ""},
		{http.MethodDelete, "/v0/management/oauth-session?state=session-state", "", "cpa.account.delete", "critical", "cpa-oauth-session:session-state", ""},
		{http.MethodPost, "/v0/management/oauth-callback", `{"provider":"codex","state":"callback-state","code":"code"}`, "", "", "", "callback-state"},
		{http.MethodPost, "/v0/management/anthropic-auth-url", "", "cpa.oauth.start", "high", "cpa-provider:anthropic", ""},
		{http.MethodPost, "/v0/management/codex-auth-url", "", "cpa.oauth.start", "high", "cpa-provider:codex", ""},
		{http.MethodPost, "/v0/management/antigravity-auth-url", "", "cpa.oauth.start", "high", "cpa-provider:antigravity", ""},
		{http.MethodPost, "/v0/management/kimi-auth-url", "", "cpa.oauth.start", "high", "cpa-provider:kimi", ""},
		{http.MethodPost, "/v0/management/xai-auth-url", "", "cpa.oauth.start", "high", "cpa-provider:xai", ""},
		{http.MethodGet, "/v0/management/oauth-model-alias", "", "cpa.model-alias.manage", "high", "cpa-model-alias:*", ""},
		{http.MethodPut, "/v0/management/oauth-model-alias", "", "cpa.model-alias.manage", "high", "cpa-model-alias:*", ""},
		{http.MethodGet, "/v0/management/model-definitions/codex", "", "cpa.config.read", "low", "cpa-channel:codex", ""},
		{http.MethodGet, "/v0/management/oauth-excluded-models", "", "cpa.config.read", "low", "cpa-config:excluded-models", ""},
		{http.MethodDelete, "/v0/management/oauth-excluded-models", "", "cpa.config.write", "high", "cpa-config:excluded-models", ""},
	}
	for _, test := range tests {
		name := strings.ReplaceAll(test.method+"_"+test.target, "/", "_")
		t.Run(name, func(t *testing.T) {
			var request *http.Request
			if test.body == "" {
				request = httptest.NewRequest(test.method, test.target, nil)
			} else {
				request = httptest.NewRequest(test.method, test.target, strings.NewReader(test.body))
				request.Header.Set("Content-Type", "application/json")
			}
			if test.method == http.MethodPatch && test.target == "/v0/management/auth-files/status" {
				if err := constrainManagementMutation(request); err != nil {
					t.Fatal(err)
				}
			}
			authorization, err := resolveManagementAuthorization(request, "user:alice", "internal")
			if err != nil {
				t.Fatal(err)
			}
			if authorization.callbackState != test.callbackState {
				t.Fatalf("callback state=%q, want %q", authorization.callbackState, test.callbackState)
			}
			if test.callbackState != "" {
				if len(authorization.checks) != 0 {
					t.Fatalf("callback checks must be deferred until the authoritative session lookup: %#v", authorization.checks)
				}
				return
			}
			if len(authorization.checks) != 1 {
				t.Fatalf("checks=%d, want 1", len(authorization.checks))
			}
			check := authorization.checks[0]
			resource := fmt.Sprintf("%s:%s", check.Resource.Type, check.Resource.ID)
			if check.Permission != test.permission || check.Risk != test.risk || resource != test.resource {
				t.Fatalf("mapping=%s/%s/%s, want %s/%s/%s", check.Permission, check.Risk, resource, test.permission, test.risk, test.resource)
			}
		})
	}
}

func TestSafeVerdictBodyAcceptsBoundedEvidenceAnd503(t *testing.T) {
	allow, err := parseSafeVerdictBody(http.StatusOK, []byte(`{"decision":"Allow","reason":"allow-direct","epoch":42,"evaluated_at":1800000030,"decision_id":"dec_0123456789abcdef0123456789abcdef","evidence":[{"edge_id":"edge-1","source_grant_id":"grant-1","effect":"allow","path":["edge-1"],"condition_result":null}]}`))
	if err != nil || allow.Decision != DecisionAllow || allow.SourceGrantID != "grant-1" {
		t.Fatalf("valid Verdict response rejected: result=%#v err=%v", allow, err)
	}
	indeterminate, err := parseSafeVerdictBody(http.StatusServiceUnavailable, []byte(`{"decision":"Indeterminate","reason":"store-unavailable","epoch":0,"evaluated_at":1800000030,"evidence":[]}`))
	if err != nil || indeterminate.Decision != DecisionIndeterminate || indeterminate.Reason != "store-unavailable" {
		t.Fatalf("valid 503 Verdict response rejected: result=%#v err=%v", indeterminate, err)
	}
	if _, err = parseSafeVerdictBody(http.StatusOK, []byte(`{"decision":"Allow","reason":"allow-direct","epoch":42,"evaluated_at":1800000030,"evidence":[],"raw":"secret"}`)); err == nil {
		t.Fatal("unknown Verdict response field accepted")
	}
}

func TestSafeVerdictBodyRejectsFalseAllowAndInconsistentEvidence(t *testing.T) {
	tests := []struct {
		status int
		body   string
	}{
		{http.StatusOK, `{"decision":"Allow","reason":"deny-override","epoch":42,"evaluated_at":1800000030,"evidence":[]}`},
		{http.StatusOK, `{"decision":"Allow","reason":"allow-direct","epoch":42,"evaluated_at":1800000030,"evidence":[{"edge_id":"edge-deny","source_grant_id":"grant-deny","effect":"deny","path":[],"condition_result":"matched"}]}`},
		{http.StatusServiceUnavailable, `{"decision":"Indeterminate","reason":"store-unavailable","epoch":0,"evaluated_at":1800000030,"evidence":[{"edge_id":"edge-1","source_grant_id":"grant-1","effect":"allow","path":[],"condition_result":"matched"}]}`},
	}
	for _, test := range tests {
		if result, err := parseSafeVerdictBody(test.status, []byte(test.body)); err == nil {
			t.Fatalf("inconsistent Verdict tuple accepted: %#v", result)
		}
	}
}
