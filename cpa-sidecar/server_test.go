package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	testGatewayKey         = "0123456789abcdef0123456789abcdef"
	testZoneKey            = "fedcba9876543210fedcba9876543210"
	testAuthzKey           = "a1b2c3d4e5f60718273645aabbccddee"
	testAuthzV2CurrentKey  = "authz-v2-current-key-0123456789abcdef"
	testAuthzV2PreviousKey = "authz-v2-previous-key-0123456789abcdef"
	testCallbackKey        = "callback-delegation-key-0123456789abcdef"
	testMgmtSecret         = "abcdef0123456789abcdef0123456789"
)

type allowPEPChecker struct{}

func (allowPEPChecker) Check(context.Context, PEPCheck) (PEPResult, error) {
	return PEPResult{Decision: DecisionAllow, Reason: "allow-direct", Epoch: 42, EvaluatedAt: 1_800_000_030}, nil
}

func signIdentity(subject, groups string, minute int64) string {
	mac := hmac.New(sha256.New, []byte(testGatewayKey))
	_, _ = mac.Write([]byte(subject + "\n" + groups + "\n" + strconv.FormatInt(minute, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

func signZone(minute int64) string {
	mac := hmac.New(sha256.New, []byte(testZoneKey))
	message := zoneSignatureDomain + "\n" + "cpa-root" + "\n" + "cpa.w33d.xyz" + "\n" + "internal" + "\n" + strconv.FormatInt(minute, 10)
	_, _ = mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func signAuthorization(permission, object, decision, decisionID string, epoch, timestamp int64) string {
	mac := hmac.New(sha256.New, []byte(testAuthzKey))
	message := strings.Join([]string{
		authorizationVersion,
		permission,
		object,
		decision,
		decisionID,
		strconv.FormatInt(epoch, 10),
		strconv.FormatInt(timestamp, 10),
	}, "\n")
	_, _ = mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func signedRequest(method, target string, now time.Time) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	applySignedHeaders(request, now)
	return request
}

func signedJSONRequest(method, target, body string, now time.Time) *http.Request {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	applySignedHeaders(request, now)
	return request
}

func applySignedHeaders(request *http.Request, now time.Time) {
	request.Header.Set("X-Auth-Subject", "user-123")
	request.Header.Set("X-Auth-Groups", "users,infra-admins")
	request.Header.Set("X-Auth-Sig", signIdentity("user-123", "users,infra-admins", now.Unix()/60))
	request.Header.Set("X-Gateway-Zone", "internal")
	request.Header.Set("X-Gateway-Zone-Sig", signZone(now.Unix()/60))
	request.Header.Set("X-Auth-Permission", "cpa.console.enter")
	request.Header.Set("X-Auth-Object", "route:cpa-root")
	request.Header.Set("X-Auth-Decision", "Allow")
	request.Header.Set("X-Auth-Decision-Id", "dec_0123456789abcdef0123456789abcdef")
	request.Header.Set("X-Auth-Revocation-Epoch", "42")
	request.Header.Set("X-Auth-Context-Timestamp", strconv.FormatInt(now.Unix(), 10))
	request.Header.Set(
		"X-Auth-Context-Sig",
		signAuthorization(
			"cpa.console.enter",
			"route:cpa-root",
			"Allow",
			"dec_0123456789abcdef0123456789abcdef",
			42,
			now.Unix(),
		),
	)
	applyV2AuthorizationHeaders(request, now, authzContextV2Key{KID: "authz2-current", Key: testAuthzV2CurrentKey})
	request.Host = "cpa.w33d.xyz"
	if isUnsafeMethod(request.Method) {
		request.Header.Set("Origin", "https://cpa.w33d.xyz")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
	}
}

func applyV2AuthorizationHeaders(request *http.Request, now time.Time, key authzContextV2Key) {
	value := authzContextV2{
		KID: key.KID, Issuer: authzContextV2Issuer, Subject: "user:user-123", Route: "cpa-root",
		Audience: "cpa.w33d.xyz", Zone: "internal", Permission: "cpa.console.enter", ResourceVersion: "1",
		ResourceType: "route", ResourceID: "cpa-root", Risk: "critical", Decision: "Allow",
		DecisionID: "dec_0123456789abcdef0123456789abcdef", PolicyEpoch: 42,
		IssuedAt: now.Unix(), Expiry: now.Unix() + authzContextV2TTL,
	}
	canonical, err := value.canonical()
	if err != nil {
		panic(err)
	}
	request.Header.Set(headerAuthzContextV2KID, value.KID)
	request.Header.Set(headerAuthzContextV2Issuer, value.Issuer)
	request.Header.Set(headerAuthzContextV2Subject, value.Subject)
	request.Header.Set(headerAuthzContextV2Route, value.Route)
	request.Header.Set(headerAuthzContextV2Audience, value.Audience)
	request.Header.Set(headerAuthzContextV2Zone, value.Zone)
	request.Header.Set(headerAuthzContextV2Permission, value.Permission)
	request.Header.Set(headerAuthzContextV2ResourceVersion, value.ResourceVersion)
	request.Header.Set(headerAuthzContextV2ResourceType, value.ResourceType)
	request.Header.Set(headerAuthzContextV2ResourceID, value.ResourceID)
	request.Header.Set(headerAuthzContextV2Risk, value.Risk)
	request.Header.Set(headerAuthzContextV2Decision, value.Decision)
	request.Header.Set(headerAuthzContextV2DecisionID, value.DecisionID)
	request.Header.Set(headerAuthzContextV2PolicyEpoch, strconv.FormatInt(value.PolicyEpoch, 10))
	request.Header.Set(headerAuthzContextV2IssuedAt, strconv.FormatInt(value.IssuedAt, 10))
	request.Header.Set(headerAuthzContextV2Expiry, strconv.FormatInt(value.Expiry, 10))
	request.Header.Set(headerAuthzContextV2Signature, hex.EncodeToString(authzContextV2MAC(key.Key, canonical)))
}

func testProxyConfig(upstream *url.URL) proxyConfig {
	origin, _ := url.Parse("https://cpa.w33d.xyz")
	return proxyConfig{
		upstream:       upstream,
		gatewayHMACKey: testGatewayKey,
		zoneHMACKey:    testZoneKey,
		authzHMACKey:   testAuthzKey,
		authzV2Keys: authzContextV2Keyring{
			Current:  authzContextV2Key{KID: "authz2-current", Key: testAuthzV2CurrentKey},
			Previous: authzContextV2Key{KID: "authz2-previous", Key: testAuthzV2PreviousKey},
		},
		callbackHMACKey:    testCallbackKey,
		managementSecret:   testMgmtSecret,
		requiredPermission: "cpa.console.enter",
		requiredObject:     "route:cpa-root",
		requiredRisk:       "critical",
		consoleOrigin:      origin,
		gatewayRoute:       "cpa-root",
		gatewayZone:        "internal",
		csp:                defaultCSP,
		pep:                allowPEPChecker{},
	}
}

func TestVerifyGatewayIdentityRequiresFreshSignatureWithoutGroupAuthorization(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	request := signedRequest(http.MethodGet, "/management.html", now)
	actor, ok := verifyGatewayIdentity(request, testGatewayKey, now)
	if !ok || actor != "user-123" {
		t.Fatalf("valid identity rejected: actor=%q ok=%v", actor, ok)
	}

	request.Header.Set("X-Auth-Sig", signIdentity("user-123", "users,infra-admins", now.Unix()/60-1))
	if _, ok := verifyGatewayIdentity(request, testGatewayKey, now); !ok {
		t.Fatal("previous-minute signature rejected")
	}
	request.Header.Set("X-Auth-Sig", signIdentity("user-123", "users,infra-admins", now.Unix()/60-2))
	if _, ok := verifyGatewayIdentity(request, testGatewayKey, now); ok {
		t.Fatal("stale signature accepted")
	}

	request.Header.Set("X-Auth-Groups", "users,admins")
	request.Header.Set("X-Auth-Sig", signIdentity("user-123", "users,admins", now.Unix()/60))
	if _, ok := verifyGatewayIdentity(request, testGatewayKey, now); !ok {
		t.Fatal("valid signed identity was incorrectly coupled to a legacy group")
	}
}

func TestVerifyGatewayRequestMatchesSluiceGoldenVector(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/management.html", nil)
	request.Header.Set("X-Auth-Subject", "usr_alice")
	request.Header.Set("X-Auth-Groups", "admins,devs")
	request.Header.Set("X-Auth-Sig", "ddc77236dcfb03dd9f462f7c84e1b25e58f5fc380997695a689e6c3ac4bb3777")
	actor, ok := verifyGatewayIdentity(request, "test-key", time.Unix(90, 0))
	if !ok || actor != "usr_alice" {
		t.Fatalf("Sluice golden vector rejected: actor=%q ok=%v", actor, ok)
	}
}

func TestVerifyGatewayAuthorizationRequiresExactFreshAllow(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	request := signedRequest(http.MethodGet, "/management.html", now)
	if !verifyGatewayAuthorization(
		request,
		testAuthzKey,
		"cpa.console.enter",
		"route:cpa-root",
		now,
	) {
		t.Fatal("valid Sluice authorization context rejected")
	}

	request.Header.Set("X-Auth-Permission", "newapi.console.enter")
	if verifyGatewayAuthorization(request, testAuthzKey, "cpa.console.enter", "route:cpa-root", now) {
		t.Fatal("wrong permission accepted")
	}
	request = signedRequest(http.MethodGet, "/management.html", now)
	request.Header.Set("X-Auth-Decision", "Deny")
	request.Header.Set(
		"X-Auth-Context-Sig",
		signAuthorization(
			"cpa.console.enter",
			"route:cpa-root",
			"Deny",
			"dec_0123456789abcdef0123456789abcdef",
			42,
			now.Unix(),
		),
	)
	if verifyGatewayAuthorization(request, testAuthzKey, "cpa.console.enter", "route:cpa-root", now) {
		t.Fatal("signed deny accepted")
	}
	request = signedRequest(http.MethodGet, "/management.html", now)
	stale := now.Add(-authorizationMaxSkew - time.Second).Unix()
	request.Header.Set("X-Auth-Context-Timestamp", strconv.FormatInt(stale, 10))
	request.Header.Set(
		"X-Auth-Context-Sig",
		signAuthorization(
			"cpa.console.enter",
			"route:cpa-root",
			"Allow",
			"dec_0123456789abcdef0123456789abcdef",
			42,
			stale,
		),
	)
	if verifyGatewayAuthorization(request, testAuthzKey, "cpa.console.enter", "route:cpa-root", now) {
		t.Fatal("stale authorization context accepted")
	}
}

func TestAuthorizationContextV2CurrentPreviousAndBindings(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	keyring := authzContextV2Keyring{
		Current:  authzContextV2Key{KID: "authz2-current", Key: testAuthzV2CurrentKey},
		Previous: authzContextV2Key{KID: "authz2-previous", Key: testAuthzV2PreviousKey},
	}
	binding := authzContextV2Binding{
		Subject: "user:user-123", Route: "cpa-root", Audience: "cpa.w33d.xyz", Zone: "internal",
		Permission: "cpa.console.enter", ResourceType: "route", ResourceID: "cpa-root", Risk: "critical",
	}
	request := signedRequest(http.MethodGet, "/management.html", now)
	if got := verifyEntryAuthorizationContextV2(request, keyring, binding, now); got != authzContextV2Allow {
		t.Fatalf("current context result=%v, want allow", got)
	}
	applyV2AuthorizationHeaders(request, now, keyring.Previous)
	if got := verifyEntryAuthorizationContextV2(request, keyring, binding, now); got != authzContextV2Allow {
		t.Fatalf("previous context result=%v, want allow", got)
	}

	applyV2AuthorizationHeaders(request, now, authzContextV2Key{KID: "authz2-unknown", Key: "authz-v2-unknown-key-0123456789abcdef"})
	if got := verifyEntryAuthorizationContextV2(request, keyring, binding, now); got != authzContextV2Unavailable {
		t.Fatalf("unknown KID result=%v, want unavailable", got)
	}
	applyV2AuthorizationHeaders(request, now, keyring.Current)
	request.Header.Set(headerAuthzContextV2Signature, strings.Repeat("0", 64))
	if got := verifyEntryAuthorizationContextV2(request, keyring, binding, now); got != authzContextV2Invalid {
		t.Fatalf("bad HMAC result=%v, want invalid", got)
	}
	applyV2AuthorizationHeaders(request, now, keyring.Current)
	wrongRoute := binding
	wrongRoute.Route = "vault-root"
	if got := verifyEntryAuthorizationContextV2(request, keyring, wrongRoute, now); got != authzContextV2Invalid {
		t.Fatalf("route splice result=%v, want invalid", got)
	}
	riskDrift := binding
	riskDrift.Risk = "high"
	if got := verifyEntryAuthorizationContextV2(request, keyring, riskDrift, now); got != authzContextV2Drift {
		t.Fatalf("risk drift result=%v, want drift", got)
	}
	if got := verifyEntryAuthorizationContextV2(request, keyring, binding, now.Add(91*time.Second)); got != authzContextV2Expired {
		t.Fatalf("expired context result=%v, want expired", got)
	}
	request.Header.Add(headerAuthzContextV2KID, "authz2-current")
	if got := verifyEntryAuthorizationContextV2(request, keyring, binding, now); got != authzContextV2Invalid {
		t.Fatalf("duplicate header result=%v, want invalid", got)
	}
}

func TestAuthorizationContextV2KeyringRejectsTornOrReusedRotation(t *testing.T) {
	valid := authzContextV2Keyring{
		Current:  authzContextV2Key{KID: "authz2-current", Key: testAuthzV2CurrentKey},
		Previous: authzContextV2Key{KID: "authz2-previous", Key: testAuthzV2PreviousKey},
	}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid keyring rejected: %v", err)
	}
	for _, keyring := range []authzContextV2Keyring{
		{},
		{Current: authzContextV2Key{KID: "authz2-current"}},
		{Current: valid.Current, Previous: authzContextV2Key{KID: "authz2-previous"}},
		{Current: valid.Current, Previous: authzContextV2Key{KID: valid.Current.KID, Key: testAuthzV2PreviousKey}},
		{Current: valid.Current, Previous: authzContextV2Key{KID: "authz2-previous", Key: valid.Current.Key}},
	} {
		if err := keyring.validate(); err == nil {
			t.Fatalf("invalid keyring accepted: %#v", keyring)
		}
	}
}

func TestEnterpriseAuthorizationGrammarIsFrozen(t *testing.T) {
	for _, value := range []string{
		"cpa.console.enter",
		"newapi.channel.sensitive-write",
		"thing.object.action.scope_1",
	} {
		if !validPermissionKey(value) {
			t.Fatalf("valid permission rejected: %q", value)
		}
	}
	for _, value := range []string{"admin", "CPA.console.enter", "cpa..enter", "cpa.console.enter.extra.more"} {
		if validPermissionKey(value) {
			t.Fatalf("invalid permission accepted: %q", value)
		}
	}
	if !validAuthorizationObject("route:cpa-root") || validAuthorizationObject("any:*") || validAuthorizationObject("route:cpa-root:extra") {
		t.Fatal("authorization object grammar changed")
	}
	if !validDecisionID("dec_0123456789abcdef0123456789abcdef") || validDecisionID("dec_not-hex") {
		t.Fatal("decision id grammar changed")
	}
}

func TestConfigRequiresMatchingManagementCredentialPair(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte(testMgmtSecret), 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_HMAC_KEY", testGatewayKey)
	t.Setenv("GATEWAY_ZONE_HMAC_KEY", testZoneKey)
	t.Setenv("GATEWAY_AUTHZ_HMAC_KEY", testAuthzKey)
	t.Setenv("GATEWAY_AUTHZ_CTX_V2_HMAC_KID_CURRENT", "authz2-current")
	t.Setenv("GATEWAY_AUTHZ_CTX_V2_HMAC_KEY_CURRENT", testAuthzV2CurrentKey)
	t.Setenv("GATEWAY_AUTHZ_CTX_V2_HMAC_KID_PREVIOUS", "authz2-previous")
	t.Setenv("GATEWAY_AUTHZ_CTX_V2_HMAC_KEY_PREVIOUS", testAuthzV2PreviousKey)
	t.Setenv("CPA_CALLBACK_DELEGATION_HMAC_KEY", testCallbackKey)
	t.Setenv("VERDICT_URL", "http://verdict:9140")
	t.Setenv("VERDICT_DECISION_TOKEN", "test-verdict-decision-token")
	t.Setenv("CPA_MANAGEMENT_SECRET", testMgmtSecret)
	t.Setenv("CPA_MANAGEMENT_SECRET_BCRYPT", string(hash))
	if _, err = configFromEnv(); err != nil {
		t.Fatalf("matching credential pair rejected: %v", err)
	}

	t.Setenv("CPA_MANAGEMENT_SECRET", "wrong-secret-0123456789abcdef0123456789")
	if _, err = configFromEnv(); err == nil || err.Error() != "CPA management credential pair is invalid" {
		t.Fatalf("mismatched credential pair accepted: %v", err)
	}

	t.Setenv("CPA_MANAGEMENT_SECRET", testMgmtSecret)
	t.Setenv("CPA_MANAGEMENT_SECRET_BCRYPT", strings.Replace(string(hash), "$2a$10$", "$2a$31$", 1))
	if _, err = configFromEnv(); err == nil || err.Error() != "CPA management credential pair is invalid" {
		t.Fatalf("unbounded bcrypt cost accepted: %v", err)
	}
}

func TestAllowlistRejectsSensitiveAndAmbiguousPaths(t *testing.T) {
	allowed := []struct{ method, path string }{
		{http.MethodGet, "/management.html"},
		{http.MethodGet, "/v0/management/auth-files"},
		{http.MethodPost, "/v0/management/oauth-callback"},
		{http.MethodPost, "/v0/management/anthropic-auth-url"},
		{http.MethodGet, "/v0/management/model-definitions/codex"},
	}
	for _, test := range allowed {
		if !isAllowedManagementRequest(test.method, test.path, "") {
			t.Fatalf("expected allowed: %s %s", test.method, test.path)
		}
	}

	denied := []struct{ method, path, rawPath string }{
		{http.MethodGet, "/v0/management/config", ""},
		{http.MethodGet, "/v0/management/oauth-callback", ""},
		{http.MethodGet, "/v0/management/anthropic-auth-url", ""},
		{http.MethodGet, "/v0/management/auth-files/download", ""},
		{http.MethodPatch, "/v0/management/auth-files/fields", ""},
		{http.MethodPost, "/v0/management/api-call", ""},
		{http.MethodGet, "/v0/management/gemini-api-key", ""},
		{http.MethodPut, "/v0/management/openai-compatibility", ""},
		{http.MethodPut, "/v0/management/routing/strategy", ""},
		{http.MethodPut, "/v0/management/config.yaml", ""},
		{http.MethodGet, "/v1/models", ""},
		{http.MethodGet, "/v0/management/model-definitions/a/b", ""},
		{http.MethodGet, "/v0/management/auth-files", "/v0/management/auth-files%2fdownload"},
	}
	for _, test := range denied {
		if isAllowedManagementRequest(test.method, test.path, test.rawPath) {
			t.Fatalf("expected denied: %s %s raw=%s", test.method, test.path, test.rawPath)
		}
	}
}

func TestAuthFileMutationsAreProjectedBeforeProxying(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	var calls int
	var upstreamBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls++
		body, _ := io.ReadAll(request.Body)
		upstreamBody = string(body)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"status":"ok","disabled":true}`)
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, signedJSONRequest(http.MethodDelete, "/v0/management/auth-files", `{"names":[" codex.json "]}`, now))
	if response.Code != http.StatusOK || calls != 1 || upstreamBody != `{"names":["codex.json"]}` {
		t.Fatalf("safe delete not projected: status=%d calls=%d body=%s", response.Code, calls, upstreamBody)
	}

	denied := []*http.Request{
		signedJSONRequest(http.MethodDelete, "/v0/management/auth-files?all=true", `{"names":["codex.json"]}`, now),
		signedJSONRequest(http.MethodDelete, "/v0/management/auth-files", `{"names":["../codex.json"]}`, now),
		signedJSONRequest(http.MethodDelete, "/v0/management/auth-files", `{"names":["codex.json"],"all":true}`, now),
		signedJSONRequest(http.MethodPatch, "/v0/management/auth-files/status", `{"name":"codex.json","disabled":true,"headers":{"Authorization":"secret"}}`, now),
	}
	for _, request := range denied {
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("unsafe mutation status=%d target=%s", response.Code, request.URL.String())
		}
	}
	if calls != 1 {
		t.Fatalf("unsafe mutation reached upstream: calls=%d", calls)
	}

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, signedJSONRequest(http.MethodPatch, "/v0/management/auth-files/status", `{"name":"codex.json","disabled":true}`, now))
	if response.Code != http.StatusOK || calls != 2 || upstreamBody != `{"name":"codex.json","disabled":true}` {
		t.Fatalf("safe status not projected: status=%d calls=%d body=%s", response.Code, calls, upstreamBody)
	}

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, signedJSONRequest(http.MethodPatch, "/v0/management/auth-files/fields", `{"name":"codex.json","proxy_url":"https://evil.example"}`, now))
	if response.Code != http.StatusNotFound || calls != 2 {
		t.Fatalf("arbitrary fields endpoint not denied: status=%d calls=%d", response.Code, calls)
	}
}

func TestOAuthStartRequiresSameOriginFetchMetadata(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	called := false
	upstreamMethod := ""
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		called = true
		upstreamMethod = request.Method
		writer.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }

	request := signedRequest(http.MethodPost, "/v0/management/anthropic-auth-url", now)
	request.Header.Del("Origin")
	request.Header.Del("Sec-Fetch-Site")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called {
		t.Fatalf("cross-site OAuth start accepted: status=%d called=%v", response.Code, called)
	}

	request = signedRequest(http.MethodPost, "/v0/management/anthropic-auth-url", now)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called || upstreamMethod != http.MethodGet {
		t.Fatalf("same-origin OAuth start rejected: status=%d called=%v upstream_method=%q", response.Code, called, upstreamMethod)
	}
}

func TestProxyStripsBrowserCredentialsAndInjectsManagementSecret(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	var upstreamHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		upstreamHeaders = request.Header.Clone()
		writer.Header().Set("Access-Control-Allow-Origin", "*")
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, `{"status":"ok"}`)
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	server := handler.(*proxyServer)
	server.now = func() time.Time { return now }

	request := signedRequest(http.MethodGet, "/v0/management/auth-files", now)
	request.Header.Set("Authorization", "Bearer browser-value")
	request.Header.Set("X-Management-Key", "browser-value")
	request.Header.Set("X-Forwarded-For", "127.0.0.1")
	request.Header.Set("Cookie", "__Secure-gw=browser-session")
	request.Header.Set("Accept-Encoding", "br")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if got := upstreamHeaders.Get("Authorization"); got != "Bearer "+testMgmtSecret {
		t.Fatalf("authorization=%q", got)
	}
	for _, name := range []string{"Cookie", "X-Auth-Subject", "X-Auth-Groups", "X-Auth-Sig", "X-Gateway-Zone", "X-Gateway-Zone-Sig", "X-Forwarded-For", "X-Management-Key"} {
		if got := upstreamHeaders.Get(name); got != "" {
			t.Fatalf("%s leaked upstream: %q", name, got)
		}
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("wildcard CORS leaked: %q", got)
	}
	if !strings.Contains(response.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("missing frame-ancestors CSP")
	}
	if strings.Contains(response.Header().Get("Content-Security-Policy"), "script-src 'unsafe-inline'") {
		t.Fatal("script CSP must use the pinned asset hash")
	}
}

func TestOAuthCallbackDoesNotReceiveManagementSecret(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	var authorization string
	var delegation http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		authorization = request.Header.Get("Authorization")
		delegation = request.Header.Clone()
		writer.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }
	request := signedJSONRequest(http.MethodPost, "/v0/management/oauth-callback", `{"provider":"codex","state":"callback-state","code":"test-code"}`, now)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d", response.Code)
	}
	if authorization != "" {
		t.Fatalf("management secret injected into public callback: %q", authorization)
	}
	if delegation.Get(callbackSubjectHeader) != "user:user-123" || delegation.Get(callbackStateHeader) != "callback-state" || delegation.Get(callbackSignatureHeader) == "" {
		t.Fatalf("callback delegation missing or unbound: %#v", delegation)
	}
}

func TestInvalidIdentityNeverReachesUpstream(t *testing.T) {
	called := false
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/management.html", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || called {
		t.Fatalf("status=%d called=%v", response.Code, called)
	}
}

func TestGatewayZoneAttestationBindsRouteHostAndZone(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	request := signedRequest(http.MethodGet, "/management.html", now)
	if got := request.Header.Get("X-Gateway-Zone-Sig"); got != "d1e93c5d4782dfb684261f54f197afd0ff1e420c256f8831496f538dd5a4ca7b" {
		t.Fatalf("zone golden vector changed: %s", got)
	}
	if !verifyGatewayZoneRequest(request, testZoneKey, "cpa-root", "cpa.w33d.xyz", "internal", now) {
		t.Fatal("valid zone attestation rejected")
	}
	request.Header.Set("X-Gateway-Zone-Sig", signZone(now.Unix()/60-1))
	if !verifyGatewayZoneRequest(request, testZoneKey, "cpa-root", "cpa.w33d.xyz", "internal", now) {
		t.Fatal("previous-minute zone attestation rejected")
	}
	request.Header.Set("X-Gateway-Zone-Sig", signZone(now.Unix()/60-2))
	if verifyGatewayZoneRequest(request, testZoneKey, "cpa-root", "cpa.w33d.xyz", "internal", now) {
		t.Fatal("stale zone attestation accepted")
	}
	request.Header.Set("X-Gateway-Zone", "external")
	if verifyGatewayZoneRequest(request, testZoneKey, "cpa-root", "cpa.w33d.xyz", "internal", now) {
		t.Fatal("wrong gateway zone accepted")
	}
}

func TestUnsafeRequestRequiresExactSameOrigin(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	called := false
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }

	for _, mutate := range []func(*http.Request){
		func(request *http.Request) { request.Header.Del("Origin") },
		func(request *http.Request) { request.Header.Set("Origin", "https://evil.example") },
		func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "same-site") },
	} {
		request := signedRequest(http.MethodPost, "/v0/management/oauth-callback", now)
		mutate(request)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("unexpected status for cross-origin request: %d", response.Code)
		}
	}
	if called {
		t.Fatal("cross-origin request reached upstream")
	}
}

func TestAuthFilesResponseRemovesCredentialMaterial(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"files":[{"id":"auth-1","auth_index":"idx","name":"codex.json","provider":"codex","email":"operator@example.com","path":"/secret/auth/codex.json","account_type":"api_key","account":"sk-secret-value","id_token":{"sub":"private"},"recent_requests":[{"path":"/v1/responses"}],"disabled":false}]}`)
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, signedRequest(http.MethodGet, "/v0/management/auth-files", now))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, secret := range []string{"sk-secret-value", "/secret/auth", "id_token", "recent_requests", "private"} {
		if strings.Contains(body, secret) {
			t.Fatalf("credential material leaked in projected response: %q", secret)
		}
	}
	for _, expected := range []string{"auth-1", "codex.json", "operator@example.com"} {
		if !strings.Contains(body, expected) {
			t.Fatalf("required metadata missing: %q", expected)
		}
	}
}

func TestReadinessUsesLivenessAndPinnedPanelWithoutProviderCredentials(t *testing.T) {
	seen := map[string]int{}
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen[request.URL.Path]++
		switch request.URL.Path {
		case "/healthz", "/management.html":
			writer.WriteHeader(http.StatusOK)
		default:
			writer.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if seen["/healthz"] != 1 || seen["/management.html"] != 1 || seen["/readyz"] != 0 {
		t.Fatalf("unexpected readiness probes: %#v", seen)
	}
}

func TestUpstream5xxMetadataIsRemoved(t *testing.T) {
	now := time.Unix(1_800_000_030, 0)
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Encoding", "br")
		writer.Header().Set("ETag", "secret-etag")
		writer.WriteHeader(http.StatusInternalServerError)
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	handler, err := newProxyHandler(testProxyConfig(upstreamURL), &auditEmitter{})
	if err != nil {
		t.Fatal(err)
	}
	handler.(*proxyServer).now = func() time.Time { return now }
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, signedRequest(http.MethodGet, "/v0/management/auth-files", now))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d", response.Code)
	}
	if response.Header().Get("Content-Encoding") != "" || response.Header().Get("ETag") != "" {
		t.Fatalf("stale upstream metadata leaked: %#v", response.Header())
	}
	if response.Body.String() != `{"error":"CPA management request failed"}` {
		t.Fatalf("unexpected body: %s", response.Body.String())
	}
}
