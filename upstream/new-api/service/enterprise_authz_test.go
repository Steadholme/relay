package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func enterpriseTestEntry(now time.Time, permission string, effect EnterpriseEffect, risk EnterpriseRisk, selector EnterpriseResourceSelector) map[string]any {
	return map[string]any{
		"permission":        permission,
		"effect":            effect,
		"resource_selector": selector,
		"condition":         nil,
		"risk":              risk,
		"valid_until":       now.Add(2 * time.Minute).Unix(),
		"source_grant_ids":  []string{"grant-1"},
		"evidence": []map[string]any{
			{"source_grant_id": "grant-1", "projection_epoch": int64(7)},
		},
		"policy_epoch": int64(7),
		"generated_at": now.Unix(),
		"expires_at":   now.Add(time.Minute).Unix(),
	}
}

func enterpriseTestEnvelope(now time.Time, entries []map[string]any, capabilities map[string]bool) map[string]any {
	return map[string]any{
		"data": map[string]any{
			"status":       "ready",
			"revision":     "sha256:test-revision",
			"policy_epoch": int64(7),
			"generated_at": now.Unix(),
			"expires_at":   now.Add(time.Minute).Unix(),
			"source":       "access-governance",
			"entries":      entries,
			"capabilities": capabilities,
		},
	}
}

func enterpriseJSONServer(t *testing.T, handler func(http.ResponseWriter, *http.Request)) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(server.Close)
	return server
}

func writeEnterpriseJSON(t *testing.T, writer http.ResponseWriter, value any) {
	t.Helper()
	writer.Header().Set("Content-Type", "application/json")
	require.NoError(t, json.NewEncoder(writer).Encode(value))
}

func newEnterpriseTestClient(t *testing.T, server *httptest.Server, now time.Time) *EnterpriseAuthorityClient {
	t.Helper()
	client, err := newEnterpriseAuthorityClient(server.URL, "test-service-token", time.Second, server.Client(), func() time.Time { return now })
	require.NoError(t, err)
	return client
}

func TestEnterpriseAuthorityUsesCanonicalSubjectAndExactResource(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	permission := "newapi.channel.sensitive-write"
	entries := []map[string]any{
		enterpriseTestEntry(now, permission, EnterpriseEffectAllow, EnterpriseRiskHigh, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "42"}),
		enterpriseTestEntry(now, permission, EnterpriseEffectDeny, EnterpriseRiskHigh, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "99"}),
	}
	entries[1]["source_grant_ids"] = []string{"grant-deny"}
	entries[1]["evidence"] = []map[string]any{{"source_grant_id": "grant-deny", "projection_epoch": int64(7)}}
	var calls atomic.Int32
	server := enterpriseJSONServer(t, func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		require.Equal(t, http.MethodGet, request.Method)
		require.Equal(t, "/internal/v1/capability-snapshots/user:alice", request.URL.EscapedPath())
		require.Equal(t, "Bearer test-service-token", request.Header.Get("Authorization"))
		writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(now, entries, map[string]bool{permission: true}))
	})
	client := newEnterpriseTestClient(t, server, now)

	allow, err := client.authorize(context.Background(), EnterpriseAuthorizationRequest{
		Subject: "user:alice", Permission: permission, Risk: EnterpriseRiskHigh,
		Resource: EnterpriseResource{Type: "channel", ID: "42"},
	})
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionAllow, allow.Decision)

	deny, err := client.authorize(context.Background(), EnterpriseAuthorizationRequest{
		Subject: "user:alice", Permission: permission, Risk: EnterpriseRiskHigh,
		Resource: EnterpriseResource{Type: "channel", ID: "99"},
	})
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionDeny, deny.Decision)

	noGrant, err := client.authorize(context.Background(), EnterpriseAuthorizationRequest{
		Subject: "user:alice", Permission: permission, Risk: EnterpriseRiskHigh,
		Resource: EnterpriseResource{Type: "channel", ID: "77"},
	})
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionDeny, noGrant.Decision)
	require.Equal(t, int32(3), calls.Load(), "different resources must not share a decision cache entry")
}

func TestEnterpriseAuthorityStrictFailures(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	permission := "newapi.channel.read"
	validEntry := enterpriseTestEntry(now, permission, EnterpriseEffectAllow, EnterpriseRiskLow, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "*"})

	tests := []struct {
		name        string
		statusCode  int
		contentType string
		body        func() string
		wantStatus  EnterpriseCapabilityStatus
	}{
		{
			name: "authority unavailable", statusCode: http.StatusServiceUnavailable,
			body: func() string { return `{}` }, wantStatus: EnterpriseCapabilityMissing,
		},
		{
			name: "unknown field", statusCode: http.StatusOK, contentType: "application/json",
			body: func() string {
				value := enterpriseTestEnvelope(now, []map[string]any{validEntry}, map[string]bool{permission: true})
				value["data"].(map[string]any)["unexpected"] = true
				encoded, _ := json.Marshal(value)
				return string(encoded)
			}, wantStatus: EnterpriseCapabilityInvalid,
		},
		{
			name: "mixed epoch", statusCode: http.StatusOK, contentType: "application/json",
			body: func() string {
				entry := enterpriseTestEntry(now, permission, EnterpriseEffectAllow, EnterpriseRiskLow, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "*"})
				entry["policy_epoch"] = int64(6)
				encoded, _ := json.Marshal(enterpriseTestEnvelope(now, []map[string]any{entry}, map[string]bool{permission: true}))
				return string(encoded)
			}, wantStatus: EnterpriseCapabilityInvalid,
		},
		{
			name: "expired snapshot", statusCode: http.StatusOK, contentType: "application/json",
			body: func() string {
				value := enterpriseTestEnvelope(now, []map[string]any{validEntry}, map[string]bool{permission: true})
				data := value["data"].(map[string]any)
				data["generated_at"] = now.Add(-2 * time.Minute).Unix()
				data["expires_at"] = now.Add(-time.Minute).Unix()
				encoded, _ := json.Marshal(value)
				return string(encoded)
			}, wantStatus: EnterpriseCapabilityStale,
		},
		{
			name: "wrong content type", statusCode: http.StatusOK, contentType: "text/plain",
			body: func() string { return `{}` }, wantStatus: EnterpriseCapabilityInvalid,
		},
		{
			name: "trailing json", statusCode: http.StatusOK, contentType: "application/json",
			body: func() string { return `{"data":{}} {}` }, wantStatus: EnterpriseCapabilityInvalid,
		},
		{
			name: "duplicate field", statusCode: http.StatusOK, contentType: "application/json",
			body: func() string {
				return `{"data":{"status":"ready","status":"missing"}}`
			}, wantStatus: EnterpriseCapabilityInvalid,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
				if test.contentType != "" {
					writer.Header().Set("Content-Type", test.contentType)
				}
				writer.WriteHeader(test.statusCode)
				_, _ = writer.Write([]byte(test.body()))
			})
			client := newEnterpriseTestClient(t, server, now)
			_, err := client.fetchSnapshot(context.Background(), "user:alice")
			require.Error(t, err)
			require.Equal(t, test.wantStatus, EnterpriseFailureStatus(err))
		})
	}
}

func TestEnterpriseAuthorityRejectsMissingOrMalformedConditions(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	permission := "newapi.channel.read"
	selector := EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "42"}

	tooDeep := map[string]any{"op": "eq", "field": "mfa", "value": true}
	for range 9 {
		tooDeep = map[string]any{"op": "not", "args": []any{tooDeep}}
	}
	tooDeep["v"] = 1

	tests := []struct {
		name      string
		condition any
		missing   bool
	}{
		{name: "missing condition field", missing: true},
		{name: "unknown operation", condition: map[string]any{"v": 1, "op": "sometimes", "field": "mfa", "value": true}},
		{name: "extra key", condition: map[string]any{"v": 1, "op": "eq", "field": "mfa", "value": true, "unexpected": true}},
		{name: "nested version", condition: map[string]any{"v": 1, "op": "not", "args": []any{map[string]any{"v": 1, "op": "eq", "field": "mfa", "value": true}}}},
		{name: "wrong scalar type", condition: map[string]any{"v": 1, "op": "eq", "field": "mfa", "value": "true"}},
		{name: "invalid time bounds", condition: map[string]any{"v": 1, "op": "between", "field": "evaluated_at", "value": []any{20, 10}}},
		{name: "invalid cidr", condition: map[string]any{"v": 1, "op": "ip_in_cidr", "field": "ip", "value": "not-a-cidr"}},
		{name: "depth limit", condition: tooDeep},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			entry := enterpriseTestEntry(now, permission, EnterpriseEffectAllow, EnterpriseRiskLow, selector)
			if test.missing {
				delete(entry, "condition")
			} else {
				entry["condition"] = test.condition
			}
			server := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
				writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(now, []map[string]any{entry}, map[string]bool{}))
			})
			client := newEnterpriseTestClient(t, server, now)
			_, err := client.fetchSnapshot(context.Background(), "user:alice")
			require.Error(t, err)
			require.Equal(t, EnterpriseCapabilityInvalid, EnterpriseFailureStatus(err))
		})
	}
}

func TestEnterpriseConditionalDecisionsUseTrustedContextAndNeverCache(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	permission := "newapi.channel.sensitive-write"
	entry := enterpriseTestEntry(now, permission, EnterpriseEffectAllow, EnterpriseRiskHigh, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "42"})
	entry["condition"] = map[string]any{
		"v":  1,
		"op": "and",
		"args": []any{
			map[string]any{"op": "eq", "field": "mfa", "value": true},
			map[string]any{"op": "eq", "field": "request_id", "value": "req-1"},
			map[string]any{"op": "ip_in_cidr", "field": "ip", "value": "10.0.0.0/8"},
		},
	}
	var calls atomic.Int32
	server := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(now, []map[string]any{entry}, map[string]bool{}))
	})
	client := newEnterpriseTestClient(t, server, now)
	request := EnterpriseAuthorizationRequest{
		Subject: "user:alice", Permission: permission, Risk: EnterpriseRiskHigh,
		Resource: EnterpriseResource{Type: "channel", ID: "42"},
		Context:  EnterpriseConditionContext{MFA: true, IP: "10.1.2.3", RequestID: "req-1"},
	}

	result, err := client.authorize(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionAllow, result.Decision)

	request.Context.MFA = false
	result, err = client.authorize(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionDeny, result.Decision)
	require.Equal(t, int32(2), calls.Load(), "condition-sensitive decisions must never use the decision cache")
}

func TestEnterpriseEvaluatedAtConditionCannotReplayCachedAllow(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	permission := "newapi.channel.read"
	entry := enterpriseTestEntry(base, permission, EnterpriseEffectAllow, EnterpriseRiskLow, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "42"})
	entry["condition"] = map[string]any{"v": 1, "op": "lt", "field": "evaluated_at", "value": base.Unix() + 1}
	var calls atomic.Int32
	server := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(base, []map[string]any{entry}, map[string]bool{}))
	})
	var nowUnix atomic.Int64
	nowUnix.Store(base.Unix())
	client, err := newEnterpriseAuthorityClient(server.URL, "test-service-token", time.Second, server.Client(), func() time.Time {
		return time.Unix(nowUnix.Load(), 0)
	})
	require.NoError(t, err)
	request := EnterpriseAuthorizationRequest{
		Subject: "user:alice", Permission: permission, Risk: EnterpriseRiskLow,
		Resource: EnterpriseResource{Type: "channel", ID: "42"},
	}

	result, err := client.authorize(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionAllow, result.Decision)

	nowUnix.Store(base.Unix() + 2)
	result, err = client.authorize(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionDeny, result.Decision)
	require.Equal(t, int32(2), calls.Load(), "evaluated_at must be checked against the evaluator clock on every decision")
}

func TestEnterpriseAuthorityTimeoutIsMissingAndNeverLeaksToken(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	server := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		time.Sleep(50 * time.Millisecond)
		writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(now, nil, map[string]bool{}))
	})
	client, err := newEnterpriseAuthorityClient(server.URL, "secret-authority-token", 10*time.Millisecond, server.Client(), func() time.Time { return now })
	require.NoError(t, err)
	_, err = client.fetchSnapshot(context.Background(), "user:alice")
	require.Error(t, err)
	require.Equal(t, EnterpriseCapabilityMissing, EnterpriseFailureStatus(err))
	require.NotContains(t, err.Error(), "secret-authority-token")
}

func TestEnterpriseDecisionCacheIsBoundedByRiskAndCriticalIsFresh(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	permission := "newapi.channel.read"
	entry := enterpriseTestEntry(now, permission, EnterpriseEffectAllow, EnterpriseRiskLow, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "42"})
	var calls atomic.Int32
	server := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(now, []map[string]any{entry}, map[string]bool{permission: true}))
	})
	client := newEnterpriseTestClient(t, server, now)
	request := EnterpriseAuthorizationRequest{
		Subject: "user:alice", Permission: permission, Risk: EnterpriseRiskLow,
		Resource: EnterpriseResource{Type: "channel", ID: "42"},
	}
	_, err := client.authorize(context.Background(), request)
	require.NoError(t, err)
	_, err = client.authorize(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, int32(1), calls.Load())

	criticalPermission := "newapi.channel.secret-read"
	criticalEntry := enterpriseTestEntry(now, criticalPermission, EnterpriseEffectAllow, EnterpriseRiskCritical, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "42"})
	criticalServer := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(now, []map[string]any{criticalEntry}, map[string]bool{criticalPermission: true}))
	})
	criticalClient := newEnterpriseTestClient(t, criticalServer, now)
	criticalRequest := EnterpriseAuthorizationRequest{
		Subject: "user:alice", Permission: criticalPermission, Risk: EnterpriseRiskCritical,
		Resource: EnterpriseResource{Type: "channel", ID: "42"},
	}
	_, err = criticalClient.authorize(context.Background(), criticalRequest)
	require.NoError(t, err)
	_, err = criticalClient.authorize(context.Background(), criticalRequest)
	require.NoError(t, err)
	require.Equal(t, int32(3), calls.Load(), "critical checks must not use the decision cache")
}

func TestEnterpriseProjectionAndAuthBundleRemainExplicitOnFailure(t *testing.T) {
	missing := EnterpriseFailureProjection(newEnterpriseSnapshotError(EnterpriseCapabilityMissing, "authority-unavailable"))
	require.NotNil(t, missing)
	require.Equal(t, EnterpriseCapabilityMissing, missing.Status)
	require.NotNil(t, missing.Capabilities)
	require.Empty(t, missing.Capabilities)

	bundle := AuthBundle{
		AccessToken:       "access",
		TokenType:         "Bearer",
		AuthorizationMode: AuthorizationModeManaged,
		Session:           LoginSessionView{SID: "sid", LoginMethod: "sso:sluice"},
		Enterprise:        missing,
	}
	encoded, err := json.Marshal(bundle)
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"authorization_mode":"managed"`)
	require.Contains(t, string(encoded), `"enterprise":{"status":"missing"`)
	require.Contains(t, string(encoded), `"capabilities":{}`)
	require.NotContains(t, string(encoded), "RefreshToken")
}

func TestCanonicalEnterpriseSubjectDoesNotDoublePrefix(t *testing.T) {
	subject, err := CanonicalEnterpriseSubject("user:alice")
	require.NoError(t, err)
	require.Equal(t, "user:alice", subject)
	subject, err = CanonicalEnterpriseSubject("alice")
	require.NoError(t, err)
	require.Equal(t, "user:alice", subject)
	_, err = CanonicalEnterpriseSubject("user:bad#member")
	require.Error(t, err)
	_, err = CanonicalEnterpriseSubject(strings.Repeat("a", 513))
	require.Error(t, err)
}

func TestEnterpriseResourceAllowsOnlyTypedCollectionWildcard(t *testing.T) {
	t.Parallel()

	assert.True(t, IsValidEnterpriseResource(EnterpriseResource{Type: "channel", ID: "*"}))
	assert.True(t, IsValidEnterpriseResource(EnterpriseResource{Type: "user", ID: "42"}))
	assert.False(t, IsValidEnterpriseResource(EnterpriseResource{Type: "any", ID: "*"}))
	assert.False(t, IsValidEnterpriseResource(EnterpriseResource{Type: "", ID: "*"}))
	assert.False(t, IsValidEnterpriseResource(EnterpriseResource{Type: "https://example.com", ID: "*"}))
	assert.False(t, IsValidEnterpriseResource(EnterpriseResource{Type: "channel", ID: ""}))
	assert.False(t, IsValidEnterpriseResource(EnterpriseResource{Type: "channel", ID: "https://example.com" + string([]byte{0})}))
}

func TestEnterpriseTypedCollectionRequiresMatchingCollectionGrant(t *testing.T) {
	now := time.Unix(1_725_000_000, 0)
	permission := "newapi.channel.read"
	wildcardEntry := enterpriseTestEntry(now, permission, EnterpriseEffectAllow, EnterpriseRiskLow, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "*"})
	wildcardServer := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(now, []map[string]any{wildcardEntry}, map[string]bool{permission: true}))
	})
	wildcardClient := newEnterpriseTestClient(t, wildcardServer, now)
	request := EnterpriseAuthorizationRequest{
		Subject: "user:alice", Permission: permission, Risk: EnterpriseRiskLow,
		Resource: EnterpriseResource{Type: "channel", ID: "*"},
	}
	result, err := wildcardClient.authorize(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionAllow, result.Decision)

	exactEntry := enterpriseTestEntry(now, permission, EnterpriseEffectAllow, EnterpriseRiskLow, EnterpriseResourceSelector{Version: 1, Type: "channel", ID: "42"})
	exactServer := enterpriseJSONServer(t, func(writer http.ResponseWriter, _ *http.Request) {
		writeEnterpriseJSON(t, writer, enterpriseTestEnvelope(now, []map[string]any{exactEntry}, map[string]bool{permission: true}))
	})
	exactClient := newEnterpriseTestClient(t, exactServer, now)
	result, err = exactClient.authorize(context.Background(), request)
	require.NoError(t, err)
	require.Equal(t, EnterpriseDecisionDeny, result.Decision)
}
