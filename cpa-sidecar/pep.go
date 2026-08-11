package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxVerdictResponseBytes   = 64 << 10
	maxVerdictEvidenceItems   = 64
	maxVerdictEvidencePath    = 8
	maxVerdictEvidenceField   = 512
	callbackDelegationDomain  = "holdfast.cpa-callback-delegation.v1"
	callbackDelegationMaxSkew = 30 * time.Second
	callbackSubjectHeader     = "X-CPA-Callback-Subject"
	callbackStateHeader       = "X-CPA-Callback-State"
	callbackTimestampHeader   = "X-CPA-Callback-Timestamp"
	callbackSignatureHeader   = "X-CPA-Callback-Signature"
	maxOAuthCallbackBodyBytes = 1 << 20
	maxOAuthStateBytes        = 128
	collectionResourceID      = "*"
)

var errUnmappedManagementAuthorization = errors.New("management route is not mapped to enterprise authorization")

type PEPDecision uint8

const (
	DecisionAllow PEPDecision = iota
	DecisionDeny
	DecisionIndeterminate
)

type PEPResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type PEPContext struct {
	Zone       string  `json:"zone"`
	MFA        bool    `json:"mfa"`
	IP         *string `json:"ip"`
	RequestID  *string `json:"request_id"`
	BreakGlass bool    `json:"break_glass"`
}

type PEPCheck struct {
	Subject    string      `json:"subject"`
	Permission string      `json:"permission"`
	Resource   PEPResource `json:"resource"`
	Context    PEPContext  `json:"context"`
	Risk       string      `json:"risk"`
}

type PEPResult struct {
	Decision      PEPDecision
	Reason        string
	Epoch         int64
	EvaluatedAt   int64
	DecisionID    string
	SourceGrantID string
}

type PEPChecker interface {
	Check(context.Context, PEPCheck) (PEPResult, error)
}

type verdictPEPClient struct {
	checkURL string
	token    string
	client   *http.Client
}

type safeVerdictEvidence struct {
	EdgeID          string   `json:"edge_id"`
	SourceGrantID   string   `json:"source_grant_id"`
	Effect          string   `json:"effect"`
	Path            []string `json:"path"`
	ConditionResult *string  `json:"condition_result"`
}

type safeVerdictBody struct {
	Decision    string                `json:"decision"`
	Reason      string                `json:"reason"`
	Epoch       int64                 `json:"epoch"`
	EvaluatedAt int64                 `json:"evaluated_at"`
	DecisionID  string                `json:"decision_id,omitempty"`
	Evidence    []safeVerdictEvidence `json:"evidence"`
}

func newVerdictPEPClient(baseURL, token string) (*verdictPEPClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("VERDICT_URL must be an absolute http(s) URL without credentials, query, or fragment")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return nil, fmt.Errorf("VERDICT_URL must not include a path")
	}
	if strings.TrimSpace(token) == "" || containsControl(token) {
		return nil, fmt.Errorf("VERDICT_DECISION_TOKEN is required")
	}
	return &verdictPEPClient{
		checkURL: strings.TrimRight(parsed.String(), "/") + "/api/v2/check",
		token:    strings.TrimSpace(token),
		client: &http.Client{
			Timeout: 2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *verdictPEPClient) Check(ctx context.Context, check PEPCheck) (PEPResult, error) {
	body, err := json.Marshal(check)
	if err != nil {
		return PEPResult{Decision: DecisionIndeterminate}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.checkURL, bytes.NewReader(body))
	if err != nil {
		return PEPResult{Decision: DecisionIndeterminate}, err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return PEPResult{Decision: DecisionIndeterminate}, fmt.Errorf("Verdict request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusServiceUnavailable {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxVerdictResponseBytes))
		return PEPResult{Decision: DecisionIndeterminate}, fmt.Errorf("Verdict returned status %d", response.StatusCode)
	}
	payload, err := readBoundedVerdictBody(response.Body)
	if err != nil {
		return PEPResult{Decision: DecisionIndeterminate}, err
	}
	result, err := parseSafeVerdictBody(response.StatusCode, payload)
	if err != nil {
		return PEPResult{Decision: DecisionIndeterminate}, err
	}
	return result, nil
}

func readBoundedVerdictBody(body io.Reader) ([]byte, error) {
	payload, err := io.ReadAll(io.LimitReader(body, maxVerdictResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read Verdict response: %w", err)
	}
	if len(payload) > maxVerdictResponseBytes {
		return nil, fmt.Errorf("Verdict response is too large")
	}
	return payload, nil
}

func parseSafeVerdictBody(status int, payload []byte) (PEPResult, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var body safeVerdictBody
	if err := decoder.Decode(&body); err != nil {
		return PEPResult{Decision: DecisionIndeterminate}, fmt.Errorf("Verdict response is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return PEPResult{Decision: DecisionIndeterminate}, fmt.Errorf("Verdict response contains trailing data")
	}
	if !allowedVerdictReason(body.Reason) || body.Epoch < 0 || body.EvaluatedAt <= 0 ||
		(body.DecisionID != "" && !boundedSafeText(body.DecisionID, 128)) ||
		!validVerdictDecisionReason(body.Decision, body.Reason) || !validVerdictEvidence(body.Evidence) ||
		!validVerdictDecisionEvidence(body.Decision, body.Evidence) {
		return PEPResult{Decision: DecisionIndeterminate}, fmt.Errorf("Verdict response metadata is invalid")
	}
	result := PEPResult{
		Reason:      body.Reason,
		Epoch:       body.Epoch,
		EvaluatedAt: body.EvaluatedAt,
		DecisionID:  body.DecisionID,
	}
	if len(body.Evidence) > 0 {
		result.SourceGrantID = body.Evidence[0].SourceGrantID
	}
	if status == http.StatusServiceUnavailable {
		if body.Decision != "Indeterminate" {
			return PEPResult{Decision: DecisionIndeterminate}, fmt.Errorf("Verdict 503 response has an invalid decision")
		}
		result.Decision = DecisionIndeterminate
		return result, nil
	}
	switch body.Decision {
	case "Allow":
		result.Decision = DecisionAllow
	case "Deny":
		result.Decision = DecisionDeny
	default:
		return PEPResult{Decision: DecisionIndeterminate}, fmt.Errorf("Verdict 200 response has an invalid decision")
	}
	return result, nil
}

func allowedVerdictReason(reason string) bool {
	switch reason {
	case "allow-direct", "allow-userset", "deny-override", "no-grant-path",
		"subject-frozen", "subject-terminated", "mfa-required", "store-unavailable",
		"epoch-inconsistent", "unknown-condition", "malformed-policy":
		return true
	default:
		return false
	}
}

func validVerdictDecisionReason(decision, reason string) bool {
	switch decision {
	case "Allow":
		return reason == "allow-direct" || reason == "allow-userset"
	case "Deny":
		switch reason {
		case "deny-override", "no-grant-path", "subject-frozen", "subject-terminated", "mfa-required":
			return true
		default:
			return false
		}
	case "Indeterminate":
		switch reason {
		case "store-unavailable", "epoch-inconsistent", "unknown-condition", "malformed-policy":
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func validVerdictDecisionEvidence(decision string, evidence []safeVerdictEvidence) bool {
	switch decision {
	case "Allow":
		for _, item := range evidence {
			if item.Effect != "allow" {
				return false
			}
		}
		return true
	case "Deny":
		return true
	case "Indeterminate":
		return len(evidence) == 0
	default:
		return false
	}
}

func validVerdictEvidence(evidence []safeVerdictEvidence) bool {
	if len(evidence) > maxVerdictEvidenceItems {
		return false
	}
	for _, item := range evidence {
		if !boundedSafeText(item.EdgeID, maxVerdictEvidenceField) ||
			!boundedSafeText(item.SourceGrantID, maxVerdictEvidenceField) ||
			(item.Effect != "allow" && item.Effect != "deny") || len(item.Path) > maxVerdictEvidencePath {
			return false
		}
		for _, pathItem := range item.Path {
			if !boundedSafeText(pathItem, maxVerdictEvidenceField) {
				return false
			}
		}
		if item.ConditionResult != nil && !boundedSafeText(*item.ConditionResult, maxVerdictEvidenceField) {
			return false
		}
	}
	return true
}

func boundedSafeText(value string, limit int) bool {
	return value != "" && len(value) <= limit && !containsControl(value)
}

type managementAuthorization struct {
	checks        []PEPCheck
	callbackState string
}

func resolveManagementAuthorization(request *http.Request, subject, zone string) (managementAuthorization, error) {
	base := func(permission, risk, resourceType, resourceID string) PEPCheck {
		return PEPCheck{
			Subject:    subject,
			Permission: permission,
			Resource:   PEPResource{Type: resourceType, ID: resourceID},
			Context:    PEPContext{Zone: zone},
			Risk:       risk,
		}
	}

	switch {
	case request.Method == http.MethodGet && (request.URL.Path == "/" || request.URL.Path == "/management.html"):
		return managementAuthorization{}, nil
	case request.Method == http.MethodGet && request.URL.Path == "/v0/management/get-auth-status":
		return managementAuthorization{checks: []PEPCheck{base("cpa.account.read", "medium", "cpa-account", collectionResourceID)}}, nil
	case request.Method == http.MethodGet && request.URL.Path == "/v0/management/auth-files":
		return managementAuthorization{checks: []PEPCheck{base("cpa.account.read", "medium", "cpa-account", collectionResourceID)}}, nil
	case request.Method == http.MethodGet && request.URL.Path == "/v0/management/auth-files/models":
		return managementAuthorization{checks: []PEPCheck{base("cpa.account.read", "medium", "cpa-account", collectionResourceID)}}, nil
	case request.Method == http.MethodPatch && request.URL.Path == "/v0/management/auth-files/status":
		var payload authFileStatusRequest
		if err := decodeAndRestoreStrictJSONRequest(request, &payload); err != nil || !isSafeAuthFileName(payload.Name) {
			return managementAuthorization{}, fmt.Errorf("invalid auth-file status resource")
		}
		return managementAuthorization{checks: []PEPCheck{base("cpa.account.disable", "high", "cpa-account", payload.Name)}}, nil
	case request.Method == http.MethodDelete && request.URL.Path == "/v0/management/auth-files":
		var payload authFileDeleteRequest
		if err := decodeAndRestoreStrictJSONRequest(request, &payload); err != nil || len(payload.Names) == 0 || len(payload.Names) > 50 {
			return managementAuthorization{}, fmt.Errorf("invalid auth-file delete resource set")
		}
		checks := make([]PEPCheck, 0, len(payload.Names))
		for _, name := range payload.Names {
			if !isSafeAuthFileName(name) {
				return managementAuthorization{}, fmt.Errorf("invalid auth-file delete resource")
			}
			checks = append(checks, base("cpa.account.delete", "critical", "cpa-account", name))
		}
		return managementAuthorization{checks: checks}, nil
	case request.Method == http.MethodDelete && request.URL.Path == "/v0/management/oauth-session":
		state, err := exactOAuthStateQuery(request.URL)
		if err != nil {
			return managementAuthorization{}, err
		}
		return managementAuthorization{checks: []PEPCheck{base("cpa.account.delete", "critical", "cpa-oauth-session", state)}}, nil
	case request.Method == http.MethodPost && request.URL.Path == "/v0/management/oauth-callback":
		state, err := callbackStateFromRequest(request)
		if err != nil {
			return managementAuthorization{}, err
		}
		return managementAuthorization{callbackState: state}, nil
	case request.Method == http.MethodPost && isOAuthStartPath(request.URL.Path):
		provider := strings.TrimSuffix(strings.TrimPrefix(request.URL.Path, "/v0/management/"), "-auth-url")
		return managementAuthorization{checks: []PEPCheck{base("cpa.oauth.start", "high", "cpa-provider", provider)}}, nil
	case request.Method == http.MethodGet && request.URL.Path == "/v0/management/oauth-model-alias":
		return managementAuthorization{checks: []PEPCheck{base("cpa.model-alias.manage", "high", "cpa-model-alias", collectionResourceID)}}, nil
	case (request.Method == http.MethodPut || request.Method == http.MethodPatch || request.Method == http.MethodDelete) && request.URL.Path == "/v0/management/oauth-model-alias":
		return managementAuthorization{checks: []PEPCheck{base("cpa.model-alias.manage", "high", "cpa-model-alias", collectionResourceID)}}, nil
	case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/v0/management/model-definitions/"):
		channel := strings.TrimPrefix(request.URL.Path, "/v0/management/model-definitions/")
		if !validResourceIdentifier(channel, 128) {
			return managementAuthorization{}, fmt.Errorf("invalid model definition channel")
		}
		return managementAuthorization{checks: []PEPCheck{base("cpa.config.read", "low", "cpa-channel", channel)}}, nil
	case request.Method == http.MethodGet && request.URL.Path == "/v0/management/oauth-excluded-models":
		return managementAuthorization{checks: []PEPCheck{base("cpa.config.read", "low", "cpa-config", "excluded-models")}}, nil
	case (request.Method == http.MethodPut || request.Method == http.MethodPatch || request.Method == http.MethodDelete) && request.URL.Path == "/v0/management/oauth-excluded-models":
		return managementAuthorization{checks: []PEPCheck{base("cpa.config.write", "high", "cpa-config", "excluded-models")}}, nil
	default:
		return managementAuthorization{}, errUnmappedManagementAuthorization
	}
}

func decodeAndRestoreStrictJSONRequest(request *http.Request, destination any) error {
	if err := decodeStrictJSONRequest(request, destination); err != nil {
		return err
	}
	return replaceJSONRequestBody(request, destination)
}

func exactOAuthStateQuery(requestURL *url.URL) (string, error) {
	values := requestURL.Query()
	if len(values) != 1 {
		return "", fmt.Errorf("oauth-session requires only state")
	}
	states, ok := values["state"]
	if !ok || len(states) != 1 {
		return "", fmt.Errorf("oauth-session requires exactly one state")
	}
	state := strings.TrimSpace(states[0])
	if !validOAuthState(state) {
		return "", fmt.Errorf("oauth-session state is invalid")
	}
	return state, nil
}

type oauthCallbackBody struct {
	Provider    string `json:"provider"`
	RedirectURL string `json:"redirect_url"`
	Code        string `json:"code"`
	State       string `json:"state"`
	Error       string `json:"error"`
}

func callbackStateFromRequest(request *http.Request) (string, error) {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || request.Body == nil {
		return "", fmt.Errorf("oauth callback body must be JSON")
	}
	payload, err := io.ReadAll(io.LimitReader(request.Body, maxOAuthCallbackBodyBytes+1))
	if err != nil || len(payload) > maxOAuthCallbackBodyBytes {
		return "", fmt.Errorf("oauth callback body is invalid")
	}
	request.Body = io.NopCloser(bytes.NewReader(payload))
	request.ContentLength = int64(len(payload))
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var body oauthCallbackBody
	if err = decoder.Decode(&body); err != nil {
		return "", fmt.Errorf("oauth callback body is invalid")
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return "", fmt.Errorf("oauth callback body has trailing data")
	}
	state := strings.TrimSpace(body.State)
	if state == "" && strings.TrimSpace(body.RedirectURL) != "" {
		redirectURL, errParse := url.Parse(strings.TrimSpace(body.RedirectURL))
		if errParse != nil {
			return "", fmt.Errorf("oauth callback redirect URL is invalid")
		}
		state = strings.TrimSpace(redirectURL.Query().Get("state"))
	}
	if !validOAuthState(state) {
		return "", fmt.Errorf("oauth callback state is invalid")
	}
	return state, nil
}

func validOAuthState(state string) bool {
	if state == "" || len(state) > maxOAuthStateBytes || strings.Contains(state, "..") {
		return false
	}
	for _, character := range state {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '-' || character == '_' || character == '.':
		default:
			return false
		}
	}
	return true
}

func validResourceIdentifier(value string, limit int) bool {
	if value == "" || len(value) > limit || containsControl(value) {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' && character != '.' {
			return false
		}
	}
	return true
}

func isOAuthStartPath(requestPath string) bool {
	switch requestPath {
	case "/v0/management/anthropic-auth-url", "/v0/management/codex-auth-url",
		"/v0/management/antigravity-auth-url", "/v0/management/kimi-auth-url",
		"/v0/management/xai-auth-url":
		return true
	default:
		return false
	}
}

func canonicalHumanSubject(subject string) (string, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" || len(subject) > 256 || containsControl(subject) || !isVisibleASCII(subject) {
		return "", fmt.Errorf("gateway subject is invalid")
	}
	if strings.HasPrefix(subject, "user:") {
		if len(subject) == len("user:") {
			return "", fmt.Errorf("gateway subject is invalid")
		}
		return subject, nil
	}
	return "user:" + subject, nil
}

func enforcePEPChecks(ctx context.Context, checker PEPChecker, checks []PEPCheck) (PEPDecision, error) {
	if checker == nil {
		return DecisionIndeterminate, fmt.Errorf("CPA PEP is not configured")
	}
	decision := DecisionAllow
	var firstErr error
	for _, check := range checks {
		result, err := checker.Check(ctx, check)
		if err != nil || result.Decision == DecisionIndeterminate {
			if decision != DecisionDeny {
				decision = DecisionIndeterminate
			}
			if firstErr == nil {
				if err != nil {
					firstErr = err
				} else {
					firstErr = fmt.Errorf("Verdict returned Indeterminate")
				}
			}
			continue
		}
		if result.Decision == DecisionDeny {
			decision = DecisionDeny
			continue
		}
		if result.Decision != DecisionAllow {
			if decision != DecisionDeny {
				decision = DecisionIndeterminate
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("Verdict returned an unknown decision")
			}
		}
	}
	return decision, firstErr
}

type callbackDelegation struct {
	Subject   string
	State     string
	Timestamp int64
	Signature string
}

type callbackDelegationContextKey struct{}

func newCallbackDelegation(subject, state, key string, now time.Time) (callbackDelegation, error) {
	if !validCallbackDelegationKey(key) || !validOAuthState(state) {
		return callbackDelegation{}, fmt.Errorf("callback delegation configuration is invalid")
	}
	timestamp := now.Unix()
	fields := []string{callbackDelegationDomain, subject, state, strconv.FormatInt(timestamp, 10)}
	for _, field := range fields {
		if field == "" || containsControl(field) {
			return callbackDelegation{}, fmt.Errorf("callback delegation field is invalid")
		}
	}
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(strings.Join(fields, "\n")))
	return callbackDelegation{
		Subject:   subject,
		State:     state,
		Timestamp: timestamp,
		Signature: hex.EncodeToString(mac.Sum(nil)),
	}, nil
}

func validCallbackDelegationKey(key string) bool {
	if len(key) < 32 || containsControl(key) {
		return false
	}
	for _, character := range key {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func injectCallbackDelegation(request *http.Request) {
	stripCallbackDelegationHeaders(request.Header)
	delegation, ok := request.Context().Value(callbackDelegationContextKey{}).(callbackDelegation)
	if !ok {
		return
	}
	request.Header.Set(callbackSubjectHeader, delegation.Subject)
	request.Header.Set(callbackStateHeader, delegation.State)
	request.Header.Set(callbackTimestampHeader, strconv.FormatInt(delegation.Timestamp, 10))
	request.Header.Set(callbackSignatureHeader, delegation.Signature)
}

func stripCallbackDelegationHeaders(header http.Header) {
	for _, name := range []string{callbackSubjectHeader, callbackStateHeader, callbackTimestampHeader, callbackSignatureHeader} {
		header.Del(name)
	}
}
