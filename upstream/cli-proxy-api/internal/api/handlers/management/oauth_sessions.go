package management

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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// oauthSessionTTL must cover device-code flows (xAI ~30m, Kimi ~15m).
	oauthSessionTTL          = 30 * time.Minute
	oauthCompletedSessionTTL = time.Minute
	maxOAuthStateLength      = 128
)

const (
	oauthSessionSourceBuiltin = "builtin"
	oauthSessionSourcePlugin  = "plugin"
)

var (
	errInvalidOAuthState      = errors.New("invalid oauth state")
	errUnsupportedOAuthFlow   = errors.New("unsupported oauth provider")
	errOAuthSessionNotPending = errors.New("oauth session is not pending")
	errOAuthSessionExists     = errors.New("oauth session already exists")
)

type oauthSession struct {
	Provider  string
	Status    string
	Source    string
	Metadata  map[string]any
	Completed bool
	CreatedAt time.Time
	ExpiresAt time.Time
}

type oauthSessionStore struct {
	mu           sync.RWMutex
	ttl          time.Duration
	completedTTL time.Duration
	sessions     map[string]oauthSession
}

func newOAuthSessionStore(ttl time.Duration) *oauthSessionStore {
	if ttl <= 0 {
		ttl = oauthSessionTTL
	}
	completedTTL := oauthCompletedSessionTTL
	if ttl < completedTTL {
		completedTTL = ttl
	}
	return &oauthSessionStore{
		ttl:          ttl,
		completedTTL: completedTTL,
		sessions:     make(map[string]oauthSession),
	}
}

func (s *oauthSessionStore) purgeExpiredLocked(now time.Time) {
	for state, session := range s.sessions {
		if !session.ExpiresAt.IsZero() && now.After(session.ExpiresAt) {
			delete(s.sessions, state)
		}
	}
}

func (s *oauthSessionStore) Register(state, provider string) {
	state = strings.TrimSpace(state)
	provider = strings.ToLower(strings.TrimSpace(provider))
	if state == "" || provider == "" {
		return
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(now)
	s.sessions[state] = oauthSession{
		Provider:  provider,
		Status:    "",
		Source:    oauthSessionSourceBuiltin,
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}
}

func (s *oauthSessionStore) RegisterPlugin(state, provider string, metadata map[string]any) error {
	state = strings.TrimSpace(state)
	provider = strings.ToLower(strings.TrimSpace(provider))
	if state == "" || provider == "" {
		return fmt.Errorf("%w: empty state or provider", errInvalidOAuthState)
	}
	if errState := ValidateOAuthState(state); errState != nil {
		return errState
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(now)
	if _, ok := s.sessions[state]; ok {
		return errOAuthSessionExists
	}
	s.sessions[state] = oauthSession{
		Provider:  provider,
		Status:    "",
		Source:    oauthSessionSourcePlugin,
		Metadata:  cloneOAuthSessionMetadata(metadata),
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}
	return nil
}

func (s *oauthSessionStore) SetError(state, message string) {
	state = strings.TrimSpace(state)
	message = strings.TrimSpace(message)
	if state == "" {
		return
	}
	if message == "" {
		message = "Authentication failed"
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(now)
	session, ok := s.sessions[state]
	if !ok || session.Completed {
		return
	}
	session.Status = message
	session.ExpiresAt = now.Add(s.ttl)
	s.sessions[state] = session
}

func (s *oauthSessionStore) Complete(state string) {
	state = strings.TrimSpace(state)
	if state == "" {
		return
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(now)
	session, ok := s.sessions[state]
	if !ok || session.Completed {
		return
	}
	session.Status = ""
	session.Metadata = nil
	session.Completed = true
	session.ExpiresAt = now.Add(s.completedTTL)
	s.sessions[state] = session
}

func (s *oauthSessionStore) CompleteProvider(provider string, source string) int {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		return 0
	}
	source = strings.TrimSpace(source)
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(now)
	removed := 0
	for state, session := range s.sessions {
		if !session.Completed && strings.EqualFold(session.Provider, provider) && (source == "" || session.Source == source) {
			session.Status = ""
			session.Metadata = nil
			session.Completed = true
			session.ExpiresAt = now.Add(s.completedTTL)
			s.sessions[state] = session
			removed++
		}
	}
	return removed
}

func (s *oauthSessionStore) Get(state string) (oauthSession, bool) {
	state = strings.TrimSpace(state)
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(now)
	session, ok := s.sessions[state]
	session.Metadata = cloneOAuthSessionMetadata(session.Metadata)
	return session, ok
}

func (s *oauthSessionStore) IsPending(state, provider string) bool {
	state = strings.TrimSpace(state)
	provider = strings.ToLower(strings.TrimSpace(provider))
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(now)
	session, ok := s.sessions[state]
	if !ok {
		return false
	}
	if session.Completed || session.Status != "" {
		return false
	}
	if provider == "" {
		return true
	}
	return strings.EqualFold(session.Provider, provider)
}

// Cancel removes a pending OAuth session so background waiters exit without saving credentials.
// Returns true when a pending session was cancelled.
func (s *oauthSessionStore) Cancel(state string) bool {
	state = strings.TrimSpace(state)
	if state == "" {
		return false
	}
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(now)
	session, ok := s.sessions[state]
	if !ok || session.Completed || session.Status != "" {
		return false
	}
	delete(s.sessions, state)
	return true
}

func cloneOAuthSessionMetadata(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

var oauthSessions = newOAuthSessionStore(oauthSessionTTL)

func RegisterOAuthSession(state, provider string) { oauthSessions.Register(state, provider) }

func RegisterPluginOAuthSession(state, provider string, metadata map[string]any) error {
	return oauthSessions.RegisterPlugin(state, provider, metadata)
}

func SetOAuthSessionError(state, message string) { oauthSessions.SetError(state, message) }

func CompleteOAuthSession(state string) { oauthSessions.Complete(state) }

func CompleteOAuthSessionsByProvider(provider string) int {
	return oauthSessions.CompleteProvider(provider, oauthSessionSourceBuiltin)
}

func CompletePluginOAuthSessionsByProvider(provider string) int {
	return oauthSessions.CompleteProvider(provider, oauthSessionSourcePlugin)
}

func GetOAuthSession(state string) (provider string, status string, ok bool) {
	session, ok := oauthSessions.Get(state)
	if !ok || session.Completed {
		return "", "", false
	}
	return session.Provider, session.Status, true
}

func GetOAuthSessionDetails(state string) (provider string, status string, isPlugin bool, metadata map[string]any, completed bool, ok bool) {
	session, ok := oauthSessions.Get(state)
	if !ok {
		return "", "", false, nil, false, false
	}
	return session.Provider, session.Status, session.Source == oauthSessionSourcePlugin, cloneOAuthSessionMetadata(session.Metadata), session.Completed, true
}

func IsOAuthSessionPending(state, provider string) bool {
	return oauthSessions.IsPending(state, provider)
}

// guardOAuthSessionPendingForSave returns errOAuthSessionNotPending when the session
// is no longer pending (cancelled, completed, errored, or expired).
// Call immediately before persisting credentials so a cancel that races with token
// exchange or metadata fetch cannot save credentials for a cancelled flow.
func guardOAuthSessionPendingForSave(state, provider string) error {
	if IsOAuthSessionPending(state, provider) {
		return nil
	}
	return errOAuthSessionNotPending
}

// CancelOAuthSession cancels a pending OAuth session by state.
// Background callback and device-code waiters observe IsOAuthSessionPending as false and exit without saving credentials.
func CancelOAuthSession(state string) bool {
	return oauthSessions.Cancel(state)
}

func oauthSessionErrorWithCause(message string, cause error) string {
	message = strings.TrimSpace(message)
	if message == "" {
		message = "Authentication failed"
	}
	if cause == nil {
		return message
	}
	detail := strings.TrimSpace(cause.Error())
	if detail == "" {
		return message
	}
	return message + ": " + detail
}

func ValidateOAuthState(state string) error {
	trimmed := strings.TrimSpace(state)
	if trimmed == "" {
		return fmt.Errorf("%w: empty", errInvalidOAuthState)
	}
	if len(trimmed) > maxOAuthStateLength {
		return fmt.Errorf("%w: too long", errInvalidOAuthState)
	}
	if strings.Contains(trimmed, "/") || strings.Contains(trimmed, "\\") {
		return fmt.Errorf("%w: contains path separator", errInvalidOAuthState)
	}
	if strings.Contains(trimmed, "..") {
		return fmt.Errorf("%w: contains '..'", errInvalidOAuthState)
	}
	for _, r := range trimmed {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("%w: invalid character", errInvalidOAuthState)
		}
	}
	return nil
}

func NormalizeOAuthProvider(provider string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "anthropic", "claude":
		return "anthropic", nil
	case "codex", "openai":
		return "codex", nil
	case "antigravity", "anti-gravity":
		return "antigravity", nil
	case "xai", "x-ai", "x.ai", "grok":
		return "xai", nil
	default:
		return "", errUnsupportedOAuthFlow
	}
}

func NormalizeOAuthCallbackProvider(provider string) (string, error) {
	if normalized, errNormalize := NormalizeOAuthProvider(provider); errNormalize == nil {
		return normalized, nil
	}
	return NormalizePluginOAuthCallbackProvider(provider)
}

func NormalizePluginOAuthCallbackProvider(provider string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(provider))
	if trimmed == "" {
		return "", errUnsupportedOAuthFlow
	}
	for _, r := range trimmed {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '-':
		default:
			return "", errUnsupportedOAuthFlow
		}
	}
	return trimmed, nil
}

func normalizeOAuthCallbackProviderForPendingSession(provider, state string) (string, error) {
	session, ok := oauthSessions.Get(state)
	if ok && session.Source == oauthSessionSourcePlugin {
		return NormalizePluginOAuthCallbackProvider(provider)
	}
	return NormalizeOAuthCallbackProvider(provider)
}

type oauthCallbackFilePayload struct {
	Code  string `json:"code"`
	State string `json:"state"`
	Error string `json:"error"`
}

func WriteOAuthCallbackFile(authDir, provider, state, code, errorMessage string) (string, error) {
	canonicalProvider, err := NormalizeOAuthCallbackProvider(provider)
	if err != nil {
		return "", err
	}
	return writeOAuthCallbackFile(authDir, canonicalProvider, state, code, errorMessage)
}

func writeOAuthCallbackFile(authDir, canonicalProvider, state, code, errorMessage string) (string, error) {
	if strings.TrimSpace(authDir) == "" {
		return "", fmt.Errorf("auth dir is empty")
	}
	canonicalProvider = strings.TrimSpace(canonicalProvider)
	if canonicalProvider == "" {
		return "", errUnsupportedOAuthFlow
	}
	if err := ValidateOAuthState(state); err != nil {
		return "", err
	}

	fileName := fmt.Sprintf(".oauth-%s-%s.oauth", canonicalProvider, state)
	filePath := filepath.Join(authDir, fileName)
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		return "", fmt.Errorf("create oauth callback dir: %w", err)
	}
	payload := oauthCallbackFilePayload{
		Code:  strings.TrimSpace(code),
		State: strings.TrimSpace(state),
		Error: strings.TrimSpace(errorMessage),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal oauth callback payload: %w", err)
	}
	if err := os.WriteFile(filePath, data, 0o600); err != nil {
		return "", fmt.Errorf("write oauth callback file: %w", err)
	}
	return filePath, nil
}

func WriteOAuthCallbackFileForPendingSession(authDir, provider, state, code, errorMessage string) (string, error) {
	canonicalProvider, err := normalizeOAuthCallbackProviderForPendingSession(provider, state)
	if err != nil {
		return "", err
	}
	if !IsOAuthSessionPending(state, canonicalProvider) {
		return "", errOAuthSessionNotPending
	}
	return writeOAuthCallbackFile(authDir, canonicalProvider, state, code, errorMessage)
}

const (
	oauthCallbackDelegationDomain     = "holdfast.cpa-callback-delegation.v1"
	oauthCallbackSubjectHeader        = "X-CPA-Callback-Subject"
	oauthCallbackStateHeader          = "X-CPA-Callback-State"
	oauthCallbackTimestampHeader      = "X-CPA-Callback-Timestamp"
	oauthCallbackSignatureHeader      = "X-CPA-Callback-Signature"
	oauthCallbackDelegationMaxSkew    = 30 * time.Second
	maxOAuthVerdictResponseBytes      = 64 << 10
	maxOAuthVerdictEvidenceItems      = 64
	maxOAuthVerdictEvidencePathItems  = 8
	maxOAuthVerdictEvidenceFieldBytes = 512
)

type oauthCallbackAuthorizationDecision uint8

const (
	oauthCallbackAuthorizationAllow oauthCallbackAuthorizationDecision = iota
	oauthCallbackAuthorizationDeny
	oauthCallbackAuthorizationIndeterminate
)

type oauthCallbackAuthorizer interface {
	Authorize(context.Context, http.Header, string, string) (oauthCallbackAuthorizationDecision, error)
}

type unavailableOAuthCallbackAuthorizer struct{}

func (unavailableOAuthCallbackAuthorizer) Authorize(context.Context, http.Header, string, string) (oauthCallbackAuthorizationDecision, error) {
	return oauthCallbackAuthorizationIndeterminate, errors.New("OAuth callback authorization is unavailable")
}

var oauthCallbackAuthorizationState = struct {
	sync.RWMutex
	authorizer oauthCallbackAuthorizer
}{authorizer: unavailableOAuthCallbackAuthorizer{}}

func authorizeOAuthCallback(ctx context.Context, headers http.Header, state, provider string) (oauthCallbackAuthorizationDecision, error) {
	oauthCallbackAuthorizationState.RLock()
	authorizer := oauthCallbackAuthorizationState.authorizer
	oauthCallbackAuthorizationState.RUnlock()
	if authorizer == nil {
		return oauthCallbackAuthorizationIndeterminate, errors.New("OAuth callback authorization is unavailable")
	}
	return authorizer.Authorize(ctx, headers, state, provider)
}

func replaceOAuthCallbackAuthorizer(authorizer oauthCallbackAuthorizer) func() {
	if authorizer == nil {
		authorizer = unavailableOAuthCallbackAuthorizer{}
	}
	oauthCallbackAuthorizationState.Lock()
	previous := oauthCallbackAuthorizationState.authorizer
	oauthCallbackAuthorizationState.authorizer = authorizer
	oauthCallbackAuthorizationState.Unlock()
	return func() {
		oauthCallbackAuthorizationState.Lock()
		oauthCallbackAuthorizationState.authorizer = previous
		oauthCallbackAuthorizationState.Unlock()
	}
}

// ConfigureOAuthCallbackAuthorizationFromEnv binds the callback handler to the
// same Verdict v2 decision boundary used by the CPA management sidecar. Invalid
// or missing configuration deliberately leaves a fail-closed authorizer active.
func ConfigureOAuthCallbackAuthorizationFromEnv() error {
	authorizer, err := newVerdictOAuthCallbackAuthorizer(
		strings.TrimSpace(os.Getenv("VERDICT_URL")),
		strings.TrimSpace(os.Getenv("VERDICT_DECISION_TOKEN")),
		os.Getenv("CPA_CALLBACK_DELEGATION_HMAC_KEY"),
	)
	if err != nil {
		replaceOAuthCallbackAuthorizer(unavailableOAuthCallbackAuthorizer{})
		return err
	}
	replaceOAuthCallbackAuthorizer(authorizer)
	return nil
}

type verdictOAuthCallbackAuthorizer struct {
	checkURL      string
	token         string
	delegationKey string
	client        *http.Client
	now           func() time.Time
}

func newVerdictOAuthCallbackAuthorizer(baseURL, token, delegationKey string) (*verdictOAuthCallbackAuthorizer, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("VERDICT_URL must be an absolute http(s) URL without credentials, query, or fragment")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return nil, errors.New("VERDICT_URL must not include a path")
	}
	if token == "" || oauthCallbackContainsControl(token) {
		return nil, errors.New("VERDICT_DECISION_TOKEN is required")
	}
	if !validOAuthCallbackDelegationKey(delegationKey) {
		return nil, errors.New("CPA_CALLBACK_DELEGATION_HMAC_KEY must be printable ASCII and contain at least 32 characters")
	}
	return &verdictOAuthCallbackAuthorizer{
		checkURL:      strings.TrimRight(parsed.String(), "/") + "/api/v2/check",
		token:         token,
		delegationKey: delegationKey,
		client: &http.Client{
			Timeout: 2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now: time.Now,
	}, nil
}

type oauthCallbackPEPResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type oauthCallbackPEPContext struct {
	Zone       string  `json:"zone"`
	MFA        bool    `json:"mfa"`
	IP         *string `json:"ip"`
	RequestID  *string `json:"request_id"`
	BreakGlass bool    `json:"break_glass"`
}

type oauthCallbackPEPCheck struct {
	Subject    string                   `json:"subject"`
	Permission string                   `json:"permission"`
	Resource   oauthCallbackPEPResource `json:"resource"`
	Context    oauthCallbackPEPContext  `json:"context"`
	Risk       string                   `json:"risk"`
}

type oauthSafeVerdictEvidence struct {
	EdgeID          string   `json:"edge_id"`
	SourceGrantID   string   `json:"source_grant_id"`
	Effect          string   `json:"effect"`
	Path            []string `json:"path"`
	ConditionResult *string  `json:"condition_result"`
}

type oauthSafeVerdictBody struct {
	Decision    string                     `json:"decision"`
	Reason      string                     `json:"reason"`
	Epoch       int64                      `json:"epoch"`
	EvaluatedAt int64                      `json:"evaluated_at"`
	DecisionID  string                     `json:"decision_id,omitempty"`
	Evidence    []oauthSafeVerdictEvidence `json:"evidence"`
}

func (a *verdictOAuthCallbackAuthorizer) Authorize(ctx context.Context, headers http.Header, state, provider string) (oauthCallbackAuthorizationDecision, error) {
	subject, err := a.verifyDelegation(headers, state)
	if err != nil {
		return oauthCallbackAuthorizationDeny, err
	}
	checks := []oauthCallbackPEPCheck{
		{
			Subject:    subject,
			Permission: "cpa.oauth.callback",
			Resource:   oauthCallbackPEPResource{Type: "cpa-oauth-session", ID: state},
			Context:    oauthCallbackPEPContext{Zone: "internal"},
			Risk:       "critical",
		},
		{
			Subject:    subject,
			Permission: "cpa.account.create",
			Resource:   oauthCallbackPEPResource{Type: "cpa-account", ID: provider},
			Context:    oauthCallbackPEPContext{Zone: "internal"},
			Risk:       "critical",
		},
	}
	for _, check := range checks {
		decision, errCheck := a.check(ctx, check)
		if errCheck != nil || decision == oauthCallbackAuthorizationIndeterminate {
			if errCheck == nil {
				errCheck = errors.New("Verdict returned Indeterminate")
			}
			return oauthCallbackAuthorizationIndeterminate, errCheck
		}
		if decision == oauthCallbackAuthorizationDeny {
			return oauthCallbackAuthorizationDeny, nil
		}
		if decision != oauthCallbackAuthorizationAllow {
			return oauthCallbackAuthorizationIndeterminate, errors.New("Verdict returned an invalid decision")
		}
	}
	return oauthCallbackAuthorizationAllow, nil
}

func (a *verdictOAuthCallbackAuthorizer) verifyDelegation(headers http.Header, expectedState string) (string, error) {
	subject, ok := exactOAuthCallbackHeader(headers, oauthCallbackSubjectHeader)
	if !ok || !strings.HasPrefix(subject, "user:") || len(subject) <= len("user:") || len(subject) > 256 || !oauthCallbackVisibleASCII(subject) {
		return "", errors.New("callback delegation subject is invalid")
	}
	state, ok := exactOAuthCallbackHeader(headers, oauthCallbackStateHeader)
	if !ok || state != expectedState || ValidateOAuthState(state) != nil {
		return "", errors.New("callback delegation state is invalid")
	}
	timestampRaw, ok := exactOAuthCallbackHeader(headers, oauthCallbackTimestampHeader)
	if !ok {
		return "", errors.New("callback delegation timestamp is invalid")
	}
	timestamp, err := strconv.ParseInt(timestampRaw, 10, 64)
	if err != nil || timestamp <= 0 || strconv.FormatInt(timestamp, 10) != timestampRaw {
		return "", errors.New("callback delegation timestamp is invalid")
	}
	skew := a.now().Sub(time.Unix(timestamp, 0))
	if skew < -oauthCallbackDelegationMaxSkew || skew > oauthCallbackDelegationMaxSkew {
		return "", errors.New("callback delegation is stale")
	}
	signature, ok := exactOAuthCallbackHeader(headers, oauthCallbackSignatureHeader)
	if !ok || signature != strings.ToLower(signature) {
		return "", errors.New("callback delegation signature is invalid")
	}
	provided, err := hex.DecodeString(signature)
	if err != nil || len(provided) != sha256.Size {
		return "", errors.New("callback delegation signature is invalid")
	}
	fields := []string{oauthCallbackDelegationDomain, subject, state, timestampRaw}
	mac := hmac.New(sha256.New, []byte(a.delegationKey))
	_, _ = mac.Write([]byte(strings.Join(fields, "\n")))
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return "", errors.New("callback delegation signature is invalid")
	}
	return subject, nil
}

func exactOAuthCallbackHeader(headers http.Header, name string) (string, bool) {
	values := headers.Values(name)
	if len(values) != 1 {
		return "", false
	}
	value := strings.TrimSpace(values[0])
	return value, value != "" && !oauthCallbackContainsControl(value)
}

func (a *verdictOAuthCallbackAuthorizer) check(ctx context.Context, check oauthCallbackPEPCheck) (oauthCallbackAuthorizationDecision, error) {
	body, err := json.Marshal(check)
	if err != nil {
		return oauthCallbackAuthorizationIndeterminate, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, a.checkURL, bytes.NewReader(body))
	if err != nil {
		return oauthCallbackAuthorizationIndeterminate, err
	}
	request.Header.Set("Authorization", "Bearer "+a.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := a.client.Do(request)
	if err != nil {
		return oauthCallbackAuthorizationIndeterminate, errors.New("Verdict request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusServiceUnavailable {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxOAuthVerdictResponseBytes))
		return oauthCallbackAuthorizationIndeterminate, fmt.Errorf("Verdict returned status %d", response.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxOAuthVerdictResponseBytes+1))
	if err != nil || len(payload) > maxOAuthVerdictResponseBytes {
		return oauthCallbackAuthorizationIndeterminate, errors.New("Verdict response is unavailable")
	}
	return parseOAuthSafeVerdictBody(response.StatusCode, payload)
}

func parseOAuthSafeVerdictBody(status int, payload []byte) (oauthCallbackAuthorizationDecision, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var body oauthSafeVerdictBody
	if err := decoder.Decode(&body); err != nil {
		return oauthCallbackAuthorizationIndeterminate, errors.New("Verdict response is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return oauthCallbackAuthorizationIndeterminate, errors.New("Verdict response contains trailing data")
	}
	if !allowedOAuthVerdictReason(body.Reason) || body.Epoch < 0 || body.EvaluatedAt <= 0 ||
		(body.DecisionID != "" && !boundedOAuthVerdictText(body.DecisionID, 128)) ||
		!validOAuthVerdictDecisionReason(body.Decision, body.Reason) || !validOAuthVerdictEvidence(body.Evidence) ||
		!validOAuthVerdictDecisionEvidence(body.Decision, body.Evidence) {
		return oauthCallbackAuthorizationIndeterminate, errors.New("Verdict response metadata is invalid")
	}
	if status == http.StatusServiceUnavailable {
		if body.Decision != "Indeterminate" {
			return oauthCallbackAuthorizationIndeterminate, errors.New("Verdict 503 response has an invalid decision")
		}
		return oauthCallbackAuthorizationIndeterminate, nil
	}
	switch body.Decision {
	case "Allow":
		return oauthCallbackAuthorizationAllow, nil
	case "Deny":
		return oauthCallbackAuthorizationDeny, nil
	default:
		return oauthCallbackAuthorizationIndeterminate, errors.New("Verdict 200 response has an invalid decision")
	}
}

func allowedOAuthVerdictReason(reason string) bool {
	switch reason {
	case "allow-direct", "allow-userset", "deny-override", "no-grant-path",
		"subject-frozen", "subject-terminated", "mfa-required", "store-unavailable",
		"epoch-inconsistent", "unknown-condition", "malformed-policy":
		return true
	default:
		return false
	}
}

func validOAuthVerdictDecisionReason(decision, reason string) bool {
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

func validOAuthVerdictDecisionEvidence(decision string, evidence []oauthSafeVerdictEvidence) bool {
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

func validOAuthVerdictEvidence(evidence []oauthSafeVerdictEvidence) bool {
	if len(evidence) > maxOAuthVerdictEvidenceItems {
		return false
	}
	for _, item := range evidence {
		if !boundedOAuthVerdictText(item.EdgeID, maxOAuthVerdictEvidenceFieldBytes) ||
			!boundedOAuthVerdictText(item.SourceGrantID, maxOAuthVerdictEvidenceFieldBytes) ||
			(item.Effect != "allow" && item.Effect != "deny") || len(item.Path) > maxOAuthVerdictEvidencePathItems {
			return false
		}
		for _, pathItem := range item.Path {
			if !boundedOAuthVerdictText(pathItem, maxOAuthVerdictEvidenceFieldBytes) {
				return false
			}
		}
		if item.ConditionResult != nil && !boundedOAuthVerdictText(*item.ConditionResult, maxOAuthVerdictEvidenceFieldBytes) {
			return false
		}
	}
	return true
}

func boundedOAuthVerdictText(value string, limit int) bool {
	return value != "" && len(value) <= limit && !oauthCallbackContainsControl(value)
}

func validOAuthCallbackDelegationKey(key string) bool {
	if len(key) < 32 || oauthCallbackContainsControl(key) {
		return false
	}
	for _, character := range key {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func oauthCallbackContainsControl(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

func oauthCallbackVisibleASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}
