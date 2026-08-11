package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
)

const (
	enterpriseSnapshotMaxBytes         = 1 << 20
	enterpriseSnapshotMaxEntries       = 4_096
	enterpriseSnapshotMaxCapabilities  = 4_096
	enterpriseSnapshotMaxSourceGrants  = 64
	enterpriseSnapshotMaxLifetime      = 5 * time.Minute
	enterpriseSnapshotClockSkew        = 30 * time.Second
	enterpriseConditionMaxDepth        = 8
	enterpriseConditionMaxNodes        = 64
	enterpriseDecisionCacheLimit       = 4_096
	enterpriseNegativeDecisionCacheTTL = 5 * time.Second
)

var enterprisePermissionPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*){2}(\.[a-z0-9_-]+)?$`)

type EnterpriseCapabilityStatus string

const (
	EnterpriseCapabilityReady     EnterpriseCapabilityStatus = "ready"
	EnterpriseCapabilityMissing   EnterpriseCapabilityStatus = "missing"
	EnterpriseCapabilityStale     EnterpriseCapabilityStatus = "stale"
	EnterpriseCapabilityInvalid   EnterpriseCapabilityStatus = "invalid"
	EnterpriseCapabilityUnmanaged EnterpriseCapabilityStatus = "unmanaged"
)

type EnterpriseRisk string

const (
	EnterpriseRiskLow      EnterpriseRisk = "low"
	EnterpriseRiskMedium   EnterpriseRisk = "medium"
	EnterpriseRiskHigh     EnterpriseRisk = "high"
	EnterpriseRiskCritical EnterpriseRisk = "critical"
)

type EnterpriseEffect string

const (
	EnterpriseEffectAllow EnterpriseEffect = "allow"
	EnterpriseEffectDeny  EnterpriseEffect = "deny"
)

type EnterpriseResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type EnterpriseResourceSelector struct {
	Version int    `json:"v"`
	Type    string `json:"type"`
	ID      string `json:"id"`
}

type enterpriseConditionOperation uint8

const (
	enterpriseConditionAnd enterpriseConditionOperation = iota + 1
	enterpriseConditionOr
	enterpriseConditionNot
	enterpriseConditionPresent
	enterpriseConditionEqual
	enterpriseConditionNotEqual
	enterpriseConditionIn
	enterpriseConditionLessThan
	enterpriseConditionLessThanOrEqual
	enterpriseConditionGreaterThan
	enterpriseConditionGreaterThanOrEqual
	enterpriseConditionBetween
	enterpriseConditionIPInCIDR
)

type enterpriseConditionField uint8

const (
	enterpriseConditionZone enterpriseConditionField = iota + 1
	enterpriseConditionMFA
	enterpriseConditionIP
	enterpriseConditionRequestID
	enterpriseConditionBreakGlass
	enterpriseConditionEvaluatedAt
)

type enterpriseConditionValueKind uint8

const (
	enterpriseConditionString enterpriseConditionValueKind = iota + 1
	enterpriseConditionBool
	enterpriseConditionInteger
)

type enterpriseConditionValue struct {
	kind        enterpriseConditionValueKind
	stringValue string
	boolValue   bool
	intValue    int64
}

type enterpriseConditionNode struct {
	operation enterpriseConditionOperation
	field     enterpriseConditionField
	value     enterpriseConditionValue
	values    []enterpriseConditionValue
	lower     int64
	upper     int64
	prefix    netip.Prefix
	args      []*enterpriseConditionNode
}

type EnterpriseCapabilityEvidence struct {
	SourceGrantID   string `json:"source_grant_id"`
	ProjectionEpoch int64  `json:"projection_epoch"`
}

type EnterpriseCapabilityEntry struct {
	Permission       string                         `json:"permission"`
	Effect           EnterpriseEffect               `json:"effect"`
	ResourceSelector EnterpriseResourceSelector     `json:"resource_selector"`
	Condition        json.RawMessage                `json:"condition"`
	Risk             EnterpriseRisk                 `json:"risk"`
	ValidUntil       *int64                         `json:"valid_until"`
	SourceGrantIDs   []string                       `json:"source_grant_ids"`
	Evidence         []EnterpriseCapabilityEvidence `json:"evidence"`
	PolicyEpoch      int64                          `json:"policy_epoch"`
	GeneratedAt      int64                          `json:"generated_at"`
	ExpiresAt        int64                          `json:"expires_at"`
	condition        *enterpriseConditionNode       `json:"-"`
}

type EnterpriseCapabilitySnapshot struct {
	Status       EnterpriseCapabilityStatus
	Revision     string
	PolicyEpoch  int64
	GeneratedAt  int64
	ExpiresAt    int64
	Source       string
	Entries      []EnterpriseCapabilityEntry
	Capabilities map[string]bool
}

// EnterpriseCapabilityProjection is the least-disclosure wire DTO consumed by
// the dashboard. Evidence and resource selectors remain server-side.
type EnterpriseCapabilityProjection struct {
	Status       EnterpriseCapabilityStatus `json:"status"`
	Revision     *string                    `json:"revision"`
	PolicyEpoch  *int64                     `json:"policy_epoch"`
	GeneratedAt  *int64                     `json:"generated_at"`
	ExpiresAt    *int64                     `json:"expires_at"`
	Source       *string                    `json:"source"`
	Capabilities map[string]bool            `json:"capabilities"`
}

type EnterpriseAuthorizationDecision string

const (
	EnterpriseDecisionAllow EnterpriseAuthorizationDecision = "allow"
	EnterpriseDecisionDeny  EnterpriseAuthorizationDecision = "deny"
)

type EnterpriseAuthorizationRequest struct {
	Subject    string
	Permission string
	Resource   EnterpriseResource
	Risk       EnterpriseRisk
	Context    EnterpriseConditionContext
}

// EnterpriseConditionContext contains only trusted PEP observations. Empty
// strings are absent. MFA and break-glass remain explicit booleans, while the
// evaluator supplies evaluated_at from its own clock.
type EnterpriseConditionContext struct {
	Zone       string
	MFA        bool
	IP         string
	RequestID  string
	BreakGlass bool
}

type EnterpriseAuthorizationResult struct {
	Decision    EnterpriseAuthorizationDecision
	PolicyEpoch int64
	Revision    string
	ExpiresAt   int64
}

type enterpriseSnapshotEnvelope struct {
	Data enterpriseSnapshotWire `json:"data"`
}

type enterpriseSnapshotWire struct {
	Status       EnterpriseCapabilityStatus  `json:"status"`
	Revision     *string                     `json:"revision"`
	PolicyEpoch  *int64                      `json:"policy_epoch"`
	GeneratedAt  *int64                      `json:"generated_at"`
	ExpiresAt    *int64                      `json:"expires_at"`
	Source       string                      `json:"source"`
	Entries      []EnterpriseCapabilityEntry `json:"entries"`
	Capabilities map[string]bool             `json:"capabilities"`
}

// EnterpriseSnapshotError carries only a stable classification. It never
// includes response bodies, bearer tokens, evidence, or upstream error text.
type EnterpriseSnapshotError struct {
	Status EnterpriseCapabilityStatus
	Reason string
}

func (err *EnterpriseSnapshotError) Error() string {
	if err == nil {
		return "enterprise authorization failed"
	}
	return "enterprise authorization failed: " + err.Reason
}

func newEnterpriseSnapshotError(status EnterpriseCapabilityStatus, reason string) error {
	return &EnterpriseSnapshotError{Status: status, Reason: reason}
}

func EnterpriseFailureStatus(err error) EnterpriseCapabilityStatus {
	if typed, ok := err.(*EnterpriseSnapshotError); ok {
		switch typed.Status {
		case EnterpriseCapabilityMissing, EnterpriseCapabilityStale, EnterpriseCapabilityInvalid:
			return typed.Status
		}
	}
	return EnterpriseCapabilityInvalid
}

func EnterpriseFailureProjection(err error) *EnterpriseCapabilityProjection {
	return &EnterpriseCapabilityProjection{
		Status:       EnterpriseFailureStatus(err),
		Capabilities: map[string]bool{},
	}
}

func IsValidEnterprisePermission(permission string) bool {
	return len(permission) <= 192 && enterprisePermissionPattern.MatchString(permission)
}

func IsValidEnterpriseRisk(risk EnterpriseRisk) bool {
	switch risk {
	case EnterpriseRiskLow, EnterpriseRiskMedium, EnterpriseRiskHigh, EnterpriseRiskCritical:
		return true
	default:
		return false
	}
}

func CanonicalEnterpriseSubject(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n\x00#") {
		return "", fmt.Errorf("invalid enterprise subject")
	}
	if !strings.HasPrefix(raw, "user:") {
		raw = "user:" + raw
	}
	if len(raw) > 512 || raw == "user:" {
		return "", fmt.Errorf("invalid enterprise subject")
	}
	return raw, nil
}

func IsValidEnterpriseResource(resource EnterpriseResource) bool {
	return resource.Type != "any" && isEnterpriseResourceType(resource.Type) && validBoundedIdentifier(resource.ID, 512)
}

func isValidEnterpriseConditionContext(context EnterpriseConditionContext) bool {
	if context.Zone != "" && !validSafeString(context.Zone, 128) {
		return false
	}
	if context.RequestID != "" && !validSafeString(context.RequestID, 256) {
		return false
	}
	if context.IP != "" {
		if !validSafeString(context.IP, 64) {
			return false
		}
		if _, err := netip.ParseAddr(context.IP); err != nil {
			return false
		}
	}
	return true
}

func isEnterpriseResourceType(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for index, character := range []byte(value) {
		if index == 0 {
			if character < 'a' || character > 'z' {
				return false
			}
			continue
		}
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

func validBoundedIdentifier(value string, limit int) bool {
	return value != "" && len(value) <= limit && !strings.ContainsAny(value, "\r\n\x00")
}

type enterpriseDecisionCacheEntry struct {
	result    EnterpriseAuthorizationResult
	expiresAt time.Time
}

type enterpriseSubjectObservation struct {
	epoch    int64
	revision string
}

type EnterpriseAuthorityClient struct {
	baseURL    string
	token      string
	httpClient *http.Client
	now        func() time.Time

	cacheMu      sync.Mutex
	decisions    map[string]enterpriseDecisionCacheEntry
	observations map[string]enterpriseSubjectObservation
}

func newEnterpriseAuthorityClient(baseURL, token string, timeout time.Duration, baseClient *http.Client, now func() time.Time) (*EnterpriseAuthorityClient, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	token = strings.TrimSpace(token)
	if baseURL == "" || token == "" || timeout <= 0 {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityMissing, "authority-not-configured")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "authority-url-invalid")
	}
	if baseClient == nil {
		baseClient = http.DefaultClient
	}
	clientCopy := *baseClient
	clientCopy.Timeout = timeout
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if now == nil {
		now = time.Now
	}
	return &EnterpriseAuthorityClient{
		baseURL:      baseURL,
		token:        token,
		httpClient:   &clientCopy,
		now:          now,
		decisions:    make(map[string]enterpriseDecisionCacheEntry),
		observations: make(map[string]enterpriseSubjectObservation),
	}, nil
}

type enterpriseDefaultClientState struct {
	sync.Mutex
	baseURL string
	token   string
	timeout time.Duration
	client  *EnterpriseAuthorityClient
}

var defaultEnterpriseAuthority enterpriseDefaultClientState

func getEnterpriseAuthorityClient() (*EnterpriseAuthorityClient, error) {
	defaultEnterpriseAuthority.Lock()
	defer defaultEnterpriseAuthority.Unlock()
	if defaultEnterpriseAuthority.client != nil &&
		defaultEnterpriseAuthority.baseURL == common.AccessGovernanceURL &&
		defaultEnterpriseAuthority.token == common.AccessGovernanceServiceToken &&
		defaultEnterpriseAuthority.timeout == common.AccessGovernanceTimeout {
		return defaultEnterpriseAuthority.client, nil
	}
	baseClient := GetHttpClient()
	client, err := newEnterpriseAuthorityClient(
		common.AccessGovernanceURL,
		common.AccessGovernanceServiceToken,
		common.AccessGovernanceTimeout,
		baseClient,
		time.Now,
	)
	if err != nil {
		return nil, err
	}
	defaultEnterpriseAuthority.baseURL = common.AccessGovernanceURL
	defaultEnterpriseAuthority.token = common.AccessGovernanceServiceToken
	defaultEnterpriseAuthority.timeout = common.AccessGovernanceTimeout
	defaultEnterpriseAuthority.client = client
	return client, nil
}

func LoadEnterpriseCapabilityProjection(ctx context.Context, subject string) (*EnterpriseCapabilityProjection, error) {
	client, err := getEnterpriseAuthorityClient()
	if err != nil {
		return nil, err
	}
	snapshot, err := client.fetchSnapshot(ctx, subject)
	if err != nil {
		return nil, err
	}
	if err := client.observeSnapshot(subject, snapshot); err != nil {
		return nil, err
	}
	return snapshot.publicProjection(), nil
}

func CheckEnterprisePermission(ctx context.Context, request EnterpriseAuthorizationRequest) (EnterpriseAuthorizationResult, error) {
	client, err := getEnterpriseAuthorityClient()
	if err != nil {
		return EnterpriseAuthorizationResult{}, err
	}
	return client.authorize(ctx, request)
}

func (client *EnterpriseAuthorityClient) authorize(ctx context.Context, request EnterpriseAuthorizationRequest) (EnterpriseAuthorizationResult, error) {
	canonicalSubject, err := CanonicalEnterpriseSubject(request.Subject)
	if err != nil || canonicalSubject != request.Subject || !IsValidEnterprisePermission(request.Permission) || !IsValidEnterpriseRisk(request.Risk) || !IsValidEnterpriseResource(request.Resource) || !isValidEnterpriseConditionContext(request.Context) {
		return EnterpriseAuthorizationResult{}, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "authorization-request-invalid")
	}
	request.Subject = canonicalSubject
	cacheKey := enterpriseDecisionCacheKey(request)
	if request.Risk != EnterpriseRiskCritical {
		if cached, ok := client.cachedDecision(cacheKey); ok {
			return cached, nil
		}
	}

	snapshot, err := client.fetchSnapshot(ctx, request.Subject)
	if err != nil {
		return EnterpriseAuthorizationResult{}, err
	}
	if err := client.observeSnapshot(request.Subject, snapshot); err != nil {
		return EnterpriseAuthorizationResult{}, err
	}
	result, cacheSafe, err := evaluateEnterpriseSnapshot(snapshot, request, client.now())
	if err != nil {
		return EnterpriseAuthorizationResult{}, err
	}
	if request.Risk != EnterpriseRiskCritical && cacheSafe {
		client.cacheDecision(cacheKey, request.Risk, result)
	}
	return result, nil
}

func (client *EnterpriseAuthorityClient) fetchSnapshot(ctx context.Context, subject string) (*EnterpriseCapabilitySnapshot, error) {
	canonicalSubject, err := CanonicalEnterpriseSubject(subject)
	if err != nil || canonicalSubject != subject {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "subject-invalid")
	}
	requestURL := client.baseURL + "/internal/v1/capability-snapshots/" + url.PathEscape(subject)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "request-invalid")
	}
	request.Header.Set("Authorization", "Bearer "+client.token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "new-api-enterprise-authz/1")

	response, err := client.httpClient.Do(request)
	if err != nil {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityMissing, "authority-unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4_096))
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityMissing, "authority-status")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "content-type-invalid")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, enterpriseSnapshotMaxBytes+1))
	if err != nil {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityMissing, "authority-read-failed")
	}
	if len(body) > enterpriseSnapshotMaxBytes {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "response-too-large")
	}
	if err := rejectDuplicateJSONKeys(body); err != nil {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "response-malformed")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var envelope enterpriseSnapshotEnvelope
	if err := decoder.Decode(&envelope); err != nil {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "response-malformed")
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "response-malformed")
	}
	return validateEnterpriseSnapshot(envelope.Data, client.now())
}

func rejectDuplicateJSONKeys(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := consumeUniqueJSONValue(decoder, 0); err != nil {
		return err
	}
	return ensureJSONEOF(decoder)
}

func consumeUniqueJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return fmt.Errorf("JSON nesting exceeds limit")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		keys := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("JSON object key is invalid")
			}
			if _, duplicate := keys[key]; duplicate {
				return fmt.Errorf("duplicate JSON object key")
			}
			keys[key] = struct{}{}
			if err := consumeUniqueJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return fmt.Errorf("JSON object is not closed")
		}
	case '[':
		for decoder.More() {
			if err := consumeUniqueJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return fmt.Errorf("JSON array is not closed")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter")
	}
	return nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return err
	}
	return nil
}

func validateEnterpriseSnapshot(wire enterpriseSnapshotWire, now time.Time) (*EnterpriseCapabilitySnapshot, error) {
	switch wire.Status {
	case EnterpriseCapabilityMissing:
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityMissing, "snapshot-missing")
	case EnterpriseCapabilityStale:
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityStale, "snapshot-stale")
	case EnterpriseCapabilityInvalid:
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-invalid")
	case EnterpriseCapabilityReady:
		// Continue with the strict ready-state validation below.
	default:
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-status-invalid")
	}
	if wire.Revision == nil || wire.PolicyEpoch == nil || wire.GeneratedAt == nil || wire.ExpiresAt == nil ||
		!validSafeString(*wire.Revision, 256) || *wire.PolicyEpoch <= 0 || !validSafeString(wire.Source, 128) ||
		wire.Entries == nil || wire.Capabilities == nil {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-metadata-invalid")
	}
	nowUnix := now.Unix()
	if *wire.ExpiresAt <= nowUnix {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityStale, "snapshot-expired")
	}
	if *wire.GeneratedAt <= 0 || *wire.ExpiresAt <= *wire.GeneratedAt || *wire.GeneratedAt > now.Add(enterpriseSnapshotClockSkew).Unix() || time.Duration(*wire.ExpiresAt-*wire.GeneratedAt)*time.Second > enterpriseSnapshotMaxLifetime {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-window-invalid")
	}
	if len(wire.Entries) > enterpriseSnapshotMaxEntries || len(wire.Capabilities) > enterpriseSnapshotMaxCapabilities {
		return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-cardinality-invalid")
	}

	allowPermissions := make(map[string]struct{}, len(wire.Entries))
	for index := range wire.Entries {
		entry := &wire.Entries[index]
		if err := validateEnterpriseEntry(entry, *wire.PolicyEpoch, *wire.GeneratedAt, *wire.ExpiresAt, nowUnix); err != nil {
			return nil, err
		}
		if entry.Effect == EnterpriseEffectAllow {
			allowPermissions[entry.Permission] = struct{}{}
		}
	}
	capabilities := make(map[string]bool, len(wire.Capabilities))
	for permission, allowed := range wire.Capabilities {
		if !IsValidEnterprisePermission(permission) {
			return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "capability-invalid")
		}
		if allowed {
			if _, ok := allowPermissions[permission]; !ok {
				return nil, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "capability-without-evidence")
			}
			capabilities[permission] = true
		}
	}
	return &EnterpriseCapabilitySnapshot{
		Status:       EnterpriseCapabilityReady,
		Revision:     *wire.Revision,
		PolicyEpoch:  *wire.PolicyEpoch,
		GeneratedAt:  *wire.GeneratedAt,
		ExpiresAt:    *wire.ExpiresAt,
		Source:       wire.Source,
		Entries:      wire.Entries,
		Capabilities: capabilities,
	}, nil
}

func validateEnterpriseEntry(entry *EnterpriseCapabilityEntry, epoch, generatedAt, expiresAt, now int64) error {
	if entry == nil || !IsValidEnterprisePermission(entry.Permission) || !IsValidEnterpriseRisk(entry.Risk) ||
		(entry.Effect != EnterpriseEffectAllow && entry.Effect != EnterpriseEffectDeny) ||
		entry.PolicyEpoch != epoch || entry.GeneratedAt != generatedAt || entry.ExpiresAt != expiresAt ||
		entry.ExpiresAt <= now || entry.ValidUntil != nil && *entry.ValidUntil <= now ||
		!validateEnterpriseSelector(entry.ResourceSelector) {
		return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-entry-invalid")
	}
	condition, err := compileEnterpriseCondition(entry.Condition)
	if err != nil {
		return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-condition-invalid")
	}
	entry.condition = condition
	if len(entry.SourceGrantIDs) == 0 || len(entry.SourceGrantIDs) > enterpriseSnapshotMaxSourceGrants || len(entry.Evidence) != len(entry.SourceGrantIDs) {
		return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-evidence-invalid")
	}
	sourceGrants := make(map[string]struct{}, len(entry.SourceGrantIDs))
	for _, sourceGrantID := range entry.SourceGrantIDs {
		if !validSafeString(sourceGrantID, 256) {
			return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-source-grant-invalid")
		}
		if _, duplicate := sourceGrants[sourceGrantID]; duplicate {
			return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-source-grant-duplicate")
		}
		sourceGrants[sourceGrantID] = struct{}{}
	}
	seenEvidence := make(map[string]struct{}, len(entry.Evidence))
	for _, evidence := range entry.Evidence {
		if evidence.ProjectionEpoch != epoch {
			return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-epoch-mixed")
		}
		if _, ok := sourceGrants[evidence.SourceGrantID]; !ok {
			return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-evidence-invalid")
		}
		if _, duplicate := seenEvidence[evidence.SourceGrantID]; duplicate {
			return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-evidence-duplicate")
		}
		seenEvidence[evidence.SourceGrantID] = struct{}{}
	}
	return nil
}

func validateEnterpriseSelector(selector EnterpriseResourceSelector) bool {
	if selector.Version != 1 {
		return false
	}
	if selector.Type == "any" {
		return selector.ID == "*"
	}
	return isEnterpriseResourceType(selector.Type) && validBoundedIdentifier(selector.ID, 512)
}

func validSafeString(value string, limit int) bool {
	return strings.TrimSpace(value) == value && validBoundedIdentifier(value, limit)
}

func compileEnterpriseCondition(raw json.RawMessage) (*enterpriseConditionNode, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("condition is missing")
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if common.GetJsonType(trimmed) != "object" {
		return nil, fmt.Errorf("condition root is not an object")
	}
	nodes := 0
	return parseEnterpriseConditionNode(trimmed, true, 0, &nodes)
}

func parseEnterpriseConditionNode(raw json.RawMessage, root bool, depth int, nodes *int) (*enterpriseConditionNode, error) {
	if depth > enterpriseConditionMaxDepth {
		return nil, fmt.Errorf("condition depth exceeds limit")
	}
	*nodes++
	if *nodes > enterpriseConditionMaxNodes {
		return nil, fmt.Errorf("condition node count exceeds limit")
	}
	if common.GetJsonType(raw) != "object" {
		return nil, fmt.Errorf("condition node is not an object")
	}
	var object map[string]json.RawMessage
	if err := common.Unmarshal(raw, &object); err != nil || object == nil {
		return nil, fmt.Errorf("condition node is malformed")
	}
	if root {
		version, err := enterpriseConditionIntegerValue(object["v"])
		if err != nil || version != 1 {
			return nil, fmt.Errorf("condition version is invalid")
		}
	} else if _, exists := object["v"]; exists {
		return nil, fmt.Errorf("nested condition version is forbidden")
	}
	operation, err := enterpriseConditionStringValue(object["op"])
	if err != nil {
		return nil, fmt.Errorf("condition operation is invalid")
	}

	switch operation {
	case "and", "or":
		if !enterpriseConditionExactKeys(object, root, "op", "args") {
			return nil, fmt.Errorf("condition keys are invalid")
		}
		args, err := enterpriseConditionArrayValue(object["args"])
		if err != nil || len(args) == 0 {
			return nil, fmt.Errorf("condition arguments are invalid")
		}
		node := &enterpriseConditionNode{operation: enterpriseConditionAnd, args: make([]*enterpriseConditionNode, 0, len(args))}
		if operation == "or" {
			node.operation = enterpriseConditionOr
		}
		for _, rawArg := range args {
			arg, err := parseEnterpriseConditionNode(rawArg, false, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			node.args = append(node.args, arg)
		}
		return node, nil
	case "not":
		if !enterpriseConditionExactKeys(object, root, "op", "args") {
			return nil, fmt.Errorf("condition keys are invalid")
		}
		args, err := enterpriseConditionArrayValue(object["args"])
		if err != nil || len(args) != 1 {
			return nil, fmt.Errorf("condition arguments are invalid")
		}
		arg, err := parseEnterpriseConditionNode(args[0], false, depth+1, nodes)
		if err != nil {
			return nil, err
		}
		return &enterpriseConditionNode{operation: enterpriseConditionNot, args: []*enterpriseConditionNode{arg}}, nil
	case "present":
		if !enterpriseConditionExactKeys(object, root, "op", "field") {
			return nil, fmt.Errorf("condition keys are invalid")
		}
		field, _, err := enterpriseConditionFieldValue(object["field"])
		if err != nil {
			return nil, err
		}
		return &enterpriseConditionNode{operation: enterpriseConditionPresent, field: field}, nil
	case "eq", "ne":
		if !enterpriseConditionExactKeys(object, root, "op", "field", "value") {
			return nil, fmt.Errorf("condition keys are invalid")
		}
		field, kind, err := enterpriseConditionFieldValue(object["field"])
		if err != nil {
			return nil, err
		}
		value, err := enterpriseConditionScalarValue(object["value"], kind)
		if err != nil {
			return nil, err
		}
		nodeOperation := enterpriseConditionEqual
		if operation == "ne" {
			nodeOperation = enterpriseConditionNotEqual
		}
		return &enterpriseConditionNode{operation: nodeOperation, field: field, value: value}, nil
	case "in":
		if !enterpriseConditionExactKeys(object, root, "op", "field", "value") {
			return nil, fmt.Errorf("condition keys are invalid")
		}
		field, kind, err := enterpriseConditionFieldValue(object["field"])
		if err != nil {
			return nil, err
		}
		rawValues, err := enterpriseConditionArrayValue(object["value"])
		if err != nil || len(rawValues) == 0 {
			return nil, fmt.Errorf("condition values are invalid")
		}
		values := make([]enterpriseConditionValue, 0, len(rawValues))
		for _, rawValue := range rawValues {
			value, err := enterpriseConditionScalarValue(rawValue, kind)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		return &enterpriseConditionNode{operation: enterpriseConditionIn, field: field, values: values}, nil
	case "lt", "le", "gt", "ge":
		if !enterpriseConditionExactKeys(object, root, "op", "field", "value") {
			return nil, fmt.Errorf("condition keys are invalid")
		}
		field, _, err := enterpriseConditionFieldValue(object["field"])
		if err != nil || field != enterpriseConditionEvaluatedAt {
			return nil, fmt.Errorf("condition comparison field is invalid")
		}
		value, err := enterpriseConditionIntegerValue(object["value"])
		if err != nil {
			return nil, err
		}
		operations := map[string]enterpriseConditionOperation{
			"lt": enterpriseConditionLessThan, "le": enterpriseConditionLessThanOrEqual,
			"gt": enterpriseConditionGreaterThan, "ge": enterpriseConditionGreaterThanOrEqual,
		}
		return &enterpriseConditionNode{operation: operations[operation], field: field, value: enterpriseConditionValue{kind: enterpriseConditionInteger, intValue: value}}, nil
	case "between":
		if !enterpriseConditionExactKeys(object, root, "op", "field", "value") {
			return nil, fmt.Errorf("condition keys are invalid")
		}
		field, _, err := enterpriseConditionFieldValue(object["field"])
		if err != nil || field != enterpriseConditionEvaluatedAt {
			return nil, fmt.Errorf("condition between field is invalid")
		}
		bounds, err := enterpriseConditionArrayValue(object["value"])
		if err != nil || len(bounds) != 2 {
			return nil, fmt.Errorf("condition bounds are invalid")
		}
		lower, err := enterpriseConditionIntegerValue(bounds[0])
		if err != nil {
			return nil, err
		}
		upper, err := enterpriseConditionIntegerValue(bounds[1])
		if err != nil || lower > upper {
			return nil, fmt.Errorf("condition bounds are invalid")
		}
		return &enterpriseConditionNode{operation: enterpriseConditionBetween, field: field, lower: lower, upper: upper}, nil
	case "ip_in_cidr":
		if !enterpriseConditionExactKeys(object, root, "op", "field", "value") {
			return nil, fmt.Errorf("condition keys are invalid")
		}
		field, _, err := enterpriseConditionFieldValue(object["field"])
		if err != nil || field != enterpriseConditionIP {
			return nil, fmt.Errorf("condition CIDR field is invalid")
		}
		value, err := enterpriseConditionStringValue(object["value"])
		if err != nil {
			return nil, err
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("condition CIDR is invalid")
		}
		return &enterpriseConditionNode{operation: enterpriseConditionIPInCIDR, field: field, prefix: prefix}, nil
	default:
		return nil, fmt.Errorf("condition operation is unknown")
	}
}

func enterpriseConditionExactKeys(object map[string]json.RawMessage, root bool, keys ...string) bool {
	expected := len(keys)
	if root {
		expected++
		if _, exists := object["v"]; !exists {
			return false
		}
	} else if _, exists := object["v"]; exists {
		return false
	}
	if len(object) != expected {
		return false
	}
	for _, key := range keys {
		if _, exists := object[key]; !exists {
			return false
		}
	}
	return true
}

func enterpriseConditionFieldValue(raw json.RawMessage) (enterpriseConditionField, enterpriseConditionValueKind, error) {
	field, err := enterpriseConditionStringValue(raw)
	if err != nil {
		return 0, 0, fmt.Errorf("condition field is invalid")
	}
	switch field {
	case "zone":
		return enterpriseConditionZone, enterpriseConditionString, nil
	case "mfa":
		return enterpriseConditionMFA, enterpriseConditionBool, nil
	case "ip":
		return enterpriseConditionIP, enterpriseConditionString, nil
	case "request_id":
		return enterpriseConditionRequestID, enterpriseConditionString, nil
	case "break_glass":
		return enterpriseConditionBreakGlass, enterpriseConditionBool, nil
	case "evaluated_at":
		return enterpriseConditionEvaluatedAt, enterpriseConditionInteger, nil
	default:
		return 0, 0, fmt.Errorf("condition field is unknown")
	}
}

func enterpriseConditionScalarValue(raw json.RawMessage, kind enterpriseConditionValueKind) (enterpriseConditionValue, error) {
	value := enterpriseConditionValue{kind: kind}
	var err error
	switch kind {
	case enterpriseConditionString:
		value.stringValue, err = enterpriseConditionStringValue(raw)
	case enterpriseConditionBool:
		value.boolValue, err = enterpriseConditionBoolValue(raw)
	case enterpriseConditionInteger:
		value.intValue, err = enterpriseConditionIntegerValue(raw)
	default:
		err = fmt.Errorf("condition value kind is invalid")
	}
	if err != nil {
		return enterpriseConditionValue{}, fmt.Errorf("condition value is invalid")
	}
	return value, nil
}

func enterpriseConditionStringValue(raw json.RawMessage) (string, error) {
	if common.GetJsonType(raw) != "string" {
		return "", fmt.Errorf("condition value is not a string")
	}
	var value string
	if err := common.Unmarshal(raw, &value); err != nil {
		return "", err
	}
	return value, nil
}

func enterpriseConditionBoolValue(raw json.RawMessage) (bool, error) {
	if common.GetJsonType(raw) != "boolean" {
		return false, fmt.Errorf("condition value is not a boolean")
	}
	var value bool
	if err := common.Unmarshal(raw, &value); err != nil {
		return false, err
	}
	return value, nil
}

func enterpriseConditionIntegerValue(raw json.RawMessage) (int64, error) {
	if common.GetJsonType(raw) != "number" {
		return 0, fmt.Errorf("condition value is not an integer")
	}
	var value int64
	if err := common.Unmarshal(raw, &value); err != nil {
		return 0, err
	}
	return value, nil
}

func enterpriseConditionArrayValue(raw json.RawMessage) ([]json.RawMessage, error) {
	if common.GetJsonType(raw) != "array" {
		return nil, fmt.Errorf("condition value is not an array")
	}
	var values []json.RawMessage
	if err := common.Unmarshal(raw, &values); err != nil {
		return nil, err
	}
	return values, nil
}

func (node *enterpriseConditionNode) evaluate(context EnterpriseConditionContext, evaluatedAt int64) (bool, error) {
	if node == nil {
		return false, fmt.Errorf("condition node is missing")
	}
	switch node.operation {
	case enterpriseConditionAnd:
		matched := true
		for _, arg := range node.args {
			value, err := arg.evaluate(context, evaluatedAt)
			if err != nil {
				return false, err
			}
			matched = matched && value
		}
		return matched, nil
	case enterpriseConditionOr:
		matched := false
		for _, arg := range node.args {
			value, err := arg.evaluate(context, evaluatedAt)
			if err != nil {
				return false, err
			}
			matched = matched || value
		}
		return matched, nil
	case enterpriseConditionNot:
		value, err := node.args[0].evaluate(context, evaluatedAt)
		return !value, err
	case enterpriseConditionPresent:
		_, present, err := enterpriseConditionActualValue(node.field, context, evaluatedAt)
		return present, err
	case enterpriseConditionEqual, enterpriseConditionNotEqual:
		actual, present, err := enterpriseConditionActualValue(node.field, context, evaluatedAt)
		if err != nil {
			return false, err
		}
		equal := present && enterpriseConditionValuesEqual(actual, node.value)
		if node.operation == enterpriseConditionNotEqual {
			return !equal, nil
		}
		return equal, nil
	case enterpriseConditionIn:
		actual, present, err := enterpriseConditionActualValue(node.field, context, evaluatedAt)
		if err != nil || !present {
			return false, err
		}
		for _, expected := range node.values {
			if enterpriseConditionValuesEqual(actual, expected) {
				return true, nil
			}
		}
		return false, nil
	case enterpriseConditionLessThan, enterpriseConditionLessThanOrEqual, enterpriseConditionGreaterThan, enterpriseConditionGreaterThanOrEqual:
		actual, present, err := enterpriseConditionActualValue(node.field, context, evaluatedAt)
		if err != nil || !present || actual.kind != enterpriseConditionInteger {
			return false, fmt.Errorf("condition comparison value is invalid")
		}
		switch node.operation {
		case enterpriseConditionLessThan:
			return actual.intValue < node.value.intValue, nil
		case enterpriseConditionLessThanOrEqual:
			return actual.intValue <= node.value.intValue, nil
		case enterpriseConditionGreaterThan:
			return actual.intValue > node.value.intValue, nil
		default:
			return actual.intValue >= node.value.intValue, nil
		}
	case enterpriseConditionBetween:
		actual, present, err := enterpriseConditionActualValue(node.field, context, evaluatedAt)
		if err != nil || !present || actual.kind != enterpriseConditionInteger {
			return false, fmt.Errorf("condition between value is invalid")
		}
		return actual.intValue >= node.lower && actual.intValue <= node.upper, nil
	case enterpriseConditionIPInCIDR:
		if context.IP == "" {
			return false, nil
		}
		address, err := netip.ParseAddr(context.IP)
		if err != nil {
			return false, err
		}
		return node.prefix.Contains(address), nil
	default:
		return false, fmt.Errorf("condition operation is invalid")
	}
}

func enterpriseConditionActualValue(field enterpriseConditionField, context EnterpriseConditionContext, evaluatedAt int64) (enterpriseConditionValue, bool, error) {
	switch field {
	case enterpriseConditionZone:
		return enterpriseConditionValue{kind: enterpriseConditionString, stringValue: context.Zone}, context.Zone != "", nil
	case enterpriseConditionMFA:
		return enterpriseConditionValue{kind: enterpriseConditionBool, boolValue: context.MFA}, true, nil
	case enterpriseConditionIP:
		return enterpriseConditionValue{kind: enterpriseConditionString, stringValue: context.IP}, context.IP != "", nil
	case enterpriseConditionRequestID:
		return enterpriseConditionValue{kind: enterpriseConditionString, stringValue: context.RequestID}, context.RequestID != "", nil
	case enterpriseConditionBreakGlass:
		return enterpriseConditionValue{kind: enterpriseConditionBool, boolValue: context.BreakGlass}, true, nil
	case enterpriseConditionEvaluatedAt:
		return enterpriseConditionValue{kind: enterpriseConditionInteger, intValue: evaluatedAt}, true, nil
	default:
		return enterpriseConditionValue{}, false, fmt.Errorf("condition field is invalid")
	}
}

func enterpriseConditionValuesEqual(left, right enterpriseConditionValue) bool {
	if left.kind != right.kind {
		return false
	}
	switch left.kind {
	case enterpriseConditionString:
		return left.stringValue == right.stringValue
	case enterpriseConditionBool:
		return left.boolValue == right.boolValue
	case enterpriseConditionInteger:
		return left.intValue == right.intValue
	default:
		return false
	}
}

func evaluateEnterpriseSnapshot(snapshot *EnterpriseCapabilitySnapshot, request EnterpriseAuthorizationRequest, now time.Time) (EnterpriseAuthorizationResult, bool, error) {
	if snapshot == nil || snapshot.Status != EnterpriseCapabilityReady {
		return EnterpriseAuthorizationResult{}, false, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-invalid")
	}
	matchedAllow := false
	matchedDeny := false
	cacheSafe := true
	decisionExpiresAt := snapshot.ExpiresAt
	for _, entry := range snapshot.Entries {
		if entry.Permission != request.Permission {
			continue
		}
		if entry.Risk != request.Risk {
			return EnterpriseAuthorizationResult{}, false, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "permission-risk-mismatch")
		}
		if !enterpriseSelectorMatches(entry.ResourceSelector, request.Resource) {
			continue
		}
		if entry.condition != nil {
			cacheSafe = false
			matched, err := entry.condition.evaluate(request.Context, now.Unix())
			if err != nil {
				return EnterpriseAuthorizationResult{}, false, newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-condition-invalid")
			}
			if !matched {
				continue
			}
		}
		if entry.ValidUntil != nil && *entry.ValidUntil < decisionExpiresAt {
			decisionExpiresAt = *entry.ValidUntil
		}
		if entry.ExpiresAt < decisionExpiresAt {
			decisionExpiresAt = entry.ExpiresAt
		}
		switch entry.Effect {
		case EnterpriseEffectDeny:
			matchedDeny = true
		case EnterpriseEffectAllow:
			matchedAllow = true
		}
	}
	decision := EnterpriseDecisionDeny
	if !matchedDeny && matchedAllow {
		decision = EnterpriseDecisionAllow
	}
	if decisionExpiresAt <= now.Unix() {
		return EnterpriseAuthorizationResult{}, false, newEnterpriseSnapshotError(EnterpriseCapabilityStale, "decision-expired")
	}
	return EnterpriseAuthorizationResult{
		Decision:    decision,
		PolicyEpoch: snapshot.PolicyEpoch,
		Revision:    snapshot.Revision,
		ExpiresAt:   decisionExpiresAt,
	}, cacheSafe, nil
}

func enterpriseSelectorMatches(selector EnterpriseResourceSelector, resource EnterpriseResource) bool {
	if selector.Type == "any" {
		return selector.ID == "*"
	}
	if selector.Type != resource.Type {
		return false
	}
	return selector.ID == "*" || selector.ID == resource.ID
}

func enterpriseDecisionCacheKey(request EnterpriseAuthorizationRequest) string {
	return strings.Join([]string{request.Subject, request.Permission, request.Resource.Type, request.Resource.ID, string(request.Risk)}, "\x00")
}

func (client *EnterpriseAuthorityClient) cachedDecision(key string) (EnterpriseAuthorizationResult, bool) {
	client.cacheMu.Lock()
	defer client.cacheMu.Unlock()
	entry, ok := client.decisions[key]
	if !ok {
		return EnterpriseAuthorizationResult{}, false
	}
	if !client.now().Before(entry.expiresAt) {
		delete(client.decisions, key)
		return EnterpriseAuthorizationResult{}, false
	}
	return entry.result, true
}

func (client *EnterpriseAuthorityClient) cacheDecision(key string, risk EnterpriseRisk, result EnterpriseAuthorizationResult) {
	ttl := enterprisePositiveDecisionTTL(risk)
	if result.Decision == EnterpriseDecisionDeny && (ttl == 0 || ttl > enterpriseNegativeDecisionCacheTTL) {
		ttl = enterpriseNegativeDecisionCacheTTL
	}
	if ttl <= 0 {
		return
	}
	now := client.now()
	expiresAt := now.Add(ttl)
	if authorityExpiry := time.Unix(result.ExpiresAt, 0); authorityExpiry.Before(expiresAt) {
		expiresAt = authorityExpiry
	}
	if !expiresAt.After(now) {
		return
	}
	client.cacheMu.Lock()
	defer client.cacheMu.Unlock()
	client.pruneDecisionCacheLocked(now)
	if len(client.decisions) >= enterpriseDecisionCacheLimit {
		client.decisions = make(map[string]enterpriseDecisionCacheEntry)
	}
	client.decisions[key] = enterpriseDecisionCacheEntry{result: result, expiresAt: expiresAt}
}

func enterprisePositiveDecisionTTL(risk EnterpriseRisk) time.Duration {
	switch risk {
	case EnterpriseRiskLow:
		return 60 * time.Second
	case EnterpriseRiskMedium:
		return 30 * time.Second
	case EnterpriseRiskHigh:
		return 5 * time.Second
	case EnterpriseRiskCritical:
		return 0
	default:
		return 0
	}
}

func (client *EnterpriseAuthorityClient) observeSnapshot(subject string, snapshot *EnterpriseCapabilitySnapshot) error {
	client.cacheMu.Lock()
	defer client.cacheMu.Unlock()
	previous, ok := client.observations[subject]
	if ok {
		if snapshot.PolicyEpoch < previous.epoch {
			return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-epoch-regressed")
		}
		if snapshot.PolicyEpoch == previous.epoch && snapshot.Revision != previous.revision {
			return newEnterpriseSnapshotError(EnterpriseCapabilityInvalid, "snapshot-revision-conflict")
		}
		if snapshot.PolicyEpoch > previous.epoch {
			client.deleteSubjectDecisionsLocked(subject)
		}
	}
	client.observations[subject] = enterpriseSubjectObservation{epoch: snapshot.PolicyEpoch, revision: snapshot.Revision}
	return nil
}

func (client *EnterpriseAuthorityClient) deleteSubjectDecisionsLocked(subject string) {
	prefix := subject + "\x00"
	for key := range client.decisions {
		if strings.HasPrefix(key, prefix) {
			delete(client.decisions, key)
		}
	}
}

func (client *EnterpriseAuthorityClient) pruneDecisionCacheLocked(now time.Time) {
	for key, entry := range client.decisions {
		if !now.Before(entry.expiresAt) {
			delete(client.decisions, key)
		}
	}
}

func (snapshot *EnterpriseCapabilitySnapshot) publicProjection() *EnterpriseCapabilityProjection {
	revision := snapshot.Revision
	policyEpoch := snapshot.PolicyEpoch
	generatedAt := snapshot.GeneratedAt
	expiresAt := snapshot.ExpiresAt
	source := snapshot.Source
	capabilities := make(map[string]bool, len(snapshot.Capabilities))
	for permission, allowed := range snapshot.Capabilities {
		if allowed {
			capabilities[permission] = true
		}
	}
	return &EnterpriseCapabilityProjection{
		Status:       EnterpriseCapabilityReady,
		Revision:     &revision,
		PolicyEpoch:  &policyEpoch,
		GeneratedAt:  &generatedAt,
		ExpiresAt:    &expiresAt,
		Source:       &source,
		Capabilities: capabilities,
	}
}
