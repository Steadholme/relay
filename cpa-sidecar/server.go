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
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	defaultCSP           = "default-src 'none'; script-src 'sha256-Ht5GaG51hN68+5Ag5mKAg7cFQzjWMwNH5LFKmCD8b1Y='; style-src-elem 'sha256-WL9eswYHkLb5fANAyn9PxaOtNQ0ZM2IaI6ZVQBYhGuI='; style-src-attr 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'"
	zoneSignatureDomain  = "holdfast.gateway-zone.v1"
	authorizationVersion = "v1"
	authorizationMaxSkew = 90 * time.Second
)

type configError struct {
	message string
}

func (e *configError) Error() string { return e.message }

type proxyConfig struct {
	listenAddr         string
	upstream           *url.URL
	gatewayHMACKey     string
	zoneHMACKey        string
	authzHMACKey       string
	authzV2Keys        authzContextV2Keyring
	callbackHMACKey    string
	verdictURL         string
	verdictToken       string
	managementSecret   string
	requiredPermission string
	requiredObject     string
	requiredRisk       string
	consoleOrigin      *url.URL
	gatewayRoute       string
	gatewayZone        string
	csp                string
	audit              auditConfig
	pep                PEPChecker
}

func configFromEnv() (proxyConfig, error) {
	upstreamRaw := envOrDefault("CPA_UPSTREAM", "http://relay-cpa:8317")
	upstream, err := url.Parse(upstreamRaw)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" || upstream.User != nil || upstream.RawQuery != "" || upstream.Fragment != "" {
		return proxyConfig{}, &configError{message: "CPA_UPSTREAM must be an absolute http(s) URL without credentials, query, or fragment"}
	}
	if upstream.Path != "" && upstream.Path != "/" {
		return proxyConfig{}, &configError{message: "CPA_UPSTREAM must not include a path"}
	}
	upstream.Path = ""

	gatewayKey := strings.TrimSpace(os.Getenv("GATEWAY_HMAC_KEY"))
	if len(gatewayKey) < 32 {
		return proxyConfig{}, &configError{message: "GATEWAY_HMAC_KEY must contain at least 32 characters"}
	}
	zoneKey := strings.TrimSpace(os.Getenv("GATEWAY_ZONE_HMAC_KEY"))
	if len(zoneKey) < 32 {
		return proxyConfig{}, &configError{message: "GATEWAY_ZONE_HMAC_KEY must contain at least 32 characters"}
	}
	authzKey := strings.TrimSpace(os.Getenv("GATEWAY_AUTHZ_HMAC_KEY"))
	if len(authzKey) < 32 {
		return proxyConfig{}, &configError{message: "GATEWAY_AUTHZ_HMAC_KEY must contain at least 32 characters"}
	}
	if authzKey == gatewayKey || authzKey == zoneKey || gatewayKey == zoneKey {
		return proxyConfig{}, &configError{message: "gateway identity, zone, and authorization keys must be distinct"}
	}
	authzV2Keys := authzContextV2Keyring{
		Current: authzContextV2Key{
			KID: os.Getenv("GATEWAY_AUTHZ_CTX_V2_HMAC_KID_CURRENT"),
			Key: os.Getenv("GATEWAY_AUTHZ_CTX_V2_HMAC_KEY_CURRENT"),
		},
		Previous: authzContextV2Key{
			KID: os.Getenv("GATEWAY_AUTHZ_CTX_V2_HMAC_KID_PREVIOUS"),
			Key: os.Getenv("GATEWAY_AUTHZ_CTX_V2_HMAC_KEY_PREVIOUS"),
		},
	}
	if err = authzV2Keys.validate(); err != nil {
		return proxyConfig{}, &configError{message: err.Error()}
	}
	for _, key := range []string{authzV2Keys.Current.Key, authzV2Keys.Previous.Key} {
		if key != "" && (key == gatewayKey || key == zoneKey || key == authzKey) {
			return proxyConfig{}, &configError{message: "authorization-context v2 keys must be distinct from legacy gateway keys"}
		}
	}
	managementSecret := strings.TrimSpace(os.Getenv("CPA_MANAGEMENT_SECRET"))
	if len(managementSecret) < 32 {
		return proxyConfig{}, &configError{message: "CPA_MANAGEMENT_SECRET must contain at least 32 characters"}
	}
	managementSecretBcrypt := strings.TrimSpace(os.Getenv("CPA_MANAGEMENT_SECRET_BCRYPT"))
	bcryptCost, bcryptCostErr := bcrypt.Cost([]byte(managementSecretBcrypt))
	if bcryptCostErr != nil || bcryptCost < 10 || bcryptCost > 14 || bcrypt.CompareHashAndPassword([]byte(managementSecretBcrypt), []byte(managementSecret)) != nil {
		return proxyConfig{}, &configError{message: "CPA management credential pair is invalid"}
	}
	callbackHMACKey := os.Getenv("CPA_CALLBACK_DELEGATION_HMAC_KEY")
	if !validCallbackDelegationKey(callbackHMACKey) {
		return proxyConfig{}, &configError{message: "CPA_CALLBACK_DELEGATION_HMAC_KEY must be printable ASCII and contain at least 32 characters"}
	}
	if callbackHMACKey == gatewayKey || callbackHMACKey == zoneKey || callbackHMACKey == authzKey || callbackHMACKey == managementSecret {
		return proxyConfig{}, &configError{message: "CPA callback delegation key must be distinct from other gateway and management keys"}
	}
	if callbackHMACKey == authzV2Keys.Current.Key || (authzV2Keys.Previous.Key != "" && callbackHMACKey == authzV2Keys.Previous.Key) ||
		managementSecret == authzV2Keys.Current.Key || (authzV2Keys.Previous.Key != "" && managementSecret == authzV2Keys.Previous.Key) {
		return proxyConfig{}, &configError{message: "CPA callback, management, and authorization-context v2 keys must be distinct"}
	}
	verdictURL := strings.TrimSpace(os.Getenv("VERDICT_URL"))
	verdictToken := strings.TrimSpace(os.Getenv("VERDICT_DECISION_TOKEN"))
	if _, err = newVerdictPEPClient(verdictURL, verdictToken); err != nil {
		return proxyConfig{}, &configError{message: err.Error()}
	}

	consoleOriginRaw := envOrDefault("CPA_CONSOLE_ORIGIN", "https://cpa.w33d.xyz")
	consoleOrigin, err := url.Parse(consoleOriginRaw)
	if err != nil || consoleOrigin.Scheme != "https" || consoleOrigin.Host == "" || consoleOrigin.User != nil || consoleOrigin.Path != "" || consoleOrigin.RawQuery != "" || consoleOrigin.Fragment != "" {
		return proxyConfig{}, &configError{message: "CPA_CONSOLE_ORIGIN must be an https origin without credentials, path, query, or fragment"}
	}

	gatewayRoute := envOrDefault("CPA_GATEWAY_ROUTE", "cpa-root")
	requiredPermission := envOrDefault("CPA_REQUIRED_PERMISSION", "cpa.console.enter")
	requiredObject := envOrDefault("CPA_REQUIRED_OBJECT", "route:"+gatewayRoute)
	requiredRisk := envOrDefault("CPA_REQUIRED_RISK", "critical")
	if !validPermissionKey(requiredPermission) || !validAuthorizationObject(requiredObject) || !validPEPRisk(requiredRisk) {
		return proxyConfig{}, &configError{message: "CPA enterprise authorization requirement is invalid"}
	}

	return proxyConfig{
		listenAddr:         envOrDefault("CPA_SIDECAR_ADDR", ":8318"),
		upstream:           upstream,
		gatewayHMACKey:     gatewayKey,
		zoneHMACKey:        zoneKey,
		authzHMACKey:       authzKey,
		authzV2Keys:        authzV2Keys,
		callbackHMACKey:    callbackHMACKey,
		verdictURL:         verdictURL,
		verdictToken:       verdictToken,
		managementSecret:   managementSecret,
		requiredPermission: requiredPermission,
		requiredObject:     requiredObject,
		requiredRisk:       requiredRisk,
		consoleOrigin:      consoleOrigin,
		gatewayRoute:       gatewayRoute,
		gatewayZone:        envOrDefault("CPA_GATEWAY_ZONE", "internal"),
		csp:                envOrDefault("CPA_CONSOLE_CSP", defaultCSP),
		audit: auditConfig{
			enabled: envEnabled("AUDIT_ENABLED"),
			url:     strings.TrimSpace(os.Getenv("WATCHTOWER_URL")),
			token:   strings.TrimSpace(os.Getenv("AUDIT_INGEST_TOKEN")),
		},
	}, nil
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func envEnabled(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "on", "true", "yes":
		return true
	default:
		return false
	}
}

type proxyServer struct {
	cfg       proxyConfig
	proxy     *httputil.ReverseProxy
	pep       PEPChecker
	auditor   *auditEmitter
	readyHTTP *http.Client
	now       func() time.Time
}

func newProxyHandler(cfg proxyConfig, auditor *auditEmitter) (http.Handler, error) {
	if cfg.upstream == nil {
		return nil, &configError{message: "CPA upstream is required"}
	}
	if cfg.consoleOrigin == nil || cfg.consoleOrigin.Scheme != "https" || cfg.consoleOrigin.Host == "" {
		return nil, &configError{message: "CPA console origin is required"}
	}
	if cfg.zoneHMACKey == "" || cfg.authzHMACKey == "" || cfg.gatewayRoute == "" || cfg.gatewayZone == "" || cfg.requiredPermission == "" || cfg.requiredObject == "" {
		return nil, &configError{message: "CPA gateway attestation configuration is required"}
	}
	if err := cfg.authzV2Keys.validate(); err != nil || !validPEPRisk(cfg.requiredRisk) {
		return nil, &configError{message: "CPA authorization-context v2 configuration is required"}
	}
	if !validCallbackDelegationKey(cfg.callbackHMACKey) {
		return nil, &configError{message: "CPA callback delegation configuration is required"}
	}
	checker := cfg.pep
	if checker == nil {
		var err error
		checker, err = newVerdictPEPClient(cfg.verdictURL, cfg.verdictToken)
		if err != nil {
			return nil, &configError{message: err.Error()}
		}
	}
	server := &proxyServer{
		cfg:     cfg,
		pep:     checker,
		auditor: auditor,
		readyHTTP: &http.Client{
			Timeout:       2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now,
	}
	server.proxy = &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(cfg.upstream)
			request.Out.Host = cfg.upstream.Host
			stripUntrustedHeaders(request.Out.Header)
			injectCallbackDelegation(request.Out)
			if requiresManagementSecret(request.Out.URL.Path) {
				request.Out.Header.Set("Authorization", "Bearer "+cfg.managementSecret)
			}
		},
		ModifyResponse: server.secureResponse,
		ErrorHandler: func(writer http.ResponseWriter, _ *http.Request, _ error) {
			writeJSONError(writer, http.StatusBadGateway, "CPA management service unavailable")
		},
	}
	return server, nil
}

func (s *proxyServer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path == "/healthz" {
		if request.Method != http.MethodGet {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, "ok\n")
		return
	}
	if request.URL.Path == "/readyz" {
		s.handleReady(writer, request)
		return
	}

	actor, identityOK := verifyGatewayIdentity(request, s.cfg.gatewayHMACKey, s.now())
	zoneOK := verifyGatewayZoneRequest(request, s.cfg.zoneHMACKey, s.cfg.gatewayRoute, s.cfg.consoleOrigin.Host, s.cfg.gatewayZone, s.now())
	authorizationOK := verifyGatewayAuthorization(request, s.cfg.authzHMACKey, s.cfg.requiredPermission, s.cfg.requiredObject, s.now())
	if !identityOK || !zoneOK || !authorizationOK || request.Host != s.cfg.consoleOrigin.Host {
		auditActor := "unknown"
		if identityOK {
			auditActor = actor
		}
		s.audit(auditActor, request.Method, "denied", http.StatusForbidden)
		writeJSONError(writer, http.StatusForbidden, "forbidden")
		return
	}
	canonicalSubject, err := canonicalHumanSubject(actor)
	if err != nil {
		s.audit(actor, request.Method, "denied", http.StatusForbidden)
		writeJSONError(writer, http.StatusForbidden, "forbidden")
		return
	}
	resourceType, resourceID, resourceOK := strings.Cut(s.cfg.requiredObject, ":")
	if !resourceOK {
		writer.Header().Set("Retry-After", "5")
		s.audit(actor, request.Method, "denied", http.StatusServiceUnavailable)
		writeJSONError(writer, http.StatusServiceUnavailable, "authorization unavailable")
		return
	}
	v2Result := verifyEntryAuthorizationContextV2(request, s.cfg.authzV2Keys, authzContextV2Binding{
		Subject: canonicalSubject, Route: s.cfg.gatewayRoute, Audience: s.cfg.consoleOrigin.Host,
		Zone: s.cfg.gatewayZone, Permission: s.cfg.requiredPermission, ResourceType: resourceType,
		ResourceID: resourceID, Risk: s.cfg.requiredRisk,
	}, s.now())
	switch v2Result {
	case authzContextV2Allow:
	case authzContextV2Invalid:
		s.audit(actor, request.Method, "denied", http.StatusForbidden)
		writeJSONError(writer, http.StatusForbidden, "forbidden")
		return
	default:
		writer.Header().Set("Retry-After", "5")
		s.audit(actor, request.Method, "denied", http.StatusServiceUnavailable)
		writeJSONError(writer, http.StatusServiceUnavailable, "authorization unavailable")
		return
	}
	if isUnsafeMethod(request.Method) && !isSameOriginRequest(request, s.cfg.consoleOrigin.String()) {
		s.audit(actor, request.Method, "csrf-denied", http.StatusForbidden)
		writeJSONError(writer, http.StatusForbidden, "forbidden")
		return
	}
	if isOAuthStartRequest(request.Method, request.URL.Path) && request.Header.Get("Sec-Fetch-Site") != "same-origin" {
		s.audit(actor, request.Method, "csrf-denied", http.StatusForbidden)
		writeJSONError(writer, http.StatusForbidden, "forbidden")
		return
	}

	if request.URL.Path == "/" {
		if request.Method != http.MethodGet {
			s.audit(actor, request.Method, "root", http.StatusMethodNotAllowed)
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		s.audit(actor, request.Method, "root", http.StatusTemporaryRedirect)
		http.Redirect(writer, request, "/management.html", http.StatusTemporaryRedirect)
		return
	}
	if !isAllowedManagementRequest(request.Method, request.URL.Path, request.URL.RawPath) {
		s.audit(actor, request.Method, "denied", http.StatusNotFound)
		writeJSONError(writer, http.StatusNotFound, "not found")
		return
	}
	if request.ContentLength > 1<<20 {
		s.audit(actor, request.Method, auditTarget(request.URL.Path), http.StatusRequestEntityTooLarge)
		writeJSONError(writer, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	if request.Body != nil {
		request.Body = http.MaxBytesReader(writer, request.Body, 1<<20)
	}
	if err := constrainManagementMutation(request); err != nil {
		s.audit(actor, request.Method, auditTarget(request.URL.Path), http.StatusBadRequest)
		writeJSONError(writer, http.StatusBadRequest, "invalid request")
		return
	}
	authorization, err := resolveManagementAuthorization(request, canonicalSubject, s.cfg.gatewayZone)
	if err != nil {
		status := http.StatusBadRequest
		message := "invalid request"
		if errors.Is(err, errUnmappedManagementAuthorization) {
			status = http.StatusServiceUnavailable
			message = "authorization unavailable"
			writer.Header().Set("Retry-After", "5")
		}
		s.audit(actor, request.Method, auditTarget(request.URL.Path), status)
		writeJSONError(writer, status, message)
		return
	}
	decision, err := enforcePEPChecks(request.Context(), s.pep, authorization.checks)
	if err != nil && decision != DecisionDeny {
		writer.Header().Set("Retry-After", "5")
		s.audit(actor, request.Method, auditTarget(request.URL.Path), http.StatusServiceUnavailable)
		writeJSONError(writer, http.StatusServiceUnavailable, "authorization unavailable")
		return
	}
	if decision == DecisionDeny {
		s.audit(actor, request.Method, auditTarget(request.URL.Path), http.StatusForbidden)
		writeJSONError(writer, http.StatusForbidden, "forbidden")
		return
	}
	if decision != DecisionAllow {
		writer.Header().Set("Retry-After", "5")
		s.audit(actor, request.Method, auditTarget(request.URL.Path), http.StatusServiceUnavailable)
		writeJSONError(writer, http.StatusServiceUnavailable, "authorization unavailable")
		return
	}
	if authorization.callbackState != "" {
		delegation, errDelegation := newCallbackDelegation(canonicalSubject, authorization.callbackState, s.cfg.callbackHMACKey, s.now())
		if errDelegation != nil {
			writer.Header().Set("Retry-After", "5")
			s.audit(actor, request.Method, "oauth-callback", http.StatusServiceUnavailable)
			writeJSONError(writer, http.StatusServiceUnavailable, "authorization unavailable")
			return
		}
		request = request.WithContext(context.WithValue(request.Context(), callbackDelegationContextKey{}, delegation))
	}

	auditMethod := request.Method
	if request.Method == http.MethodPost && isOAuthStartPath(request.URL.Path) {
		request.Method = http.MethodGet
		request.Body = nil
		request.ContentLength = 0
		request.Header.Del("Content-Length")
	}
	recorder := &statusRecorder{ResponseWriter: writer, status: http.StatusOK}
	s.proxy.ServeHTTP(recorder, request)
	s.audit(actor, auditMethod, auditTarget(request.URL.Path), recorder.status)
}

func (s *proxyServer) handleReady(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	for _, probePath := range []string{"/healthz", "/management.html"} {
		probeURL := *s.cfg.upstream
		probeURL.Path = probePath
		upstreamRequest, err := http.NewRequestWithContext(request.Context(), http.MethodGet, probeURL.String(), nil)
		if err != nil {
			writeJSONError(writer, http.StatusServiceUnavailable, "not ready")
			return
		}
		response, err := s.readyHTTP.Do(upstreamRequest)
		if err != nil {
			writeJSONError(writer, http.StatusServiceUnavailable, "not ready")
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			writeJSONError(writer, http.StatusServiceUnavailable, "not ready")
			return
		}
	}
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(writer, "ready\n")
}

func (s *proxyServer) secureResponse(response *http.Response) error {
	if response.Request.Method == http.MethodGet && response.Request.URL.Path == "/v0/management/auth-files" && response.StatusCode == http.StatusOK {
		if err := sanitizeAuthFilesResponse(response); err != nil {
			return fmt.Errorf("sanitize auth-files response: %w", err)
		}
	}
	stripResponseHeaders(response.Header)
	response.Header.Set("Cache-Control", "private, no-store")
	response.Header.Set("Content-Security-Policy", s.cfg.csp)
	response.Header.Set("Referrer-Policy", "no-referrer")
	response.Header.Set("X-Content-Type-Options", "nosniff")
	response.Header.Set("X-Frame-Options", "DENY")
	if response.StatusCode >= http.StatusInternalServerError {
		_ = response.Body.Close()
		body := `{"error":"CPA management request failed"}`
		response.Body = io.NopCloser(strings.NewReader(body))
		response.ContentLength = int64(len(body))
		for _, name := range []string{"Content-Encoding", "Content-Range", "ETag", "Last-Modified", "Trailer", "Vary"} {
			response.Header.Del(name)
		}
		response.Header.Set("Content-Type", "application/json")
		response.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	return nil
}

func sanitizeAuthFilesResponse(response *http.Response) error {
	const maxAuthFilesResponse = 8 << 20
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAuthFilesResponse+1))
	_ = response.Body.Close()
	if err != nil {
		return err
	}
	if len(body) > maxAuthFilesResponse {
		return fmt.Errorf("response exceeds %d bytes", maxAuthFilesResponse)
	}

	var payload struct {
		Files []map[string]any `json:"files"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err = decoder.Decode(&payload); err != nil {
		return err
	}
	allowed := map[string]bool{
		"id": true, "auth_index": true, "name": true, "type": true, "provider": true,
		"label": true, "status": true, "status_message": true, "disabled": true,
		"unavailable": true, "runtime_only": true, "source": true, "size": true,
		"success": true, "failed": true, "email": true, "project_id": true,
		"account_type": true, "created_at": true, "modtime": true, "updated_at": true,
		"last_refresh": true, "next_retry_after": true, "priority": true, "note": true,
		"weight": true, "websockets": true,
	}
	for index, entry := range payload.Files {
		safe := make(map[string]any, len(entry))
		for key, value := range entry {
			if allowed[key] {
				safe[key] = value
			}
		}
		payload.Files[index] = safe
	}
	sanitized, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	response.Body = io.NopCloser(bytes.NewReader(sanitized))
	response.ContentLength = int64(len(sanitized))
	response.Header.Set("Content-Type", "application/json")
	response.Header.Set("Content-Length", strconv.Itoa(len(sanitized)))
	response.Header.Del("Content-Encoding")
	response.Header.Del("ETag")
	response.Header.Del("Last-Modified")
	return nil
}

func (s *proxyServer) audit(actor, method, target string, status int) {
	severity := "info"
	if status >= http.StatusBadRequest {
		severity = "warning"
	}
	s.auditor.Emit(auditEvent{
		Actor:    actor,
		Action:   "cpa.management.access",
		Target:   target,
		Severity: severity,
		Detail:   auditDetail(method, status),
	})
}

func verifyGatewayIdentity(request *http.Request, key string, now time.Time) (string, bool) {
	subject := strings.TrimSpace(request.Header.Get("X-Auth-Subject"))
	groupsRaw := request.Header.Get("X-Auth-Groups")
	signature := strings.TrimSpace(request.Header.Get("X-Auth-Sig"))
	if subject == "" || signature == "" {
		return "", false
	}
	provided, err := hex.DecodeString(signature)
	if err != nil || len(provided) != sha256.Size || signature != strings.ToLower(signature) {
		return "", false
	}
	window := now.Unix() / 60
	valid := false
	for _, candidate := range []int64{window, window - 1} {
		message := subject + "\n" + groupsRaw + "\n" + strconv.FormatInt(candidate, 10)
		mac := hmac.New(sha256.New, []byte(key))
		_, _ = mac.Write([]byte(message))
		valid = valid || hmac.Equal(provided, mac.Sum(nil))
	}
	if !valid {
		return "", false
	}
	return subject, true
}

func verifyGatewayAuthorization(request *http.Request, key, requiredPermission, requiredObject string, now time.Time) bool {
	permission := strings.TrimSpace(request.Header.Get("X-Auth-Permission"))
	object := strings.TrimSpace(request.Header.Get("X-Auth-Object"))
	decision := strings.TrimSpace(request.Header.Get("X-Auth-Decision"))
	decisionID := strings.TrimSpace(request.Header.Get("X-Auth-Decision-Id"))
	epochRaw := strings.TrimSpace(request.Header.Get("X-Auth-Revocation-Epoch"))
	timestampRaw := strings.TrimSpace(request.Header.Get("X-Auth-Context-Timestamp"))
	signature := strings.TrimSpace(request.Header.Get("X-Auth-Context-Sig"))
	if permission != requiredPermission || object != requiredObject || decision != "Allow" ||
		!validDecisionID(decisionID) || signature == "" {
		return false
	}
	epoch, err := strconv.ParseInt(epochRaw, 10, 64)
	if err != nil || epoch < 0 || strconv.FormatInt(epoch, 10) != epochRaw {
		return false
	}
	timestamp, err := strconv.ParseInt(timestampRaw, 10, 64)
	if err != nil || timestamp <= 0 || strconv.FormatInt(timestamp, 10) != timestampRaw {
		return false
	}
	skew := now.Sub(time.Unix(timestamp, 0))
	if skew < -authorizationMaxSkew || skew > authorizationMaxSkew {
		return false
	}
	provided, err := hex.DecodeString(signature)
	if err != nil || len(provided) != sha256.Size || signature != strings.ToLower(signature) {
		return false
	}
	fields := []string{
		authorizationVersion,
		permission,
		object,
		decision,
		decisionID,
		epochRaw,
		timestampRaw,
	}
	for _, field := range fields {
		if !validAuthorizationField(field) {
			return false
		}
	}
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(strings.Join(fields, "\n")))
	return hmac.Equal(provided, mac.Sum(nil))
}

func validAuthorizationField(value string) bool {
	return value != "" && len(value) <= 512 && !strings.ContainsAny(value, "\r\n\x00")
}

func validPermissionKey(value string) bool {
	segments := strings.Split(value, ".")
	if len(segments) < 3 || len(segments) > 4 {
		return false
	}
	for index, segment := range segments {
		if segment == "" {
			return false
		}
		for offset, character := range segment {
			if index < 3 && offset == 0 && (character < 'a' || character > 'z') {
				return false
			}
			if (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') &&
				character != '-' && (index != 3 || character != '_') {
				return false
			}
		}
	}
	return len(value) <= 256
}

func validAuthorizationObject(value string) bool {
	kind, id, ok := strings.Cut(value, ":")
	return ok && kind != "any" && !strings.Contains(id, ":") && validResourceType(kind) &&
		id != "" && len(id) <= 256 && !strings.ContainsAny(id, "\r\n\x00")
}

func validResourceType(value string) bool {
	if value == "" || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

func validDecisionID(value string) bool {
	encoded, ok := strings.CutPrefix(value, "dec_")
	if !ok || len(encoded) != 32 || encoded != strings.ToLower(encoded) {
		return false
	}
	decoded, err := hex.DecodeString(encoded)
	return err == nil && len(decoded) == 16
}

func verifyGatewayZoneRequest(request *http.Request, key, routeName, host, expectedZone string, now time.Time) bool {
	zone := strings.TrimSpace(request.Header.Get("X-Gateway-Zone"))
	signature := strings.TrimSpace(request.Header.Get("X-Gateway-Zone-Sig"))
	if zone != expectedZone || signature == "" {
		return false
	}
	provided, err := hex.DecodeString(signature)
	if err != nil || len(provided) != sha256.Size || signature != strings.ToLower(signature) {
		return false
	}
	window := now.Unix() / 60
	for _, candidate := range []int64{window, window - 1} {
		message := zoneSignatureDomain + "\n" + routeName + "\n" + host + "\n" + zone + "\n" + strconv.FormatInt(candidate, 10)
		mac := hmac.New(sha256.New, []byte(key))
		_, _ = mac.Write([]byte(message))
		if hmac.Equal(provided, mac.Sum(nil)) {
			return true
		}
	}
	return false
}

func isUnsafeMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isSameOriginRequest(request *http.Request, expectedOrigin string) bool {
	return request.Header.Get("Origin") == expectedOrigin && request.Header.Get("Sec-Fetch-Site") == "same-origin"
}

func isOAuthStartRequest(method, requestPath string) bool {
	if method != http.MethodPost {
		return false
	}
	switch requestPath {
	case "/v0/management/anthropic-auth-url",
		"/v0/management/codex-auth-url",
		"/v0/management/antigravity-auth-url",
		"/v0/management/kimi-auth-url",
		"/v0/management/xai-auth-url":
		return true
	default:
		return false
	}
}

func isAllowedManagementRequest(method, requestPath, rawPath string) bool {
	if rawPath != "" || path.Clean(requestPath) != requestPath || strings.Contains(requestPath, "//") {
		return false
	}
	if method == http.MethodGet && requestPath == "/management.html" {
		return true
	}
	if method == http.MethodGet && strings.HasPrefix(requestPath, "/v0/management/model-definitions/") {
		channel := strings.TrimPrefix(requestPath, "/v0/management/model-definitions/")
		return channel != "" && !strings.Contains(channel, "/")
	}

	rules := map[string]map[string]bool{
		"/v0/management/oauth-callback":        {http.MethodPost: true},
		"/v0/management/anthropic-auth-url":    {http.MethodPost: true},
		"/v0/management/codex-auth-url":        {http.MethodPost: true},
		"/v0/management/antigravity-auth-url":  {http.MethodPost: true},
		"/v0/management/kimi-auth-url":         {http.MethodPost: true},
		"/v0/management/xai-auth-url":          {http.MethodPost: true},
		"/v0/management/get-auth-status":       {http.MethodGet: true},
		"/v0/management/oauth-session":         {http.MethodDelete: true},
		"/v0/management/auth-files":            {http.MethodGet: true, http.MethodDelete: true},
		"/v0/management/auth-files/models":     {http.MethodGet: true},
		"/v0/management/auth-files/status":     {http.MethodPatch: true},
		"/v0/management/oauth-excluded-models": safeModelRuleMethods(),
		"/v0/management/oauth-model-alias":     safeModelRuleMethods(),
	}
	return rules[requestPath][method]
}

type authFileDeleteRequest struct {
	Names []string `json:"names"`
}

type authFileStatusRequest struct {
	Name      string `json:"name"`
	AuthIndex string `json:"auth_index,omitempty"`
	Disabled  *bool  `json:"disabled"`
}

func constrainManagementMutation(request *http.Request) error {
	switch {
	case request.Method == http.MethodDelete && request.URL.Path == "/v0/management/auth-files":
		if request.URL.RawQuery != "" {
			return fmt.Errorf("auth-file delete query is not allowed")
		}
		var payload authFileDeleteRequest
		if err := decodeStrictJSONRequest(request, &payload); err != nil {
			return err
		}
		if len(payload.Names) == 0 || len(payload.Names) > 50 {
			return fmt.Errorf("auth-file delete count is invalid")
		}
		seen := make(map[string]struct{}, len(payload.Names))
		for index, name := range payload.Names {
			name = strings.TrimSpace(name)
			if !isSafeAuthFileName(name) {
				return fmt.Errorf("auth-file name is invalid")
			}
			if _, exists := seen[name]; exists {
				return fmt.Errorf("duplicate auth-file name")
			}
			seen[name] = struct{}{}
			payload.Names[index] = name
		}
		return replaceJSONRequestBody(request, payload)

	case request.Method == http.MethodPatch && request.URL.Path == "/v0/management/auth-files/status":
		if request.URL.RawQuery != "" {
			return fmt.Errorf("auth-file status query is not allowed")
		}
		var payload authFileStatusRequest
		if err := decodeStrictJSONRequest(request, &payload); err != nil {
			return err
		}
		payload.Name = strings.TrimSpace(payload.Name)
		payload.AuthIndex = strings.TrimSpace(payload.AuthIndex)
		if !isSafeAuthFileName(payload.Name) || payload.Disabled == nil || len(payload.AuthIndex) > 255 || containsControl(payload.AuthIndex) {
			return fmt.Errorf("auth-file status payload is invalid")
		}
		return replaceJSONRequestBody(request, payload)
	default:
		return nil
	}
}

func decodeStrictJSONRequest(request *http.Request, destination any) error {
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return fmt.Errorf("content type must be application/json")
	}
	if request.Body == nil {
		return fmt.Errorf("request body is required")
	}
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("request body must contain one JSON object")
	}
	return nil
}

func replaceJSONRequestBody(request *http.Request, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

func isSafeAuthFileName(name string) bool {
	if name == "" || len(name) > 255 || name != path.Base(name) || strings.ContainsAny(name, `/\\`) || containsControl(name) {
		return false
	}
	return strings.HasSuffix(strings.ToLower(name), ".json")
}

func containsControl(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

func safeModelRuleMethods() map[string]bool {
	return map[string]bool{http.MethodGet: true, http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true}
}

func requiresManagementSecret(requestPath string) bool {
	return strings.HasPrefix(requestPath, "/v0/management/") && requestPath != "/v0/management/oauth-callback"
}

func stripUntrustedHeaders(header http.Header) {
	for name := range header {
		canonical := http.CanonicalHeaderKey(name)
		if canonical == "Accept-Encoding" || canonical == "Authorization" || canonical == "Cookie" || canonical == "Forwarded" || canonical == "Proxy-Authorization" || canonical == "X-Management-Key" || canonical == "X-Real-Ip" || strings.HasPrefix(canonical, "X-Auth-") || strings.HasPrefix(canonical, "X-CPA-Callback-") || strings.HasPrefix(canonical, "X-Forwarded-") || strings.HasPrefix(canonical, "X-Gateway-") {
			header.Del(name)
		}
	}
}

func auditTarget(requestPath string) string {
	switch requestPath {
	case "/management.html":
		return "panel"
	case "/v0/management/oauth-callback", "/v0/management/anthropic-auth-url", "/v0/management/codex-auth-url", "/v0/management/antigravity-auth-url", "/v0/management/kimi-auth-url", "/v0/management/xai-auth-url", "/v0/management/get-auth-status", "/v0/management/oauth-session":
		return "oauth"
	case "/v0/management/auth-files", "/v0/management/auth-files/models", "/v0/management/auth-files/status":
		return "auth-files"
	case "/v0/management/oauth-excluded-models", "/v0/management/oauth-model-alias":
		return "model-rules"
	default:
		if strings.HasPrefix(requestPath, "/v0/management/model-definitions/") {
			return "model-definitions"
		}
		return "denied"
	}
}

func stripResponseHeaders(header http.Header) {
	for _, name := range []string{
		"Access-Control-Allow-Credentials",
		"Access-Control-Allow-Headers",
		"Access-Control-Allow-Methods",
		"Access-Control-Allow-Origin",
		"Set-Cookie",
		"Server",
	} {
		header.Del(name)
	}
}

func writeJSONError(writer http.ResponseWriter, status int, message string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_, _ = fmt.Fprintf(writer, `{"error":%q}`, message)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(body []byte) (int, error) {
	return r.ResponseWriter.Write(body)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}
