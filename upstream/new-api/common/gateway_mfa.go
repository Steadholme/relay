package common

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	GatewayMFAAssertionDomain = "holdfast.mfa-assertion.v1"
	GatewayMFAEvidenceDomain  = "holdfast.mfa-assertion.evidence.v1"

	GatewayMFAAALNone   = "AAL_NONE"
	GatewayMFAAALStrong = "MFA_STRONG"

	GatewayMFAFreshnessSeconds int64 = 300
)

const (
	GatewayMFAHeaderSubject        = "X-Auth-Mfa-Subject"
	GatewayMFAHeaderAAL            = "X-Auth-Mfa-Aal"
	GatewayMFAHeaderUV             = "X-Auth-Mfa-Uv"
	GatewayMFAHeaderAuthTime       = "X-Auth-Mfa-Auth-Time"
	GatewayMFAHeaderSessionBinding = "X-Auth-Mfa-Session-Binding"
	GatewayMFAHeaderFactorEpoch    = "X-Auth-Mfa-Factor-Epoch"
	GatewayMFAHeaderRoute          = "X-Auth-Mfa-Route"
	GatewayMFAHeaderAudience       = "X-Auth-Mfa-Audience"
	GatewayMFAHeaderEvidence       = "X-Auth-Mfa-Evidence"
	GatewayMFAHeaderTimestamp      = "X-Auth-Mfa-Timestamp"
	GatewayMFAHeaderSignature      = "X-Auth-Mfa-Sig"
)

var (
	// ErrGatewayMFAKey is a server-configuration failure. Callers must fail
	// closed and map it separately from an untrusted assertion, normally to 503.
	ErrGatewayMFAKey = errors.New("gateway MFA assertion key is missing or invalid")
	// ErrGatewayMFAInvalid covers every untrusted wire, MAC, binding, semantic,
	// and freshness failure. Callers normally map it to 403.
	ErrGatewayMFAInvalid = errors.New("gateway MFA assertion is invalid")
)

// GatewayMFAAssertion is a Sluice-authenticated request-scoped MFA assertion.
// Only VerifyGatewayMFAHeaders marks a value as verified.
type GatewayMFAAssertion struct {
	Subject        string
	AAL            string
	UV             bool
	AuthTime       int64
	SessionBinding string
	FactorEpoch    int64
	Route          string
	Audience       string
	Evidence       string
	Timestamp      int64

	verified bool
}

type gatewayMFAWireAssertion struct {
	subject        string
	aal            string
	uv             string
	authTime       string
	sessionBinding string
	factorEpoch    string
	route          string
	audience       string
	evidence       string
	timestamp      string
	signature      string
}

// VerifyGatewayMFAHeaders verifies the exact holdfast.mfa-assertion.v1 wire
// contract. Trusted bindings are supplied only by the caller; header values
// are never used to derive an expected subject, route, or audience.
func VerifyGatewayMFAHeaders(
	headers http.Header,
	currentKey string,
	previousKey string,
	expectedSubject string,
	expectedRoute string,
	expectedAudience string,
	now time.Time,
) (GatewayMFAAssertion, error) {
	if err := validateGatewayMFAKey(currentKey); err != nil {
		return GatewayMFAAssertion{}, err
	}
	if previousKey != "" {
		if err := validateGatewayMFAKey(previousKey); err != nil {
			return GatewayMFAAssertion{}, err
		}
	}

	wire, err := readGatewayMFAWireAssertion(headers)
	if err != nil {
		return GatewayMFAAssertion{}, err
	}
	if !isGatewayMFALowerHex64(wire.signature) {
		return GatewayMFAAssertion{}, fmt.Errorf("%w: signature must be lowercase hexadecimal", ErrGatewayMFAInvalid)
	}

	canonical := strings.Join([]string{
		GatewayMFAAssertionDomain,
		wire.subject,
		wire.aal,
		wire.uv,
		wire.authTime,
		wire.sessionBinding,
		wire.factorEpoch,
		wire.route,
		wire.audience,
		wire.evidence,
		wire.timestamp,
	}, "\n")
	currentMAC := signGatewayMFACanonical(currentKey, canonical)
	currentOK := hmac.Equal([]byte(wire.signature), []byte(currentMAC))
	previousOK := false
	if previousKey != "" {
		previousMAC := signGatewayMFACanonical(previousKey, canonical)
		previousOK = hmac.Equal([]byte(wire.signature), []byte(previousMAC))
	}
	if !currentOK && !previousOK {
		return GatewayMFAAssertion{}, fmt.Errorf("%w: signature mismatch", ErrGatewayMFAInvalid)
	}

	assertion, err := parseGatewayMFAWireAssertion(wire)
	if err != nil {
		return GatewayMFAAssertion{}, err
	}
	if err := validateGatewayMFAAssertion(assertion, now.Unix()); err != nil {
		return GatewayMFAAssertion{}, err
	}
	if assertion.Subject != expectedSubject || assertion.Route != expectedRoute || assertion.Audience != expectedAudience {
		return GatewayMFAAssertion{}, fmt.Errorf("%w: trusted binding mismatch", ErrGatewayMFAInvalid)
	}

	assertion.verified = true
	return assertion, nil
}

// IsStrongAt revalidates a verified assertion at the PEP linearization point.
// The expected subject must come from the PEP's trusted identity context.
func (assertion GatewayMFAAssertion) IsStrongAt(expectedSubject string, now time.Time) bool {
	if !assertion.verified || expectedSubject == "" || assertion.Subject != expectedSubject || assertion.AAL != GatewayMFAAALStrong {
		return false
	}
	return validateGatewayMFAAssertion(assertion, now.Unix()) == nil
}

func validateGatewayMFAKey(key string) error {
	if len(key) < 32 {
		return fmt.Errorf("%w: key must contain at least 32 bytes", ErrGatewayMFAKey)
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return fmt.Errorf("%w: key must contain only visible ASCII bytes", ErrGatewayMFAKey)
		}
	}
	return nil
}

func readGatewayMFAWireAssertion(headers http.Header) (gatewayMFAWireAssertion, error) {
	wire := gatewayMFAWireAssertion{}
	fields := []struct {
		name   string
		target *string
	}{
		{name: GatewayMFAHeaderSubject, target: &wire.subject},
		{name: GatewayMFAHeaderAAL, target: &wire.aal},
		{name: GatewayMFAHeaderUV, target: &wire.uv},
		{name: GatewayMFAHeaderAuthTime, target: &wire.authTime},
		{name: GatewayMFAHeaderSessionBinding, target: &wire.sessionBinding},
		{name: GatewayMFAHeaderFactorEpoch, target: &wire.factorEpoch},
		{name: GatewayMFAHeaderRoute, target: &wire.route},
		{name: GatewayMFAHeaderAudience, target: &wire.audience},
		{name: GatewayMFAHeaderEvidence, target: &wire.evidence},
		{name: GatewayMFAHeaderTimestamp, target: &wire.timestamp},
		{name: GatewayMFAHeaderSignature, target: &wire.signature},
	}

	for _, field := range fields {
		value, err := gatewayMFASingleHeader(headers, field.name)
		if err != nil {
			return gatewayMFAWireAssertion{}, err
		}
		*field.target = value
	}
	return wire, nil
}

func gatewayMFASingleHeader(headers http.Header, name string) (string, error) {
	var values []string
	for headerName, headerValues := range headers {
		if strings.EqualFold(headerName, name) {
			values = append(values, headerValues...)
		}
	}
	if len(values) != 1 {
		return "", fmt.Errorf("%w: %s must occur exactly once", ErrGatewayMFAInvalid, name)
	}
	if strings.ContainsAny(values[0], "\r\n") {
		return "", fmt.Errorf("%w: %s contains CR or LF", ErrGatewayMFAInvalid, name)
	}
	return values[0], nil
}

func parseGatewayMFAWireAssertion(wire gatewayMFAWireAssertion) (GatewayMFAAssertion, error) {
	var uv bool
	switch wire.uv {
	case "0":
		uv = false
	case "1":
		uv = true
	default:
		return GatewayMFAAssertion{}, fmt.Errorf("%w: uv must be 0 or 1", ErrGatewayMFAInvalid)
	}

	authTime, err := parseGatewayMFANonnegativeDecimal(wire.authTime)
	if err != nil {
		return GatewayMFAAssertion{}, fmt.Errorf("%w: invalid auth_time", ErrGatewayMFAInvalid)
	}
	factorEpoch, err := parseGatewayMFANonnegativeDecimal(wire.factorEpoch)
	if err != nil {
		return GatewayMFAAssertion{}, fmt.Errorf("%w: invalid factor_epoch", ErrGatewayMFAInvalid)
	}
	timestamp, err := parseGatewayMFANonnegativeDecimal(wire.timestamp)
	if err != nil {
		return GatewayMFAAssertion{}, fmt.Errorf("%w: invalid timestamp", ErrGatewayMFAInvalid)
	}

	return GatewayMFAAssertion{
		Subject:        wire.subject,
		AAL:            wire.aal,
		UV:             uv,
		AuthTime:       authTime,
		SessionBinding: wire.sessionBinding,
		FactorEpoch:    factorEpoch,
		Route:          wire.route,
		Audience:       wire.audience,
		Evidence:       wire.evidence,
		Timestamp:      timestamp,
	}, nil
}

func validateGatewayMFAAssertion(assertion GatewayMFAAssertion, now int64) error {
	for _, field := range []string{
		assertion.Subject,
		assertion.AAL,
		assertion.SessionBinding,
		assertion.Route,
		assertion.Audience,
		assertion.Evidence,
	} {
		if strings.ContainsAny(field, "\r\n") {
			return fmt.Errorf("%w: field contains CR or LF", ErrGatewayMFAInvalid)
		}
	}
	if assertion.Subject == "" || assertion.Route == "" || assertion.Audience == "" {
		return fmt.Errorf("%w: required binding is empty", ErrGatewayMFAInvalid)
	}
	if assertion.AuthTime < 0 || assertion.FactorEpoch < 0 || assertion.Timestamp < 0 {
		return fmt.Errorf("%w: integer field is negative", ErrGatewayMFAInvalid)
	}

	switch assertion.AAL {
	case GatewayMFAAALNone:
		if assertion.UV || assertion.AuthTime != 0 || assertion.SessionBinding != "" || assertion.FactorEpoch != 0 {
			return fmt.Errorf("%w: AAL_NONE values are not canonical", ErrGatewayMFAInvalid)
		}
	case GatewayMFAAALStrong:
		if !assertion.UV || assertion.AuthTime <= 0 || !isGatewayMFALowerHex64(assertion.SessionBinding) {
			return fmt.Errorf("%w: MFA_STRONG values are not canonical", ErrGatewayMFAInvalid)
		}
		if assertion.AuthTime > now || now-assertion.AuthTime > GatewayMFAFreshnessSeconds {
			return fmt.Errorf("%w: MFA_STRONG assertion is not fresh", ErrGatewayMFAInvalid)
		}
	default:
		return fmt.Errorf("%w: unsupported aal", ErrGatewayMFAInvalid)
	}

	if !isGatewayMFALowerHex64(assertion.Evidence) {
		return fmt.Errorf("%w: evidence must be lowercase hexadecimal", ErrGatewayMFAInvalid)
	}
	wantEvidence := gatewayMFAEvidenceDigest(assertion)
	if !hmac.Equal([]byte(assertion.Evidence), []byte(wantEvidence)) {
		return fmt.Errorf("%w: evidence mismatch", ErrGatewayMFAInvalid)
	}
	return nil
}

func gatewayMFAEvidenceDigest(assertion GatewayMFAAssertion) string {
	preimage := strings.Join([]string{
		GatewayMFAEvidenceDomain,
		assertion.Subject,
		assertion.AAL,
		gatewayMFAUVString(assertion.UV),
		strconv.FormatInt(assertion.AuthTime, 10),
		assertion.SessionBinding,
		strconv.FormatInt(assertion.FactorEpoch, 10),
	}, "\n")
	digest := sha256.Sum256([]byte(preimage))
	return hex.EncodeToString(digest[:])
}

func gatewayMFAUVString(uv bool) string {
	if uv {
		return "1"
	}
	return "0"
}

func parseGatewayMFANonnegativeDecimal(value string) (int64, error) {
	if value == "0" {
		return 0, nil
	}
	if value == "" || value[0] < '1' || value[0] > '9' {
		return 0, ErrGatewayMFAInvalid
	}
	for i := 1; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, ErrGatewayMFAInvalid
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, ErrGatewayMFAInvalid
	}
	return parsed, nil
}

func signGatewayMFACanonical(key, canonical string) string {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func isGatewayMFALowerHex64(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if (value[i] < '0' || value[i] > '9') && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}
	return true
}
