package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	authzContextV2Domain = "holdfast.authz-context.v2"
	authzContextV2Issuer = "sluice"
	authzContextV2TTL    = int64(90)

	headerAuthzContextV2KID             = "X-Auth-Ctx2-Kid"
	headerAuthzContextV2Issuer          = "X-Auth-Ctx2-Issuer"
	headerAuthzContextV2Subject         = "X-Auth-Ctx2-Subject"
	headerAuthzContextV2Route           = "X-Auth-Ctx2-Route"
	headerAuthzContextV2Audience        = "X-Auth-Ctx2-Audience"
	headerAuthzContextV2Zone            = "X-Auth-Ctx2-Zone"
	headerAuthzContextV2Permission      = "X-Auth-Ctx2-Permission"
	headerAuthzContextV2ResourceVersion = "X-Auth-Ctx2-Resource-Ver"
	headerAuthzContextV2ResourceType    = "X-Auth-Ctx2-Resource-Type"
	headerAuthzContextV2ResourceID      = "X-Auth-Ctx2-Resource-Id"
	headerAuthzContextV2Risk            = "X-Auth-Ctx2-Risk"
	headerAuthzContextV2Decision        = "X-Auth-Ctx2-Decision"
	headerAuthzContextV2DecisionID      = "X-Auth-Ctx2-Decision-Id"
	headerAuthzContextV2PolicyEpoch     = "X-Auth-Ctx2-Policy-Epoch"
	headerAuthzContextV2IssuedAt        = "X-Auth-Ctx2-Issued-At"
	headerAuthzContextV2Expiry          = "X-Auth-Ctx2-Expiry"
	headerAuthzContextV2Signature       = "X-Auth-Ctx2-Sig"
)

var (
	authzContextV2KIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	authzContextV2RoutePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	authzContextV2AudiencePattern = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)
	authzContextV2ZonePattern     = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

type authzContextV2Key struct {
	KID string
	Key string
}

type authzContextV2Keyring struct {
	Current  authzContextV2Key
	Previous authzContextV2Key
}

func (keyring authzContextV2Keyring) validate() error {
	if (keyring.Current.KID == "") != (keyring.Current.Key == "") || keyring.Current.KID == "" {
		return fmt.Errorf("current authorization-context v2 KID and key are required")
	}
	if err := validateAuthzContextV2Key(keyring.Current); err != nil {
		return err
	}
	if (keyring.Previous.KID == "") != (keyring.Previous.Key == "") {
		return fmt.Errorf("previous authorization-context v2 KID and key must be configured together")
	}
	if keyring.Previous.KID == "" {
		return nil
	}
	if err := validateAuthzContextV2Key(keyring.Previous); err != nil {
		return err
	}
	if keyring.Current.KID == keyring.Previous.KID || keyring.Current.Key == keyring.Previous.Key {
		return fmt.Errorf("current and previous authorization-context v2 bindings must be distinct")
	}
	return nil
}

func validateAuthzContextV2Key(key authzContextV2Key) error {
	if !authzContextV2KIDPattern.MatchString(key.KID) || len(key.Key) < 32 || len(key.Key) > 512 {
		return fmt.Errorf("authorization-context v2 key binding is invalid")
	}
	for index := 0; index < len(key.Key); index++ {
		if key.Key[index] < 0x21 || key.Key[index] > 0x7e {
			return fmt.Errorf("authorization-context v2 key must contain only visible ASCII bytes")
		}
	}
	return nil
}

type authzContextV2 struct {
	KID             string
	Issuer          string
	Subject         string
	Route           string
	Audience        string
	Zone            string
	Permission      string
	ResourceVersion string
	ResourceType    string
	ResourceID      string
	Risk            string
	Decision        string
	DecisionID      string
	PolicyEpoch     int64
	IssuedAt        int64
	Expiry          int64
}

func (value authzContextV2) canonical() (string, error) {
	if err := value.validate(); err != nil {
		return "", err
	}
	return strings.Join([]string{
		authzContextV2Domain,
		value.KID,
		value.Issuer,
		value.Subject,
		value.Route,
		value.Audience,
		value.Zone,
		value.Permission,
		value.ResourceVersion,
		value.ResourceType,
		value.ResourceID,
		value.Risk,
		value.Decision,
		value.DecisionID,
		strconv.FormatInt(value.PolicyEpoch, 10),
		strconv.FormatInt(value.IssuedAt, 10),
		strconv.FormatInt(value.Expiry, 10),
	}, "\n"), nil
}

func (value authzContextV2) validate() error {
	fields := []string{
		value.KID, value.Issuer, value.Subject, value.Route, value.Audience, value.Zone,
		value.Permission, value.ResourceVersion, value.ResourceType, value.ResourceID,
		value.Risk, value.Decision, value.DecisionID,
	}
	for _, field := range fields {
		if field == "" || len(field) > 512 || !isASCII(field) || containsControl(field) {
			return fmt.Errorf("authorization-context v2 field is invalid")
		}
	}
	if !authzContextV2KIDPattern.MatchString(value.KID) || value.Issuer != authzContextV2Issuer ||
		len(value.Subject) > 256 || !strings.HasPrefix(value.Subject, "user:") || len(value.Subject) == len("user:") || !isVisibleASCII(value.Subject) ||
		!authzContextV2RoutePattern.MatchString(value.Route) || !authzContextV2AudiencePattern.MatchString(value.Audience) ||
		!authzContextV2ZonePattern.MatchString(value.Zone) || !validPermissionKey(value.Permission) ||
		value.ResourceVersion != "1" || !validResourceType(value.ResourceType) || value.ResourceType == "any" ||
		!validAuthzContextV2ResourceID(value.ResourceID) || !validPEPRisk(value.Risk) || value.Decision != "Allow" ||
		!validDecisionID(value.DecisionID) || value.PolicyEpoch < 0 || value.IssuedAt <= 0 ||
		value.IssuedAt > math.MaxInt64-authzContextV2TTL || value.Expiry != value.IssuedAt+authzContextV2TTL {
		return fmt.Errorf("authorization-context v2 value is invalid")
	}
	return nil
}

func validAuthzContextV2ResourceID(value string) bool {
	if value == "" || len(value) > 256 || strings.Contains(value, "://") {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '-' && character != '_' &&
			character != '.' && character != ':' && character != '@' {
			return false
		}
	}
	return true
}

func validPEPRisk(value string) bool {
	switch value {
	case "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}

func isASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] > 0x7f {
			return false
		}
	}
	return true
}

func isVisibleASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

type authzContextV2Binding struct {
	Subject      string
	Route        string
	Audience     string
	Zone         string
	Permission   string
	ResourceType string
	ResourceID   string
	Risk         string
}

type authzContextV2Result uint8

const (
	authzContextV2Allow authzContextV2Result = iota
	authzContextV2Invalid
	authzContextV2Unavailable
	authzContextV2Drift
	authzContextV2Expired
)

func verifyEntryAuthorizationContextV2(request *http.Request, keyring authzContextV2Keyring, binding authzContextV2Binding, now time.Time) authzContextV2Result {
	if err := keyring.validate(); err != nil {
		return authzContextV2Unavailable
	}
	value, signature, ok := parseAuthzContextV2Headers(request.Header)
	if !ok {
		return authzContextV2Invalid
	}
	canonical, err := value.canonical()
	if err != nil {
		return authzContextV2Invalid
	}
	presented, err := hex.DecodeString(signature)
	if err != nil || len(presented) != sha256.Size || signature != strings.ToLower(signature) {
		return authzContextV2Invalid
	}
	currentKID := hmac.Equal([]byte(value.KID), []byte(keyring.Current.KID))
	currentMAC := authzContextV2MAC(keyring.Current.Key, canonical)
	currentValid := currentKID && hmac.Equal(presented, currentMAC)
	previousKID := false
	previousValid := false
	if keyring.Previous.KID != "" {
		previousKID = hmac.Equal([]byte(value.KID), []byte(keyring.Previous.KID))
		previousValid = previousKID && hmac.Equal(presented, authzContextV2MAC(keyring.Previous.Key, canonical))
	}
	if !currentKID && !previousKID {
		return authzContextV2Unavailable
	}
	if !currentValid && !previousValid {
		return authzContextV2Invalid
	}
	if value.Subject != binding.Subject || value.Route != binding.Route || value.Audience != binding.Audience ||
		value.Zone != binding.Zone || value.Permission != binding.Permission || value.ResourceType != binding.ResourceType ||
		value.ResourceID != binding.ResourceID {
		return authzContextV2Invalid
	}
	if value.Risk != binding.Risk {
		return authzContextV2Drift
	}
	if !authzContextV2MatchesV1(request.Header, value) {
		return authzContextV2Invalid
	}
	if now.Unix() > value.Expiry {
		return authzContextV2Expired
	}
	if value.IssuedAt > now.Unix()+5 {
		return authzContextV2Invalid
	}
	return authzContextV2Allow
}

func parseAuthzContextV2Headers(header http.Header) (authzContextV2, string, bool) {
	get := func(name string) (string, bool) {
		values := header.Values(name)
		if len(values) != 1 || values[0] == "" {
			return "", false
		}
		return values[0], true
	}
	names := []string{
		headerAuthzContextV2KID, headerAuthzContextV2Issuer, headerAuthzContextV2Subject,
		headerAuthzContextV2Route, headerAuthzContextV2Audience, headerAuthzContextV2Zone,
		headerAuthzContextV2Permission, headerAuthzContextV2ResourceVersion, headerAuthzContextV2ResourceType,
		headerAuthzContextV2ResourceID, headerAuthzContextV2Risk, headerAuthzContextV2Decision,
		headerAuthzContextV2DecisionID, headerAuthzContextV2PolicyEpoch, headerAuthzContextV2IssuedAt,
		headerAuthzContextV2Expiry, headerAuthzContextV2Signature,
	}
	values := make([]string, len(names))
	for index, name := range names {
		value, ok := get(name)
		if !ok {
			return authzContextV2{}, "", false
		}
		values[index] = value
	}
	policyEpoch, ok := parseCanonicalNonNegativeInt64(values[13])
	if !ok {
		return authzContextV2{}, "", false
	}
	issuedAt, ok := parseCanonicalPositiveInt64(values[14])
	if !ok {
		return authzContextV2{}, "", false
	}
	expiry, ok := parseCanonicalPositiveInt64(values[15])
	if !ok {
		return authzContextV2{}, "", false
	}
	return authzContextV2{
		KID: values[0], Issuer: values[1], Subject: values[2], Route: values[3], Audience: values[4],
		Zone: values[5], Permission: values[6], ResourceVersion: values[7], ResourceType: values[8],
		ResourceID: values[9], Risk: values[10], Decision: values[11], DecisionID: values[12],
		PolicyEpoch: policyEpoch, IssuedAt: issuedAt, Expiry: expiry,
	}, values[16], true
}

func parseCanonicalNonNegativeInt64(value string) (int64, bool) {
	parsed, err := strconv.ParseInt(value, 10, 64)
	return parsed, err == nil && parsed >= 0 && strconv.FormatInt(parsed, 10) == value
}

func parseCanonicalPositiveInt64(value string) (int64, bool) {
	parsed, ok := parseCanonicalNonNegativeInt64(value)
	return parsed, ok && parsed > 0
}

func authzContextV2MatchesV1(header http.Header, value authzContextV2) bool {
	return header.Get("X-Auth-Permission") == value.Permission &&
		header.Get("X-Auth-Object") == value.ResourceType+":"+value.ResourceID &&
		header.Get("X-Auth-Decision") == value.Decision &&
		header.Get("X-Auth-Decision-Id") == value.DecisionID &&
		header.Get("X-Auth-Revocation-Epoch") == strconv.FormatInt(value.PolicyEpoch, 10) &&
		header.Get("X-Auth-Context-Timestamp") == strconv.FormatInt(value.IssuedAt, 10)
}

func authzContextV2MAC(key, canonical string) []byte {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(canonical))
	return mac.Sum(nil)
}
