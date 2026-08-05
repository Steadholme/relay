package common

import (
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

var (
	ErrGatewayIdentityMissing  = errors.New("gateway identity is missing")
	ErrGatewayIdentityInvalid  = errors.New("gateway identity signature is invalid")
	ErrGatewayIdentityDisabled = errors.New("gateway identity verification is not configured")
)

// GatewayIdentity is the Sluice-authenticated browser identity. GroupsRaw is
// deliberately retained byte-for-byte because it is part of the HMAC input.
type GatewayIdentity struct {
	Subject   string
	Email     string
	GroupsRaw string
	Groups    []string
}

// VerifyGatewayIdentity verifies the exact Sluice signature contract:
//
//	lowercase-hex(HMAC-SHA256(key, subject + "\n" + groups + "\n" + epochMinute))
//
// The current and previous minute are accepted for boundary tolerance. The
// groups value is never normalized before verification.
func VerifyGatewayIdentity(subject, email, groups, signature string, now time.Time) (GatewayIdentity, error) {
	subject = strings.TrimSpace(subject)
	signature = strings.TrimSpace(signature)
	if subject == "" || signature == "" {
		return GatewayIdentity{}, ErrGatewayIdentityMissing
	}
	if GatewayHMACKey == "" {
		return GatewayIdentity{}, ErrGatewayIdentityDisabled
	}

	provided, err := hex.DecodeString(signature)
	if err != nil || len(provided) != 32 || signature != strings.ToLower(signature) {
		return GatewayIdentity{}, ErrGatewayIdentityInvalid
	}
	window := now.Unix() / 60
	valid := false
	for _, candidate := range []int64{window, window - 1} {
		message := subject + "\n" + groups + "\n" + strconv.FormatInt(candidate, 10)
		expected := HmacSha256Raw([]byte(message), []byte(GatewayHMACKey))
		valid = valid || hmac.Equal(provided, expected)
	}
	if !valid {
		return GatewayIdentity{}, ErrGatewayIdentityInvalid
	}

	parsedGroups := make([]string, 0)
	for _, group := range strings.Split(groups, ",") {
		group = strings.TrimSpace(group)
		if group != "" {
			parsedGroups = append(parsedGroups, group)
		}
	}
	return GatewayIdentity{
		Subject:   subject,
		Email:     strings.TrimSpace(email),
		GroupsRaw: groups,
		Groups:    parsedGroups,
	}, nil
}

func (identity GatewayIdentity) IsAdmin() bool {
	for _, group := range identity.Groups {
		if group == "admins" || group == "infra-admins" {
			return true
		}
	}
	return false
}
