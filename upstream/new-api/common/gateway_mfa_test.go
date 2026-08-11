package common

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const gatewayMFAGoldenKey = "mfa-assertion-test-key-0123456789abcdef"

var gatewayMFAHeaderNames = []string{
	GatewayMFAHeaderSubject,
	GatewayMFAHeaderAAL,
	GatewayMFAHeaderUV,
	GatewayMFAHeaderAuthTime,
	GatewayMFAHeaderSessionBinding,
	GatewayMFAHeaderFactorEpoch,
	GatewayMFAHeaderRoute,
	GatewayMFAHeaderAudience,
	GatewayMFAHeaderEvidence,
	GatewayMFAHeaderTimestamp,
	GatewayMFAHeaderSignature,
}

func TestVerifyGatewayMFAHeadersA1GoldenVector(t *testing.T) {
	headers := gatewayMFAStrongGoldenHeaders()
	now := time.Unix(1_754_400_300, 0)

	assertion, err := VerifyGatewayMFAHeaders(
		headers,
		gatewayMFAGoldenKey,
		"",
		"alice",
		"access-requests",
		"access-governance",
		now,
	)
	require.NoError(t, err)
	require.Equal(t, "alice", assertion.Subject)
	require.Equal(t, GatewayMFAAALStrong, assertion.AAL)
	require.True(t, assertion.UV)
	require.Equal(t, int64(1_754_400_000), assertion.AuthTime)
	require.Equal(t, int64(7), assertion.FactorEpoch)
	require.Equal(t, "fa1456e33d0f2bee5774d28467aafc0e0cd426031cc0782a6f66e7aa10aa5a1e", assertion.Evidence)
	require.True(t, assertion.IsStrongAt("alice", now))
}

func TestVerifyGatewayMFAHeadersA2GoldenVector(t *testing.T) {
	headers := gatewayMFANoneGoldenHeaders()

	assertion, err := VerifyGatewayMFAHeaders(
		headers,
		gatewayMFAGoldenKey,
		"",
		"alice",
		"access-requests",
		"access-governance",
		time.Unix(1_754_486_523, 0),
	)
	require.NoError(t, err)
	require.Equal(t, GatewayMFAAALNone, assertion.AAL)
	require.False(t, assertion.UV)
	require.Zero(t, assertion.AuthTime)
	require.Empty(t, assertion.SessionBinding)
	require.Zero(t, assertion.FactorEpoch)
	require.Equal(t, "5ba80549e077c060be37c75303cae3e3062750332ccde7dc4936bf61d37c01f9", assertion.Evidence)
	require.False(t, assertion.IsStrongAt("alice", time.Unix(1_754_400_123, 0)))
}

func TestVerifyGatewayMFAHeadersRequiresExactlyOneOfEveryHeader(t *testing.T) {
	for _, name := range gatewayMFAHeaderNames {
		t.Run("missing "+name, func(t *testing.T) {
			headers := gatewayMFAStrongGoldenHeaders()
			headers.Del(name)

			_, err := verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
			require.ErrorIs(t, err, ErrGatewayMFAInvalid)
		})
	}

	headers := gatewayMFAStrongGoldenHeaders()
	headers[http.CanonicalHeaderKey(GatewayMFAHeaderSubject)] = []string{"alice", "mallory"}
	_, err := verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
	require.ErrorIs(t, err, ErrGatewayMFAInvalid)

	headers = gatewayMFAStrongGoldenHeaders()
	headers[strings.ToLower(GatewayMFAHeaderSubject)] = []string{"alice"}
	_, err = verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
	require.ErrorIs(t, err, ErrGatewayMFAInvalid)
}

func TestVerifyGatewayMFAHeadersRejectsAlternateWireEncodings(t *testing.T) {
	tests := []struct {
		name   string
		header string
		value  string
	}{
		{name: "uv word", header: GatewayMFAHeaderUV, value: "true"},
		{name: "uv padded", header: GatewayMFAHeaderUV, value: "01"},
		{name: "auth time empty", header: GatewayMFAHeaderAuthTime, value: ""},
		{name: "auth time plus", header: GatewayMFAHeaderAuthTime, value: "+1754400000"},
		{name: "auth time padded", header: GatewayMFAHeaderAuthTime, value: "01754400000"},
		{name: "auth time negative", header: GatewayMFAHeaderAuthTime, value: "-1"},
		{name: "auth time overflow", header: GatewayMFAHeaderAuthTime, value: "9223372036854775808"},
		{name: "factor epoch padded", header: GatewayMFAHeaderFactorEpoch, value: "07"},
		{name: "factor epoch plus", header: GatewayMFAHeaderFactorEpoch, value: "+7"},
		{name: "timestamp padded", header: GatewayMFAHeaderTimestamp, value: "01754400123"},
		{name: "timestamp empty", header: GatewayMFAHeaderTimestamp, value: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			headers := gatewayMFAStrongGoldenHeaders()
			headers.Set(test.header, test.value)
			if test.header == GatewayMFAHeaderUV || test.header == GatewayMFAHeaderAuthTime || test.header == GatewayMFAHeaderFactorEpoch {
				setGatewayMFATestEvidence(headers)
			}
			signGatewayMFATestHeaders(headers, gatewayMFAGoldenKey)

			_, err := verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
			require.ErrorIs(t, err, ErrGatewayMFAInvalid)
		})
	}
}

func TestVerifyGatewayMFAHeadersRejectsSignedNonCanonicalAALValues(t *testing.T) {
	tests := []struct {
		name   string
		header string
		value  string
	}{
		{name: "none uv", header: GatewayMFAHeaderUV, value: "1"},
		{name: "none auth time", header: GatewayMFAHeaderAuthTime, value: "1"},
		{name: "none session binding", header: GatewayMFAHeaderSessionBinding, value: strings.Repeat("a", 64)},
		{name: "none factor epoch", header: GatewayMFAHeaderFactorEpoch, value: "1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			headers := gatewayMFANoneGoldenHeaders()
			headers.Set(test.header, test.value)
			setGatewayMFATestEvidence(headers)
			signGatewayMFATestHeaders(headers, gatewayMFAGoldenKey)

			_, err := VerifyGatewayMFAHeaders(
				headers,
				gatewayMFAGoldenKey,
				"",
				"alice",
				"access-requests",
				"access-governance",
				time.Unix(1_754_400_123, 0),
			)
			require.ErrorIs(t, err, ErrGatewayMFAInvalid)
		})
	}

	strongTests := []struct {
		name   string
		header string
		value  string
	}{
		{name: "strong uv false", header: GatewayMFAHeaderUV, value: "0"},
		{name: "strong auth time zero", header: GatewayMFAHeaderAuthTime, value: "0"},
		{name: "strong session empty", header: GatewayMFAHeaderSessionBinding, value: ""},
		{name: "strong session short", header: GatewayMFAHeaderSessionBinding, value: strings.Repeat("a", 63)},
		{name: "strong session uppercase", header: GatewayMFAHeaderSessionBinding, value: strings.Repeat("A", 64)},
		{name: "unknown aal", header: GatewayMFAHeaderAAL, value: "AAL2"},
	}
	for _, test := range strongTests {
		t.Run(test.name, func(t *testing.T) {
			headers := gatewayMFAStrongGoldenHeaders()
			headers.Set(test.header, test.value)
			setGatewayMFATestEvidence(headers)
			signGatewayMFATestHeaders(headers, gatewayMFAGoldenKey)

			_, err := verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
			require.ErrorIs(t, err, ErrGatewayMFAInvalid)
		})
	}
}

func TestVerifyGatewayMFAHeadersAuthenticatesBeforeTrustingSemantics(t *testing.T) {
	headers := gatewayMFAStrongGoldenHeaders()
	headers.Set(GatewayMFAHeaderSubject, "mallory")

	_, err := verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
	require.ErrorIs(t, err, ErrGatewayMFAInvalid)

	headers = gatewayMFAStrongGoldenHeaders()
	headers.Set(GatewayMFAHeaderEvidence, strings.Repeat("0", 64))
	signGatewayMFATestHeaders(headers, gatewayMFAGoldenKey)
	_, err = verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
	require.ErrorIs(t, err, ErrGatewayMFAInvalid)

	headers = gatewayMFAStrongGoldenHeaders()
	headers.Set(GatewayMFAHeaderSignature, strings.ToUpper(headers.Get(GatewayMFAHeaderSignature)))
	_, err = verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
	require.ErrorIs(t, err, ErrGatewayMFAInvalid)
}

func TestVerifyGatewayMFAHeadersBindsTrustedInputs(t *testing.T) {
	tests := []struct {
		name     string
		subject  string
		route    string
		audience string
	}{
		{name: "subject", subject: "mallory", route: "access-requests", audience: "access-governance"},
		{name: "route", subject: "alice", route: "admin", audience: "access-governance"},
		{name: "audience", subject: "alice", route: "access-requests", audience: "other-service"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := VerifyGatewayMFAHeaders(
				gatewayMFAStrongGoldenHeaders(),
				gatewayMFAGoldenKey,
				"",
				test.subject,
				test.route,
				test.audience,
				time.Unix(1_754_400_100, 0),
			)
			require.ErrorIs(t, err, ErrGatewayMFAInvalid)
		})
	}
}

func TestVerifyGatewayMFAHeadersCurrentAndPreviousKeyRotation(t *testing.T) {
	const (
		currentKey  = "current-mfa-assertion-key-0123456789"
		previousKey = "previous-mfa-assertion-key-01234567"
	)
	headers := gatewayMFAStrongGoldenHeaders()
	signGatewayMFATestHeaders(headers, previousKey)

	_, err := verifyGatewayMFAStrongForTest(headers, currentKey, previousKey)
	require.NoError(t, err)
	_, err = verifyGatewayMFAStrongForTest(headers, currentKey, "")
	require.ErrorIs(t, err, ErrGatewayMFAInvalid)

	headers = gatewayMFAStrongGoldenHeaders()
	signGatewayMFATestHeaders(headers, currentKey)
	_, err = verifyGatewayMFAStrongForTest(headers, currentKey, "too-short")
	require.ErrorIs(t, err, ErrGatewayMFAKey)
}

func TestVerifyGatewayMFAHeadersSeparatesKeyFailures(t *testing.T) {
	tests := []struct {
		name        string
		currentKey  string
		previousKey string
	}{
		{name: "missing current"},
		{name: "short current", currentKey: strings.Repeat("k", 31)},
		{name: "space current", currentKey: strings.Repeat("k", 31) + " "},
		{name: "newline current", currentKey: strings.Repeat("k", 31) + "\n"},
		{name: "non ASCII current", currentKey: strings.Repeat("k", 31) + "é"},
		{name: "invalid previous", currentKey: gatewayMFAGoldenKey, previousKey: "short"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := verifyGatewayMFAStrongForTest(gatewayMFAStrongGoldenHeaders(), test.currentKey, test.previousKey)
			require.ErrorIs(t, err, ErrGatewayMFAKey)
			require.NotErrorIs(t, err, ErrGatewayMFAInvalid)
		})
	}
}

func TestVerifyGatewayMFAHeadersRejectsCRLF(t *testing.T) {
	tests := []struct {
		name   string
		header string
		value  string
	}{
		{name: "subject CR", header: GatewayMFAHeaderSubject, value: "alice\rforged"},
		{name: "route LF", header: GatewayMFAHeaderRoute, value: "access-requests\nforged"},
		{name: "signature LF", header: GatewayMFAHeaderSignature, value: strings.Repeat("a", 64) + "\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			headers := gatewayMFAStrongGoldenHeaders()
			headers.Set(test.header, test.value)

			_, err := verifyGatewayMFAStrongForTest(headers, gatewayMFAGoldenKey, "")
			require.ErrorIs(t, err, ErrGatewayMFAInvalid)
		})
	}
}

func TestVerifyGatewayMFAHeadersStrongFreshnessAndPEPRecheck(t *testing.T) {
	headers := gatewayMFAStrongGoldenHeaders()
	at300 := time.Unix(1_754_400_300, 0)
	assertion, err := VerifyGatewayMFAHeaders(
		headers,
		gatewayMFAGoldenKey,
		"",
		"alice",
		"access-requests",
		"access-governance",
		at300,
	)
	require.NoError(t, err)
	require.True(t, assertion.IsStrongAt("alice", at300))
	require.False(t, assertion.IsStrongAt("alice", time.Unix(1_754_400_301, 0)))
	require.False(t, assertion.IsStrongAt("alice", time.Unix(1_754_399_999, 0)))
	require.False(t, assertion.IsStrongAt("mallory", at300))
	require.False(t, assertion.IsStrongAt("", at300))

	_, err = VerifyGatewayMFAHeaders(
		headers,
		gatewayMFAGoldenKey,
		"",
		"alice",
		"access-requests",
		"access-governance",
		time.Unix(1_754_400_301, 0),
	)
	require.ErrorIs(t, err, ErrGatewayMFAInvalid)
	_, err = VerifyGatewayMFAHeaders(
		headers,
		gatewayMFAGoldenKey,
		"",
		"alice",
		"access-requests",
		"access-governance",
		time.Unix(1_754_399_999, 0),
	)
	require.ErrorIs(t, err, ErrGatewayMFAInvalid)

	manuallyConstructed := assertion
	manuallyConstructed.verified = false
	require.False(t, manuallyConstructed.IsStrongAt("alice", at300))
	mutated := assertion
	mutated.Subject = "mallory"
	require.False(t, mutated.IsStrongAt("alice", at300))
}

func verifyGatewayMFAStrongForTest(headers http.Header, currentKey, previousKey string) (GatewayMFAAssertion, error) {
	return VerifyGatewayMFAHeaders(
		headers,
		currentKey,
		previousKey,
		"alice",
		"access-requests",
		"access-governance",
		time.Unix(1_754_400_100, 0),
	)
}

func gatewayMFAStrongGoldenHeaders() http.Header {
	return http.Header{
		GatewayMFAHeaderSubject:        []string{"alice"},
		GatewayMFAHeaderAAL:            []string{GatewayMFAAALStrong},
		GatewayMFAHeaderUV:             []string{"1"},
		GatewayMFAHeaderAuthTime:       []string{"1754400000"},
		GatewayMFAHeaderSessionBinding: []string{"1e0007c3bba79f5c4f0c6f61e4081ed08ed2e1698268a86eaf96ebe903dd4b7f"},
		GatewayMFAHeaderFactorEpoch:    []string{"7"},
		GatewayMFAHeaderRoute:          []string{"access-requests"},
		GatewayMFAHeaderAudience:       []string{"access-governance"},
		GatewayMFAHeaderEvidence:       []string{"fa1456e33d0f2bee5774d28467aafc0e0cd426031cc0782a6f66e7aa10aa5a1e"},
		GatewayMFAHeaderTimestamp:      []string{"1754400123"},
		GatewayMFAHeaderSignature:      []string{"7dd077f8e7778694a634ff0f7eb8e07c2747def5d412f65c41d43f827af2d57c"},
	}
}

func gatewayMFANoneGoldenHeaders() http.Header {
	return http.Header{
		GatewayMFAHeaderSubject:        []string{"alice"},
		GatewayMFAHeaderAAL:            []string{GatewayMFAAALNone},
		GatewayMFAHeaderUV:             []string{"0"},
		GatewayMFAHeaderAuthTime:       []string{"0"},
		GatewayMFAHeaderSessionBinding: []string{""},
		GatewayMFAHeaderFactorEpoch:    []string{"0"},
		GatewayMFAHeaderRoute:          []string{"access-requests"},
		GatewayMFAHeaderAudience:       []string{"access-governance"},
		GatewayMFAHeaderEvidence:       []string{"5ba80549e077c060be37c75303cae3e3062750332ccde7dc4936bf61d37c01f9"},
		GatewayMFAHeaderTimestamp:      []string{"1754400123"},
		GatewayMFAHeaderSignature:      []string{"8e241551a5a2dc403544719d17ae63eb58ebde04edc9ca63f9efd1731a0df49d"},
	}
}

func setGatewayMFATestEvidence(headers http.Header) {
	preimage := strings.Join([]string{
		GatewayMFAEvidenceDomain,
		headers.Get(GatewayMFAHeaderSubject),
		headers.Get(GatewayMFAHeaderAAL),
		headers.Get(GatewayMFAHeaderUV),
		headers.Get(GatewayMFAHeaderAuthTime),
		headers.Get(GatewayMFAHeaderSessionBinding),
		headers.Get(GatewayMFAHeaderFactorEpoch),
	}, "\n")
	digest := sha256.Sum256([]byte(preimage))
	headers.Set(GatewayMFAHeaderEvidence, hex.EncodeToString(digest[:]))
}

func signGatewayMFATestHeaders(headers http.Header, key string) {
	canonical := strings.Join([]string{
		GatewayMFAAssertionDomain,
		headers.Get(GatewayMFAHeaderSubject),
		headers.Get(GatewayMFAHeaderAAL),
		headers.Get(GatewayMFAHeaderUV),
		headers.Get(GatewayMFAHeaderAuthTime),
		headers.Get(GatewayMFAHeaderSessionBinding),
		headers.Get(GatewayMFAHeaderFactorEpoch),
		headers.Get(GatewayMFAHeaderRoute),
		headers.Get(GatewayMFAHeaderAudience),
		headers.Get(GatewayMFAHeaderEvidence),
		headers.Get(GatewayMFAHeaderTimestamp),
	}, "\n")
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(canonical))
	headers.Set(GatewayMFAHeaderSignature, hex.EncodeToString(mac.Sum(nil)))
}
