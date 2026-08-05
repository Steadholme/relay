package access

import (
	"context"
	"net/http/httptest"
	"testing"
)

func TestAuthenticateFailsClosedWithoutProviders(t *testing.T) {
	request := httptest.NewRequest("GET", "/v1/models", nil)
	for _, manager := range []*Manager{nil, NewManager()} {
		result, authErr := manager.Authenticate(context.Background(), request)
		if result != nil {
			t.Fatalf("unexpected authentication result: %#v", result)
		}
		if authErr == nil || !IsAuthErrorCode(authErr, AuthErrorCodeNoCredentials) {
			t.Fatalf("expected no-credentials error, got %#v", authErr)
		}
	}
}
