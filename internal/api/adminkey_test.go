package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/getpong/pong-backend-go/internal/store"
)

// An ADMIN_API_KEY without the "pong_" prefix (accepted only without Auth0)
// authenticates through APIKeyOnlyMiddleware; Auth0Middleware would parse it
// as a JWT, which is why the store refuses such keys when Auth0 is enabled.
func TestBareAdminKeyAuthenticatesWithoutAuth0(t *testing.T) {
	s, err := store.NewSQLite(filepath.Join(t.TempDir(), "test.db"), "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	const bareKey = "3f9c1e7a5b2d4c6e8f0a1b3c5d7e9f1a2b4c6d8e0f1a3b5c"
	if err := s.BootstrapAdminKey(context.Background(), bareKey, false); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, UserIDFromContext(r.Context()))
	})
	call := func(h http.Handler, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	apiKeyOnly := APIKeyOnlyMiddleware(s)(next)
	if rec := call(apiKeyOnly, bareKey); rec.Code != http.StatusOK || rec.Body.String() == "0" {
		t.Fatalf("APIKeyOnlyMiddleware: status %d body %q", rec.Code, rec.Body.String())
	}
	if rec := call(apiKeyOnly, bareKey+"x"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key: status %d", rec.Code)
	}

	// Documents why the prefix is required with Auth0 (no network: the token
	// is refused as malformed before any JWKS fetch).
	auth0 := Auth0Middleware("example.invalid", "aud", s, s)(next)
	if rec := call(auth0, bareKey); rec.Code != http.StatusUnauthorized {
		t.Fatalf("Auth0Middleware accepted a bare key: status %d", rec.Code)
	}
}
