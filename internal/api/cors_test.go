package api

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/getpong/pong-backend-go/internal/config"
)

const appOrigin = "https://app.example.com"

func origin(o string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Origin", o) }
}

func preflight(o string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Origin", o)
		r.Header.Set("Access-Control-Request-Method", "PUT")
		r.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
	}
}

func hasVaryOrigin(h http.Header) bool {
	return slices.Contains(h.Values("Vary"), "Origin")
}

// With CORS_ALLOWED_ORIGINS set, the authenticated API answers only listed
// origins, always with Vary: Origin; preflights from other origins get no
// Access-Control-Allow-* headers.
func TestCORSRestrictedOrigins(t *testing.T) {
	h, _, _ := newTestRouter(t, &config.Config{CORSAllowedOrigins: []string{appOrigin, "http://localhost:4200"}})

	for _, path := range []string{"/api/v1/monitors", "/api/v1/uptime/daily", "/api/v1/admin/stats", "/nope"} {
		// Allowed origin: echoed, with the usual headers (401 here: no token).
		rec := do(h, http.MethodGet, path, "192.0.2.70:1", nil, origin(appOrigin))
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != appOrigin {
			t.Fatalf("%s: Allow-Origin = %q", path, got)
		}
		if rec.Header().Get("Access-Control-Expose-Headers") != "Retry-After" || !hasVaryOrigin(rec.Header()) {
			t.Fatalf("%s: headers %v", path, rec.Header())
		}
		if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("%s: credentials must not be allowed", path)
		}

		// Other origin, a look-alike, and no origin: nothing allowed, still Vary.
		for _, o := range []string{"https://evil.example", "https://app.example.com.evil.example", "null", ""} {
			rec := do(h, http.MethodGet, path, "192.0.2.70:1", nil, origin(o))
			for k := range rec.Header() {
				if len(k) > 14 && k[:14] == "Access-Control" {
					t.Fatalf("%s from %q: unexpected %s", path, o, k)
				}
			}
			if !hasVaryOrigin(rec.Header()) {
				t.Fatalf("%s from %q: missing Vary: Origin", path, o)
			}
		}
	}

	// Preflight: allowed origin gets 204 with methods and headers.
	rec := do(h, http.MethodOptions, "/api/v1/monitors/1", "192.0.2.70:1", nil, preflight("http://localhost:4200"))
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:4200" ||
		rec.Header().Get("Access-Control-Allow-Methods") == "" || rec.Header().Get("Access-Control-Allow-Headers") != "Content-Type, Authorization, X-Secret" ||
		!hasVaryOrigin(rec.Header()) {
		t.Fatalf("allowed preflight: %d %v", rec.Code, rec.Header())
	}
	// Other origin: 204 but nothing allowed (the browser refuses).
	rec = do(h, http.MethodOptions, "/api/v1/monitors/1", "192.0.2.70:1", nil, preflight("https://evil.example"))
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Allow-Methods") != "" {
		t.Fatalf("refused preflight: %d %v", rec.Code, rec.Header())
	}

	// Two Origin headers: not a browser, nothing allowed.
	rec = do(h, http.MethodGet, "/api/v1/monitors", "192.0.2.70:1", nil, func(r *http.Request) {
		r.Header.Add("Origin", appOrigin)
		r.Header.Add("Origin", appOrigin)
	})
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("repeated Origin header allowed")
	}
}

// Public endpoints without ambient authority stay open to every origin;
// browser pages get no CORS headers.
func TestCORSPublicEndpoints(t *testing.T) {
	h, _, _ := newTestRouter(t, &config.Config{CORSAllowedOrigins: []string{appOrigin}})
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/healthz"},
		{http.MethodPost, "/api/v1/heartbeat/hb-token"},
		{http.MethodGet, "/api/v1/heartbeat/hb-token"},
		{http.MethodOptions, "/api/v1/heartbeat/hb-token"},
		{http.MethodPost, "/api/v1/waitlist"},
	} {
		rec := do(h, tc.method, tc.path, "192.0.2.71:1", nil, origin("https://ci.example.org"))
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("%s %s: Allow-Origin = %q", tc.method, tc.path, got)
		}
		if rec.Header().Get("Access-Control-Expose-Headers") != "Retry-After" {
			t.Fatalf("%s %s: Retry-After not exposed", tc.method, tc.path)
		}
	}
	// A browser ping with a heartbeat secret: the preflight must allow the
	// X-Secret header (HeartbeatHandler.Ping reads it), from any origin.
	assertHeartbeatSecretPreflight(t, h)

	for _, path := range []string{"/status/whatever", "/verify-email/whatever"} {
		rec := do(h, http.MethodGet, path, "192.0.2.71:1", nil, origin(appOrigin))
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("%s: Allow-Origin = %q", path, got)
		}
	}
}

// Unset keeps the earlier behaviour: every origin, every route.
func TestCORSUnsetAllowsAny(t *testing.T) {
	h, _, _ := newTestRouter(t, nil)
	for _, path := range []string{"/api/v1/monitors", "/status/x", "/healthz"} {
		rec := do(h, http.MethodGet, path, "192.0.2.72:1", nil, origin("https://anything.example"))
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("%s: Allow-Origin = %q", path, got)
		}
	}
	rec := httptest.NewRecorder()
	NewCORSMiddleware(nil)(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, "/api/v1/monitors", nil))
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("preflight: %d %v", rec.Code, rec.Header())
	}
	assertHeartbeatSecretPreflight(t, h)
}

// assertHeartbeatSecretPreflight checks that a cross-origin preflight for a
// heartbeat ping carrying X-Secret is allowed.
func assertHeartbeatSecretPreflight(t *testing.T, h http.Handler) {
	t.Helper()
	rec := do(h, http.MethodOptions, "/api/v1/heartbeat/hb-token", "192.0.2.73:1", nil, func(r *http.Request) {
		r.Header.Set("Origin", "https://ci.example.org")
		r.Header.Set("Access-Control-Request-Method", "POST")
		r.Header.Set("Access-Control-Request-Headers", "x-secret")
	})
	allowed := false
	for _, v := range strings.Split(rec.Header().Get("Access-Control-Allow-Headers"), ",") {
		if strings.EqualFold(strings.TrimSpace(v), "X-Secret") {
			allowed = true
		}
	}
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "*" || !allowed {
		t.Fatalf("heartbeat preflight with X-Secret: %d %v", rec.Code, rec.Header())
	}
}
