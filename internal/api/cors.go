package api

import (
	"net/http"
	"strings"
)

// NewCORSMiddleware returns the CORS middleware for the configured origins
// (CORS_ALLOWED_ORIGINS, normalised by config.NormalizeOrigin). With no
// origins every origin is allowed everywhere, as in earlier versions
// (CORSMiddleware).
//
// With a list, responses depend on the route:
//   - Authenticated API (every /api/v1/ route except the public ones below,
//     and unknown paths): Access-Control-Allow-Origin echoes the request's
//     Origin only when it is listed, and every response carries
//     "Vary: Origin" so caches never serve one origin's answer to another.
//     A preflight from an origin not listed gets 204 without any
//     Access-Control-Allow-* header, which the browser treats as a refusal.
//     Credentials (cookies) are never allowed: the web app sends bearer
//     tokens.
//   - Public API endpoints with no ambient authority (GET /healthz, heartbeat
//     pings, the waitlist): "*", as before, so jobs and pages on any origin
//     can call them.
//   - Browser pages (/status/, /verify-email/): no CORS headers. They are
//     navigated to, never fetched cross-origin by the web app; reading them
//     from another origin is not needed.
//
// OPTIONS requests are answered here (204) and never reach the routes.
func NewCORSMiddleware(origins []string) func(http.Handler) http.Handler {
	if len(origins) == 0 {
		return CORSMiddleware
	}
	allowed := make(map[string]bool, len(origins))
	for _, o := range origins {
		allowed[o] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			switch corsClassOf(r.URL.Path) {
			case corsPublic:
				setCORSHeaders(h, "*")
			case corsNone:
			default:
				h.Add("Vary", "Origin")
				if origin := r.Header.Get("Origin"); origin != "" && len(r.Header.Values("Origin")) == 1 && allowed[origin] {
					setCORSHeaders(h, origin)
				}
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// corsAllowHeaders are the request headers browsers may send cross-origin.
// X-Secret carries a heartbeat monitor's secret (HeartbeatHandler.Ping).
const corsAllowHeaders = "Content-Type, Authorization, X-Secret"

func setCORSHeaders(h http.Header, origin string) {
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", corsAllowHeaders)
	h.Set("Access-Control-Max-Age", "86400")
	// Lets the cross-origin frontend read Retry-After on 429 and 503.
	h.Set("Access-Control-Expose-Headers", "Retry-After")
}

type corsClass int

const (
	corsRestricted corsClass = iota
	corsPublic
	corsNone
)

func corsClassOf(path string) corsClass {
	switch {
	case path == "/healthz", path == "/api/v1/waitlist", strings.HasPrefix(path, "/api/v1/heartbeat/"):
		return corsPublic
	case strings.HasPrefix(path, "/status/"), strings.HasPrefix(path, "/verify-email/"):
		return corsNone
	default:
		return corsRestricted
	}
}
