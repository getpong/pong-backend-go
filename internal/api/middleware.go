package api

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getpong/pong-backend-go/internal/store"
)

type contextKey string

const userIDKey contextKey = "userID"

// UserIDFromContext extracts the authenticated user ID from the request context.
func UserIDFromContext(ctx context.Context) int64 {
	id, _ := ctx.Value(userIDKey).(int64)
	return id
}

// UserProvisioner creates or retrieves a local user from an Auth0 subject.
type UserProvisioner interface {
	EnsureUser(ctx context.Context, auth0Sub string, email string) (int64, error)
}

// APIKeyValidator validates an API key and returns the associated user ID.
type APIKeyValidator interface {
	GetUserIDByAPIKey(ctx context.Context, key string) (int64, error)
}

// JWKS cache tuning. Fixed on purpose: they bound the outbound traffic to
// Auth0 that unauthenticated requests can cause, and how long a key removed
// at Auth0 keeps being accepted.
//
// Ages are measured from the start of a fetch. A key removed at Auth0 is
// accepted until jwksMaxAge (10 min) after the start of the last successful
// fetch or, while fetches are failing, until jwksMaxAge after the start of
// the last failed attempt; never past jwksMaxStale (6 h) after the last
// successful fetch. This holds with or without traffic: a request past these
// limits waits for a fetch instead of using the cached keys.
const (
	// jwksTTL: younger keys are used with no outbound request.
	jwksTTL = 5 * time.Minute
	// jwksMaxAge: between jwksTTL and this age, keys are used immediately and
	// a background fetch replaces them. Past it, a request waits (at most
	// jwksFetchTimeout) for a fetch and uses the cached keys only if that
	// fetch fails.
	jwksMaxAge = 10 * time.Minute
	// jwksMaxStale: while fetches fail, keys are used until they reach this
	// age; then tokens get 503. Within it, a request waits for a fetch only
	// when the last failed attempt started jwksMaxAge or more ago (a quiet
	// server); with traffic, background attempts start every
	// jwksMinRefreshInterval, so nobody waits.
	jwksMaxStale = 6 * time.Hour
	// jwksMinRefreshInterval is the minimum time between two fetch attempts,
	// successful or not, whatever triggers them (unknown kid, age, cold
	// cache). At most one fetch is in flight at a time.
	jwksMinRefreshInterval = 15 * time.Second
	// jwksFetchTimeout bounds one fetch (connect, headers and body).
	jwksFetchTimeout = 5 * time.Second
	// jwksMaxBytes caps the JWKS response body (Auth0's is a few KB).
	jwksMaxBytes = 256 << 10
)

var (
	// errJWKSUnavailable: no usable key set could be obtained (cold cache or
	// cache too old, and the fetch failed or is rate limited after a failure).
	// The token may be valid; the client should retry later (503), not log the
	// user out.
	errJWKSUnavailable = errors.New("signing keys unavailable")
	// errJWKSUnknownKey: a recent successful fetch does not contain the
	// token's kid (401).
	errJWKSUnknownKey = errors.New("signing key not found")
)

// jwksCache caches RSA public keys fetched from Auth0's JWKS endpoint. See
// the constants above for the timing. Fetches are single-flight and rate
// limited to one start per jwksMinRefreshInterval, so made-up kids cannot
// multiply outbound requests; a fetch runs on its own context, independent
// of the requests waiting for it.
type jwksCache struct {
	jwksURL      string
	client       *http.Client
	now          func() time.Time
	fetchTimeout time.Duration

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time // start of the last successful fetch; zero if none yet
	lastAttempt time.Time // start of the last fetch attempt; zero if none yet
	inflight    *jwksFetch
	failing     bool      // the last completed attempt failed
	lastFailure time.Time // start of the last failed attempt
}

// jwksFetch is one in-flight fetch shared by every request waiting for it.
type jwksFetch struct {
	start time.Time
	done  chan struct{}
	err   error // set before done is closed
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func newJWKSCache(domain string) *jwksCache {
	return newJWKSCacheURL(fmt.Sprintf("https://%s/.well-known/jwks.json", domain))
}

func newJWKSCacheURL(jwksURL string) *jwksCache {
	return &jwksCache{
		jwksURL:      jwksURL,
		client:       &http.Client{},
		now:          time.Now,
		fetchTimeout: jwksFetchTimeout,
		keys:         make(map[string]*rsa.PublicKey),
	}
}

// getKey returns the public key for kid. Errors are errJWKSUnknownKey (the
// token cannot be valid), errJWKSUnavailable (try again later) or the
// context's error when ctx ends while waiting for a fetch.
func (c *jwksCache) getKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	now := c.now()
	age := now.Sub(c.fetchedAt)
	if key, ok := c.usableLocked(kid, now); ok {
		switch {
		case age < jwksTTL:
			c.mu.Unlock()
			return key, nil
		case age < jwksMaxAge || (c.failing && now.Sub(c.lastFailure) < jwksMaxAge):
			// Refresh in the background (no-op if in flight or rate
			// limited). After a recent failed attempt, keep serving without
			// waiting: during an outage with traffic, each call here starts
			// an attempt once the interval has passed, so lastFailure stays
			// recent and the outage adds no latency after the first failure.
			// lastFailure, not lastAttempt: an attempt still in flight must
			// not count, or requests arriving while a quiet server's waiting
			// fetch runs would be served from the old keys.
			// A failure alone does not extend the keys' use indefinitely: on
			// a quiet server the next request after jwksMaxAge waits for a
			// fresh fetch.
			c.startFetchLocked(now)
			c.mu.Unlock()
			return key, nil
		}
		// Too old to use without checking: wait for a fetch below. The
		// limiter cannot be closed here: an attempt in the last interval
		// either succeeded (age would be small), failed (c.failing with a
		// recent lastFailure, handled above) or is still in flight (joined
		// below).
	}

	f := c.startFetchLocked(now)
	if f == nil {
		// Rate limited, nothing in flight.
		defer c.mu.Unlock()
		if !c.failing && !c.fetchedAt.IsZero() && age < jwksTTL {
			// The last attempt, less than jwksMinRefreshInterval ago,
			// succeeded without this kid. Answer 401 rather than 503: with
			// 503 an attacker taking every fetch slot with made-up kids would
			// keep a user whose key was removed from ever being told to sign
			// in again. The cost is a kid Auth0 starts using within seconds
			// of our last fetch without having published it before: such a
			// token gets 401 until the next interval. This assumes (not
			// verified here) that Auth0 publishes the next signing key in the
			// JWKS before signing with it, so that case does not happen in
			// practice.
			return nil, errJWKSUnknownKey
		}
		return nil, errJWKSUnavailable
	}
	c.mu.Unlock()

	select {
	case <-f.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if key, ok := c.usableLocked(kid, c.now()); ok {
		return key, nil // fresh keys, or the stale ones after a failed fetch
	}
	if f.err != nil {
		return nil, errJWKSUnavailable
	}
	return nil, errJWKSUnknownKey
}

// retryAfter is how long until the next fetch may start, at least 1s.
func (c *jwksCache) retryAfter() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := jwksMinRefreshInterval - c.now().Sub(c.lastAttempt)
	if d < time.Second {
		d = time.Second
	}
	return d
}

func (c *jwksCache) usableLocked(kid string, now time.Time) (*rsa.PublicKey, bool) {
	key, ok := c.keys[kid]
	if !ok || now.Sub(c.fetchedAt) >= jwksMaxStale {
		return nil, false
	}
	return key, true
}

// startFetchLocked returns the in-flight fetch, starts a new one, or returns
// nil when the last attempt started less than jwksMinRefreshInterval ago.
func (c *jwksCache) startFetchLocked(now time.Time) *jwksFetch {
	if c.inflight != nil {
		return c.inflight
	}
	if !c.lastAttempt.IsZero() && now.Sub(c.lastAttempt) < jwksMinRefreshInterval {
		return nil
	}
	c.lastAttempt = now
	f := &jwksFetch{start: now, done: make(chan struct{})}
	c.inflight = f
	go c.runFetch(f)
	return f
}

// runFetch fetches the key set with its own timeout (jwksFetchTimeout,
// covering connect, headers and body), independent of the
// request that triggered it (other requests may be waiting for it). On
// failure the previous keys are kept.
func (c *jwksCache) runFetch(f *jwksFetch) {
	ctx, cancel := context.WithTimeout(context.Background(), c.fetchTimeout)
	defer cancel()
	keys, err := c.fetch(ctx)

	c.mu.Lock()
	if err == nil {
		c.keys = keys
		// The start, not the end: the answer may reflect Auth0's state as of
		// the request, so ages (and the removal bound) count from there.
		c.fetchedAt = f.start
		if c.failing {
			slog.Info("JWKS fetch succeeded again", "keys", len(keys))
		}
		c.failing = false
	} else {
		// At most one line per jwksMinRefreshInterval.
		args := []any{"error", err}
		if !c.fetchedAt.IsZero() {
			args = append(args, "keys_age", c.now().Sub(c.fetchedAt).Round(time.Second))
		}
		slog.Warn("JWKS fetch failed; keeping previous keys", args...)
		c.failing = true
		c.lastFailure = f.start
	}
	f.err = err
	c.inflight = nil
	c.mu.Unlock()
	close(f.done)
}

func (c *jwksCache) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read JWKS: %w", err)
	}
	if len(body) > jwksMaxBytes {
		return nil, fmt.Errorf("JWKS larger than %d bytes", jwksMaxBytes)
	}
	var jwks jwksResponse
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey)
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || k.Use != "sig" {
			continue
		}
		pub, err := parseRSAPublicKey(k.N, k.E)
		if err != nil {
			slog.Warn("skipping invalid JWKS key", "kid", k.Kid, "error", err)
			continue
		}
		keys[k.Kid] = pub
	}
	// Auth0 always publishes at least one signing key; an empty set is a
	// broken answer and must not wipe the keys we have.
	if len(keys) == 0 {
		return nil, errors.New("JWKS contains no usable RSA signing keys")
	}
	return keys, nil
}

func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, fmt.Errorf("decode n: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, fmt.Errorf("decode e: %w", err)
	}

	if len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, fmt.Errorf("invalid exponent length %d", len(eBytes))
	}

	n := new(big.Int).SetBytes(nBytes)
	e := 0
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}

	return &rsa.PublicKey{N: n, E: e}, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Aud   any    `json:"aud"`
	Iss   string `json:"iss"`
	Exp   int64  `json:"exp"`
}

func (c *jwtClaims) hasAudience(aud string) bool {
	switch v := c.Aud.(type) {
	case string:
		return v == aud
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok && s == aud {
				return true
			}
		}
	}
	return false
}

// APIKeyOnlyMiddleware validates only API keys. Used when Auth0 is not enabled.
// It looks up any bearer token, so an ADMIN_API_KEY without the "pong_" prefix
// works here (unlike with Auth0Middleware).
func APIKeyOnlyMiddleware(akValidator APIKeyValidator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := r.Header.Get("Authorization")
			if header == "" {
				respondError(w, http.StatusUnauthorized, "missing authorization header")
				return
			}

			parts := strings.SplitN(header, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				respondError(w, http.StatusUnauthorized, "invalid authorization header")
				return
			}

			userID, err := akValidator.GetUserIDByAPIKey(r.Context(), parts[1])
			if err != nil {
				respondError(w, http.StatusUnauthorized, "invalid api key")
				return
			}
			ctx := context.WithValue(r.Context(), userIDKey, userID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// Auth0Middleware validates Auth0-issued RS256 JWT tokens or API keys,
// auto-provisions local users, and injects the user ID into the request context.
//
// Signing keys come from the tenant's JWKS (see jwksCache). When they cannot
// be obtained the answer is 503 with Retry-After, not 401: the token may be
// valid, and clients treat 401 as "session expired". API keys never touch the
// JWKS.
func Auth0Middleware(domain, audience string, provisioner UserProvisioner, apiKeyValidator ...APIKeyValidator) func(http.Handler) http.Handler {
	var akValidator APIKeyValidator
	if len(apiKeyValidator) > 0 {
		akValidator = apiKeyValidator[0]
	}
	return auth0Middleware(newJWKSCache(domain), fmt.Sprintf("https://%s/", domain), audience, provisioner, akValidator)
}

func auth0Middleware(cache *jwksCache, issuer, audience string, provisioner UserProvisioner, akValidator APIKeyValidator) func(http.Handler) http.Handler {

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := r.Header.Get("Authorization")
			if header == "" {
				respondError(w, http.StatusUnauthorized, "missing authorization header")
				return
			}

			parts := strings.SplitN(header, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				respondError(w, http.StatusUnauthorized, "invalid authorization header")
				return
			}

			token := parts[1]

			// API key flow: keys start with "pong_".
			if strings.HasPrefix(token, "pong_") && akValidator != nil {
				userID, err := akValidator.GetUserIDByAPIKey(r.Context(), token)
				if err != nil {
					respondError(w, http.StatusUnauthorized, "invalid api key")
					return
				}
				ctx := context.WithValue(r.Context(), userIDKey, userID)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			segments := strings.Split(token, ".")
			if len(segments) != 3 {
				respondError(w, http.StatusUnauthorized, "malformed token")
				return
			}

			// Decode and validate header.
			headerJSON, err := base64.RawURLEncoding.DecodeString(segments[0])
			if err != nil {
				respondError(w, http.StatusUnauthorized, "invalid token header")
				return
			}
			var hdr jwtHeader
			if err := json.Unmarshal(headerJSON, &hdr); err != nil {
				respondError(w, http.StatusUnauthorized, "invalid token header")
				return
			}
			if hdr.Alg != "RS256" {
				respondError(w, http.StatusUnauthorized, "unsupported signing algorithm")
				return
			}

			// Decode and validate claims.
			claimsJSON, err := base64.RawURLEncoding.DecodeString(segments[1])
			if err != nil {
				respondError(w, http.StatusUnauthorized, "invalid token claims")
				return
			}
			var claims jwtClaims
			if err := json.Unmarshal(claimsJSON, &claims); err != nil {
				respondError(w, http.StatusUnauthorized, "invalid token claims")
				return
			}

			if claims.Iss != issuer {
				respondError(w, http.StatusUnauthorized, "invalid token issuer")
				return
			}
			if !claims.hasAudience(audience) {
				respondError(w, http.StatusUnauthorized, "invalid token audience")
				return
			}
			if time.Now().Unix() > claims.Exp {
				respondError(w, http.StatusUnauthorized, "token expired")
				return
			}
			if claims.Sub == "" {
				respondError(w, http.StatusUnauthorized, "missing sub claim")
				return
			}

			// Verify RS256 signature.
			pubKey, err := cache.getKey(r.Context(), hdr.Kid)
			if errors.Is(err, errJWKSUnknownKey) {
				respondError(w, http.StatusUnauthorized, "unable to verify token signature")
				return
			}
			if err != nil {
				// Keys unavailable, or the client went away while waiting.
				secs := int((cache.retryAfter() + time.Second - 1) / time.Second)
				w.Header().Set("Retry-After", strconv.Itoa(secs))
				respondError(w, http.StatusServiceUnavailable, "unable to verify token signature right now, try again later")
				return
			}

			signingInput := segments[0] + "." + segments[1]
			hash := sha256.Sum256([]byte(signingInput))
			sig, err := base64.RawURLEncoding.DecodeString(segments[2])
			if err != nil {
				respondError(w, http.StatusUnauthorized, "invalid token signature")
				return
			}
			if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], sig); err != nil {
				respondError(w, http.StatusUnauthorized, "invalid token signature")
				return
			}

			// Auto-provision local user.
			userID, err := provisioner.EnsureUser(r.Context(), claims.Sub, claims.Email)
			if err != nil {
				slog.Error("failed to provision user", "sub", claims.Sub, "error", err)
				respondError(w, http.StatusInternalServerError, "failed to provision user")
				return
			}

			ctx := context.WithValue(r.Context(), userIDKey, userID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AdminMiddleware checks that the authenticated user has admin privileges.
func AdminMiddleware(s store.APIStore) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID := UserIDFromContext(r.Context())
			if userID == 0 {
				respondError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			isAdmin, err := s.IsAdmin(r.Context(), userID)
			if err != nil || !isAdmin {
				respondError(w, http.StatusNotFound, "not found")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CORSMiddleware adds permissive CORS headers for development.
func CORSMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Max-Age", "86400")
		// Lets the cross-origin frontend read Retry-After on 429 responses.
		// Set before the handler chain runs, so it is on every response,
		// including rate-limit refusals and errors.
		w.Header().Set("Access-Control-Expose-Headers", "Retry-After")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	statusCode int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.statusCode = code
	sr.ResponseWriter.WriteHeader(code)
}

// LoggingMiddleware logs method, path, status code, and duration. The path is
// passed through logPath, which hides the tokens of public URLs; the query
// string is never logged.
func LoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("request",
			"method", r.Method,
			"path", logPath(r.URL.Path),
			"status", rec.statusCode,
			"duration", time.Since(start),
		)
	})
}

// maxRequestBodyBytes caps every request body. JSON payloads in this API are
// small; the status page password form applies its own tighter cap.
const maxRequestBodyBytes int64 = 1 << 20

// BodyLimitMiddleware caps request bodies at limit bytes. Requests that
// declare a larger Content-Length are rejected up front; bodies that turn out
// to be larger while being read make the handler's decode fail, and the
// resulting 400 is turned into a 413 JSON error here so handlers need no
// special casing.
func BodyLimitMiddleware(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body == nil || r.Body == http.NoBody {
				next.ServeHTTP(w, r)
				return
			}
			if r.ContentLength > limit {
				respondBodyTooLarge(w)
				return
			}
			tw := &bodyLimitWriter{ResponseWriter: w}
			r.Body = &bodyLimitReader{ReadCloser: http.MaxBytesReader(w, r.Body, limit), exceeded: &tw.exceeded}
			next.ServeHTTP(tw, r)
		})
	}
}

func respondBodyTooLarge(w http.ResponseWriter) {
	w.Header().Del("Content-Length")
	// The rest of the body is not read; do not reuse the connection.
	w.Header().Set("Connection", "close")
	respondError(w, http.StatusRequestEntityTooLarge, "request body too large")
}

// bodyLimitReader records whether the body limit was hit.
type bodyLimitReader struct {
	io.ReadCloser
	exceeded *atomic.Bool
}

func (b *bodyLimitReader) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	var mbe *http.MaxBytesError
	if err != nil && errors.As(err, &mbe) {
		b.exceeded.Store(true)
	}
	return n, err
}

// bodyLimitWriter replaces a handler's 400 response with a 413 once the body
// limit has been hit.
type bodyLimitWriter struct {
	http.ResponseWriter
	exceeded    atomic.Bool
	wroteHeader bool
	suppress    bool
}

func (b *bodyLimitWriter) WriteHeader(code int) {
	if b.wroteHeader {
		return
	}
	b.wroteHeader = true
	if code == http.StatusBadRequest && b.exceeded.Load() {
		b.suppress = true
		respondBodyTooLarge(b.ResponseWriter)
		return
	}
	b.ResponseWriter.WriteHeader(code)
}

func (b *bodyLimitWriter) Write(p []byte) (int, error) {
	if !b.wroteHeader {
		b.WriteHeader(http.StatusOK)
	}
	if b.suppress {
		return len(p), nil
	}
	return b.ResponseWriter.Write(p)
}

func (b *bodyLimitWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }
