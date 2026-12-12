package api

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testIssuer   = "https://tenant.example.test/"
	testAudience = "https://api.example.test"
)

var (
	testRSAOnce sync.Once
	testRSAKeys [2]*rsa.PrivateKey
)

// testKeys returns two RSA keys, generated once per test binary.
func testKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	testRSAOnce.Do(func() {
		for i := range testRSAKeys {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			testRSAKeys[i] = k
		}
	})
	return testRSAKeys[0], testRSAKeys[1]
}

// fakeJWKS is an httptest JWKS endpoint whose answer can be changed.
type fakeJWKS struct {
	srv  *httptest.Server
	hits atomic.Int64

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	status  int
	rawBody []byte        // if set, served instead of the key set
	block   chan struct{} // if set, handlers wait for it to close
	entered chan struct{} // if set, receives once per request before blocking
}

func newFakeJWKS(t *testing.T, keys map[string]*rsa.PublicKey) *fakeJWKS {
	t.Helper()
	f := &fakeJWKS{keys: keys, status: http.StatusOK}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeJWKS) serve(w http.ResponseWriter, _ *http.Request) {
	f.hits.Add(1)
	f.mu.Lock()
	block, entered := f.block, f.entered
	status, raw := f.status, f.rawBody
	var resp jwksResponse
	for kid, k := range f.keys {
		resp.Keys = append(resp.Keys, jwkFor(kid, k))
	}
	f.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
	}
	if block != nil {
		<-block
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	if raw != nil {
		w.Write(raw)
		return
	}
	json.NewEncoder(w).Encode(resp)
}

func (f *fakeJWKS) set(fn func(f *fakeJWKS)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

// testSigningInput returns header.claims of a token that passes every check
// before the signature (issuer, audience, expiry, subject).
func testSigningInput(kid string) string {
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	claims, _ := json.Marshal(map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": "auth0|user",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	return base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(claims)
}

// unsignedTestToken is what an unauthenticated attacker can send for free.
func unsignedTestToken(kid string) string {
	return testSigningInput(kid) + ".AAAA"
}

func signTestToken(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	input := testSigningInput(kid)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type jwksFakeProvisioner struct{}

func (jwksFakeProvisioner) EnsureUser(context.Context, string, string) (int64, error) {
	return 42, nil
}

type jwksFakeAPIKeys struct{}

func (jwksFakeAPIKeys) GetUserIDByAPIKey(_ context.Context, key string) (int64, error) {
	if key == "pong_goodkey" {
		return 7, nil
	}
	return 0, errors.New("not found")
}

type jwksHarness struct {
	t     *testing.T
	jwks  *fakeJWKS
	cache *jwksCache
	clock *fakeClock
	h     http.Handler
}

func newJWKSHarness(t *testing.T, keys map[string]*rsa.PublicKey) *jwksHarness {
	t.Helper()
	jw := newFakeJWKS(t, keys)
	cache := newJWKSCacheURL(jw.srv.URL)
	clock := newFakeClock()
	cache.now = clock.Now
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "user=%d", UserIDFromContext(r.Context()))
	})
	h := auth0Middleware(cache, testIssuer, testAudience, jwksFakeProvisioner{}, jwksFakeAPIKeys{})(next)
	return &jwksHarness{t: t, jwks: jw, cache: cache, clock: clock, h: h}
}

func (h *jwksHarness) do(bearer string) *httptest.ResponseRecorder {
	return h.doCtx(context.Background(), bearer)
}

func (h *jwksHarness) doCtx(ctx context.Context, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return rec
}

func (h *jwksHarness) expect(bearer string, want int) *httptest.ResponseRecorder {
	h.t.Helper()
	rec := h.do(bearer)
	if rec.Code != want {
		h.t.Fatalf("status = %d, want %d (body %q)", rec.Code, want, rec.Body.String())
	}
	return rec
}

// waitIdle waits for a background fetch, if any, to finish.
func (h *jwksHarness) waitIdle() {
	h.cache.mu.Lock()
	f := h.cache.inflight
	h.cache.mu.Unlock()
	if f != nil {
		<-f.done
	}
}

func (h *jwksHarness) hits() int64 { return h.jwks.hits.Load() }

func assertRetryAfter(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	secs, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil || secs < 1 || secs > int(jwksMinRefreshInterval/time.Second) {
		t.Fatalf("Retry-After = %q, want 1..%d", rec.Header().Get("Retry-After"), int(jwksMinRefreshInterval/time.Second))
	}
}

// jwkFor is the JWKS entry of a public key.
func jwkFor(kid string, k *rsa.PublicKey) jwkKey {
	return jwkKey{
		Kty: "RSA", Kid: kid, Use: "sig",
		N: base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
	}
}

// paddedJWKS is a valid JWKS with one key, padded to exactly size bytes.
func paddedJWKS(t *testing.T, kid string, k *rsa.PublicKey, size int) []byte {
	t.Helper()
	type padded struct {
		Keys []jwkKey `json:"keys"`
		Pad  string   `json:"pad"`
	}
	base, _ := json.Marshal(padded{Keys: []jwkKey{jwkFor(kid, k)}})
	body, _ := json.Marshal(padded{Keys: []jwkKey{jwkFor(kid, k)}, Pad: strings.Repeat("x", size-len(base))})
	if len(body) != size {
		t.Fatalf("padded body is %d bytes, want %d", len(body), size)
	}
	return body
}

// doAsync runs a request in the background and returns its status code.
func (h *jwksHarness) doAsync(bearer string) <-chan int {
	ch := make(chan int, 1)
	go func() { ch <- h.do(bearer).Code }()
	return ch
}

// blockJWKS makes the endpoint hang until the returned release is called
// (also called at t's cleanup, so a failing test does not hang). entered
// receives once per request that reached the endpoint.
func (h *jwksHarness) blockJWKS(t *testing.T) (entered <-chan struct{}, release func()) {
	ch := make(chan struct{})
	ent := make(chan struct{}, 100)
	var once sync.Once
	release = func() { once.Do(func() { close(ch) }) }
	h.jwks.set(func(f *fakeJWKS) { f.block, f.entered = ch, ent })
	t.Cleanup(release)
	return ent, release
}

// waitEntered waits for a request to reach the blocked endpoint.
func waitEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no fetch reached the JWKS endpoint")
	}
}

// Made-up kids cause at most one fetch per jwksMinRefreshInterval, however
// many requests and however concurrent, and valid tokens keep working.
func TestJWKSUnknownKidFloodBounded(t *testing.T) {
	a, _ := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
	good := signTestToken(t, a, "A")
	h.expect(good, http.StatusOK)
	if h.hits() != 1 {
		t.Fatalf("hits = %d after warm-up, want 1", h.hits())
	}

	for round := range 3 {
		var wg sync.WaitGroup
		for i := range 200 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// Within the interval of a successful fetch, or after the fetch
				// made for it: the kid is known to be absent, so 401.
				if rec := h.do(unsignedTestToken(fmt.Sprintf("bogus-%d-%d", round, i))); rec.Code != http.StatusUnauthorized {
					t.Errorf("status %d, want 401", rec.Code)
				}
			}()
		}
		wg.Wait()
		h.expect(good, http.StatusOK)
		// Round 0 is within the interval of the warm-up fetch: no fetch.
		// Each later round starts one interval after the previous one: one.
		if want := int64(1 + round); h.hits() != want {
			t.Fatalf("round %d: hits = %d, want %d", round, h.hits(), want)
		}
		h.clock.Advance(jwksMinRefreshInterval)
	}
}

// Concurrent requests on a cold cache share one fetch; a waiter whose
// request is cancelled leaves without breaking the fetch for the others.
func TestJWKSConcurrentRequestsShareOneFetch(t *testing.T) {
	a, _ := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
	release := make(chan struct{})
	entered := make(chan struct{}, 10)
	h.jwks.set(func(f *fakeJWKS) { f.block, f.entered = release, entered })
	good := signTestToken(t, a, "A")

	const n = 50
	var started, wg sync.WaitGroup
	codes := make([]int, n)
	for i := range n {
		started.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			started.Done()
			codes[i] = h.do(good).Code
		}()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancelled := make(chan int)
	go func() { cancelled <- h.doCtx(ctx, good).Code }()

	started.Wait()
	waitEntered(t, entered) // the single fetch is in progress
	cancel()
	if code := <-cancelled; code != http.StatusServiceUnavailable {
		t.Fatalf("cancelled request: status %d, want 503", code)
	}
	close(release)
	wg.Wait()
	for i, c := range codes {
		if c != http.StatusOK {
			t.Fatalf("request %d: status %d, want 200", i, c)
		}
	}
	if h.hits() != 1 {
		t.Fatalf("hits = %d, want 1", h.hits())
	}
}

// Quiet server, Auth0 reachable: a key removed at Auth0 is not accepted once
// the cached keys are jwksMaxAge old, even if no request came in meanwhile.
// Requests past that age wait for the fetch instead of using the old keys.
func TestJWKSRemovedKeyBoundWithoutTraffic(t *testing.T) {
	a, b := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey, "B": &b.PublicKey})
	tokA := signTestToken(t, a, "A")
	h.expect(tokA, http.StatusOK)
	h.jwks.set(func(f *fakeJWKS) { f.keys = map[string]*rsa.PublicKey{"B": &b.PublicKey} })

	for _, quiet := range []time.Duration{jwksMaxAge, jwksMaxStale - time.Minute} {
		ok := t.Run(quiet.String(), func(t *testing.T) {
			h.clock.Advance(quiet)
			hits := h.hits()
			entered, release := h.blockJWKS(t)
			results := make([]<-chan int, 100)
			for i := range results {
				results[i] = h.doAsync(tokA)
			}
			waitEntered(t, entered)
			// While the fetch hangs, nobody has been served with the old key.
			select {
			case code := <-results[0]:
				t.Fatalf("request answered %d during the fetch, want it to wait", code)
			case <-time.After(20 * time.Millisecond):
			}
			release()
			for i, ch := range results {
				if code := <-ch; code != http.StatusUnauthorized {
					t.Fatalf("request %d: status %d, want 401", i, code)
				}
			}
			if h.hits() != hits+1 {
				t.Fatalf("hits = %d, want %d", h.hits(), hits+1)
			}
			h.jwks.set(func(f *fakeJWKS) { f.block, f.entered = nil, nil })
			h.expect(signTestToken(t, b, "B"), http.StatusOK)
			// Re-arm: the next subtest starts from a fresh fetch.
			h.clock.Advance(jwksMinRefreshInterval)
		})
		if !ok {
			return
		}
	}
}

// One failed fetch, then Auth0 recovers and removes a key, then no traffic:
// the failure does not extend the use of the old keys past jwksMaxAge after
// that failed attempt.
func TestJWKSRemovedKeyBoundAfterOneFailure(t *testing.T) {
	a, b := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey, "B": &b.PublicKey})
	tokA := signTestToken(t, a, "A")
	h.expect(tokA, http.StatusOK)

	h.jwks.set(func(f *fakeJWKS) { f.status = http.StatusBadGateway })
	h.clock.Advance(jwksMinRefreshInterval)
	h.expect(unsignedTestToken("made-up"), http.StatusServiceUnavailable) // one failed fetch
	h.jwks.set(func(f *fakeJWKS) {
		f.status = http.StatusOK
		f.keys = map[string]*rsa.PublicKey{"B": &b.PublicKey}
	})

	// Quiet until jwksMaxAge after the failed attempt: requests wait for a
	// fresh fetch (none is served from the old keys meanwhile) and get 401.
	h.clock.Advance(jwksMaxAge)
	entered, release := h.blockJWKS(t)
	results := make([]<-chan int, 100)
	for i := range results {
		results[i] = h.doAsync(tokA)
	}
	waitEntered(t, entered)
	select {
	case code := <-results[0]:
		t.Fatalf("request answered %d during the fetch, want it to wait", code)
	case <-time.After(20 * time.Millisecond):
	}
	release()
	for i, ch := range results {
		if code := <-ch; code != http.StatusUnauthorized {
			t.Fatalf("request %d: status %d, want 401", i, code)
		}
	}

	// Same after a long quiet period (the reported 5 h case).
	h2 := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey, "B": &b.PublicKey})
	h2.expect(tokA, http.StatusOK)
	h2.jwks.set(func(f *fakeJWKS) { f.status = http.StatusBadGateway })
	h2.clock.Advance(jwksMinRefreshInterval)
	h2.expect(unsignedTestToken("made-up"), http.StatusServiceUnavailable)
	h2.jwks.set(func(f *fakeJWKS) {
		f.status = http.StatusOK
		f.keys = map[string]*rsa.PublicKey{"B": &b.PublicKey}
	})
	h2.clock.Advance(5 * time.Hour)
	for range 100 {
		h2.expect(tokA, http.StatusUnauthorized)
	}
}

// With traffic, Auth0 reachable: between jwksTTL and jwksMaxAge a removed key
// is still accepted while the background fetch runs (without waiting for
// it), and refused as soon as the fetch completes.
func TestJWKSRotatedOutKeyStops(t *testing.T) {
	a, b := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey, "B": &b.PublicKey})
	tokA := signTestToken(t, a, "A")
	h.expect(tokA, http.StatusOK)

	h.jwks.set(func(f *fakeJWKS) { f.keys = map[string]*rsa.PublicKey{"B": &b.PublicKey} })
	h.clock.Advance(jwksTTL - time.Second)
	h.expect(tokA, http.StatusOK) // fresh, no fetch
	if h.hits() != 1 {
		t.Fatalf("hits = %d, want 1", h.hits())
	}

	h.clock.Advance(time.Second)
	entered, release := h.blockJWKS(t)
	// Stale but within jwksMaxAge: served at once, fetch in the background.
	for range 3 {
		select {
		case code := <-h.doAsync(tokA):
			if code != http.StatusOK {
				t.Fatalf("status %d, want 200", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("request blocked on the in-flight fetch")
		}
	}
	waitEntered(t, entered)
	release()
	h.waitIdle()
	h.expect(tokA, http.StatusUnauthorized)
	h.expect(signTestToken(t, b, "B"), http.StatusOK)
	if h.hits() != 2 {
		t.Fatalf("hits = %d, want 2", h.hits())
	}
}

// When fetches fail, the last good keys are used until jwksMaxStale after
// the last successful fetch, with at most one fetch per interval; requests
// do not wait while the last failed attempt is under jwksMaxAge old, and a
// request after a quiet period waits once for a fresh attempt; then 503.
func TestJWKSStaleKeysServedWhileFetchFails(t *testing.T) {
	a, _ := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
	good := signTestToken(t, a, "A")
	h.expect(good, http.StatusOK)

	h.jwks.set(func(f *fakeJWKS) { f.status = http.StatusInternalServerError })

	// Past jwksMaxAge: the first request waits for the fetch, which fails,
	// and is then served from the old keys.
	h.clock.Advance(jwksMaxAge)
	h.expect(good, http.StatusOK)
	if h.hits() != 2 {
		t.Fatalf("hits = %d, want 2", h.hits())
	}
	for range 20 {
		h.expect(good, http.StatusOK) // rate limited: no fetch
	}
	if h.hits() != 2 {
		t.Fatalf("hits = %d, want 2", h.hits())
	}

	// After a failure, later requests do not wait even for a hanging fetch.
	h.clock.Advance(jwksMinRefreshInterval)
	entered, release := h.blockJWKS(t)
	select {
	case code := <-h.doAsync(good):
		if code != http.StatusOK {
			t.Fatalf("status %d, want 200", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("request waited for the fetch while Auth0 is failing")
	}
	waitEntered(t, entered)
	release()
	h.waitIdle()
	h.jwks.set(func(f *fakeJWKS) { f.block, f.entered = nil, nil })

	// Quiet, failed attempt more than jwksMaxAge ago: the request waits for
	// a new attempt (which fails) and is then served from the old keys.
	h.clock.Advance(jwksMaxAge)
	hits := h.hits()
	h.expect(good, http.StatusOK)
	if h.hits() != hits+1 {
		t.Fatalf("hits = %d, want %d (a synchronous attempt)", h.hits(), hits+1)
	}

	// Just before jwksMaxStale: still accepted.
	h.clock.Advance(jwksMaxStale - 2*jwksMaxAge - jwksMinRefreshInterval - time.Second)
	h.expect(good, http.StatusOK)
	h.waitIdle()

	// At jwksMaxStale: 503 (not 401), with Retry-After, and no extra fetch.
	h.clock.Advance(time.Second)
	hits = h.hits()
	assertRetryAfter(t, h.expect(good, http.StatusServiceUnavailable))
	h.expect(good, http.StatusServiceUnavailable)
	if h.hits() != hits {
		t.Fatalf("fetch within the refresh interval")
	}

	// Auth0 back: accepted again after the interval.
	h.jwks.set(func(f *fakeJWKS) { f.status = http.StatusOK })
	h.clock.Advance(jwksMinRefreshInterval)
	h.expect(good, http.StatusOK)
}

// Rotation in. Auth0 is assumed to publish the next key before signing with
// it; then the new kid is in the cache before the first token uses it. A kid
// used before it was published at our last successful fetch gets 401 until
// the next interval; after a failed fetch it gets 503.
func TestJWKSRotatedInKey(t *testing.T) {
	a, b := testKeys(t)
	tokB := signTestToken(t, b, "B")

	t.Run("published in advance", func(t *testing.T) {
		h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
		h.expect(signTestToken(t, a, "A"), http.StatusOK)
		h.jwks.set(func(f *fakeJWKS) { f.keys = map[string]*rsa.PublicKey{"A": &a.PublicKey, "B": &b.PublicKey} })
		h.clock.Advance(jwksTTL)
		h.expect(signTestToken(t, a, "A"), http.StatusOK) // background refresh
		h.waitIdle()
		h.expect(tokB, http.StatusOK)
	})

	t.Run("unknown kid seconds after a successful fetch", func(t *testing.T) {
		h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
		h.expect(signTestToken(t, a, "A"), http.StatusOK)
		h.jwks.set(func(f *fakeJWKS) { f.keys = map[string]*rsa.PublicKey{"A": &a.PublicKey, "B": &b.PublicKey} })
		h.expect(tokB, http.StatusUnauthorized)
		h.clock.Advance(jwksMinRefreshInterval)
		h.expect(tokB, http.StatusOK)
		if h.hits() != 2 {
			t.Fatalf("hits = %d, want 2", h.hits())
		}
	})

	t.Run("unknown kid after a failed fetch", func(t *testing.T) {
		h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
		h.expect(signTestToken(t, a, "A"), http.StatusOK)
		h.jwks.set(func(f *fakeJWKS) { f.status = http.StatusBadGateway })
		h.clock.Advance(jwksMinRefreshInterval)
		h.expect(tokB, http.StatusServiceUnavailable) // fetch fails
		assertRetryAfter(t, h.expect(tokB, http.StatusServiceUnavailable))
		h.jwks.set(func(f *fakeJWKS) {
			f.status = http.StatusOK
			f.keys = map[string]*rsa.PublicKey{"A": &a.PublicKey, "B": &b.PublicKey}
		})
		h.clock.Advance(jwksMinRefreshInterval)
		h.expect(tokB, http.StatusOK)
	})
}

// An attacker taking every fetch slot with made-up kids cannot keep a user
// whose key was removed on 503: the user gets 401 (sign in again).
func TestJWKSRemovedKeyGets401UnderFlood(t *testing.T) {
	a, b := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey, "B": &b.PublicKey})
	tokA := signTestToken(t, a, "A")
	h.expect(tokA, http.StatusOK)
	h.jwks.set(func(f *fakeJWKS) { f.keys = map[string]*rsa.PublicKey{"B": &b.PublicKey} })
	for i := range 20 {
		h.clock.Advance(jwksMinRefreshInterval)
		h.expect(unsignedTestToken(fmt.Sprintf("bogus-%d", i)), http.StatusUnauthorized) // takes the slot
		h.clock.Advance(time.Second)
		h.expect(tokA, http.StatusUnauthorized)
	}
}

// A hanging endpoint costs at most the fetch timeout.
func TestJWKSFetchTimeout(t *testing.T) {
	a, _ := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
	h.cache.fetchTimeout = 50 * time.Millisecond
	h.blockJWKS(t) // never released before cleanup
	start := time.Now()
	assertRetryAfter(t, h.expect(signTestToken(t, a, "A"), http.StatusServiceUnavailable))
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("request took %v, want about the 50ms fetch timeout", d)
	}
}

func TestJWKSStatusCodes(t *testing.T) {
	a, b := testKeys(t)

	t.Run("cold cache, JWKS down: 503", func(t *testing.T) {
		h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
		h.jwks.set(func(f *fakeJWKS) { f.status = http.StatusBadGateway })
		assertRetryAfter(t, h.expect(signTestToken(t, a, "A"), http.StatusServiceUnavailable))
	})

	t.Run("bad tokens: 401", func(t *testing.T) {
		h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
		good := signTestToken(t, a, "A")
		h.expect(good, http.StatusOK)
		// Signed by another key under a known kid.
		h.expect(signTestToken(t, b, "A"), http.StatusUnauthorized)
		// Tampered signature.
		h.expect(good[:len(good)-4]+"AAAA", http.StatusUnauthorized)
		h.expect("not-a-jwt", http.StatusUnauthorized)
		// Unknown kid confirmed by a fetch made for this request.
		h.clock.Advance(jwksMinRefreshInterval)
		h.expect(signTestToken(t, b, "nope"), http.StatusUnauthorized)
	})

	t.Run("body size cap", func(t *testing.T) {
		for _, tc := range []struct {
			size int
			want int
		}{{jwksMaxBytes, http.StatusOK}, {jwksMaxBytes + 1, http.StatusServiceUnavailable}} {
			h := newJWKSHarness(t, nil)
			body := paddedJWKS(t, "B", &b.PublicKey, tc.size)
			h.jwks.set(func(f *fakeJWKS) { f.rawBody = body })
			h.expect(signTestToken(t, b, "B"), tc.want)
		}
	})

	t.Run("empty or broken JWKS keeps previous keys", func(t *testing.T) {
		h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
		good := signTestToken(t, a, "A")
		h.expect(good, http.StatusOK)
		for _, body := range [][]byte{
			[]byte(`{"keys":[]}`),
			[]byte(`not json`),
		} {
			h.jwks.set(func(f *fakeJWKS) { f.rawBody = body })
			h.clock.Advance(jwksMaxAge)
			h.expect(good, http.StatusOK) // the fetch fails, old keys kept
			// An unknown kid is "unavailable", not "invalid", after a failed fetch.
			h.clock.Advance(jwksMinRefreshInterval)
			h.expect(signTestToken(t, b, "B"), http.StatusServiceUnavailable)
		}
	})
}

// API keys never depend on the JWKS: they work with the endpoint down and
// cause no fetch.
func TestJWKSDownAPIKeysStillWork(t *testing.T) {
	a, _ := testKeys(t)
	h := newJWKSHarness(t, map[string]*rsa.PublicKey{"A": &a.PublicKey})
	h.jwks.srv.Close() // connection refused from now on
	rec := h.expect("pong_goodkey", http.StatusOK)
	if rec.Body.String() != "user=7" {
		t.Fatalf("body %q", rec.Body.String())
	}
	h.expect("pong_wrongkey", http.StatusUnauthorized)
	h.expect(signTestToken(t, a, "A"), http.StatusServiceUnavailable)
	h.expect("pong_goodkey", http.StatusOK)
	if h.hits() != 0 {
		t.Fatalf("hits = %d, want 0", h.hits())
	}
}
