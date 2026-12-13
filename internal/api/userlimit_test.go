package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// ulStore authenticates "key-<n>" as user n.
type ulStore struct {
	rlFakeStore
}

func (s *ulStore) GetUserIDByAPIKey(_ context.Context, key string) (int64, error) {
	switch key {
	case "key-1":
		return 1, nil
	case "key-2":
		return 2, nil
	}
	return 0, errors.New("unknown key")
}

func (s *ulStore) GetUserByID(_ context.Context, id int64) (*model.User, error) {
	return &model.User{ID: id}, nil
}

func newUserLimitRouter(t *testing.T, cfg *config.Config) (http.Handler, *fakeClock, *publicLimits) {
	t.Helper()
	t.Chdir(repoRoot)
	cfg.AdminAPIKey = "test-admin-key"
	clk := newFakeClock()
	h, limits := newRouter(&ulStore{}, cfg, clk.Now)
	return h, clk, limits
}

func withKey(key string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+key) }
}

// The per-user rate limit applies to authenticated routes, per account
// (whatever the client address), answers 429 JSON with Retry-After, and
// refills over time.
func TestUserRateLimit(t *testing.T) {
	h, clk, _ := newUserLimitRouter(t, &config.Config{UserRateLimit: 60, UserRateBurst: 3})
	for i := range 3 {
		if rec := do(h, http.MethodGet, "/api/v1/me", "192.0.2.1:1", nil, withKey("key-1")); rec.Code != http.StatusOK {
			t.Fatalf("request %d: status %d", i, rec.Code)
		}
	}
	// Another address, same account: limited.
	rec := do(h, http.MethodGet, "/api/v1/me", "198.51.100.9:1", nil, withKey("key-1"))
	assertLimited(t, rec, true)
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
	// Another account is not affected.
	if rec := do(h, http.MethodGet, "/api/v1/me", "192.0.2.1:1", nil, withKey("key-2")); rec.Code != http.StatusOK {
		t.Fatalf("other user: status %d", rec.Code)
	}
	// Unauthenticated requests never reach the limiter (401, not 429).
	if rec := do(h, http.MethodGet, "/api/v1/me", "192.0.2.1:1", nil, withKey("bad")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad key: status %d", rec.Code)
	}
	// Public routes are not limited per user.
	if rec := do(h, http.MethodGet, "/healthz", "192.0.2.1:1", nil, withKey("key-1")); rec.Code != http.StatusOK {
		t.Fatalf("healthz: status %d", rec.Code)
	}
	clk.Advance(time.Second)
	if rec := do(h, http.MethodGet, "/api/v1/me", "192.0.2.1:1", nil, withKey("key-1")); rec.Code != http.StatusOK {
		t.Fatalf("after refill: status %d", rec.Code)
	}
}

// Defaults: limits are off unless configured (Config{} is API-key-only), and
// Load turns them on for Auth0 deployments (config tests).
func TestUserLimitsOffByDefault(t *testing.T) {
	h, _, limits := newUserLimitRouter(t, &config.Config{})
	if limits.user != nil {
		t.Fatal("per-user limits enabled without configuration")
	}
	for i := range 2000 {
		if rec := do(h, http.MethodGet, "/api/v1/me", "192.0.2.1:1", nil, withKey("key-1")); rec.Code != http.StatusOK {
			t.Fatalf("request %d: status %d", i, rec.Code)
		}
	}
}

// blockingHandler holds every request until release is closed.
type blockingHandler struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	b.entered <- struct{}{}
	<-b.release
	w.WriteHeader(http.StatusOK)
}

// overLimitTimeout bounds how long a request expected to be refused may
// take: a refusal is immediate, while a request that got past a missing bound
// would wait in a blocking handler.
const overLimitTimeout = 5 * time.Second

// serveWithin runs serve on its own goroutine and fails the test if it does
// not return within overLimitTimeout, so a regression fails fast instead of
// deadlocking until the go test timeout. The caller's cleanup must unblock
// any handler left waiting.
func serveWithin(t *testing.T, serve func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	ch := make(chan *httptest.ResponseRecorder, 1)
	go func() { ch <- serve() }()
	select {
	case rec := <-ch:
		return rec
	case <-time.After(overLimitTimeout):
		t.Fatal("request over the concurrency limit was not refused: it reached the handler")
		return nil
	}
}

// releaseOnce closes ch once, from the test or its cleanup.
func releaseOnce(t *testing.T, ch chan struct{}) func() {
	var once sync.Once
	f := func() { once.Do(func() { close(ch) }) }
	t.Cleanup(f)
	return f
}

func asUser(id int64) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/uptime/daily", nil)
	return r.WithContext(context.WithValue(r.Context(), userIDKey, id))
}

// The concurrency bound counts requests in flight per user, including the
// time spent writing the response, and forgets users once they are done.
func TestUserConcurrencyLimit(t *testing.T) {
	for _, heavy := range []bool{false, true} {
		limit := 4
		ul := newUserLimits(0, 0, limit, nil)
		bh := &blockingHandler{entered: make(chan struct{}, 16), release: make(chan struct{})}
		release := releaseOnce(t, bh.release)
		h := ul.wrap(bh)
		counter := ul.concurrent
		if heavy {
			h = ul.wrap(ul.wrapHeavy(bh))
			limit = dailyBatchConcurrentPerUser
			counter = ul.heavy
		}
		var wg sync.WaitGroup
		codes := make(chan int, limit)
		for range limit {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, asUser(1))
				codes <- rec.Code
			}()
		}
		for range limit {
			<-bh.entered
		}
		rec := serveWithin(t, func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, asUser(1))
			return rec
		})
		assertLimited(t, rec, true)
		if !strings.Contains(rec.Body.String(), "rate limit exceeded") {
			t.Fatalf("body %q", rec.Body.String())
		}
		// Another user still gets in.
		done := make(chan int, 1)
		go func() {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, asUser(2))
			done <- rec.Code
		}()
		<-bh.entered
		release()
		wg.Wait()
		if code := <-done; code != http.StatusOK {
			t.Fatalf("other user: %d", code)
		}
		for range limit {
			if code := <-codes; code != http.StatusOK {
				t.Fatalf("in-flight request: %d", code)
			}
		}
		if n := counter.Len(); n != 0 || ul.concurrent.Len() != 0 {
			t.Fatalf("heavy=%v: %d users still tracked", heavy, n)
		}
		// Released slots are usable again.
		bh.release = make(chan struct{})
		close(bh.release)
		go func() { <-bh.entered }()
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, asUser(1))
		if rec.Code != http.StatusOK {
			t.Fatalf("heavy=%v: after release: %d", heavy, rec.Code)
		}
	}
}

// batchStore blocks GetDailyUptimeForUser until release is closed.
type batchStore struct {
	ulStore
	entered chan struct{}
	release chan struct{}
}

func (s *batchStore) GetDailyUptimeForUser(context.Context, int64, []int64, int, int) ([]store.MonitorDailyUptime, error) {
	s.entered <- struct{}{}
	<-s.release
	return nil, nil
}

// The router applies the tighter bound to the daily uptime batch only.
func TestUserLimitsHeavyRouteWired(t *testing.T) {
	t.Chdir(repoRoot)
	bs := &batchStore{entered: make(chan struct{}, 8), release: make(chan struct{})}
	release := releaseOnce(t, bs.release)
	h, limits := newRouter(bs, &config.Config{AdminAPIKey: "test-admin-key", UserMaxConcurrent: 10}, newFakeClock().Now)
	if limits.user == nil || limits.user.heavy == nil || limits.user.heavy.limit != dailyBatchConcurrentPerUser {
		t.Fatalf("heavy limiter not configured: %+v", limits.user)
	}
	var wg sync.WaitGroup
	for range dailyBatchConcurrentPerUser {
		wg.Add(1)
		go func() {
			defer wg.Done()
			do(h, http.MethodGet, "/api/v1/uptime/daily", "192.0.2.1:1", nil, withKey("key-1"))
		}()
	}
	for range dailyBatchConcurrentPerUser {
		<-bs.entered
	}
	assertLimited(t, serveWithin(t, func() *httptest.ResponseRecorder {
		return do(h, http.MethodGet, "/api/v1/uptime/daily", "192.0.2.1:1", nil, withKey("key-1"))
	}), true)
	// Other routes still have room under the general bound.
	if rec := do(h, http.MethodGet, "/api/v1/me", "192.0.2.1:1", nil, withKey("key-1")); rec.Code != http.StatusOK {
		t.Fatalf("me: status %d", rec.Code)
	}
	release()
	wg.Wait()
	if rec := do(h, http.MethodGet, "/api/v1/uptime/daily", "192.0.2.1:1", nil, withKey("key-1")); rec.Code != http.StatusOK {
		t.Fatalf("after release: status %d", rec.Code)
	}
	ul := newUserLimits(0, 0, 2, nil)
	if ul.heavy.limit != 2 {
		t.Fatalf("heavy limit %d above the general limit 2", ul.heavy.limit)
	}
	if newUserLimits(0, 50, 0, nil) != nil {
		t.Fatal("all limits disabled must give a nil limiter")
	}
}

// Extreme values (rejected by config.Load, but possible in a Config built in
// code) must not make the limiter constructor panic.
func TestUserLimitsExtremeValues(t *testing.T) {
	for _, v := range [][2]int{{config.MaxUserRateLimit, config.MaxUserRateBurst}, {1 << 62, 1 << 62}, {1, 1 << 62}} {
		ul := newUserLimits(v[0], v[1], 1, nil)
		if ok, _ := ul.rate.Allow("1"); !ok {
			t.Fatalf("%v: first request refused", v)
		}
	}
}
