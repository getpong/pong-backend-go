package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is a manually advanced clock, safe for concurrent use.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func mustAllow(t *testing.T, l *Limiter, key string) {
	t.Helper()
	if ok, wait := l.Allow(key); !ok {
		t.Fatalf("Allow(%q) denied, wait %v; want allowed", key, wait)
	}
}

func mustDeny(t *testing.T, l *Limiter, key string) time.Duration {
	t.Helper()
	ok, wait := l.Allow(key)
	if ok {
		t.Fatalf("Allow(%q) allowed; want denied", key)
	}
	return wait
}

func TestLimiterBurstAndRefill(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(3, time.Second, 10, clk.Now)

	for range 3 {
		mustAllow(t, l, "a")
	}
	if wait := mustDeny(t, l, "a"); wait != time.Second {
		t.Fatalf("wait = %v, want 1s", wait)
	}
	// Other keys are independent.
	mustAllow(t, l, "b")

	clk.Advance(500 * time.Millisecond)
	if wait := mustDeny(t, l, "a"); wait != 500*time.Millisecond {
		t.Fatalf("wait = %v, want 500ms", wait)
	}
	clk.Advance(500 * time.Millisecond)
	mustAllow(t, l, "a")
	mustDeny(t, l, "a")

	// A long pause refills to the burst, not beyond.
	clk.Advance(time.Hour)
	for range 3 {
		mustAllow(t, l, "a")
	}
	mustDeny(t, l, "a")
}

func TestLimiterRefund(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(2, time.Minute, 10, clk.Now)

	mustAllow(t, l, "a")
	mustAllow(t, l, "a")
	mustDeny(t, l, "a")
	l.Refund("a")
	mustAllow(t, l, "a")
	mustDeny(t, l, "a")

	// Refunds are capped at the burst.
	for range 10 {
		l.Refund("a")
	}
	mustAllow(t, l, "a")
	mustAllow(t, l, "a")
	mustDeny(t, l, "a")

	// Refunding an unknown key does not create it.
	l.Refund("unknown")
	if n := l.Len(); n != 1 {
		t.Fatalf("Len = %d, want 1", n)
	}
}

func TestLimiterIdleEviction(t *testing.T) {
	clk := newFakeClock()
	// Burst 3 at 1/s: a bucket is full again 3s after its last use.
	l := NewLimiter(3, time.Second, 100, clk.Now)

	for i := range 10 {
		mustAllow(t, l, fmt.Sprint("k", i))
	}
	if n := l.Len(); n != 10 {
		t.Fatalf("Len = %d, want 10", n)
	}

	clk.Advance(2 * time.Second)
	mustAllow(t, l, "fresh")
	if n := l.Len(); n != 11 {
		t.Fatalf("Len before idle = %d, want 11", n)
	}

	clk.Advance(1 * time.Second) // k0..k9 idle for 3s, "fresh" for 1s
	mustAllow(t, l, "other")
	if n := l.Len(); n != 2 {
		t.Fatalf("Len after idle eviction = %d, want 2", n)
	}

	// Eviction is lossless: the evicted key gets exactly the burst it would
	// have had anyway.
	for range 3 {
		mustAllow(t, l, "k0")
	}
	mustDeny(t, l, "k0")
}

func TestLimiterKeyCapEvictsLRU(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(1, time.Hour, 3, clk.Now)

	mustAllow(t, l, "a")
	mustAllow(t, l, "b")
	mustAllow(t, l, "c")
	mustDeny(t, l, "a") // touch a: b is now least recently used

	mustAllow(t, l, "d") // table full: evicts b, never denies because of the cap
	if n := l.Len(); n != 3 {
		t.Fatalf("Len = %d, want 3", n)
	}
	mustDeny(t, l, "a") // a kept its state
	mustDeny(t, l, "d")
	mustAllow(t, l, "b") // b was forgotten (fails open for that key only)
	if n := l.Len(); n != 3 {
		t.Fatalf("Len = %d, want 3", n)
	}
}

func TestLimiterLongKeysAreHashed(t *testing.T) {
	l := NewLimiter(1, time.Hour, 10, nil)
	long := strings.Repeat("x", 1<<20)
	mustAllow(t, l, long)
	mustDeny(t, l, long)
	mustAllow(t, l, long[:len(long)-1])
}

func TestLimiterConcurrent(t *testing.T) {
	clk := newFakeClock()
	const burst = 100
	l := NewLimiter(burst, time.Hour, 50, clk.Now)

	var allowed atomic.Int64
	var wg sync.WaitGroup
	for g := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				if ok, _ := l.Allow("shared"); ok {
					allowed.Add(1)
				}
				// Churn other keys to exercise the cap and eviction paths.
				l.Allow(fmt.Sprintf("g%d-%d", g, i%80))
				l.Refund(fmt.Sprintf("g%d-%d", g, (i+1)%80))
				if i%50 == 0 {
					clk.Advance(time.Millisecond)
					_ = l.Len()
				}
			}
		}()
	}
	wg.Wait()

	if n := l.Len(); n > 50 {
		t.Fatalf("Len = %d exceeds cap 50", n)
	}
	// "shared" may be evicted by churn and then start fresh, so it can only
	// be over-admitted by eviction; with no churn it is exact.
	if got := allowed.Load(); got < burst {
		t.Fatalf("allowed %d, want at least %d", got, burst)
	}

	l2 := NewLimiter(burst, time.Hour, 50, clk.Now)
	allowed.Store(0)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if ok, _ := l2.Allow("shared"); ok {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != burst {
		t.Fatalf("allowed %d, want exactly %d", got, burst)
	}
}

func TestNewLimiterRejectsBadParams(t *testing.T) {
	for _, tc := range []struct {
		burst   int
		every   time.Duration
		maxKeys int
	}{{0, time.Second, 1}, {1, 0, 1}, {1, time.Second, 0}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("NewLimiter(%d, %v, %d) did not panic", tc.burst, tc.every, tc.maxKeys)
				}
			}()
			NewLimiter(tc.burst, tc.every, tc.maxKeys, nil)
		}()
	}
}

func TestLimitLoggerSuppresses(t *testing.T) {
	clk := newFakeClock()
	l := newLimitLogger(time.Minute, clk.Now)
	l.overLimit("r", "192.0.2.1")
	for range 5 {
		l.overLimit("r", "192.0.2.1")
	}
	l.mu.Lock()
	got := l.suppressed["r"]
	l.mu.Unlock()
	if got != 5 {
		t.Fatalf("suppressed = %d, want 5", got)
	}
	clk.Advance(time.Minute)
	l.overLimit("r", "192.0.2.1")
	l.mu.Lock()
	got = l.suppressed["r"]
	l.mu.Unlock()
	if got != 0 {
		t.Fatalf("suppressed after interval = %d, want 0", got)
	}
}

func TestLimiterRefundRemovesFullBucket(t *testing.T) {
	l := NewLimiter(3, time.Minute, 10, newFakeClock().Now)
	mustAllow(t, l, "new")
	l.Refund("new") // undoes the only use: no state left
	if n := l.Len(); n != 0 {
		t.Fatalf("Len = %d, want 0", n)
	}
	mustAllow(t, l, "a")
	mustAllow(t, l, "a")
	l.Refund("a") // still one token short of full: kept
	if n := l.Len(); n != 1 {
		t.Fatalf("Len = %d, want 1", n)
	}
}

func TestLimiterPeekCreatesNothing(t *testing.T) {
	clk := newFakeClock()
	l := NewLimiter(1, time.Second, 2, clk.Now)
	mustAllow(t, l, "a")
	mustAllow(t, l, "b")
	if ok, _ := l.peek("c"); !ok {
		t.Fatal("peek of an unknown key must allow")
	}
	if ok, wait := l.peek("a"); ok || wait != time.Second {
		t.Fatalf("peek(a) = %v, %v; want denied, 1s", ok, wait)
	}
	// Nothing was created or evicted, and peeking did not refresh "a".
	if n := l.Len(); n != 2 {
		t.Fatalf("Len = %d, want 2", n)
	}
	mustDeny(t, l, "a")
	mustDeny(t, l, "b")
	clk.Advance(time.Second)
	if ok, _ := l.peek("a"); !ok {
		t.Fatal("peek after refill must allow")
	}
}

type testReq struct{ ip, token string }

func newTestRateLimiter(rules ...rateRule) *rateLimiter {
	return &rateLimiter{
		clientIP: NewClientIPResolver("", 0),
		rules:    rules,
		deny:     denyText,
		log:      newLimitLogger(time.Minute, newFakeClock().Now),
	}
}

func (rl *rateLimiter) tryReq(q testReq) (int, rateGrant) {
	req := httptest.NewRequest(http.MethodPost, "/status/"+q.token, nil)
	req.SetPathValue("token", q.token)
	req.RemoteAddr = q.ip + ":1"
	rec := httptest.NewRecorder()
	g, ok := rl.acquire(rec, req)
	if !ok {
		return rec.Code, g
	}
	return http.StatusOK, g
}

func TestRateLimiterDeniedRequestLeavesNoEntries(t *testing.T) {
	clk := newFakeClock()
	ipTok := NewLimiter(5, time.Minute, 1000, clk.Now)
	tok := NewLimiter(5, time.Minute, 1000, clk.Now)
	global := NewLimiter(2, time.Hour, 1, clk.Now)
	// Broad rule last on purpose: the guarantee must not depend on order.
	rl := newTestRateLimiter(
		rateRule{name: "ip_token", limiter: ipTok, key: keyByIPAndToken},
		rateRule{name: "token", limiter: tok, key: keyByToken},
		rateRule{name: "global", limiter: global, key: keyGlobal},
	)
	for i := range 2 {
		if code, _ := rl.tryReq(testReq{fmt.Sprintf("192.0.2.%d", i), "t"}); code != http.StatusOK {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	before := [3]int{ipTok.Len(), tok.Len(), global.Len()}
	for i := range 100 {
		code, _ := rl.tryReq(testReq{fmt.Sprintf("198.51.100.%d", i), fmt.Sprintf("junk-%d", i)})
		if code != http.StatusTooManyRequests {
			t.Fatalf("junk %d: %d, want 429", i, code)
		}
	}
	if after := [3]int{ipTok.Len(), tok.Len(), global.Len()}; after != before {
		t.Fatalf("table sizes %v -> %v after denied requests", before, after)
	}
}

func TestRateLimiterRollbackRemovesCreatedEntries(t *testing.T) {
	// The same burst-1 limiter twice with the same key: both peeks allow,
	// the first take succeeds and the second is denied, which exercises the
	// rollback path a concurrent request would trigger.
	l := NewLimiter(1, time.Hour, 10, newFakeClock().Now)
	rl := newTestRateLimiter(
		rateRule{name: "a", limiter: l, key: keyByToken},
		rateRule{name: "b", limiter: l, key: keyByToken},
	)
	if code, _ := rl.tryReq(testReq{"192.0.2.1", "t"}); code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", code)
	}
	if n := l.Len(); n != 0 {
		t.Fatalf("Len = %d after rollback, want 0", n)
	}
}

// Finding 2: junk keys denied by a later rule must not evict (and thereby
// reset) a victim's exhausted bucket.
func TestRateLimiterChurnDoesNotResetVictim(t *testing.T) {
	clk := newFakeClock()
	const maxKeys = 50
	tok := NewLimiter(2, time.Hour, maxKeys, clk.Now)
	global := NewLimiter(3, time.Hour, 1, clk.Now)
	rl := newTestRateLimiter(
		rateRule{name: "token", limiter: tok, key: keyByToken},
		rateRule{name: "global", limiter: global, key: keyGlobal},
	)
	victim := testReq{"192.0.2.1", "victim"}
	rl.tryReq(victim)
	rl.tryReq(victim)
	if code, _ := rl.tryReq(victim); code != http.StatusTooManyRequests {
		t.Fatalf("victim not exhausted: %d", code)
	}
	// Use up the global budget, then churn far past the key cap.
	rl.tryReq(testReq{"192.0.2.2", "j"})
	for i := range 20 * maxKeys {
		if code, _ := rl.tryReq(testReq{fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255), fmt.Sprintf("junk-%d", i)}); code != http.StatusTooManyRequests {
			t.Fatalf("junk %d allowed", i)
		}
	}
	if n := tok.Len(); n != 2 {
		t.Fatalf("token table Len = %d, want 2", n)
	}
	// The victim's bucket is still exhausted, independent of the global rule.
	if ok, _ := tok.peek("victim"); ok {
		t.Fatal("victim's burst was restored by churn")
	}
}

func TestRateGrantRefundsOnlyMarkedRules(t *testing.T) {
	clk := newFakeClock()
	ipTok := NewLimiter(2, time.Hour, 10, clk.Now)
	global := NewLimiter(3, time.Hour, 1, clk.Now)
	rl := newTestRateLimiter(
		rateRule{name: "global", limiter: global, key: keyGlobal},
		rateRule{name: "ip_token", limiter: ipTok, key: keyByIPAndToken, refundOnSuccess: true},
	)
	q := testReq{"192.0.2.1", "t"}
	for range 3 {
		code, g := rl.tryReq(q)
		if code != http.StatusOK {
			t.Fatalf("status %d", code)
		}
		g.succeeded()
	}
	// The per-client rule was refunded every time; the global one never.
	if code, _ := rl.tryReq(q); code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429 from the global rule", code)
	}
	if ok, _ := ipTok.peek("192.0.2.1\x00t"); !ok {
		t.Fatal("per-client rule should still have budget")
	}
}

func TestNilRateLimiterAllows(t *testing.T) {
	var rl *rateLimiter
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	if _, ok := rl.acquire(httptest.NewRecorder(), req); !ok {
		t.Fatal("nil rateLimiter must allow")
	}
	rateGrant{}.succeeded()
}

func (rl *rateLimiter) tryReqWith(q testReq, extra rateExtra) int {
	req := httptest.NewRequest(http.MethodPost, "/status/"+q.token, nil)
	req.SetPathValue("token", q.token)
	req.RemoteAddr = q.ip + ":1"
	if _, ok := rl.acquireWith(httptest.NewRecorder(), req, extra); !ok {
		return http.StatusTooManyRequests
	}
	return http.StatusOK
}

func TestRateLimiterExtraKey(t *testing.T) {
	clk := newFakeClock()
	owner := NewLimiter(2, time.Hour, 10, clk.Now)
	tok := NewLimiter(5, time.Hour, 10, clk.Now)
	rl := newTestRateLimiter(
		rateRule{name: "owner", limiter: owner, extraKey: keyByOwner},
		rateRule{name: "token", limiter: tok, key: keyByToken},
	)
	a, b := rateExtra{owner: "1"}, rateExtra{owner: "2"}
	// Different tokens of one owner share the owner bucket.
	for i := range 2 {
		if code := rl.tryReqWith(testReq{"192.0.2.1", fmt.Sprintf("p%d", i)}, a); code != http.StatusOK {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code := rl.tryReqWith(testReq{"192.0.2.1", "p9"}, a); code != http.StatusTooManyRequests {
		t.Fatalf("owner over limit: %d, want 429", code)
	}
	// The denial created no per-token entry for p9.
	if n := tok.Len(); n != 2 {
		t.Fatalf("token Len = %d, want 2", n)
	}
	if code := rl.tryReqWith(testReq{"192.0.2.1", "q"}, b); code != http.StatusOK {
		t.Fatalf("other owner: %d", code)
	}
	if ok, _ := owner.peek("1"); ok {
		t.Fatal("owner 1 should be exhausted")
	}
	if n := owner.Len(); n != 2 {
		t.Fatalf("owner Len = %d, want 2", n)
	}
}

func TestRateLimiterExtraKeyRollback(t *testing.T) {
	// One burst-1 limiter used by an extraKey rule and a request-key rule
	// that resolve to the same bucket: both peeks allow, the second take is
	// denied, and the rollback removes the bucket the first one created.
	l := NewLimiter(1, time.Hour, 10, newFakeClock().Now)
	rl := newTestRateLimiter(
		rateRule{name: "owner", limiter: l, extraKey: keyByOwner},
		rateRule{name: "token", limiter: l, key: keyByToken},
	)
	if code := rl.tryReqWith(testReq{"192.0.2.1", "t"}, rateExtra{owner: "t"}); code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", code)
	}
	if n := l.Len(); n != 0 {
		t.Fatalf("Len = %d after rollback, want 0", n)
	}
}

func TestRateLimiterExtraKeyViaAcquireSharesOneBucket(t *testing.T) {
	l := NewLimiter(1, time.Hour, 10, newFakeClock().Now)
	rl := newTestRateLimiter(rateRule{name: "owner", limiter: l, extraKey: keyByOwner})
	if code, _ := rl.tryReq(testReq{"192.0.2.1", "a"}); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if code, _ := rl.tryReq(testReq{"192.0.2.2", "b"}); code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429 (zero rateExtra shares one bucket)", code)
	}
}
