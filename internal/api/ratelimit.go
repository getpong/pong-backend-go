package api

import (
	"container/list"
	"crypto/sha256"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Limiter is an in-memory, per-key token-bucket rate limiter that is safe for
// concurrent use.
//
// Memory is bounded in two ways, without any background goroutine:
//   - Idle eviction: a bucket untouched for long enough to have refilled to
//     its full burst carries no state, so it is dropped lazily on the next
//     call. Entries are kept in least-recently-used order, which makes this
//     O(number evicted).
//   - Hard cap: at most maxKeys buckets are tracked. When the cap is reached
//     the least recently used bucket is evicted to make room. Eviction only
//     ever forgets a client's past usage (it fails open for that one key); it
//     never denies a request because the table is full.
//
// Keys are stored as a 128-bit SHA-256 prefix, so attacker-controlled keys
// (such as URL tokens) cost a fixed amount of memory and are never retained
// in clear text.
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens added per second
	burst   float64 // bucket capacity
	idle    time.Duration
	maxKeys int
	now     func() time.Time
	entries map[limiterKey]*list.Element
	lru     *list.List // front = most recently used; values are *bucket
}

type limiterKey [16]byte

type bucket struct {
	key    limiterKey
	tokens float64
	last   time.Time
}

// NewLimiter returns a limiter that allows bursts of up to burst requests per
// key and refills one token every interval. At most maxKeys keys are tracked.
// now is the clock; nil means time.Now.
func NewLimiter(burst int, every time.Duration, maxKeys int, now func() time.Time) *Limiter {
	if burst < 1 || every <= 0 || maxKeys < 1 {
		panic("api: invalid rate limiter parameters")
	}
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		rate:    float64(time.Second) / float64(every),
		burst:   float64(burst),
		idle:    every * time.Duration(burst),
		maxKeys: maxKeys,
		now:     now,
		entries: make(map[limiterKey]*list.Element),
		lru:     list.New(),
	}
}

func hashLimiterKey(key string) limiterKey {
	sum := sha256.Sum256([]byte(key))
	var k limiterKey
	copy(k[:], sum[:])
	return k
}

func (b *bucket) refill(now time.Time, rate, burst float64) {
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = math.Min(burst, b.tokens+elapsed.Seconds()*rate)
		b.last = now
	}
}

// evictIdleLocked drops buckets that have been idle long enough to be full.
func (l *Limiter) evictIdleLocked(now time.Time) {
	for el := l.lru.Back(); el != nil; el = l.lru.Back() {
		b := el.Value.(*bucket)
		if now.Sub(b.last) < l.idle {
			return
		}
		l.lru.Remove(el)
		delete(l.entries, b.key)
	}
}

// Allow consumes one token for key, creating its bucket if needed. If none is
// available it returns false and how long until one will be. A denial never
// creates a bucket: a new bucket starts full, so it always allows.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	k := hashLimiterKey(key)

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.evictIdleLocked(now)

	var b *bucket
	if el, ok := l.entries[k]; ok {
		b = el.Value.(*bucket)
		b.refill(now, l.rate, l.burst)
		l.lru.MoveToFront(el)
	} else {
		if l.lru.Len() >= l.maxKeys {
			oldest := l.lru.Back()
			l.lru.Remove(oldest)
			delete(l.entries, oldest.Value.(*bucket).key)
		}
		b = &bucket{key: k, tokens: l.burst, last: now}
		l.entries[k] = l.lru.PushFront(b)
	}

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, l.waitFor(b.tokens)
}

func (l *Limiter) waitFor(tokens float64) time.Duration {
	return time.Duration((1 - tokens) / l.rate * float64(time.Second))
}

// peek reports whether Allow(key) would currently succeed, without consuming
// a token, creating a bucket, evicting anything or changing LRU order. An
// untracked key would be allowed (its bucket would start full).
func (l *Limiter) peek(key string) (bool, time.Duration) {
	k := hashLimiterKey(key)

	l.mu.Lock()
	defer l.mu.Unlock()

	el, ok := l.entries[k]
	if !ok {
		return true, 0
	}
	b := el.Value.(*bucket)
	tokens := b.tokens
	if elapsed := l.now().Sub(b.last); elapsed > 0 {
		tokens = math.Min(l.burst, tokens+elapsed.Seconds()*l.rate)
	}
	if tokens >= 1 {
		return true, 0
	}
	return false, l.waitFor(tokens)
}

// Refund gives back one token previously consumed for key (capped at burst).
// It is a no-op if the key is no longer tracked. A bucket that is full after
// the refund carries no state and is removed, so undoing the only use of a
// key (for example when a later rule denies the request) leaves no entry
// behind.
func (l *Limiter) Refund(key string) {
	k := hashLimiterKey(key)

	l.mu.Lock()
	defer l.mu.Unlock()

	el, ok := l.entries[k]
	if !ok {
		return
	}
	b := el.Value.(*bucket)
	b.refill(l.now(), l.rate, l.burst)
	b.tokens = math.Min(l.burst, b.tokens+1)
	if b.tokens >= l.burst {
		l.lru.Remove(el)
		delete(l.entries, k)
	}
}

// Len returns the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lru.Len()
}

// rateRule binds a limiter to a way of deriving the bucket key from a request.
type rateRule struct {
	name    string
	limiter *Limiter
	// key derives the bucket key. clientIP is already normalised.
	key func(r *http.Request, clientIP string) string
	// extraKey, if set, is used instead of key: it derives the bucket key
	// from values the caller passes to acquireWith, for keys that are only
	// known after a lookup (such as the owner of a status page). Through
	// plain acquire it sees the zero rateExtra, so all requests share one
	// bucket (stricter, never looser).
	extraKey func(rateExtra) string
	// refundOnSuccess marks the rule whose token is given back by
	// rateGrant.succeeded.
	refundOnSuccess bool
}

func keyByIP(_ *http.Request, ip string) string { return ip }

func keyByToken(r *http.Request, _ string) string { return r.PathValue("token") }

func keyByIPAndToken(r *http.Request, ip string) string {
	return ip + "\x00" + r.PathValue("token")
}

func keyGlobal(*http.Request, string) string { return "" }

// rateExtra carries per-call key material that is not derivable from the
// request alone.
type rateExtra struct {
	// owner identifies the account owning the looked-up resource.
	owner string
	// user identifies the authenticated account making the request.
	user string
	// contact identifies the alert contact the request acts on.
	contact string
}

func keyByOwner(e rateExtra) string { return e.owner }

func keyByUser(e rateExtra) string { return e.user }

func keyByContact(e rateExtra) string { return e.contact }

// denyFunc writes the over-limit response.
type denyFunc func(w http.ResponseWriter, retryAfter time.Duration)

func setRetryAfter(w http.ResponseWriter, retryAfter time.Duration) int {
	secs := int(math.Ceil(retryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	return secs
}

// denyJSON is the over-limit response for API routes.
func denyJSON(w http.ResponseWriter, retryAfter time.Duration) {
	setRetryAfter(w, retryAfter)
	respondError(w, http.StatusTooManyRequests, "rate limit exceeded")
}

// denyText is the over-limit response for browser-facing pages.
func denyText(w http.ResponseWriter, retryAfter time.Duration) {
	secs := setRetryAfter(w, retryAfter)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte("Too many requests. Please try again in " + strconv.Itoa(secs) + " seconds.\n"))
}

// limitLogger logs over-limit events at most once per interval per rule, with
// a count of the events suppressed in between. It never logs bucket keys
// (which may contain tokens), only the rule name and the client address.
type limitLogger struct {
	mu         sync.Mutex
	interval   time.Duration
	now        func() time.Time
	last       map[string]time.Time
	suppressed map[string]int
}

func newLimitLogger(interval time.Duration, now func() time.Time) *limitLogger {
	return &limitLogger{
		interval:   interval,
		now:        now,
		last:       make(map[string]time.Time),
		suppressed: make(map[string]int),
	}
}

func (l *limitLogger) overLimit(rule, clientIP string) {
	l.mu.Lock()
	now := l.now()
	last, seen := l.last[rule]
	if seen && now.Sub(last) < l.interval {
		l.suppressed[rule]++
		l.mu.Unlock()
		return
	}
	suppressed := l.suppressed[rule]
	l.last[rule] = now
	l.suppressed[rule] = 0
	l.mu.Unlock()
	slog.Info("rate limit exceeded", "rule", rule, "client", clientIP, "suppressed_since_last_log", suppressed)
}

// rateLimiter applies a set of rules to a request; all of them must allow it.
//
// Checking is two-phase so that a denied request leaves the tables as it
// found them: first every rule is peeked (no bucket is created, nothing is
// evicted); only if all would allow are tokens taken. If a rule denies in the
// second phase (a concurrent request drained it in between), the tokens
// already taken are refunded, which also removes any bucket this request
// created. Put the cheapest, broadest rule first.
type rateLimiter struct {
	clientIP *ClientIPResolver
	rules    []rateRule
	deny     denyFunc
	log      *limitLogger
}

type rateTaken struct {
	rule *rateRule
	key  string
}

// rateGrant records the tokens taken for an allowed request.
type rateGrant struct {
	taken []rateTaken
}

// succeeded gives back the tokens of rules marked refundOnSuccess.
func (g rateGrant) succeeded() {
	for _, t := range g.taken {
		if t.rule.refundOnSuccess {
			t.rule.limiter.Refund(t.key)
		}
	}
}

// refund gives back every token of the grant, for a request whose action did
// not happen after all (for example a failed insert).
func (g rateGrant) refund() {
	for _, t := range g.taken {
		t.rule.limiter.Refund(t.key)
	}
}

// acquire applies the rules to r. If any denies, it writes the over-limit
// response and returns false. A nil rateLimiter allows everything.
func (rl *rateLimiter) acquire(w http.ResponseWriter, r *http.Request) (rateGrant, bool) {
	return rl.acquireWith(w, r, rateExtra{})
}

// acquireWith is acquire with extra key material for rules using extraKey.
func (rl *rateLimiter) acquireWith(w http.ResponseWriter, r *http.Request, extra rateExtra) (rateGrant, bool) {
	if rl == nil || len(rl.rules) == 0 {
		return rateGrant{}, true
	}
	ip := rl.clientIP.ClientIP(r)
	keys := make([]string, len(rl.rules))

	// Phase 1: peek every rule; report the longest wait among those denying.
	denied := ""
	var maxWait time.Duration
	for i := range rl.rules {
		rule := &rl.rules[i]
		if rule.extraKey != nil {
			keys[i] = rule.extraKey(extra)
		} else {
			keys[i] = rule.key(r, ip)
		}
		if ok, wait := rule.limiter.peek(keys[i]); !ok {
			if denied == "" {
				denied = rule.name
			}
			maxWait = max(maxWait, wait)
		}
	}
	if denied != "" {
		rl.log.overLimit(denied, ip)
		rl.deny(w, maxWait)
		return rateGrant{}, false
	}

	// Phase 2: take.
	g := rateGrant{taken: make([]rateTaken, 0, len(rl.rules))}
	for i := range rl.rules {
		rule := &rl.rules[i]
		if ok, wait := rule.limiter.Allow(keys[i]); !ok {
			for _, t := range g.taken {
				t.rule.limiter.Refund(t.key)
			}
			rl.log.overLimit(rule.name, ip)
			rl.deny(w, wait)
			return rateGrant{}, false
		}
		g.taken = append(g.taken, rateTaken{rule, keys[i]})
	}
	return g, true
}

// wrap applies the rules before next.
func (rl *rateLimiter) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := rl.acquire(w, r); !ok {
			return
		}
		next.ServeHTTP(w, r)
	})
}
