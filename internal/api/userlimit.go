package api

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
)

// Per-user bounds on the authenticated API (USER_RATE_LIMIT, USER_RATE_BURST,
// USER_MAX_CONCURRENT). They run after authentication, keyed by the local
// user id, so every API key and browser tab of one account shares them.
//
// Memory is bounded: the rate limiter tracks at most maxUserKeys accounts
// (token buckets, LRU eviction that fails open, see Limiter), and the
// concurrency counters hold one entry per user with a request in flight,
// removed when its last request ends.
const (
	maxUserKeys = 20000
	// dailyBatchConcurrentPerUser bounds GET /api/v1/uptime/daily per user
	// (up to ~23 MB allocated per request, held until a slow reader has the
	// whole body). The dashboard sends one per refresh per tab.
	dailyBatchConcurrentPerUser = 3
)

type userLimits struct {
	rate       *Limiter      // nil: no rate limit
	concurrent *userInFlight // nil: no concurrency limit
	heavy      *userInFlight // daily uptime batch; nil when concurrent is nil
	log        *limitLogger
}

// newUserLimits returns nil when every limit is disabled.
func newUserLimits(perMinute, burst, maxConcurrent int, now func() time.Time) *userLimits {
	if perMinute <= 0 && maxConcurrent <= 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	// Load rejects larger values; clamp here too so a Config built in code
	// cannot make NewLimiter panic (a zero refill interval or an overflowing
	// idle time).
	perMinute = min(perMinute, config.MaxUserRateLimit)
	burst = min(burst, config.MaxUserRateBurst)
	ul := &userLimits{log: newLimitLogger(time.Minute, now)}
	if perMinute > 0 {
		ul.rate = NewLimiter(max(burst, 1), time.Minute/time.Duration(perMinute), maxUserKeys, now)
	}
	if maxConcurrent > 0 {
		ul.concurrent = newUserInFlight(maxConcurrent)
		ul.heavy = newUserInFlight(min(maxConcurrent, dailyBatchConcurrentPerUser))
	}
	return ul
}

// wrap applies the per-user rate and concurrency limits to next. It must run
// inside the authentication middleware. A nil userLimits allows everything.
func (ul *userLimits) wrap(next http.Handler) http.Handler {
	if ul == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := UserIDFromContext(r.Context())
		key := strconv.FormatInt(user, 10)
		if ul.concurrent != nil {
			if !ul.concurrent.acquire(user) {
				ul.deny(w, "user_concurrent", key, time.Second)
				return
			}
			defer ul.concurrent.release(user)
		}
		if ul.rate != nil {
			if ok, wait := ul.rate.Allow(key); !ok {
				ul.deny(w, "user_rate", key, wait)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// wrapHeavy adds the tighter concurrency bound for expensive endpoints. Use it
// inside wrap.
func (ul *userLimits) wrapHeavy(next http.Handler) http.Handler {
	if ul == nil || ul.heavy == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := UserIDFromContext(r.Context())
		if !ul.heavy.acquire(user) {
			ul.deny(w, "user_concurrent_heavy", strconv.FormatInt(user, 10), time.Second)
			return
		}
		defer ul.heavy.release(user)
		next.ServeHTTP(w, r)
	})
}

func (ul *userLimits) deny(w http.ResponseWriter, rule, user string, wait time.Duration) {
	ul.log.overLimit(rule, "user "+user)
	denyJSON(w, wait)
}

// userInFlight counts requests being served per user.
type userInFlight struct {
	mu    sync.Mutex
	limit int
	n     map[int64]int
}

func newUserInFlight(limit int) *userInFlight {
	return &userInFlight{limit: limit, n: make(map[int64]int)}
}

func (u *userInFlight) acquire(user int64) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.n[user] >= u.limit {
		return false
	}
	u.n[user]++
	return true
}

func (u *userInFlight) release(user int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.n[user] <= 1 {
		delete(u.n, user)
		return
	}
	u.n[user]--
}

// Len returns the number of users with a request in flight.
func (u *userInFlight) Len() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.n)
}
