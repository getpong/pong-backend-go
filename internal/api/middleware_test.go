package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// rlFakeStore implements the APIStore methods used by the public routes and
// counts calls. Any other method panics via the nil embedded interface.
type rlFakeStore struct {
	store.APIStore

	mu              sync.Mutex
	page            *model.StatusPage
	pages           map[string]*model.StatusPage // extra pages by token
	heartbeatToken  string
	heartbeatSecret string
	pageLookups     int
	heartbeatReads  int
	checkResults    int
	waitlistAdds    int
	verifications   int
}

func (f *rlFakeStore) count(p *int) {
	f.mu.Lock()
	*p++
	f.mu.Unlock()
}

func (f *rlFakeStore) get(p *int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return *p
}

func (f *rlFakeStore) GetStatusPageByToken(_ context.Context, token string) (*model.StatusPage, error) {
	f.count(&f.pageLookups)
	p := f.pages[token]
	if f.page != nil && f.page.Token == token {
		p = f.page
	}
	if p == nil {
		return nil, errors.New("not found")
	}
	cp := *p
	return &cp, nil
}

func (f *rlFakeStore) GetStatusPageMonitors(context.Context, int64) ([]model.Monitor, error) {
	return nil, nil
}

func (f *rlFakeStore) GetMonitorByHeartbeatToken(_ context.Context, token string) (*model.Monitor, error) {
	f.count(&f.heartbeatReads)
	if token != f.heartbeatToken {
		return nil, errors.New("not found")
	}
	return &model.Monitor{ID: 1, HeartbeatToken: token, HeartbeatSecret: f.heartbeatSecret}, nil
}

func (f *rlFakeStore) UpdateHeartbeatPing(context.Context, string) (int64, error) { return 1, nil }

func (f *rlFakeStore) UpdateMonitorStatus(context.Context, int64, string, time.Time) error {
	return nil
}

func (f *rlFakeStore) ResetConsecutiveFails(context.Context, int64) error { return nil }

func (f *rlFakeStore) InsertCheckResult(context.Context, *model.CheckResult) error {
	f.count(&f.checkResults)
	return nil
}

func (f *rlFakeStore) AddToWaitlist(context.Context, string) error {
	f.count(&f.waitlistAdds)
	return nil
}

func (f *rlFakeStore) VerifyAlertContact(context.Context, string) error {
	f.count(&f.verifications)
	return nil
}

// repoRoot is the repository root as an absolute path, resolved once at
// package initialisation (go test runs in the package directory), so changing
// directory more than once in a test is safe.
var repoRoot = func() string {
	p, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		panic(err)
	}
	return p
}()

// newTestRouter builds the real router. Handlers load templates relative to
// the repository root, so the test runs from there.
func newTestRouter(t *testing.T, cfg *config.Config) (http.Handler, *rlFakeStore, *fakeClock) {
	t.Helper()
	h, fs, clk, _ := newTestRouterLimits(t, cfg)
	return h, fs, clk
}

// newTestRouterLimits is newTestRouter that also returns the limiters.
func newTestRouterLimits(t *testing.T, cfg *config.Config) (http.Handler, *rlFakeStore, *fakeClock, *publicLimits) {
	t.Helper()
	t.Chdir(repoRoot)
	if cfg == nil {
		cfg = &config.Config{}
	}
	cfg.AdminAPIKey = "test-admin-key"
	fs := &rlFakeStore{heartbeatToken: "hb-token"}
	clk := newFakeClock()
	h, limits := newRouter(fs, cfg, clk.Now)
	return h, fs, clk, limits
}

// loginTableSizes returns the number of tracked keys in each login limiter.
func loginTableSizes(l *publicLimits) []int {
	sizes := make([]int, 0, len(l.statusLogin.rules))
	for _, r := range l.statusLogin.rules {
		sizes = append(sizes, r.limiter.Len())
	}
	return sizes
}

func do(h http.Handler, method, target, remote string, body io.Reader, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = remote
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertLimited(t *testing.T, rec *httptest.ResponseRecorder, wantJSON bool) {
	t.Helper()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429; body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
	ct := rec.Header().Get("Content-Type")
	if wantJSON {
		var body map[string]string
		if !strings.HasPrefix(ct, "application/json") || json.Unmarshal(rec.Body.Bytes(), &body) != nil || body["error"] == "" {
			t.Fatalf("want JSON error, got Content-Type %q body %q", ct, rec.Body.String())
		}
	} else if !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
}

func TestRouterHeartbeatRateLimit(t *testing.T) {
	h, fs, clk := newTestRouter(t, nil)
	const ip = "192.0.2.1:1000"

	for i := range 10 {
		method := http.MethodPost
		if i%2 == 0 {
			method = http.MethodGet // GET and POST share the bucket
		}
		if rec := do(h, method, "/api/v1/heartbeat/hb-token", ip, nil, nil); rec.Code != http.StatusOK {
			t.Fatalf("ping %d: status %d", i, rec.Code)
		}
	}
	rec := do(h, http.MethodPost, "/api/v1/heartbeat/hb-token", ip, nil, nil)
	assertLimited(t, rec, true)
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
	// An over-limit ping is looked up (the per-token limit runs after the
	// lookup) but writes nothing.
	if got := fs.get(&fs.checkResults); got != 10 {
		t.Fatalf("check results written = %d, want 10", got)
	}
	if got := fs.get(&fs.heartbeatReads); got != 11 {
		t.Fatalf("heartbeat lookups = %d, want 11", got)
	}

	// The per-token limit holds across client addresses.
	assertLimited(t, do(h, http.MethodPost, "/api/v1/heartbeat/hb-token", "192.0.2.99:1", nil, nil), true)

	// One second refills one ping.
	clk.Advance(time.Second)
	if rec := do(h, http.MethodPost, "/api/v1/heartbeat/hb-token", ip, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("after refill: status %d", rec.Code)
	}
	if got := fs.get(&fs.checkResults); got != 11 {
		t.Fatalf("check results written = %d, want 11", got)
	}
}

func TestRouterHeartbeatPerIPLimit(t *testing.T) {
	h, fs, clk, limits := newTestRouterLimits(t, nil)
	const ip = "192.0.2.2:1000"
	// Many distinct tokens from one client (e.g. many cron jobs behind one
	// NAT firing on the same minute): bounded by the loose per-IP burst of 600.
	for i := range 600 {
		if rec := do(h, http.MethodGet, fmt.Sprintf("/api/v1/heartbeat/tok-%d", i), ip, nil, nil); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("ping %d unexpectedly limited", i)
		}
	}
	// Made-up tokens never reach the per-token or secret limits.
	assertNoHeartbeatTokenEntries(t, limits)
	assertLimited(t, do(h, http.MethodGet, "/api/v1/heartbeat/tok-x", ip, nil, nil), true)
	// The denied ping was not looked up.
	if got := fs.get(&fs.heartbeatReads); got != 600 {
		t.Fatalf("heartbeat lookups = %d, want 600", got)
	}
	// Refill is 5 per second.
	clk.Advance(time.Second)
	for i := range 5 {
		if rec := do(h, http.MethodGet, fmt.Sprintf("/api/v1/heartbeat/later-%d", i), ip, nil, nil); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("ping %d after refill unexpectedly limited", i)
		}
	}
	assertLimited(t, do(h, http.MethodGet, "/api/v1/heartbeat/tok-y", ip, nil, nil), true)
	// Another client is unaffected.
	if rec := do(h, http.MethodGet, "/api/v1/heartbeat/hb-token", "192.0.2.3:1", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("other client: status %d", rec.Code)
	}
}

func assertNoHeartbeatTokenEntries(t *testing.T, l *publicLimits) {
	t.Helper()
	if n := l.heartbeatToken.rules[0].limiter.Len(); n != 0 {
		t.Fatalf("per-token heartbeat keys = %d, want 0", n)
	}
	if n := l.heartbeatSecret.rules[0].limiter.Len(); n != 0 {
		t.Fatalf("heartbeat secret keys = %d, want 0", n)
	}
}

func pingWithSecret(h http.Handler, remote, secret string) *httptest.ResponseRecorder {
	return do(h, http.MethodPost, "/api/v1/heartbeat/hb-token", remote, nil, func(r *http.Request) {
		if secret != "" {
			r.Header.Set("X-Secret", secret)
		}
	})
}

// The per-token limit is charged only after the secret matched: someone who
// knows the token but not the secret cannot use up the job's budget, and
// their guesses are bounded per client by the secret rule.
func TestRouterHeartbeatSecretCheckedBeforePerTokenLimit(t *testing.T) {
	h, fs, clk, limits := newTestRouterLimits(t, nil)
	fs.heartbeatSecret = "s3cret"
	const attacker, job = "198.51.100.1:1", "192.0.2.40:1"

	// Wrong or missing secrets: 10 guesses per client and monitor (401),
	// then 429 before the secret is compared, even for the right one.
	for i := range 10 {
		secret := "guess-" + strconv.Itoa(i)
		if i == 0 {
			secret = ""
		}
		if rec := pingWithSecret(h, attacker, secret); rec.Code != http.StatusUnauthorized {
			t.Fatalf("guess %d: status %d, want 401", i, rec.Code)
		}
	}
	assertLimited(t, pingWithSecret(h, attacker, "wrong"), true)
	assertLimited(t, pingWithSecret(h, attacker, "s3cret"), true)
	if n := limits.heartbeatToken.rules[0].limiter.Len(); n != 0 {
		t.Fatalf("per-token keys = %d after wrong secrets, want 0", n)
	}
	// Distributed guessing does not touch the job's budget either.
	for i := range 50 {
		if rec := pingWithSecret(h, fmt.Sprintf("203.0.113.%d:1", i), "wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("distributed guess %d: status %d", i, rec.Code)
		}
	}
	if got := fs.get(&fs.checkResults); got != 0 {
		t.Fatalf("check results written = %d, want 0", got)
	}

	// The job's full per-token burst is intact, and a correct secret gives
	// back its secret-rule token (no entry left for the job).
	for i := range 10 {
		if rec := pingWithSecret(h, job, "s3cret"); rec.Code != http.StatusOK {
			t.Fatalf("job ping %d: status %d", i, rec.Code)
		}
	}
	if n := limits.heartbeatSecret.rules[0].limiter.Len(); n != 51 {
		t.Fatalf("secret keys = %d, want 51 (attacker clients only)", n)
	}
	// Over the per-token limit with the right secret: 429, nothing written.
	assertLimited(t, pingWithSecret(h, job, "s3cret"), true)
	if got := fs.get(&fs.checkResults); got != 10 {
		t.Fatalf("check results written = %d, want 10", got)
	}
	// The attacker's client gets one more guess per minute.
	clk.Advance(time.Minute)
	if rec := pingWithSecret(h, attacker, "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after refill: status %d, want 401", rec.Code)
	}
	assertLimited(t, pingWithSecret(h, attacker, "wrong"), true)
}

func TestHeartbeatNilLimitersMeanUnlimited(t *testing.T) {
	fs := &rlFakeStore{heartbeatToken: "hb-token", heartbeatSecret: "s3cret"}
	h := NewHeartbeatHandler(fs)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/heartbeat/{token}", h.Ping)
	mux.HandleFunc("GET /api/v1/heartbeat/{token}", h.PingGet)
	for i := range 50 {
		if rec := pingWithSecret(mux, "192.0.2.1:1", "wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong secret %d: status %d, want 401", i, rec.Code)
		}
		if rec := pingWithSecret(mux, "192.0.2.1:1", "s3cret"); rec.Code != http.StatusOK {
			t.Fatalf("ping %d: status %d, want 200", i, rec.Code)
		}
		if rec := do(mux, http.MethodGet, "/api/v1/heartbeat/hb-token", "192.0.2.1:1", nil, func(r *http.Request) {
			r.Header.Set("X-Secret", "s3cret")
		}); rec.Code != http.StatusOK {
			t.Fatalf("GET ping %d: status %d, want 200", i, rec.Code)
		}
	}
	if got := fs.get(&fs.checkResults); got != 100 {
		t.Fatalf("check results written = %d, want 100", got)
	}
}

func newProtectedPage(t *testing.T, fs *rlFakeStore, password string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	fs.page = &model.StatusPage{ID: 7, UserID: 1, Name: "Test", Token: testToken, PasswordHash: string(hash)}
}

func postPassword(h http.Handler, remote, password string) *httptest.ResponseRecorder {
	form := url.Values{"password": {password}}
	return do(h, http.MethodPost, "/status/"+testToken, remote, strings.NewReader(form.Encode()), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
}

// assertLoginBlocked checks that a login attempt with the correct password
// was rejected by the login limits: bcrypt was never reached, since a correct
// password that reached it would have produced a 303 and a session cookie.
func assertLoginBlocked(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	assertLimited(t, rec, false)
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("over-limit attempt set a cookie")
	}
}

func TestRouterStatusLoginPerClientLimit(t *testing.T) {
	h, fs, clk := newTestRouter(t, nil)
	newProtectedPage(t, fs, "right")
	const ip = "192.0.2.10:1000"

	for i := range 5 {
		rec := postPassword(h, ip, "wrong")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Incorrect password") {
			t.Fatalf("attempt %d: status %d", i, rec.Code)
		}
	}
	lookups := fs.get(&fs.pageLookups)

	// Over the limit: the page is looked up (cheap, covered by the per-IP
	// view limit), but the request is rejected before bcrypt, even with the
	// right password.
	assertLoginBlocked(t, postPassword(h, ip, "right"))
	if got := fs.get(&fs.pageLookups); got != lookups+1 {
		t.Fatalf("lookups %d -> %d, want exactly one more", lookups, got)
	}

	// A different client can still log in; so can this one after 12s.
	if rec := postPassword(h, "192.0.2.11:1", "right"); rec.Code != http.StatusSeeOther {
		t.Fatalf("other client: status %d", rec.Code)
	}
	clk.Advance(12 * time.Second)
	if rec := postPassword(h, ip, "right"); rec.Code != http.StatusSeeOther {
		t.Fatalf("after refill: status %d", rec.Code)
	}
}

func TestRouterStatusLoginSuccessRefundsOnlyPerClient(t *testing.T) {
	h, fs, _ := newTestRouter(t, nil)
	newProtectedPage(t, fs, "right")
	const ip = "192.0.2.12:1000"

	for range 4 {
		postPassword(h, ip, "wrong")
	}
	// Successful logins do not use up this client's budget.
	for i := range 10 {
		if rec := postPassword(h, ip, "right"); rec.Code != http.StatusSeeOther {
			t.Fatalf("login %d: status %d", i, rec.Code)
		}
	}
	// One failure left, then limited.
	postPassword(h, ip, "wrong")
	assertLimited(t, postPassword(h, ip, "wrong"), false)

	// They did use up the per-page budget: 4 + 10 + 1 of 30 so far (the
	// denied attempt took nothing). 15 more from other clients, then limited.
	for i := range 15 {
		if rec := postPassword(h, fmt.Sprintf("198.51.100.%d:1", i), "wrong"); rec.Code != http.StatusOK {
			t.Fatalf("attempt %d: status %d", i, rec.Code)
		}
	}
	assertLoginBlocked(t, postPassword(h, "198.51.100.99:1", "right"))
}

func TestRouterStatusLoginPerTokenLimit(t *testing.T) {
	h, fs, _ := newTestRouter(t, nil)
	newProtectedPage(t, fs, "right")

	// Distributed guessing: each client stays under its own limit.
	for i := range 30 {
		if rec := postPassword(h, fmt.Sprintf("198.51.100.%d:1", i), "wrong"); rec.Code != http.StatusOK {
			t.Fatalf("attempt %d: status %d", i, rec.Code)
		}
	}
	assertLoginBlocked(t, postPassword(h, "198.51.100.200:1", "right"))
}

func TestRouterStatusLoginCorrectLoginsNotRefundedPerToken(t *testing.T) {
	h, fs, _ := newTestRouter(t, nil)
	newProtectedPage(t, fs, "right")
	// Correct logins from distinct clients count against the page's budget.
	for i := range 30 {
		if rec := postPassword(h, fmt.Sprintf("198.51.100.%d:1", i), "right"); rec.Code != http.StatusSeeOther {
			t.Fatalf("login %d: status %d", i, rec.Code)
		}
	}
	assertLoginBlocked(t, postPassword(h, "198.51.100.200:1", "right"))
}

// addProtectedPages adds n password-protected pages with tokens page-0...,
// each owned by a different account.
func addProtectedPages(t *testing.T, fs *rlFakeStore, n int, password string) {
	t.Helper()
	for i := range n {
		addOwnerPages(t, fs, int64(1000+i), fmt.Sprintf("page-%d", i), 1, password)
	}
}

// addOwnerPages adds n password-protected pages owned by owner, with tokens
// prefix-0... (or prefix alone when n is 1).
func addOwnerPages(t *testing.T, fs *rlFakeStore, owner int64, prefix string, n int, password string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if fs.pages == nil {
		fs.pages = make(map[string]*model.StatusPage)
	}
	for i := range n {
		tok := prefix
		if n > 1 {
			tok = fmt.Sprintf("%s-%d", prefix, i)
		}
		fs.pages[tok] = &model.StatusPage{ID: int64(100 + len(fs.pages)), UserID: owner, Name: tok, Token: tok, PasswordHash: string(hash)}
	}
}

// One account with many protected pages (whose passwords it knows) gets the
// login budget of a single page and cannot drain the global budget.
func TestRouterStatusLoginOwnerLimit(t *testing.T) {
	h, fs, clk, limits := newTestRouterLimits(t, nil)
	addOwnerPages(t, fs, 1, "evil", 21, "right")
	addOwnerPages(t, fs, 2, "other", 1, "pw2")

	// Correct logins spread over 20 of the owner's pages and many clients:
	// 30 succeed (the owner burst), then the owner rule binds on every page.
	n := 0
	attack := func() *httptest.ResponseRecorder {
		rec := postPasswordTo(h, fmt.Sprintf("evil-%d", n%20), fmt.Sprintf("198.51.%d.%d:1", n/250, n%250), "right")
		n++
		return rec
	}
	for i := range 30 {
		if rec := attack(); rec.Code != http.StatusSeeOther {
			t.Fatalf("login %d: status %d", i, rec.Code)
		}
	}
	for range 40 {
		assertLoginBlocked(t, attack())
	}
	// A page of the same owner that was never tried is blocked too, and the
	// denied attempt creates no entry for it.
	sizes := loginTableSizes(limits)
	assertLoginBlocked(t, postPasswordTo(h, "evil-20", "203.0.113.1:1", "right"))
	if after := loginTableSizes(limits); fmt.Sprint(after) != fmt.Sprint(sizes) {
		t.Fatalf("table sizes %v -> %v after a denied attempt", sizes, after)
	}
	// global 1, owner 1, per-token 20, per-client 0 (correct logins refund
	// their per-client token, which removes the full bucket).
	if want := "[1 1 20 0]"; fmt.Sprint(sizes) != want {
		t.Fatalf("table sizes = %v, want %s", sizes, want)
	}

	// Another tenant's page still accepts a correct login: 20 of the global
	// burst of 50 are left.
	if rec := postPasswordTo(h, "other", "192.0.2.50:1", "pw2"); rec.Code != http.StatusSeeOther {
		t.Fatalf("other owner: status %d", rec.Code)
	}

	// Sustained: the attacker tries 10 per second for a minute, the other
	// tenant logs in every 3 seconds (under its page's own limit). The owner
	// gets 1 per second; the other tenant is never blocked.
	allowed := 0
	for s := range 60 {
		for range 10 {
			clk.Advance(100 * time.Millisecond)
			if rec := attack(); rec.Code == http.StatusSeeOther {
				allowed++
			}
		}
		if s%3 != 0 {
			continue
		}
		if rec := postPasswordTo(h, "other", fmt.Sprintf("192.0.2.%d:1", 60+s), "pw2"); rec.Code != http.StatusSeeOther {
			t.Fatalf("other owner at %ds: status %d", s, rec.Code)
		}
	}
	if allowed != 60 {
		t.Fatalf("attacker logins in 60s = %d, want 60", allowed)
	}
	if got := limits.statusLogin.rules[1].limiter.Len(); got != 2 {
		t.Fatalf("owner keys = %d, want 2", got)
	}
}

// An outsider attacking one page of an owner at that page's cap (1 per 2s)
// uses half of the owner budget (1 per second): the owner's other pages keep
// working. Starving them takes at least three pages attacked at once.
func TestRouterStatusLoginOwnerNotStarvedByOnePage(t *testing.T) {
	h, fs, clk, _ := newTestRouterLimits(t, nil)
	addOwnerPages(t, fs, 1, "p", 4, "right")

	// Wrong passwords from many clients against p-0, 10 per second for two
	// minutes; the owner logs in to p-1 every 5 seconds.
	n := 0
	for s := range 120 {
		for range 10 {
			clk.Advance(100 * time.Millisecond)
			postPasswordTo(h, "p-0", fmt.Sprintf("198.51.%d.%d:1", n/250, n%250), "wrong")
			n++
		}
		if s%5 == 4 {
			if rec := postPasswordTo(h, "p-1", fmt.Sprintf("192.0.2.%d:1", s%200), "right"); rec.Code != http.StatusSeeOther {
				t.Fatalf("owner's other page at %ds: status %d", s, rec.Code)
			}
		}
	}

	// Three pages attacked at once drain the owner budget.
	blocked := false
	for range 120 {
		for i := range 10 {
			clk.Advance(100 * time.Millisecond)
			postPasswordTo(h, fmt.Sprintf("p-%d", i%3), fmt.Sprintf("198.51.%d.%d:1", n/250, n%250), "wrong")
			n++
		}
		if rec := postPasswordTo(h, "p-3", "192.0.2.250:1", "right"); rec.Code == http.StatusTooManyRequests {
			blocked = true
			break
		}
	}
	if !blocked {
		t.Fatal("three attacked pages never drained the owner budget")
	}
}

func postPasswordTo(h http.Handler, token, remote, password string) *httptest.ResponseRecorder {
	form := url.Values{"password": {password}}
	return do(h, http.MethodPost, "/status/"+token, remote, strings.NewReader(form.Encode()), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
}

func TestRouterStatusLoginGlobalLimit(t *testing.T) {
	h, fs, clk := newTestRouter(t, nil)
	addProtectedPages(t, fs, 3, "right")

	// Correct logins from distinct clients on several real pages: each page
	// stays under its own limit (20+20+10), but successes are never refunded
	// against the global bcrypt budget of 50.
	n := 0
	for p, count := range []int{20, 20, 10} {
		for range count {
			rec := postPasswordTo(h, fmt.Sprintf("page-%d", p), fmt.Sprintf("198.51.%d.%d:1", n/250, n%250), "right")
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("login %d: status %d", n, rec.Code)
			}
			n++
		}
	}
	assertLoginBlocked(t, postPasswordTo(h, "page-2", "203.0.113.50:1", "right"))

	// 10 per second sustained.
	clk.Advance(100 * time.Millisecond)
	if rec := postPasswordTo(h, "page-2", "203.0.113.51:1", "right"); rec.Code != http.StatusSeeOther {
		t.Fatalf("after refill: status %d", rec.Code)
	}
	assertLoginBlocked(t, postPasswordTo(h, "page-2", "203.0.113.52:1", "right"))
}

func TestRouterStatusLoginUnknownTokensConsumeNothing(t *testing.T) {
	h, fs, _, limits := newTestRouterLimits(t, nil)
	addProtectedPages(t, fs, 2, "right")

	// A flood of POSTs to made-up tokens from many clients: 404, and no login
	// budget or limiter entries are consumed.
	for i := range 500 {
		rec := do(h, http.MethodPost, fmt.Sprintf("/status/made-up-%d", i), fmt.Sprintf("198.51.%d.%d:1", i/250, i%250),
			strings.NewReader("password=x"), func(r *http.Request) {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			})
		if rec.Code != http.StatusNotFound {
			t.Fatalf("made-up %d: status %d, want 404", i, rec.Code)
		}
	}
	for i, n := range loginTableSizes(limits) {
		if n != 0 {
			t.Fatalf("login limiter %d tracks %d keys after made-up tokens, want 0", i, n)
		}
	}

	// The whole global budget is still available to real pages: 30 + 20
	// attempts (the last one a correct login), then the global rule binds.
	for i := range 30 {
		if rec := postPasswordTo(h, "page-0", fmt.Sprintf("192.0.2.%d:1", i), "wrong"); rec.Code != http.StatusOK {
			t.Fatalf("page-0 attempt %d: status %d", i, rec.Code)
		}
	}
	for i := range 19 {
		if rec := postPasswordTo(h, "page-1", fmt.Sprintf("192.0.2.%d:1", 100+i), "wrong"); rec.Code != http.StatusOK {
			t.Fatalf("page-1 attempt %d: status %d", i, rec.Code)
		}
	}
	if rec := postPasswordTo(h, "page-1", "192.0.2.200:1", "right"); rec.Code != http.StatusSeeOther {
		t.Fatalf("correct login after flood: status %d", rec.Code)
	}
	assertLoginBlocked(t, postPasswordTo(h, "page-1", "192.0.2.201:1", "right"))
}

func TestRouterStatusLoginUnprotectedPageUnaffected(t *testing.T) {
	h, fs, _, limits := newTestRouterLimits(t, nil)
	fs.page = &model.StatusPage{ID: 7, UserID: 1, Name: "Test", Token: testToken}
	// Many POSTs to a page without a password (over 50, from distinct
	// clients) are served as views and never touch the login limits.
	for i := range 80 {
		if rec := postPassword(h, fmt.Sprintf("198.51.100.%d:1", i), "x"); rec.Code != http.StatusOK {
			t.Fatalf("post %d: status %d", i, rec.Code)
		}
	}
	for i, n := range loginTableSizes(limits) {
		if n != 0 {
			t.Fatalf("login limiter %d tracks %d keys for an unprotected page, want 0", i, n)
		}
	}
}

func TestRouterStatusLoginOversizedForm(t *testing.T) {
	h, fs, _ := newTestRouter(t, nil)
	newProtectedPage(t, fs, "right")
	body := "password=" + strings.Repeat("a", 16<<10)
	for _, streamed := range []bool{false, true} {
		rec := do(h, http.MethodPost, "/status/"+testToken, "192.0.2.70:1", strings.NewReader(body), func(r *http.Request) {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if streamed {
				r.ContentLength = -1
			}
		})
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("streamed=%v: status = %d, want 413; body=%q", streamed, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Fatalf("Content-Type = %q, want text/plain", ct)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatal("oversized form set a cookie")
		}
	}
}

func TestRouterStatusViewLimit(t *testing.T) {
	h, fs, _ := newTestRouter(t, nil)
	fs.page = &model.StatusPage{ID: 7, UserID: 1, Name: "Test", Token: testToken}
	const ip = "192.0.2.20:1000"
	for i := range 60 {
		if rec := do(h, http.MethodGet, "/status/"+testToken, ip, nil, nil); rec.Code != http.StatusOK {
			t.Fatalf("view %d: status %d", i, rec.Code)
		}
	}
	assertLimited(t, do(h, http.MethodGet, "/status/"+testToken, ip, nil, nil), false)
	if got := fs.get(&fs.pageLookups); got != 60 {
		t.Fatalf("lookups = %d, want 60", got)
	}
}

// The confirmation page (GET) and the confirmation (POST) share the per-IP
// limit; only the POST reaches the store.
func TestRouterVerifyEmailLimit(t *testing.T) {
	h, fs, _ := newTestRouter(t, nil)
	const ip = "192.0.2.30:1000"
	for i := range 20 {
		tok, _ := newVerifyToken(time.Now())
		method := http.MethodGet
		if i%2 == 1 {
			method = http.MethodPost
		}
		if rec := do(h, method, "/verify-email/"+tok, ip, nil, nil); rec.Code != http.StatusOK {
			t.Fatalf("%s %d: status %d", method, i, rec.Code)
		}
	}
	rec := do(h, http.MethodPost, "/verify-email/t", ip, nil, nil)
	assertLimited(t, rec, false)
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("refusal without the page headers: %v", rec.Header())
	}
	if got := fs.get(&fs.verifications); got != 10 {
		t.Fatalf("verifications = %d, want 10", got)
	}
}

// CORS responses expose Retry-After to the cross-origin frontend, on
// successful, error and rate-limited responses alike; the allowed origin is
// unchanged.
func TestCORSExposesRetryAfter(t *testing.T) {
	h, _, _ := newTestRouter(t, nil)
	check := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "Retry-After" {
			t.Fatalf("status %d: Access-Control-Expose-Headers = %q", rec.Code, got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("Access-Control-Allow-Origin = %q", got)
		}
	}
	origin := func(r *http.Request) { r.Header.Set("Origin", "https://app.example.com") }
	check(do(h, http.MethodGet, "/healthz", "192.0.2.60:1", nil, origin))
	check(do(h, http.MethodGet, "/api/v1/monitors", "192.0.2.60:1", nil, origin)) // 401
	check(do(h, http.MethodOptions, "/api/v1/monitors", "192.0.2.60:1", nil, origin))
	var rec *httptest.ResponseRecorder
	for range 10 {
		rec = do(h, http.MethodPost, "/api/v1/waitlist", "192.0.2.61:1", strings.NewReader(`{"email":"a@example.com"}`), origin)
	}
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("waitlist: status %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	check(rec)
}

func TestRouterWaitlistLimitAndClientIP(t *testing.T) {
	join := func(h http.Handler, remote string, mutate func(*http.Request)) *httptest.ResponseRecorder {
		return do(h, http.MethodPost, "/api/v1/waitlist", remote, strings.NewReader(`{"email":"a@example.com"}`), mutate)
	}

	t.Run("default config ignores X-Forwarded-For", func(t *testing.T) {
		h, fs, _ := newTestRouter(t, nil)
		for i := range 6 {
			spoof := func(r *http.Request) { r.Header.Set("X-Forwarded-For", fmt.Sprintf("10.0.0.%d", i)) }
			rec := join(h, "192.0.2.40:1", spoof)
			if i < 5 && rec.Code != http.StatusOK {
				t.Fatalf("join %d: status %d", i, rec.Code)
			}
			if i == 5 {
				assertLimited(t, rec, true)
			}
		}
		if got := fs.get(&fs.waitlistAdds); got != 5 {
			t.Fatalf("waitlist rows = %d, want 5", got)
		}
	})

	t.Run("trusted header separates clients behind one proxy", func(t *testing.T) {
		h, _, _ := newTestRouter(t, &config.Config{TrustedProxyHeader: "X-Real-IP"})
		const proxy = "10.0.0.1:5000"
		as := func(ip string) func(*http.Request) { return func(r *http.Request) { r.Header.Set("X-Real-IP", ip) } }
		for range 5 {
			join(h, proxy, as("198.51.100.1"))
		}
		assertLimited(t, join(h, proxy, as("198.51.100.1")), true)
		if rec := join(h, proxy, as("198.51.100.2")); rec.Code != http.StatusOK {
			t.Fatalf("second client: status %d", rec.Code)
		}
	})

	t.Run("IPv6 clients share a /64", func(t *testing.T) {
		h, _, _ := newTestRouter(t, nil)
		for i := range 5 {
			join(h, fmt.Sprintf("[2001:db8::%x]:1", i+1), nil)
		}
		assertLimited(t, join(h, "[2001:db8::ffff]:1", nil), true)
		if rec := join(h, "[2001:db8:0:1::1]:1", nil); rec.Code != http.StatusOK {
			t.Fatalf("other /64: status %d", rec.Code)
		}
	})
}

func TestRouterAuthenticatedRoutesNotLimited(t *testing.T) {
	h, _, _ := newTestRouter(t, nil)
	for i := range 200 {
		if rec := do(h, http.MethodGet, "/api/v1/monitors", "192.0.2.50:1", nil, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: status %d, want 401", i, rec.Code)
		}
	}
}

func TestRouterBodyLimit(t *testing.T) {
	h, fs, _ := newTestRouter(t, nil)
	huge := `{"email":"` + strings.Repeat("a", int(maxRequestBodyBytes)) + `@example.com"}`

	check := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413; body=%q", rec.Code, rec.Body.String())
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "request body too large" {
			t.Fatalf("body = %q, want JSON error", rec.Body.String())
		}
	}

	t.Run("declared Content-Length", func(t *testing.T) {
		check(t, do(h, http.MethodPost, "/api/v1/waitlist", "192.0.2.60:1", strings.NewReader(huge), nil))
	})
	t.Run("streamed body without Content-Length", func(t *testing.T) {
		check(t, do(h, http.MethodPost, "/api/v1/waitlist", "192.0.2.61:1", strings.NewReader(huge), func(r *http.Request) {
			r.ContentLength = -1
		}))
	})
	t.Run("small body unaffected", func(t *testing.T) {
		rec := do(h, http.MethodPost, "/api/v1/waitlist", "192.0.2.62:1", strings.NewReader(`{"email":"a@example.com"}`), nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
	})
	t.Run("malformed small body still 400", func(t *testing.T) {
		rec := do(h, http.MethodPost, "/api/v1/waitlist", "192.0.2.63:1", strings.NewReader(`{`), nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})
	if got := fs.get(&fs.waitlistAdds); got != 1 {
		t.Fatalf("waitlist rows = %d, want 1", got)
	}
}

// The body limit also covers authenticated JSON handlers without changes to
// them: their decode-error 400 becomes a 413.
func TestBodyLimitMiddlewareAuthenticatedHandler(t *testing.T) {
	fs := &fakeMonitorStore{plan: "free"}
	h := NewMonitorHandler(fs, &config.Config{})
	wrapped := BodyLimitMiddleware(1024)(http.HandlerFunc(h.Create))

	body := `{"name":"` + strings.Repeat("x", 4096) + `"}`
	req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/monitors", strings.NewReader(body)))
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Connection") != "close" {
		t.Fatal("want Connection: close")
	}
	if fs.created != nil {
		t.Fatal("monitor created from oversized body")
	}
}

// newTestRouter can be called more than once in the same test.
func TestNewTestRouterTwice(t *testing.T) {
	newTestRouter(t, nil)
	h, _, _ := newTestRouter(t, nil)
	if rec := do(h, http.MethodGet, "/healthz", "192.0.2.90:1", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
}
