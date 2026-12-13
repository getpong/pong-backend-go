package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// spFakeStore implements only the APIStore methods PublicView uses; any other
// call panics on the nil embedded interface.
type spFakeStore struct {
	store.APIStore
	page *model.StatusPage
}

func (f *spFakeStore) GetStatusPageByToken(_ context.Context, token string) (*model.StatusPage, error) {
	if f.page == nil || f.page.Token != token {
		return nil, errors.New("not found")
	}
	cp := *f.page
	return &cp, nil
}

func (f *spFakeStore) GetStatusPageMonitors(context.Context, int64) ([]model.Monitor, error) {
	return nil, nil
}

func (f *spFakeStore) GetUptimePercentage(context.Context, int64, int64, int) (float64, error) {
	return 100, nil
}

func (f *spFakeStore) GetDailyUptime(context.Context, int64, int) ([]model.DailyUptime, error) {
	return nil, nil
}

const (
	testToken    = "abc123token"
	protectedMsg = "PROTECTED-CONTENT"
	passwordMsg  = "PASSWORD-FORM"
)

func newTestStatusPageHandler(t *testing.T, password string) (*StatusPageHandler, *spFakeStore) {
	t.Helper()
	fs := &spFakeStore{page: &model.StatusPage{ID: 7, UserID: 1, Name: "Test", Token: testToken}}
	setTestPassword(t, fs, password)
	h := &StatusPageHandler{
		store:   fs,
		tmpl:    template.Must(template.New("status.html").Parse(protectedMsg)),
		pwdTmpl: template.Must(template.New("password.html").Parse(passwordMsg + "{{.Error}}")),
	}
	return h, fs
}

func setTestPassword(t *testing.T, fs *spFakeStore, password string) {
	t.Helper()
	if password == "" {
		fs.page.PasswordHash = ""
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	fs.page.PasswordHash = string(hash)
}

func serve(h *StatusPageHandler, req *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status/{token}", h.PublicView)
	mux.HandleFunc("POST /status/{token}", h.PublicView)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func getWithCookie(h *StatusPageHandler, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/status/"+testToken, nil)
	if c != nil {
		req.AddCookie(c)
	}
	return serve(h, req)
}

func login(t *testing.T, h *StatusPageHandler, password string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"password": {password}}
	req := httptest.NewRequest(http.MethodPost, "/status/"+testToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if mutate != nil {
		mutate(req)
	}
	return serve(h, req)
}

func sessionCookieFrom(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == "sp_7" {
			return c
		}
	}
	t.Fatalf("no session cookie set; status=%d body=%q", rec.Code, rec.Body.String())
	return nil
}

func assertGranted(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if !strings.Contains(rec.Body.String(), protectedMsg) {
		t.Fatalf("expected protected content, got status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func assertDenied(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	body := rec.Body.String()
	if strings.Contains(body, protectedMsg) || !strings.Contains(body, passwordMsg) {
		t.Fatalf("expected password form, got status=%d body=%q", rec.Code, body)
	}
}

func TestPublicView_NoCookieDenied(t *testing.T) {
	h, _ := newTestStatusPageHandler(t, "s3cret")
	assertDenied(t, getWithCookie(h, nil))
}

func TestPublicView_LegacyForgeableCookieRejected(t *testing.T) {
	h, _ := newTestStatusPageHandler(t, "s3cret")
	sum := sha256.Sum256([]byte(testToken + ":" + strconv.Itoa(7)))
	assertDenied(t, getWithCookie(h, &http.Cookie{Name: "sp_7", Value: hex.EncodeToString(sum[:])}))
}

func TestPublicView_WrongPasswordNoCookie(t *testing.T) {
	h, _ := newTestStatusPageHandler(t, "s3cret")
	rec := login(t, h, "wrong", nil)
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("cookie set on wrong password")
	}
	assertDenied(t, rec)
}

func TestPublicView_CorrectPasswordGrantsAccess(t *testing.T) {
	h, _ := newTestStatusPageHandler(t, "s3cret")
	rec := login(t, h, "s3cret", nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", rec.Code)
	}
	c := sessionCookieFrom(t, rec)
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie must be HttpOnly and SameSite=Lax: %+v", c)
	}
	if c.Path != "/status/"+testToken {
		t.Errorf("cookie path = %q, want /status/%s", c.Path, testToken)
	}
	if c.Secure {
		t.Errorf("cookie must not be Secure on plain HTTP")
	}
	if d := time.Until(c.Expires); d < 23*time.Hour || d > 25*time.Hour {
		t.Errorf("cookie lifetime %v, want ~24h", d)
	}
	assertGranted(t, getWithCookie(h, &http.Cookie{Name: c.Name, Value: c.Value}))
}

func TestPublicView_SecureFlag(t *testing.T) {
	cases := map[string]func(*http.Request){
		"tls":             func(r *http.Request) { r.TLS = &tls.ConnectionState{} },
		"forwarded https": func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "https") },
		"forwarded list":  func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "HTTPS, http") },
		// A proxy that appends to a client-sent value: the client's "http"
		// must not remove Secure.
		"appended after client value": func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http, https") },
		"second header line": func(r *http.Request) {
			r.Header.Add("X-Forwarded-Proto", "http")
			r.Header.Add("X-Forwarded-Proto", "https")
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h, _ := newTestStatusPageHandler(t, "s3cret")
			if c := sessionCookieFrom(t, login(t, h, "s3cret", mutate)); !c.Secure {
				t.Errorf("expected Secure cookie")
			}
		})
	}
	// BASE_URL https: Secure even when the proxy says nothing or "http".
	for name, mutate := range map[string]func(*http.Request){
		"no header":      nil,
		"forwarded http": func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http") },
	} {
		t.Run("https base url, "+name, func(t *testing.T) {
			h, _ := newTestStatusPageHandler(t, "s3cret")
			h.httpsBaseURL = true
			if c := sessionCookieFrom(t, login(t, h, "s3cret", mutate)); !c.Secure {
				t.Errorf("expected Secure cookie")
			}
		})
	}
	// Plain HTTP, http BASE_URL, no or non-https header: not Secure.
	h, _ := newTestStatusPageHandler(t, "s3cret")
	if c := sessionCookieFrom(t, login(t, h, "s3cret", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http") })); c.Secure {
		t.Errorf("unexpected Secure cookie")
	}
	for u, want := range map[string]bool{"https://pong.example.com": true, " HTTPS://x": true, "http://localhost:8080": false, "": false, "::": false} {
		if got := isHTTPSURL(u); got != want {
			t.Errorf("isHTTPSURL(%q) = %v", u, got)
		}
	}
}

// The router derives the Secure default from BASE_URL.
func TestRouterHTTPSBaseURL(t *testing.T) {
	for base, want := range map[string]bool{"https://pong.example.com": true, "http://localhost:8080": false} {
		h, fs, _ := newTestRouter(t, &config.Config{BaseURL: base})
		newProtectedPage(t, fs, "right")
		rec := postPassword(h, "192.0.2.80:1", "right")
		if c := sessionCookieFrom(t, rec); c.Secure != want {
			t.Fatalf("BASE_URL %s: Secure = %v", base, c.Secure)
		}
	}
}

func TestPublicView_CookieInvalidAfterPasswordChange(t *testing.T) {
	h, fs := newTestStatusPageHandler(t, "s3cret")
	c := sessionCookieFrom(t, login(t, h, "s3cret", nil))

	setTestPassword(t, fs, "n3w-secret")
	assertDenied(t, getWithCookie(h, &http.Cookie{Name: c.Name, Value: c.Value}))

	// Even re-setting the same password invalidates old sessions (new bcrypt salt).
	setTestPassword(t, fs, "s3cret")
	assertDenied(t, getWithCookie(h, &http.Cookie{Name: c.Name, Value: c.Value}))
}

func TestPublicView_CookieForOtherPageRejected(t *testing.T) {
	h, fs := newTestStatusPageHandler(t, "s3cret")
	c := sessionCookieFrom(t, login(t, h, "s3cret", nil))
	fs.page.ID = 8 // same hash, different page ID
	assertDenied(t, getWithCookie(h, &http.Cookie{Name: "sp_8", Value: c.Value}))
}

func TestPublicView_ExpiredCookieRejected(t *testing.T) {
	h, fs := newTestStatusPageHandler(t, "s3cret")
	val := mintSessionCookieValue(fs.page, time.Now().Add(-time.Minute))
	assertDenied(t, getWithCookie(h, &http.Cookie{Name: "sp_7", Value: val}))
}

func TestPublicView_MalformedCookiesRejected(t *testing.T) {
	h, fs := newTestStatusPageHandler(t, "s3cret")
	valid := mintSessionCookieValue(fs.page, time.Now().Add(time.Hour))
	expStr, macHex, _ := strings.Cut(valid, ".")
	farFuture := strconv.FormatInt(time.Now().Add(48*time.Hour).Unix(), 10)

	cases := []string{
		"",
		".",
		"garbage",
		expStr,
		expStr + ".",
		"." + macHex,
		"abc." + macHex,
		"-1." + macHex,
		"99999999999999999999999." + macHex,
		expStr + ".zz" + macHex[2:],
		expStr + "." + macHex[:10],
		expStr + "." + macHex + "00",
		expStr + "." + macHex + "." + macHex,
		farFuture + "." + macHex,
		strings.Repeat("1", 10000) + "." + macHex,
		expStr + "." + strings.Repeat("a", 10000),
	}
	for i, v := range cases {
		if verifySessionCookieValue(fs.page, v, time.Now()) {
			t.Errorf("case %d: malformed value %q accepted", i, v)
		}
		assertDenied(t, getWithCookie(h, &http.Cookie{Name: "sp_7", Value: v}))
	}
	// Sanity check: the untouched value is accepted.
	assertGranted(t, getWithCookie(h, &http.Cookie{Name: "sp_7", Value: valid}))
}

func TestVerifySessionCookie_RemovedPassword(t *testing.T) {
	page := &model.StatusPage{ID: 7, Token: testToken, PasswordHash: "$2a$04$abcdefghijklmnopqrstuv"}
	val := mintSessionCookieValue(page, time.Now().Add(time.Hour))
	if !verifySessionCookieValue(page, val, time.Now()) {
		t.Fatal("expected valid cookie")
	}
	page.PasswordHash = ""
	if verifySessionCookieValue(page, val, time.Now()) {
		t.Fatal("cookie must not verify for a page without a password")
	}
}

func TestPublicView_UnprotectedPageServed(t *testing.T) {
	h, _ := newTestStatusPageHandler(t, "")
	assertGranted(t, getWithCookie(h, nil))
}

func TestPublicView_NoLimiterMeansUnlimited(t *testing.T) {
	h, _ := newTestStatusPageHandler(t, "s3cret")
	for range 50 {
		assertDenied(t, login(t, h, "wrong", nil))
	}
	if rec := login(t, h, "s3cret", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d", rec.Code)
	}
}

func TestPublicView_LoginLimitAppliedAfterLookup(t *testing.T) {
	h, _ := newTestStatusPageHandler(t, "s3cret")
	clk := newFakeClock()
	lim := NewLimiter(2, time.Hour, 10, clk.Now)
	h.login = &rateLimiter{
		clientIP: NewClientIPResolver("", 0),
		rules:    []rateRule{{name: "token", limiter: lim, key: keyByToken}},
		deny:     denyText,
		log:      newLimitLogger(time.Minute, clk.Now),
	}

	// Unknown tokens: 404, no entry, no budget used.
	for i := range 10 {
		req := httptest.NewRequest(http.MethodPost, "/status/nope"+strconv.Itoa(i), strings.NewReader("password=x"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if rec := serve(h, req); rec.Code != http.StatusNotFound {
			t.Fatalf("status %d, want 404", rec.Code)
		}
	}
	if n := lim.Len(); n != 0 {
		t.Fatalf("Len = %d, want 0", n)
	}

	// GETs of the real page do not count either.
	assertDenied(t, getWithCookie(h, nil))

	assertDenied(t, login(t, h, "wrong", nil))
	assertDenied(t, login(t, h, "wrong", nil))
	rec := login(t, h, "s3cret", nil)
	if rec.Code != http.StatusTooManyRequests || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("over-limit correct password: status %d, cookies %d", rec.Code, len(rec.Result().Cookies()))
	}
}

func TestPublicView_OversizedFormIs413(t *testing.T) {
	h, _ := newTestStatusPageHandler(t, "s3cret")
	rec := login(t, h, strings.Repeat("a", 16<<10), nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("cookie set")
	}
}
