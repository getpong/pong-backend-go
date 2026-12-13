package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/alerter"
	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/store"
)

// memContactStore is an in-memory alert contact store for one or more
// users. Any other APIStore method panics via the nil embedded interface.
type memContactStore struct {
	store.APIStore

	mu       sync.Mutex
	nextID   int64
	contacts map[int64]*model.AlertContact
	tokens   map[int64]string // stored verify_token by contact
	addrs    map[int64]string // verify_address: the address a token was issued for
	verifies []string         // values passed to VerifyAlertContact
}

func newMemContactStore() *memContactStore {
	return &memContactStore{nextID: 1, contacts: map[int64]*model.AlertContact{}, tokens: map[int64]string{}, addrs: map[int64]string{}}
}

// unverifiedLocked counts the user's unverified email contacts other than
// excludeID, like the SQLite store's cap check.
func (s *memContactStore) unverifiedLocked(userID, excludeID int64) int {
	n := 0
	for id, c := range s.contacts {
		if c.UserID == userID && c.Type == "email" && !c.Verified && id != excludeID {
			n++
		}
	}
	return n
}

func (s *memContactStore) add(c model.AlertContact) *model.AlertContact {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.ID = s.nextID
	s.nextID++
	s.contacts[c.ID] = &c
	return &c
}

func (s *memContactStore) CreateAlertContact(_ context.Context, ac *model.AlertContact, verifyToken string, maxUnverified int) (*model.AlertContact, error) {
	c := *ac
	c.Verified = !(c.Type == "email" && verifyToken != "")
	s.mu.Lock()
	if !c.Verified && maxUnverified > 0 && s.unverifiedLocked(c.UserID, 0) >= maxUnverified {
		s.mu.Unlock()
		return nil, store.ErrTooManyUnverified
	}
	s.mu.Unlock()
	created := s.add(c)
	s.mu.Lock()
	if !c.Verified {
		s.tokens[created.ID] = verifyToken
		s.addrs[created.ID] = c.Value
	}
	s.mu.Unlock()
	cp := *created
	return &cp, nil
}

func (s *memContactStore) GetAlertContact(_ context.Context, id, userID int64) (*model.AlertContact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contacts[id]
	if !ok || c.UserID != userID {
		return nil, sql.ErrNoRows
	}
	cp := *c
	return &cp, nil
}

func (s *memContactStore) ListAlertContacts(_ context.Context, userID int64) ([]model.AlertContact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []model.AlertContact
	for id := int64(1); id < s.nextID; id++ {
		if c, ok := s.contacts[id]; ok && c.UserID == userID {
			out = append(out, *c)
		}
	}
	return out, nil
}

func (s *memContactStore) UpdateAlertContact(_ context.Context, ac *model.AlertContact, verified int, verifyToken string, maxUnverified int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contacts[ac.ID]
	if !ok || c.UserID != ac.UserID {
		return sql.ErrNoRows
	}
	cp := *ac
	switch {
	case ac.Type == "email" && verifyToken != "":
		if maxUnverified > 0 && s.unverifiedLocked(ac.UserID, ac.ID) >= maxUnverified {
			return store.ErrTooManyUnverified
		}
		cp.Verified = false
		s.tokens[ac.ID], s.addrs[ac.ID] = verifyToken, ac.Value
	case verified == 1:
		cp.Verified = true
		s.tokens[ac.ID], s.addrs[ac.ID] = "", ""
	default: // pending token kept
		cp.Verified = c.Verified && c.Type == ac.Type && c.Value == ac.Value
	}
	s.contacts[ac.ID] = &cp
	return nil
}

func (s *memContactStore) ResendVerification(_ context.Context, id, userID int64, token string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contacts[id]
	if !ok || c.UserID != userID || c.Type != "email" || c.Verified {
		return "", sql.ErrNoRows
	}
	s.tokens[id], s.addrs[id] = token, c.Value
	return c.Value, nil
}

func (s *memContactStore) VerifyAlertContact(_ context.Context, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verifies = append(s.verifies, token)
	for id, tok := range s.tokens {
		c := s.contacts[id]
		if tok == token && token != "" && !c.Verified && c.Type == "email" && s.addrs[id] != "" && s.addrs[id] == c.Value {
			c.Verified = true
			s.tokens[id], s.addrs[id] = "", ""
			return nil
		}
	}
	return sql.ErrNoRows
}

func (s *memContactStore) contact(id int64) model.AlertContact {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.contacts[id]
}

func (s *memContactStore) token(id int64) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokens[id]
}

// sentMail is a verification email captured by the handler's sendRaw hook.
type sentMail struct {
	from, to string
	msg      []byte
}

// verifyCfg requires email verification (multi-tenant with SMTP).
func verifyCfg() *config.Config {
	return &config.Config{Auth0Domain: "tenant.example.com", Auth0Audience: "aud", SMTPHost: "smtp.example.com", SMTPPort: "25", SMTPFrom: "alerts@example.com", SMTPFromNoreply: "noreply@example.com", BaseURL: "https://pong.example.com"}
}

// newContactHandler returns a handler with the router's limits, a fake
// clock and a mail hook.
func newContactHandler(t *testing.T, cfg *config.Config, s store.APIStore) (*AlertHandler, *fakeClock, chan sentMail) {
	t.Helper()
	clk := newFakeClock()
	limits := newPublicLimits(cfg, clk.Now)
	mails := make(chan sentMail, 100)
	h := &AlertHandler{
		store:       s,
		cfg:         cfg,
		testLimit:   limits.contactTest,
		resendLimit: limits.verifyResend,
		verifyLimit: limits.verifyNew,
		now:         clk.Now,
		sendRaw: func(_ context.Context, _ *config.Config, from, to string, msg []byte) error {
			mails <- sentMail{from, to, msg}
			return nil
		},
	}
	h.loadVerifyTemplates(filepath.Join(repoRoot, "templates"))
	return h, clk, mails
}

func userReq(method, path string, userID int64, body string, pathValues ...string) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = "192.0.2.1:1234"
	r = r.WithContext(context.WithValue(r.Context(), userIDKey, userID))
	for i := 0; i+1 < len(pathValues); i += 2 {
		r.SetPathValue(pathValues[i], pathValues[i+1])
	}
	return r
}

func createContact(h *AlertHandler, userID int64, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.CreateContact(rec, userReq(http.MethodPost, "/api/v1/alert-contacts", userID, body))
	return rec
}

func updateContact(h *AlertHandler, userID, id int64, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.UpdateContact(rec, userReq(http.MethodPut, "/api/v1/alert-contacts/x", userID, body, "id", strconv.FormatInt(id, 10)))
	return rec
}

func resend(h *AlertHandler, userID, id int64) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ResendVerification(rec, userReq(http.MethodPost, "/api/v1/alert-contacts/x/resend", userID, "", "id", strconv.FormatInt(id, 10)))
	return rec
}

func testContact(h *AlertHandler, userID, id int64) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.TestContact(rec, userReq(http.MethodPost, "/api/v1/alert-contacts/x/test", userID, "", "id", strconv.FormatInt(id, 10)))
	return rec
}

// verify confirms a verification link (the confirmation page's POST).
func verify(h *AlertHandler, token string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.VerifyContact(rec, userReq(http.MethodPost, "/verify-email/x", 0, "", "token", token))
	return rec
}

// verifyPage opens a verification link (GET: the confirmation page).
func verifyPage(h *AlertHandler, token string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.VerifyContactPage(rec, userReq(http.MethodGet, "/verify-email/x", 0, "", "token", token))
	return rec
}

// assert429 checks the over-limit response: 429, Retry-After, JSON error.
func assert429(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 (body %s)", rec.Code, rec.Body.String())
	}
	if ra, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || ra < 1 {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] == "" {
		t.Fatalf("body %q is not the JSON error shape", rec.Body.String())
	}
}

func expectMail(t *testing.T, mails chan sentMail) sentMail {
	t.Helper()
	select {
	case m := <-mails:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("no verification email sent")
		return sentMail{}
	}
}

func expectNoMail(t *testing.T, mails chan sentMail) {
	t.Helper()
	select {
	case m := <-mails:
		t.Fatalf("unexpected email to %s", m.to)
	case <-time.After(50 * time.Millisecond):
	}
}

var linkTokenRE = regexp.MustCompile(`https://pong\.example\.com/verify-email/([0-9a-f]+)`)

// mailToken checks the verification email and returns the link's token.
func mailToken(t *testing.T, m sentMail, wantTo string) string {
	t.Helper()
	if m.to != wantTo || m.from != "noreply@example.com" {
		t.Fatalf("mail from %q to %q, want noreply@example.com to %q", m.from, m.to, wantTo)
	}
	msg, err := mail.ReadMessage(bytes.NewReader(m.msg))
	if err != nil {
		t.Fatalf("verification email does not parse: %v", err)
	}
	if to, err := mail.ParseAddress(msg.Header.Get("To")); err != nil || to.Address != wantTo {
		t.Fatalf("To = %q", msg.Header.Get("To"))
	}
	if msg.Header.Get("Bcc") != "" || msg.Header.Get("Cc") != "" {
		t.Fatal("verification email has extra recipients")
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	match := linkTokenRE.FindSubmatch(body)
	if match == nil {
		t.Fatalf("no verification link in %q", body)
	}
	return string(match[1])
}

func TestContactEmailAddressValidation(t *testing.T) {
	bad := []string{
		`"victim@example.com\r\nBcc: other@example.com"`,
		`"Boss <boss@example.com>"`,
		`"a@example.com, b@example.com"`,
		`"team: a@example.com, b@example.com;"`,
		`"not an address"`,
		`"` + strings.Repeat("a", 250) + `@example.com"`,
	}
	for _, cfg := range []*config.Config{{}, verifyCfg()} {
		for _, v := range bad {
			s := newMemContactStore()
			h, _, mails := newContactHandler(t, cfg, s)
			if rec := createContact(h, 42, `{"type":"email","value":`+v+`}`); rec.Code != http.StatusBadRequest {
				t.Fatalf("create %s: status %d (%s)", v, rec.Code, rec.Body.String())
			}
			// Changing an existing contact to the bad address is refused too.
			c := s.add(model.AlertContact{UserID: 42, Type: "email", Value: "ok@example.com", Verified: true})
			if rec := updateContact(h, 42, c.ID, `{"value":`+v+`}`); rec.Code != http.StatusBadRequest {
				t.Fatalf("update %s: status %d (%s)", v, rec.Code, rec.Body.String())
			}
			// Changing a webhook contact to email keeps its URL value: refused.
			w := s.add(model.AlertContact{UserID: 42, Type: "webhook", Value: "https://example.com/hook", Verified: true})
			if rec := updateContact(h, 42, w.ID, `{"type":"email"}`); rec.Code != http.StatusBadRequest {
				t.Fatalf("webhook to email: status %d", rec.Code)
			}
			expectNoMail(t, mails)
		}
	}

	// A legacy contact with an invalid address can still be renamed.
	s := newMemContactStore()
	h, _, _ := newContactHandler(t, verifyCfg(), s)
	c := s.add(model.AlertContact{UserID: 42, Type: "email", Value: "Legacy <x@example.com>", Verified: true})
	if rec := updateContact(h, 42, c.ID, `{"name":"renamed","value":"Legacy <x@example.com>"}`); rec.Code != http.StatusOK {
		t.Fatalf("legacy rename: status %d (%s)", rec.Code, rec.Body.String())
	}
	if !s.contact(c.ID).Verified {
		t.Fatal("legacy rename reset verification")
	}
}

func TestContactNameControlCharacters(t *testing.T) {
	s := newMemContactStore()
	h, _, _ := newContactHandler(t, &config.Config{}, s)
	for _, name := range []string{`"a\r\nBcc: x@example.com"`, `"a\tb"`, `"a‮b"`, `"` + strings.Repeat("n", maxContactNameRunes+1) + `"`} {
		if rec := createContact(h, 42, `{"type":"webhook","value":"https://example.com/h","name":`+name+`}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("create name %s: status %d", name, rec.Code)
		}
	}
	if rec := createContact(h, 42, `{"type":"webhook","value":"https://example.com/h","name":"Équipe ops ✓"}`); rec.Code != http.StatusCreated {
		t.Fatalf("unicode name: status %d (%s)", rec.Code, rec.Body.String())
	}
	legacy := s.add(model.AlertContact{UserID: 42, Type: "webhook", Value: "https://example.com/h", Name: "old\nname", Verified: true})
	// Unchanged legacy name (sent back as is) with a value change: accepted.
	if rec := updateContact(h, 42, legacy.ID, `{"name":"old\nname","value":"https://example.com/h2"}`); rec.Code != http.StatusOK {
		t.Fatalf("legacy name kept: status %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := updateContact(h, 42, legacy.ID, `{"name":"new\r\nname"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("name changed to control chars: status %d", rec.Code)
	}
	if rec := updateContact(h, 42, legacy.ID, `{"name":"fixed"}`); rec.Code != http.StatusOK {
		t.Fatalf("legacy name fixed: status %d", rec.Code)
	}
}

func TestContactVerificationFlow(t *testing.T) {
	s := newMemContactStore()
	h, clk, mails := newContactHandler(t, verifyCfg(), s)

	rec := createContact(h, 42, `{"type":"email","value":"me@example.com","name":"me"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status %d (%s)", rec.Code, rec.Body.String())
	}
	var created model.AlertContact
	json.Unmarshal(rec.Body.Bytes(), &created)
	if created.Verified {
		t.Fatal("new email contact reported verified")
	}
	// The creation sends the verification email; the database holds only the
	// token's hash.
	tok := mailToken(t, expectMail(t, mails), "me@example.com")
	stored := s.token(created.ID)
	if len(tok) != 48 || stored != hashVerifyToken(tok) || len(stored) != 64 {
		t.Fatalf("token %q (len %d), stored %q", tok, len(tok), stored)
	}

	// Malformed tokens: 404 for both methods, never reaching the store.
	for _, bad := range []string{"", "x", stored, strings.Repeat("g", 48), strings.ToUpper(tok), "0123456789abcdef0123456789abcdef"} {
		if rec := verify(h, bad); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "invalid or expired") {
			t.Fatalf("verify %q: status %d", bad, rec.Code)
		}
		if rec := verifyPage(h, bad); rec.Code != http.StatusNotFound {
			t.Fatalf("page %q: status %d", bad, rec.Code)
		}
	}
	if len(s.verifies) != 0 {
		t.Fatalf("store lookups = %d, want 0", len(s.verifies))
	}

	// Opening the link (GET, as a mail scanner would) only shows the
	// confirmation page: no lookup, nothing changes, even repeatedly.
	for range 3 {
		rec := verifyPage(h, tok)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<form method="post">`) || !strings.Contains(rec.Body.String(), "Pong (pong.example.com)") {
			t.Fatalf("page: status %d (%s)", rec.Code, rec.Body.String())
		}
	}
	if len(s.verifies) != 0 || s.contact(created.ID).Verified {
		t.Fatal("GET changed state")
	}
	// A well-formed unknown token also gets the page; the POST answers 404.
	unknown, _ := newVerifyToken(clk.Now())
	if rec := verifyPage(h, unknown); rec.Code != http.StatusOK {
		t.Fatalf("unknown token page: status %d", rec.Code)
	}
	if rec := verify(h, unknown); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown token: status %d", rec.Code)
	}

	if rec := verify(h, tok); rec.Code != http.StatusOK {
		t.Fatalf("verify: status %d (%s)", rec.Code, rec.Body.String())
	}
	if !s.contact(created.ID).Verified {
		t.Fatal("contact not verified")
	}
	// Single use.
	if rec := verify(h, tok); rec.Code != http.StatusNotFound {
		t.Fatalf("second verify: status %d", rec.Code)
	}

	// Changing the address of a verified contact resets verification and
	// mails the new address.
	clk.Advance(time.Minute)
	if rec := updateContact(h, 42, created.ID, `{"value":"new@example.com"}`); rec.Code != http.StatusOK {
		t.Fatalf("change address: status %d (%s)", rec.Code, rec.Body.String())
	}
	if c := s.contact(created.ID); c.Verified || c.Value != "new@example.com" {
		t.Fatalf("after address change: %+v", c)
	}
	tok2 := mailToken(t, expectMail(t, mails), "new@example.com")

	// Expired links are refused before any lookup.
	clk.Advance(verifyTokenTTL + time.Second)
	n := len(s.verifies)
	if rec := verify(h, tok2); rec.Code != http.StatusNotFound {
		t.Fatalf("expired verify: status %d", rec.Code)
	}
	if rec := verifyPage(h, tok2); rec.Code != http.StatusNotFound {
		t.Fatalf("expired page: status %d", rec.Code)
	}
	if len(s.verifies) != n {
		t.Fatal("expired token reached the store")
	}
	// Resend issues a fresh link.
	if rec := resend(h, 42, created.ID); rec.Code != http.StatusOK {
		t.Fatalf("resend: status %d (%s)", rec.Code, rec.Body.String())
	}
	tok3 := mailToken(t, expectMail(t, mails), "new@example.com")
	if rec := verify(h, tok3); rec.Code != http.StatusOK || !s.contact(created.ID).Verified {
		t.Fatalf("verify after resend: status %d", rec.Code)
	}

	// A rename does not reset verification or send mail.
	if rec := updateContact(h, 42, created.ID, `{"name":"renamed"}`); rec.Code != http.StatusOK || !s.contact(created.ID).Verified {
		t.Fatalf("rename: status %d, verified %v", rec.Code, s.contact(created.ID).Verified)
	}
	expectNoMail(t, mails)

	// Tokens issued before tokens were bound to an address (32 hex
	// characters, stored as is) no longer verify: the user resends.
	legacy := s.add(model.AlertContact{UserID: 42, Type: "email", Value: "old@example.com"})
	s.tokens[legacy.ID] = "0123456789abcdef0123456789abcdef"
	if rec := verify(h, "0123456789abcdef0123456789abcdef"); rec.Code != http.StatusNotFound || s.contact(legacy.ID).Verified {
		t.Fatalf("legacy token: status %d", rec.Code)
	}
	if rec := resend(h, 42, legacy.ID); rec.Code != http.StatusOK {
		t.Fatalf("legacy resend: status %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := verify(h, mailToken(t, expectMail(t, mails), "old@example.com")); rec.Code != http.StatusOK || !s.contact(legacy.ID).Verified {
		t.Fatalf("legacy after resend: status %d", rec.Code)
	}
}

// A verification link verifies only the address it was mailed to (item:
// resend/address-change race), and a rename keeps the pending link.
func TestContactVerificationBoundToAddress(t *testing.T) {
	s := newMemContactStore()
	h, clk, mails := newContactHandler(t, verifyCfg(), s)
	rec := createContact(h, 42, `{"type":"email","value":"attacker@example.com","name":"a"}`)
	var c model.AlertContact
	json.Unmarshal(rec.Body.Bytes(), &c)
	tokA := mailToken(t, expectMail(t, mails), "attacker@example.com")

	// Rename while unverified: no email, the mailed link keeps working.
	if rec := updateContact(h, 42, c.ID, `{"name":"renamed"}`); rec.Code != http.StatusOK {
		t.Fatalf("rename: status %d", rec.Code)
	}
	expectNoMail(t, mails)
	if s.token(c.ID) != hashVerifyToken(tokA) {
		t.Fatal("rename cleared the pending token")
	}

	// The stored token for the attacker's address is left in place while the
	// address changes (as a resend racing with the PUT would leave it).
	clk.Advance(2 * time.Minute)
	s.mu.Lock()
	s.contacts[c.ID].Value = "victim@example.com"
	s.mu.Unlock()
	if rec := verify(h, tokA); rec.Code != http.StatusNotFound || s.contact(c.ID).Verified {
		t.Fatalf("token for the old address verified the new one: status %d", rec.Code)
	}

	// Through the handler: an address change issues a new token for the new
	// address; the old link is dead.
	if rec := updateContact(h, 42, c.ID, `{"value":"other@example.com"}`); rec.Code != http.StatusOK {
		t.Fatalf("address change: status %d (%s)", rec.Code, rec.Body.String())
	}
	tokO := mailToken(t, expectMail(t, mails), "other@example.com")
	if rec := verify(h, tokA); rec.Code != http.StatusNotFound {
		t.Fatalf("old link after address change: status %d", rec.Code)
	}
	if rec := verify(h, tokO); rec.Code != http.StatusOK || !s.contact(c.ID).Verified {
		t.Fatalf("new link: status %d", rec.Code)
	}
}

// Verification required (explicitly) without SMTP: contacts are created
// unverified but nothing claims an email was sent.
func TestContactVerificationWithoutSMTP(t *testing.T) {
	on := true
	cfg := &config.Config{Auth0Domain: "t", Auth0Audience: "a", RequireEmailVerificationOverride: &on, BaseURL: "https://pong.example.com"}
	s := newMemContactStore()
	h, _, mails := newContactHandler(t, cfg, s)
	rec := createContact(h, 42, `{"type":"email","value":"me@example.com"}`)
	var c model.AlertContact
	json.Unmarshal(rec.Body.Bytes(), &c)
	if rec.Code != http.StatusCreated || c.Verified {
		t.Fatalf("create: status %d verified %v", rec.Code, c.Verified)
	}
	expectNoMail(t, mails)
	rec = resend(h, 42, c.ID)
	var body map[string]string
	json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(body["error"], "SMTP") || body["status"] != "" {
		t.Fatalf("resend: status %d (%s)", rec.Code, rec.Body.String())
	}
	expectNoMail(t, mails)
}

// The verification pages: security headers on every response, a CSP that
// allows exactly the templates' inline <style> elements, nothing else
// inline, and escaped output.
func TestVerifyPagesHeadersAndCSP(t *testing.T) {
	s := newMemContactStore()
	cfg := verifyCfg()
	cfg.BaseURL = "https://pong.example.com"
	h, clk, _ := newContactHandler(t, cfg, s)
	tok, _ := newVerifyToken(clk.Now())
	route := h.verifyPageHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			h.VerifyContact(w, r)
		} else {
			h.VerifyContactPage(w, r)
		}
	}))
	call := func(method, token string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		route.ServeHTTP(rec, userReq(method, "/verify-email/x", 0, "", "token", token))
		return rec
	}
	styleRE := regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	for _, rec := range []*httptest.ResponseRecorder{call(http.MethodGet, tok), call(http.MethodGet, "bad"), call(http.MethodPost, tok)} {
		hd := rec.Header()
		if hd.Get("Cache-Control") != "no-store" || hd.Get("Referrer-Policy") != "no-referrer" || hd.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("status %d: headers %v", rec.Code, hd)
		}
		csp := hd.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "form-action 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
			if !strings.Contains(csp, want) {
				t.Fatalf("CSP %q lacks %q", csp, want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "script-src") {
			t.Fatalf("CSP too broad: %q", csp)
		}
		body := rec.Body.String()
		if strings.Contains(body, "<script") || strings.Contains(body, " style=") {
			t.Fatal("inline script or style attribute in a verification page")
		}
		for _, m := range styleRE.FindAllStringSubmatch(body, -1) {
			sum := sha256.Sum256([]byte(m[1]))
			if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
				t.Fatalf("CSP %q does not allow the rendered <style>", csp)
			}
		}
	}
	// Rendered values are escaped.
	cfg.BaseURL = `https://x"><script>alert(1)</script>.example.com`
	if body := call(http.MethodGet, tok).Body.String(); strings.Contains(body, "<script>") {
		t.Fatal("base URL host rendered unescaped")
	}
}

// Recipient domain policy: domain literals and IP domains are always
// refused, internal-only names when private targets are not allowed;
// non-ASCII addresses are refused.
func TestContactEmailDomainPolicy(t *testing.T) {
	always := []string{"a@[10.0.0.1]", "a@[127.0.0.1]", "a@[IPv6:::1]", "a@10.0.0.1", "jöhn@example.com", "a@exämple.com"}
	internal := []string{"a@localhost", "a@x", "a@mail.internal", "a@host.local", "a@127.1"}
	ok := []string{"a@example.com", "a@xn--exmple-cua.com"}
	strict, permissive := verifyCfg(), &config.Config{AdminAPIKey: "k"}
	check := func(cfg *config.Config, v string, want int) {
		t.Helper()
		s := newMemContactStore()
		h, _, _ := newContactHandler(t, cfg, s)
		if rec := createContact(h, 42, `{"type":"email","value":"`+v+`"}`); rec.Code != want {
			t.Fatalf("create %q: status %d, want %d (%s)", v, rec.Code, want, rec.Body.String())
		}
		c := s.add(model.AlertContact{UserID: 42, Type: "email", Value: "ok@example.com", Verified: true})
		wantUpd := want
		if want == http.StatusCreated {
			wantUpd = http.StatusOK
		}
		if rec := updateContact(h, 42, c.ID, `{"value":"`+v+`"}`); rec.Code != wantUpd {
			t.Fatalf("update %q: status %d, want %d", v, rec.Code, wantUpd)
		}
	}
	for _, v := range always {
		check(strict, v, http.StatusBadRequest)
		check(permissive, v, http.StatusBadRequest)
	}
	for _, v := range internal {
		check(strict, v, http.StatusBadRequest)
		check(permissive, v, http.StatusCreated)
	}
	for _, v := range ok {
		check(strict, v, http.StatusCreated)
		check(permissive, v, http.StatusCreated)
	}
}

func TestContactVerificationNotRequired(t *testing.T) {
	// Self-hosted (API-key-only) with SMTP: verification is off by default.
	cfg := &config.Config{AdminAPIKey: "k", SMTPHost: "smtp.example.com", SMTPFrom: "a@example.com", SMTPFromNoreply: "noreply@example.com", BaseURL: "https://pong.example.com"}
	s := newMemContactStore()
	h, _, mails := newContactHandler(t, cfg, s)
	rec := createContact(h, 42, `{"type":"email","value":"me@example.com"}`)
	var created model.AlertContact
	json.Unmarshal(rec.Body.Bytes(), &created)
	if rec.Code != http.StatusCreated || !created.Verified {
		t.Fatalf("create: status %d, verified %v", rec.Code, created.Verified)
	}
	// An address change keeps the contact verified (it used to make it
	// unverified, and the alerter then skipped it silently).
	if rec := updateContact(h, 42, created.ID, `{"value":"other@example.com"}`); rec.Code != http.StatusOK || !s.contact(created.ID).Verified {
		t.Fatalf("address change: status %d, verified %v", rec.Code, s.contact(created.ID).Verified)
	}
	// A contact left unverified by an earlier configuration is repaired by
	// any update.
	stale := s.add(model.AlertContact{UserID: 42, Type: "email", Value: "stale@example.com"})
	if rec := updateContact(h, 42, stale.ID, `{"name":"x"}`); rec.Code != http.StatusOK || !s.contact(stale.ID).Verified {
		t.Fatalf("stale contact: status %d, verified %v", rec.Code, s.contact(stale.ID).Verified)
	}
	expectNoMail(t, mails)
	// The explicit override turns it on.
	on := true
	cfg.RequireEmailVerificationOverride = &on
	if rec := createContact(h, 42, `{"type":"email","value":"x@example.com"}`); rec.Code != http.StatusCreated {
		t.Fatalf("create with override: %d", rec.Code)
	}
	mailToken(t, expectMail(t, mails), "x@example.com")
}

func TestContactUnverifiedCapAndCreateBudget(t *testing.T) {
	s := newMemContactStore()
	h, clk, mails := newContactHandler(t, verifyCfg(), s)

	// Per-user verification email budget: burst 5, then 1 per 12 minutes.
	for i := range 5 {
		if rec := createContact(h, 42, fmt.Sprintf(`{"type":"email","value":"v%d@example.com"}`, i)); rec.Code != http.StatusCreated {
			t.Fatalf("create %d: status %d (%s)", i, rec.Code, rec.Body.String())
		}
		expectMail(t, mails)
	}
	rec := createContact(h, 42, `{"type":"email","value":"v5@example.com"}`)
	assert429(t, rec)
	if n, _ := h.unverifiedEmailCount(context.Background(), 42, 0); n != 5 {
		t.Fatalf("unverified = %d after a refused create", n)
	}
	// Another user is not affected.
	if rec := createContact(h, 7, `{"type":"email","value":"x@example.com"}`); rec.Code != http.StatusCreated {
		t.Fatalf("other user: status %d", rec.Code)
	}
	expectMail(t, mails)
	// Webhook contacts do not use the email budget.
	if rec := createContact(h, 42, `{"type":"webhook","value":"https://example.com/h"}`); rec.Code != http.StatusCreated {
		t.Fatalf("webhook: status %d", rec.Code)
	}
	// An address change uses the budget too.
	if rec := updateContact(h, 42, 1, `{"value":"changed@example.com"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("address change over budget: status %d", rec.Code)
	}
	if s.contact(1).Value != "v0@example.com" {
		t.Fatal("refused address change was stored")
	}

	// Refill to reach the cap of unverified email contacts.
	for i := 5; i < maxUnverifiedEmailContacts; i++ {
		clk.Advance(12 * time.Minute)
		if rec := createContact(h, 42, fmt.Sprintf(`{"type":"email","value":"v%d@example.com"}`, i)); rec.Code != http.StatusCreated {
			t.Fatalf("create %d: status %d (%s)", i, rec.Code, rec.Body.String())
		}
		expectMail(t, mails)
	}
	clk.Advance(time.Hour)
	rec = createContact(h, 42, `{"type":"email","value":"over@example.com"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "unverified") {
		t.Fatalf("over cap: status %d (%s)", rec.Code, rec.Body.String())
	}
	// Changing the address of an unverified contact does not count it twice.
	if rec := updateContact(h, 42, 1, `{"value":"changed@example.com"}`); rec.Code != http.StatusOK {
		t.Fatalf("address change at cap: status %d (%s)", rec.Code, rec.Body.String())
	}
	expectMail(t, mails)
	// Verified contacts do not count.
	s.mu.Lock()
	s.contacts[2].Verified = true
	s.mu.Unlock()
	clk.Advance(time.Hour)
	if rec := createContact(h, 42, `{"type":"email","value":"room@example.com"}`); rec.Code != http.StatusCreated {
		t.Fatalf("after one verified: status %d (%s)", rec.Code, rec.Body.String())
	}
}

// failingSaveStore fails the next failCreate creates and failUpdate updates
// after the handler's checks, like a lost plan limit race or a database error.
type failingSaveStore struct {
	*memContactStore
	failCreate, failUpdate int
}

func (s *failingSaveStore) CreateAlertContact(ctx context.Context, ac *model.AlertContact, verifyToken string, maxUnverified int) (*model.AlertContact, error) {
	if s.failCreate > 0 {
		s.failCreate--
		return nil, errors.New("database is locked")
	}
	return s.memContactStore.CreateAlertContact(ctx, ac, verifyToken, maxUnverified)
}

func (s *failingSaveStore) UpdateAlertContact(ctx context.Context, ac *model.AlertContact, verified int, verifyToken string, maxUnverified int) error {
	if s.failUpdate > 0 {
		s.failUpdate--
		return sql.ErrNoRows
	}
	return s.memContactStore.UpdateAlertContact(ctx, ac, verified, verifyToken, maxUnverified)
}

// A create or address change that is not saved sends no email, so it must not
// use the per-user verification email budget (burst 5).
func TestContactBudgetRefundedWhenNotSaved(t *testing.T) {
	s := &failingSaveStore{memContactStore: newMemContactStore(), failCreate: 5}
	h, _, mails := newContactHandler(t, verifyCfg(), s)

	for i := range 5 {
		if rec := createContact(h, 42, fmt.Sprintf(`{"type":"email","value":"f%d@example.com"}`, i)); rec.Code != http.StatusInternalServerError {
			t.Fatalf("failing create %d: status %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
	expectNoMail(t, mails)
	// The failed creates left the whole budget: 5 creates go through.
	for i := range 5 {
		if rec := createContact(h, 42, fmt.Sprintf(`{"type":"email","value":"v%d@example.com"}`, i)); rec.Code != http.StatusCreated {
			t.Fatalf("create %d after failures: status %d (%s)", i, rec.Code, rec.Body.String())
		}
		expectMail(t, mails)
	}
	// Still charged on success: the sixth is refused.
	assert429(t, createContact(h, 42, `{"type":"email","value":"v5@example.com"}`))

	// Same for an address change that is not saved (user 7, fresh budget).
	s.failUpdate = 5
	c := s.add(model.AlertContact{UserID: 7, Type: "email", Value: "old@example.com", Verified: true})
	for i := range 5 {
		if rec := updateContact(h, 7, c.ID, fmt.Sprintf(`{"value":"n%d@example.com"}`, i)); rec.Code != http.StatusNotFound {
			t.Fatalf("failing update %d: status %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
	expectNoMail(t, mails)
	for i := range 5 {
		if rec := createContact(h, 7, fmt.Sprintf(`{"type":"email","value":"w%d@example.com"}`, i)); rec.Code != http.StatusCreated {
			t.Fatalf("user 7 create %d after failed updates: status %d (%s)", i, rec.Code, rec.Body.String())
		}
		expectMail(t, mails)
	}
	assert429(t, createContact(h, 7, `{"type":"email","value":"w5@example.com"}`))
}

func TestResendVerificationLimits(t *testing.T) {
	s := newMemContactStore()
	h, clk, mails := newContactHandler(t, verifyCfg(), s)
	var ids []int64
	for i := range 7 {
		ids = append(ids, s.add(model.AlertContact{UserID: 42, Type: "email", Value: fmt.Sprintf("r%d@example.com", i)}).ID)
	}
	verified := s.add(model.AlertContact{UserID: 42, Type: "email", Value: "done@example.com", Verified: true})
	other := s.add(model.AlertContact{UserID: 7, Type: "email", Value: "theirs@example.com"})

	// Not found, verified, or another user's contact: 404, no budget used.
	for _, id := range []int64{999, verified.ID, other.ID} {
		if rec := resend(h, 42, id); rec.Code != http.StatusNotFound {
			t.Fatalf("resend %d: status %d", id, rec.Code)
		}
	}
	// Per contact: one per minute.
	if rec := resend(h, 42, ids[0]); rec.Code != http.StatusOK {
		t.Fatalf("resend: status %d (%s)", rec.Code, rec.Body.String())
	}
	expectMail(t, mails)
	assert429(t, resend(h, 42, ids[0]))
	clk.Advance(time.Minute)
	if rec := resend(h, 42, ids[0]); rec.Code != http.StatusOK {
		t.Fatalf("resend after a minute: status %d", rec.Code)
	}
	expectMail(t, mails)
	// Per user: 5 in a burst across contacts (2 used above).
	for _, id := range ids[1:4] {
		if rec := resend(h, 42, id); rec.Code != http.StatusOK {
			t.Fatalf("resend %d: status %d", id, rec.Code)
		}
		expectMail(t, mails)
	}
	assert429(t, resend(h, 42, ids[4]))
	expectNoMail(t, mails)
	// The other user has its own budget.
	if rec := resend(h, 7, other.ID); rec.Code != http.StatusOK {
		t.Fatalf("other user: status %d", rec.Code)
	}
	expectMail(t, mails)
}

// A pending contact stored before the domain policy (or under a permissive
// one) with an internal-only domain is not sent a verification email when
// the policy is strict: resend answers 400 before using any budget or
// replacing the stored token.
func TestResendVerificationRecipientPolicy(t *testing.T) {
	s := newMemContactStore()
	h, _, mails := newContactHandler(t, verifyCfg(), s)
	bad := s.add(model.AlertContact{UserID: 42, Type: "email", Value: "root@localhost.localdomain"})
	s.mu.Lock()
	s.tokens[bad.ID], s.addrs[bad.ID] = "old", bad.Value
	s.mu.Unlock()
	for range 6 {
		rec := resend(h, 42, bad.ID)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "domain not allowed") || !strings.Contains(rec.Body.String(), "update") {
			t.Fatalf("resend to internal domain: status %d (%s)", rec.Code, rec.Body.String())
		}
	}
	expectNoMail(t, mails)
	if tok := s.token(bad.ID); tok != "old" {
		t.Fatalf("stored token changed to %q", tok)
	}
	// No budget was used: the per-user burst of 5 is still available.
	for i := range 5 {
		c := s.add(model.AlertContact{UserID: 42, Type: "email", Value: fmt.Sprintf("p%d@example.com", i)})
		if rec := resend(h, 42, c.ID); rec.Code != http.StatusOK {
			t.Fatalf("resend %d: status %d (%s)", i, rec.Code, rec.Body.String())
		}
		expectMail(t, mails)
	}
	// Permissive policy: the same contact is mailed.
	allow := true
	cfg := verifyCfg()
	cfg.AllowPrivateTargetsOverride = &allow
	h2, _, mails2 := newContactHandler(t, cfg, s)
	if rec := resend(h2, 42, bad.ID); rec.Code != http.StatusOK {
		t.Fatalf("permissive resend: status %d (%s)", rec.Code, rec.Body.String())
	}
	expectMail(t, mails2)
	// Defence in depth: the sender itself skips a refused recipient.
	if err := h.sendVerificationEmail(context.Background(), 1, "root@localhost", "tok"); err == nil {
		t.Fatal("refused recipient reported as sent")
	}
	expectNoMail(t, mails)
}

// With verification required but no SMTP, no email is sent, so creating or
// re-addressing email contacts does not use the verification email budget;
// the cap on unverified contacts still applies.
func TestContactVerificationWithoutSMTPNoBudget(t *testing.T) {
	on := true
	cfg := &config.Config{Auth0Domain: "t", Auth0Audience: "a", RequireEmailVerificationOverride: &on, BaseURL: "https://pong.example.com"}
	s := newMemContactStore()
	h, _, mails := newContactHandler(t, cfg, s)
	for i := range maxUnverifiedEmailContacts {
		if rec := createContact(h, 42, fmt.Sprintf(`{"type":"email","value":"n%d@example.com"}`, i)); rec.Code != http.StatusCreated {
			t.Fatalf("create %d: status %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
	for i := range 6 {
		if rec := updateContact(h, 42, 1, fmt.Sprintf(`{"value":"c%d@example.com"}`, i)); rec.Code != http.StatusOK {
			t.Fatalf("address change %d: status %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
	rec := createContact(h, 42, `{"type":"email","value":"over@example.com"}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "unverified") {
		t.Fatalf("over cap: status %d (%s)", rec.Code, rec.Body.String())
	}
	expectNoMail(t, mails)
}

func TestTestContactVerificationAndLimits(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()

	s := newMemContactStore()
	h, clk, _ := newContactHandler(t, verifyCfg(), s)
	h.sender = alerter.NewHTTPSender(netguard.Permissive())

	// An unverified email contact cannot be tested while verification is
	// required: the test email would go to an address that never opted in.
	unverified := s.add(model.AlertContact{UserID: 42, Type: "email", Value: "victim@example.com"})
	rec := testContact(h, 42, unverified.ID)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not verified") {
		t.Fatalf("unverified test: status %d (%s)", rec.Code, rec.Body.String())
	}

	var hooks []int64
	for range 4 {
		hooks = append(hooks, s.add(model.AlertContact{UserID: 42, Type: "webhook", Value: srv.URL, Verified: true}).ID)
	}
	// Per contact: burst 3, then 1 per 20s.
	for i := range 3 {
		if rec := testContact(h, 42, hooks[0]); rec.Code != http.StatusOK {
			t.Fatalf("test %d: status %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
	assert429(t, testContact(h, 42, hooks[0]))
	clk.Advance(20 * time.Second)
	if rec := testContact(h, 42, hooks[0]); rec.Code != http.StatusOK {
		t.Fatalf("after 20s: status %d", rec.Code)
	}
	// Per user: burst 10 across contacts (4 used).
	for i := range 6 {
		if rec := testContact(h, 42, hooks[1+i/3]); rec.Code != http.StatusOK {
			t.Fatalf("user test %d: status %d", i, rec.Code)
		}
	}
	assert429(t, testContact(h, 42, hooks[3]))
	if n := hits.Load(); n != 10 {
		t.Fatalf("deliveries = %d, want 10", n)
	}
	// Refills at 1 per 6 minutes.
	clk.Advance(6 * time.Minute)
	if rec := testContact(h, 42, hooks[3]); rec.Code != http.StatusOK {
		t.Fatalf("after 6 minutes: status %d", rec.Code)
	}

	// Without required verification an unverified (legacy) email contact can
	// be tested; it reaches SMTP (here: nothing listens, so it fails with
	// 502, not 403).
	cfg := &config.Config{AdminAPIKey: "k", SMTPHost: "127.0.0.1", SMTPPort: "1", SMTPFrom: "a@example.com"}
	h2, _, _ := newContactHandler(t, cfg, s)
	if rec := testContact(h2, 42, unverified.ID); rec.Code != http.StatusBadGateway {
		t.Fatalf("self-hosted unverified test: status %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestRouterSetsContactLimits(t *testing.T) {
	_, _, _, limits := newTestRouterLimits(t, nil)
	for name, rl := range map[string]*rateLimiter{"test": limits.contactTest, "resend": limits.verifyResend, "new": limits.verifyNew} {
		if rl == nil || len(rl.rules) == 0 {
			t.Fatalf("%s limiter not configured", name)
		}
	}
	// The per-user verification budget is one limiter shared by resend and
	// new addresses.
	if limits.verifyResend.rules[1].limiter != limits.verifyNew.rules[0].limiter {
		t.Fatal("resend and new-address limits do not share the per-user budget")
	}
}

func TestMonitorFreeTextValidation(t *testing.T) {
	create := []struct {
		name string
		body string
		want int
	}{
		{"name CRLF", `{"name":"a\r\nBcc: x@example.com","type":"http","target":"https://example.com"}`, 400},
		{"name tab", `{"name":"a\tb","type":"http","target":"https://example.com"}`, 400},
		{"name bidi", `{"name":"a‮b","type":"http","target":"https://example.com"}`, 400},
		{"name too long", `{"name":"` + strings.Repeat("x", maxMonitorNameRunes+1) + `","type":"http","target":"https://example.com"}`, 400},
		{"name unicode", `{"name":"Überwachung ✓ 日本","type":"http","target":"https://example.com"}`, 201},
		{"port target LF", `{"name":"a","type":"port","target":"example.com:22\nBcc: x"}`, 400},
		{"dns target CR", `{"name":"a","type":"dns","target":"example.com\r"}`, 400},
		{"target too long", `{"name":"a","type":"http","target":"https://example.com/` + strings.Repeat("a", maxTargetBytes) + `"}`, 400},
		{"secret short", `{"name":"a","type":"heartbeat","heartbeat_secret":"short"}`, 400},
		{"secret 15", `{"name":"a","type":"heartbeat","heartbeat_secret":"0123456789abcde"}`, 400},
		{"secret space", `{"name":"a","type":"heartbeat","heartbeat_secret":"0123456789 abcdef"}`, 400},
		{"secret newline", `{"name":"a","type":"heartbeat","heartbeat_secret":"0123456789abcdef\n"}`, 400},
		{"secret 16", `{"name":"a","type":"heartbeat","heartbeat_secret":"0123456789abcdef"}`, 201},
		{"secret UI generated", `{"name":"a","type":"heartbeat","heartbeat_secret":"0123456789abcdef0123456789abcdef"}`, 201},
		{"no secret", `{"name":"a","type":"heartbeat"}`, 201},
	}
	for _, tt := range create {
		t.Run("create "+tt.name, func(t *testing.T) {
			fs := &fakeMonitorStore{}
			h := NewMonitorHandler(fs, &config.Config{})
			rec := httptest.NewRecorder()
			h.Create(rec, withUser(httptest.NewRequest(http.MethodPost, "/api/v1/monitors", strings.NewReader(tt.body))))
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.want, rec.Body.String())
			}
		})
	}

	legacy := model.Monitor{ID: 1, UserID: 42, Name: "old\nname", Type: "heartbeat", HeartbeatToken: "tok", HeartbeatSecret: "weak", IntervalSecs: 60}
	legacyPort := model.Monitor{ID: 1, UserID: 42, Name: "p", Type: "port", Target: "h:1\n", IntervalSecs: 60, TimeoutSecs: 5}
	update := []struct {
		name     string
		existing model.Monitor
		body     string
		want     int
	}{
		{"legacy unchanged full PUT", legacy, `{"name":"old\nname","heartbeat_secret":"weak","interval_secs":120}`, 200},
		{"legacy name fixed", legacy, `{"name":"new name"}`, 200},
		{"name changed to CRLF", legacy, `{"name":"x\r\nBcc: y"}`, 400},
		{"name emptied", legacy, `{"name":""}`, 400},
		{"secret changed short", legacy, `{"heartbeat_secret":"stillweak"}`, 400},
		{"secret changed whitespace", legacy, `{"heartbeat_secret":"0123456789abcdef 0"}`, 400},
		{"secret changed strong", legacy, `{"heartbeat_secret":"0123456789abcdef0123456789abcdef"}`, 200},
		{"secret removed", legacy, `{"heartbeat_secret":""}`, 200},
		{"legacy target rename", legacyPort, `{"name":"q"}`, 200},
		{"target changed to LF", legacyPort, `{"target":"h:2\nx"}`, 400},
	}
	for _, tt := range update {
		t.Run("update "+tt.name, func(t *testing.T) {
			ex := tt.existing
			fs := &fakeMonitorStore{existing: &ex}
			h := NewMonitorHandler(fs, &config.Config{})
			req := withUser(httptest.NewRequest(http.MethodPut, "/api/v1/monitors/1", strings.NewReader(tt.body)))
			req.SetPathValue("id", "1")
			rec := httptest.NewRecorder()
			h.Update(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.want, rec.Body.String())
			}
			if tt.want != 200 && fs.updated != nil {
				t.Fatal("updated despite error")
			}
		})
	}
}

// queryStore records the parameters passed to the results/uptime queries.
type queryStore struct {
	store.APIStore
	limit, offset, hours, days int
	day                        *time.Time
}

func (q *queryStore) ListCheckResults(_ context.Context, _, _ int64, day *time.Time, limit, offset int) ([]model.CheckResult, int, error) {
	q.limit, q.offset, q.day = limit, offset, day
	return nil, 0, nil
}

func (q *queryStore) GetUptimePercentage(_ context.Context, _, _ int64, hours int) (float64, error) {
	q.hours = hours
	return 100, nil
}

func (q *queryStore) GetMonitor(context.Context, int64, int64) (*model.Monitor, error) {
	return &model.Monitor{ID: 1, UserID: 42}, nil
}

func (q *queryStore) GetDailyUptime(_ context.Context, _ int64, days int) ([]model.DailyUptime, error) {
	q.days = days
	return nil, nil
}

func TestMonitorQueryClamps(t *testing.T) {
	tests := []struct {
		query                      string
		limit, offset, hours, days int
	}{
		{"", 50, 0, 24, 90},
		{"limit=20&offset=40&hours=24&days=30", 20, 40, 24, 30}, // what the UI sends
		{"limit=0&offset=-5&hours=0&days=0", 1, 0, 1, 1},
		{"limit=-1&hours=-24&days=-90", 1, 0, 1, 1},
		{"limit=1000000&offset=999999999&hours=1000000&days=100000", 500, 10_000_000, 8784, 365},
		{"limit=abc&offset=1e3&hours=&days=99999999999999999999", 50, 0, 24, 90},
	}
	for _, tt := range tests {
		q := &queryStore{}
		h := NewMonitorHandler(q, &config.Config{})
		call := func(fn http.HandlerFunc, path string) map[string]any {
			req := withUser(httptest.NewRequest(http.MethodGet, path+"?"+tt.query, nil))
			req.SetPathValue("id", "1")
			rec := httptest.NewRecorder()
			fn(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s?%s: status %d", path, tt.query, rec.Code)
			}
			var body map[string]any
			json.Unmarshal(rec.Body.Bytes(), &body)
			return body
		}
		res := call(h.Results, "/api/v1/monitors/1/results")
		up := call(h.Uptime, "/api/v1/monitors/1/uptime")
		daily := call(h.DailyUptime, "/api/v1/monitors/1/uptime/daily")
		if q.day != nil {
			t.Fatalf("%q: day %v without a day parameter", tt.query, q.day)
		}
		if q.limit != tt.limit || q.offset != tt.offset || q.hours != tt.hours || q.days != tt.days {
			t.Fatalf("%q: limit %d offset %d hours %d days %d, want %d %d %d %d", tt.query, q.limit, q.offset, q.hours, q.days, tt.limit, tt.offset, tt.hours, tt.days)
		}
		// Responses echo the effective values.
		if res["limit"] != float64(tt.limit) || res["offset"] != float64(tt.offset) || up["hours"] != float64(tt.hours) || daily["days"] != float64(tt.days) {
			t.Fatalf("%q: echoed %v %v %v %v", tt.query, res["limit"], res["offset"], up["hours"], daily["days"])
		}
	}
}
