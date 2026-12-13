package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/getpong/pong-backend-go/internal/model"
)

func newEmailContact(t *testing.T, s *SQLiteStore, userID int64, addr, token string) *model.AlertContact {
	t.Helper()
	c, err := s.CreateAlertContact(context.Background(), &model.AlertContact{UserID: userID, Type: "email", Value: addr, Name: "n"}, token, 10)
	if err != nil {
		t.Fatalf("create %s: %v", addr, err)
	}
	return c
}

func contactState(t *testing.T, s *SQLiteStore, id int64) (value string, verified bool, token, verifyAddr string) {
	t.Helper()
	var v int
	if err := s.db.QueryRow("SELECT value, verified, verify_token, verify_address FROM alert_contacts WHERE id = ?", id).Scan(&value, &v, &token, &verifyAddr); err != nil {
		t.Fatal(err)
	}
	return value, v == 1, token, verifyAddr
}

// The attack order from the review: a token is issued for the attacker's
// address A, the address is then changed to the victim's V while that token
// stays stored (the old resend did SELECT value, then UPDATE verify_token
// separately, so a PUT in between left V with A's token), and the link
// mailed to A is opened. It must not verify V.
func TestVerifyTokenBoundToAddressAttackOrder(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|attacker", "a@example.com")
	c := newEmailContact(t, s, uid, "attacker@example.com", "hash-create")

	// Step 1: a token is issued for A (resend), and mailed to A.
	addr, err := s.ResendVerification(ctx, c.ID, uid, "hash-A")
	if err != nil || addr != "attacker@example.com" {
		t.Fatalf("resend = %q, %v", addr, err)
	}
	// Step 2: the address becomes V while A's token stays stored (a write
	// that changes the address without issuing a token: the stale-write
	// path of UpdateAlertContact, as in the interleaving).
	c.Value = "victim@example.com"
	if err := s.UpdateAlertContact(ctx, c, 0, "", 10); err != nil {
		t.Fatal(err)
	}
	if v, _, tok, _ := contactState(t, s, c.ID); v != "victim@example.com" || tok != "hash-A" {
		t.Fatalf("setup: value %q token %q", v, tok)
	}
	// Step 3: the link mailed to A is opened.
	if err := s.VerifyAlertContact(ctx, "hash-A"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("verify with A's token = %v, want ErrNoRows", err)
	}
	if _, verified, _, _ := contactState(t, s, c.ID); verified {
		t.Fatal("victim address verified by a token mailed to the attacker")
	}

	// Same with a raw address change (any writer).
	d := newEmailContact(t, s, uid, "attacker2@example.com", "hash-A2")
	if _, err := s.db.Exec("UPDATE alert_contacts SET value = 'victim2@example.com' WHERE id = ?", d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAlertContact(ctx, "hash-A2"); err == nil {
		t.Fatal("token verified a changed address")
	}
	// Changing the address back makes the token valid again: it verifies the
	// address it was mailed to, nothing else.
	if _, err := s.db.Exec("UPDATE alert_contacts SET value = 'attacker2@example.com' WHERE id = ?", d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAlertContact(ctx, "hash-A2"); err != nil {
		t.Fatalf("token for its own address: %v", err)
	}
}

// Resend is one statement: the address returned (and mailed) is the one
// the new token is bound to, so a resend after an address change mails the
// new address and only that token verifies it.
func TestResendVerificationAtomic(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|resend", "r@example.com")
	c := newEmailContact(t, s, uid, "a@example.com", "hash-A")
	c.Value = "v@example.com"
	if err := s.UpdateAlertContact(ctx, c, 0, "hash-V", 10); err != nil {
		t.Fatal(err)
	}
	addr, err := s.ResendVerification(ctx, c.ID, uid, "hash-R")
	if err != nil || addr != "v@example.com" {
		t.Fatalf("resend = %q, %v", addr, err)
	}
	if _, _, tok, va := contactState(t, s, c.ID); tok != "hash-R" || va != "v@example.com" {
		t.Fatalf("stored token %q bound to %q", tok, va)
	}
	for _, old := range []string{"hash-A", "hash-V"} {
		if s.VerifyAlertContact(ctx, old) == nil {
			t.Fatalf("replaced token %s verified", old)
		}
	}
	if err := s.VerifyAlertContact(ctx, "hash-R"); err != nil {
		t.Fatal(err)
	}
	// Verified, another user's, or missing: no row.
	if _, err := s.ResendVerification(ctx, c.ID, uid, "hash-X"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("resend verified = %v", err)
	}
	d := newEmailContact(t, s, uid, "d@example.com", "hash-D")
	if _, err := s.ResendVerification(ctx, d.ID, uid+1, "hash-X"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("resend other user = %v", err)
	}
}

func TestVerifyAlertContactNormalPaths(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|normal", "n@example.com")

	// Create, then verify; single use.
	c := newEmailContact(t, s, uid, "me@example.com", "hash-1")
	if c.Verified {
		t.Fatal("created verified")
	}
	if err := s.VerifyAlertContact(ctx, "hash-1"); err != nil {
		t.Fatal(err)
	}
	if _, verified, tok, va := contactState(t, s, c.ID); !verified || tok != "" || va != "" {
		t.Fatalf("after verify: verified %v token %q addr %q", verified, tok, va)
	}
	if s.VerifyAlertContact(ctx, "hash-1") == nil {
		t.Fatal("token used twice")
	}
	if s.VerifyAlertContact(ctx, "") == nil {
		t.Fatal("empty token verified something")
	}

	// A rename of an unverified contact keeps its pending token (item 9).
	d := newEmailContact(t, s, uid, "d@example.com", "hash-2")
	d.Name = "renamed"
	if err := s.UpdateAlertContact(ctx, d, 0, "", 10); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAlertContact(ctx, "hash-2"); err != nil {
		t.Fatalf("token after rename: %v", err)
	}

	// An address change with a new token: the old one is gone.
	e := newEmailContact(t, s, uid, "e@example.com", "hash-3")
	e.Value = "e2@example.com"
	if err := s.UpdateAlertContact(ctx, e, 0, "hash-4", 10); err != nil {
		t.Fatal(err)
	}
	if s.VerifyAlertContact(ctx, "hash-3") == nil {
		t.Fatal("old token verified")
	}
	if err := s.VerifyAlertContact(ctx, "hash-4"); err != nil {
		t.Fatal(err)
	}

	// Type change away from email clears the token; changing back without a
	// new token does not revive it.
	f := newEmailContact(t, s, uid, "f@example.com", "hash-5")
	f.Type, f.Value = "webhook", "https://example.com/h"
	if err := s.UpdateAlertContact(ctx, f, 1, "", 10); err != nil {
		t.Fatal(err)
	}
	if _, _, tok, va := contactState(t, s, f.ID); tok != "" || va != "" {
		t.Fatalf("type change kept token %q/%q", tok, va)
	}
	if s.VerifyAlertContact(ctx, "hash-5") == nil {
		t.Fatal("token verified after type change")
	}

	// A rename that races with a verification keeps the verification.
	g := newEmailContact(t, s, uid, "g@example.com", "hash-6")
	if err := s.VerifyAlertContact(ctx, "hash-6"); err != nil {
		t.Fatal(err)
	}
	g.Name = "stale rename"
	if err := s.UpdateAlertContact(ctx, g, 0, "", 10); err != nil { // caller read it unverified
		t.Fatal(err)
	}
	if _, verified, _, _ := contactState(t, s, g.ID); !verified {
		t.Fatal("stale rename undid a verification")
	}

	// Non-email contacts are verified and get no token.
	w, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: uid, Type: "webhook", Value: "https://example.com/x"}, "hash-7", 10)
	if err != nil || !w.Verified {
		t.Fatalf("webhook: %+v, %v", w, err)
	}
	if s.VerifyAlertContact(ctx, "hash-7") == nil {
		t.Fatal("webhook token stored")
	}

	// Unknown contact.
	if err := s.UpdateAlertContact(ctx, &model.AlertContact{ID: 9999, UserID: uid, Type: "email", Value: "x@example.com"}, 0, "hash-8", 10); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("update unknown = %v", err)
	}
}

// The cap on unverified email contacts holds under concurrent creations:
// the check is part of the insert.
func TestUnverifiedCapConcurrent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|cap", "c@example.com")
	const maxU, n = 10, 40
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, refused := 0, 0
	var other []error
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: uid, Type: "email", Value: fmt.Sprintf("c%d@example.com", i)}, fmt.Sprintf("hash-%d", i), maxU)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrTooManyUnverified):
				refused++
			default:
				other = append(other, err)
			}
		}()
	}
	wg.Wait()
	if ok != maxU || refused != n-maxU || len(other) > 0 {
		t.Fatalf("created %d, refused %d, errors %v; want %d, %d, none", ok, refused, other, maxU, n-maxU)
	}
	// A verified or non-email contact is not capped; another user is not
	// affected.
	if _, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: uid, Type: "email", Value: "ok@example.com"}, "", maxU); err != nil {
		t.Fatal(err)
	}
	other2, _ := s.EnsureUser(ctx, "auth0|cap2", "c2@example.com")
	newEmailContact(t, s, other2, "x@example.com", "hash-x")

	// Address change at the cap: allowed for an unverified contact (it does
	// not count itself), refused for a verified one.
	var id int64
	s.db.QueryRow("SELECT id FROM alert_contacts WHERE user_id = ? AND verified = 0 LIMIT 1", uid).Scan(&id)
	if err := s.UpdateAlertContact(ctx, &model.AlertContact{ID: id, UserID: uid, Type: "email", Value: "moved@example.com"}, 0, "hash-m", maxU); err != nil {
		t.Fatalf("change at cap: %v", err)
	}
	var vid int64
	s.db.QueryRow("SELECT id FROM alert_contacts WHERE user_id = ? AND value = 'ok@example.com'", uid).Scan(&vid)
	if err := s.UpdateAlertContact(ctx, &model.AlertContact{ID: vid, UserID: uid, Type: "email", Value: "new@example.com"}, 0, "hash-n", maxU); !errors.Is(err, ErrTooManyUnverified) {
		t.Fatalf("verified contact to a new address over cap = %v", err)
	}
	if v, verified, _, _ := contactState(t, s, vid); v != "ok@example.com" || !verified {
		t.Fatal("refused change was applied")
	}
}

// On an existing database the migration adds verify_address empty: pending
// tokens from before stop working (fail safe) until the user resends.
func TestVerifyAddressMigrationExistingDB(t *testing.T) {
	src := filepath.Join("..", "..", "migrations")
	old := t.TempDir()
	entries, _ := os.ReadDir(src)
	for _, e := range entries {
		if e.Name() >= "006" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		// The baseline before this change had no verify_address.
		content := strings.Replace(string(b), "    verify_address TEXT NOT NULL DEFAULT '',\n", "", 1)
		if strings.HasPrefix(e.Name(), "001") {
			content = withoutMigration009(t, content)
		}
		os.WriteFile(filepath.Join(old, e.Name()), []byte(content), 0o644)
	}
	dbPath := filepath.Join(t.TempDir(), "old.db")
	s, err := NewSQLite(dbPath, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO users (oauth_sub) VALUES ('auth0|old')"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO alert_contacts (user_id, type, value, name, verified, verify_token) VALUES (1, 'email', 'old@example.com', 'o', 0, 'legacy-hash')"); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(src); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if s.VerifyAlertContact(context.Background(), "legacy-hash") == nil {
		t.Fatal("legacy pending token verified")
	}
	if addr, err := s.ResendVerification(context.Background(), 1, 1, "hash-new"); err != nil || addr != "old@example.com" {
		t.Fatalf("resend = %q, %v", addr, err)
	}
	if err := s.VerifyAlertContact(context.Background(), "hash-new"); err != nil {
		t.Fatal(err)
	}
}
