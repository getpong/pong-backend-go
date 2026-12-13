package store

import (
	"context"
	"testing"
	"time"
)

// EnsureUser runs on every authenticated request with an Auth0 token. With
// an unchanged email it must not take SQLite's write lock: an UPDATE does,
// even when it changes no row, so every request would queue behind writers
// (up to busy_timeout, 5 s). A changed email is still written.
func TestEnsureUserSkipsWriteWhenEmailUnchanged(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id, err := s.EnsureUser(ctx, "auth0|u", "a@example.com")
	if err != nil {
		t.Fatal(err)
	}

	// Another connection holds the write lock.
	conn, err := s.DB().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	locked := true
	unlock := func() {
		if locked {
			locked = false
			conn.ExecContext(ctx, "ROLLBACK")
			conn.Close()
		}
	}
	defer unlock()

	for _, email := range []string{"a@example.com", ""} {
		start := time.Now()
		got, err := s.EnsureUser(ctx, "auth0|u", email)
		if err != nil || got != id {
			t.Fatalf("email %q: id %d err %v", email, got, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("email %q: EnsureUser waited %v for the write lock", email, d)
		}
	}
	unlock()

	// A real change is still written.
	if _, err := s.EnsureUser(ctx, "auth0|u", "b@example.com"); err != nil {
		t.Fatal(err)
	}
	u, err := s.GetUserByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "b@example.com" {
		t.Fatalf("email = %q, want the new address", u.Email)
	}
}
