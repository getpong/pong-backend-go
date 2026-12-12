package store

import (
	"context"
	"path/filepath"
	"testing"
)

// The pragmas are applied to every connection the pool opens, not only the
// first one, with the synchronous setting chosen in Options.
func TestPragmasOnEveryPooledConnection(t *testing.T) {
	for _, tt := range []struct {
		opt      string
		wantSync int // PRAGMA synchronous: 1 = NORMAL, 2 = FULL
	}{
		{"", 1},
		{"normal", 1},
		{"FULL", 2},
	} {
		s, err := NewSQLiteWithOptions(filepath.Join(t.TempDir(), "p.db"), "", Options{Synchronous: tt.opt})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		// Hold several connections at once so the pool must open new ones.
		const n = 6
		for i := 0; i < n; i++ {
			conn, err := s.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var sync, busy, fk int
			var journal string
			for _, q := range []struct {
				sql  string
				dest any
			}{
				{"PRAGMA synchronous", &sync},
				{"PRAGMA busy_timeout", &busy},
				{"PRAGMA foreign_keys", &fk},
				{"PRAGMA journal_mode", &journal},
			} {
				if err := conn.QueryRowContext(ctx, q.sql).Scan(q.dest); err != nil {
					t.Fatalf("%s: %v", q.sql, err)
				}
			}
			if sync != tt.wantSync || busy != 5000 || fk != 1 || journal != "wal" {
				t.Errorf("option %q, connection %d: synchronous=%d busy_timeout=%d foreign_keys=%d journal_mode=%s",
					tt.opt, i, sync, busy, fk, journal)
			}
		}
		if open := s.db.Stats().OpenConnections; open < n {
			t.Errorf("only %d connections open", open)
		}
		s.Close()
	}

	if _, err := NewSQLiteWithOptions(filepath.Join(t.TempDir(), "bad.db"), "", Options{Synchronous: "OFF"}); err == nil {
		t.Error("synchronous=OFF accepted")
	}
}

// The pool is bounded: by Options.MaxOpenConns, else DefaultMaxOpenConns.
// (That no method needs two connections at once is checked by
// TestEveryStoreMethodWorksWithOneConnection.)
func TestPoolBound(t *testing.T) {
	for _, tt := range []struct{ opt, want int }{{0, DefaultMaxOpenConns}, {5, 5}} {
		s, err := NewSQLiteWithOptions(filepath.Join(t.TempDir(), "pool.db"), "", Options{MaxOpenConns: tt.opt})
		if err != nil {
			t.Fatal(err)
		}
		if n := s.db.Stats().MaxOpenConnections; n != tt.want {
			t.Errorf("MaxOpenConns %d: pool bound %d, want %d", tt.opt, n, tt.want)
		}
		s.Close()
	}
}
