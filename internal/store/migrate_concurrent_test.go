package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// openStores opens n independent stores (each its own sql.DB and
// connections) on the same database file.
func openStores(t *testing.T, path string, n int) []*SQLiteStore {
	t.Helper()
	var out []*SQLiteStore
	for range n {
		s, err := NewSQLite(path, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		out = append(out, s)
	}
	return out
}

// migrateAll runs Migrate on every store at once, released together.
func migrateAll(t *testing.T, stores []*SQLiteStore, dir string) []error {
	t.Helper()
	errs := make([]error, len(stores))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, s := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = s.Migrate(dir)
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func migrationFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	return files
}

// assertRecordedOnce checks that every file is recorded exactly once.
func assertRecordedOnce(t *testing.T, db *sql.DB, files []string) {
	t.Helper()
	for _, f := range files {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE filename = ?", f).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("%s recorded %d times", f, n)
		}
	}
	var total int
	if err := db.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != len(files) {
		t.Fatalf("%d migrations recorded, want %d", total, len(files))
	}
}

// copyMigrations copies the real migrations into a new directory.
func copyMigrations(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "migrations")
	dst := t.TempDir()
	for _, f := range migrationFiles(t, src) {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// Several instances starting at once on a new database: one applies the
// baseline, the others wait and find it applied.
func TestMigrateConcurrentFreshInstall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	stores := openStores(t, path, 4)
	dir := filepath.Join("..", "..", "migrations")
	for i, err := range migrateAll(t, stores, dir) {
		if err != nil {
			t.Fatalf("instance %d: %v", i, err)
		}
	}
	assertRecordedOnce(t, stores[0].db, migrationFiles(t, dir))
	for _, table := range []string{"users", "monitors", "check_results", "daily_uptime", "alert_log"} {
		var n int
		if err := stores[0].db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("table %s: n=%d err=%v", table, n, err)
		}
	}
}

// Several instances starting at once on an existing database with pending
// migrations: each is applied once (a second application would fail: the
// pending migrations create tables without IF NOT EXISTS).
func TestMigrateConcurrentPendingMigrations(t *testing.T) {
	dir := copyMigrations(t)
	path := filepath.Join(t.TempDir(), "pending.db")
	first := openStores(t, path, 1)[0]
	if err := first.Migrate(dir); err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct{ name, sql string }{
		{"900_pending_a.sql", "CREATE TABLE pending_a (id INTEGER PRIMARY KEY); INSERT INTO pending_a DEFAULT VALUES;"},
		{"901_pending_b.sql", "CREATE TABLE pending_b (id INTEGER PRIMARY KEY); INSERT INTO pending_b SELECT id FROM pending_a;"},
	} {
		if err := os.WriteFile(filepath.Join(dir, m.name), []byte(m.sql), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stores := openStores(t, path, 4)
	for i, err := range migrateAll(t, stores, dir) {
		if err != nil {
			t.Fatalf("instance %d: %v", i, err)
		}
	}
	assertRecordedOnce(t, first.db, migrationFiles(t, dir))
	var n int
	if err := first.db.QueryRow("SELECT COUNT(*) FROM pending_b").Scan(&n); err != nil || n != 1 {
		t.Fatalf("pending_b rows = %d (err %v), want 1", n, err)
	}
}

// An instance that finds the write lock held (another instance applying a
// long migration) keeps waiting past busy_timeout, then sees the migration
// recorded and does not apply it again.
func TestMigrateWaitsForAnotherInstance(t *testing.T) {
	dir := copyMigrations(t)
	path := filepath.Join(t.TempDir(), "wait.db")
	stores := openStores(t, path, 2)
	other, waiter := stores[0], stores[1]
	if err := other.Migrate(dir); err != nil {
		t.Fatal(err)
	}
	const pending = "900_slow.sql"
	const pendingSQL = "CREATE TABLE slow_done (id INTEGER PRIMARY KEY);"
	if err := os.WriteFile(filepath.Join(dir, pending), []byte(pendingSQL), 0o644); err != nil {
		t.Fatal(err)
	}

	// The other instance holds the write lock, as while applying a migration.
	ctx := context.Background()
	conn, err := other.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}

	var waits atomic.Int32
	waitedTwice := make(chan struct{})
	waiter.migrateBusyTimeout = 20 * time.Millisecond
	waiter.migrateOnLockWait = func() {
		if waits.Add(1) == 2 {
			close(waitedTwice)
		}
	}
	done := make(chan error, 1)
	go func() { done <- waiter.Migrate(dir) }()

	select {
	case <-waitedTwice:
	case err := <-done:
		t.Fatalf("Migrate returned while the lock was held: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("Migrate never waited for the lock")
	}

	// The other instance finishes the migration and releases the lock.
	if _, err := conn.ExecContext(ctx, pendingSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, "INSERT INTO schema_migrations (filename) VALUES (?)", pending); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Migrate after waiting: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Migrate did not finish after the lock was released")
	}
	assertRecordedOnce(t, other.db, migrationFiles(t, dir))

	// The busy timeout of the pool's connections is unchanged.
	var busy int
	if err := waiter.db.QueryRow("PRAGMA busy_timeout").Scan(&busy); err != nil || busy != 5000 {
		t.Fatalf("busy_timeout after Migrate = %d (err %v), want 5000", busy, err)
	}
}

// Giving up: past the wait bound Migrate fails instead of waiting forever.
func TestMigrateLockWaitBound(t *testing.T) {
	dir := copyMigrations(t)
	path := filepath.Join(t.TempDir(), "bound.db")
	stores := openStores(t, path, 2)
	other, waiter := stores[0], stores[1]
	if err := other.Migrate(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "900_x.sql"), []byte("CREATE TABLE x (id INTEGER);"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := other.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(ctx, "ROLLBACK")

	waiter.migrateBusyTimeout = time.Millisecond
	waiter.migrateLockWait = time.Nanosecond // gives up after the first failed attempt
	err = waiter.Migrate(dir)
	if err == nil || !strings.Contains(err.Error(), "still locked") {
		t.Fatalf("Migrate = %v, want a lock timeout", err)
	}
}
