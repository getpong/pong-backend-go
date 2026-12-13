package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// A SaveCheckResult that hit a write lock held by another connection past
// busy_timeout wrote nothing and is reported retryable; the retry writes the
// result exactly once. Other failures are not retryable.
func TestSaveCheckResultBusyIsRetryable(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "busy.db")
	// One connection, so the short busy_timeout set below stays in force.
	s, err := NewSQLiteWithOptions(path, "", Options{MaxOpenConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	uid, err := s.EnsureUser(ctx, "auth0|busy", "busy@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "m", Type: "http", Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("PRAGMA busy_timeout = 20"); err != nil {
		t.Fatal(err)
	}

	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	locker, err := other.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close()
	if _, err := locker.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}

	result := &model.CheckResult{MonitorID: m.ID, Status: "down", Region: "default", CheckedAt: time.Now()}
	decide := func(cur MonitorCheckState) CheckStateUpdate {
		return CheckStateUpdate{Status: "down", ConsecutiveFails: cur.ConsecutiveFails + 1}
	}
	_, _, err = s.SaveCheckResult(ctx, m.ID, result, decide)
	if err == nil || !RetryableSaveError(err) {
		t.Fatalf("locked: err %v, retryable %v; want a retryable error", err, RetryableSaveError(err))
	}
	if _, err := locker.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}

	count := func() (n, fails int) {
		s.db.QueryRow("SELECT COUNT(*) FROM check_results WHERE monitor_id = ?", m.ID).Scan(&n)
		s.db.QueryRow("SELECT consecutive_fails FROM monitors WHERE id = ?", m.ID).Scan(&fails)
		return n, fails
	}
	if n, f := count(); n != 0 || f != 0 {
		t.Fatalf("after the failed save: %d results, %d fails; want nothing written", n, f)
	}
	if _, _, err := s.SaveCheckResult(ctx, m.ID, result, decide); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if n, f := count(); n != 1 || f != 1 {
		t.Fatalf("after the retry: %d results, %d fails; want 1, 1", n, f)
	}

	// Not retryable: a missing monitor, a cancelled context, a nil error, a
	// busy error from a COMMIT (not marked as not committed).
	_, _, err = s.SaveCheckResult(ctx, m.ID+1000, &model.CheckResult{MonitorID: m.ID, Status: "up", CheckedAt: time.Now()}, decide)
	if err == nil || RetryableSaveError(err) {
		t.Fatalf("missing monitor: err %v retryable %v", err, RetryableSaveError(err))
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, _, err = s.SaveCheckResult(cancelled, m.ID, result, decide)
	if err == nil || RetryableSaveError(err) {
		t.Fatalf("cancelled: err %v retryable %v", err, RetryableSaveError(err))
	}
	if RetryableSaveError(nil) || RetryableSaveError(errors.New("x")) || RetryableSaveError(codedErr(5)) {
		t.Fatal("unmarked errors must not be retryable")
	}
	if !RetryableSaveError(NotCommitted(codedErr(5))) || !RetryableSaveError(NotCommitted(codedErr(6|1<<8))) || RetryableSaveError(NotCommitted(codedErr(19))) {
		t.Fatal("NotCommitted: BUSY/LOCKED retryable, constraint not")
	}
}

// A COMMIT that fails, even with SQLITE_BUSY, is never retryable: its outcome
// is unknown to the caller (here it did commit), and a retry would write the
// result and its daily_uptime count twice.
func TestSaveCheckResultCommitErrorIsNotRetryable(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	uid, err := s.EnsureUser(ctx, "auth0|commit", "commit@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "m", Type: "http", Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	old := commitCheckResult
	t.Cleanup(func() { commitCheckResult = old })
	commitCheckResult = func(tx *sql.Tx) error {
		if err := tx.Commit(); err != nil {
			return err
		}
		return codedErr(5) // committed, then reported as busy
	}
	_, _, err = s.SaveCheckResult(ctx, m.ID, &model.CheckResult{MonitorID: m.ID, Status: "up", Region: "default", CheckedAt: time.Now()},
		func(MonitorCheckState) CheckStateUpdate { return CheckStateUpdate{Status: "up"} })
	if err == nil || RetryableSaveError(err) {
		t.Fatalf("COMMIT error %v: retryable %v, want an error that is not retryable", err, RetryableSaveError(err))
	}
	var n, total int
	s.db.QueryRow("SELECT COUNT(*) FROM check_results WHERE monitor_id = ?", m.ID).Scan(&n)
	s.db.QueryRow("SELECT COALESCE(SUM(total_checks), 0) FROM daily_uptime WHERE monitor_id = ?", m.ID).Scan(&total)
	if n != 1 || total != 1 {
		t.Fatalf("%d results, %d counted", n, total)
	}
}
