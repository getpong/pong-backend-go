package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// seedPruneData inserts, for each monitor, perMonitor check results spread
// evenly from now-span to now, interleaved across monitors in time order (as
// the scheduler writes them), plus out-of-order rows: a recent row with the
// lowest id and an old row with the highest id. It returns the number of
// rows older than now-retention (to be pruned) and the number kept.
func seedPruneData(t *testing.T, s *SQLiteStore, monitors []int64, perMonitor int, span time.Duration, retention int) (old, kept int) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	cutoff := now.AddDate(0, 0, -retention)
	// Margin so that the prune's own cutoff (taken a little later) classifies
	// every row the same way.
	const margin = time.Minute

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO check_results (monitor_id, status, latency_ms, checked_at) VALUES (?, 'up', 1, ?)`)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	insert := func(mid int64, at time.Time) {
		if _, err := stmt.ExecContext(ctx, mid, at.Format(timeFormat)); err != nil {
			t.Fatal(err)
		}
		switch {
		case at.Before(cutoff.Add(-margin)):
			old++
		case at.After(cutoff.Add(margin)):
			kept++
		default:
			t.Fatalf("seed row %v too close to the cutoff", at)
		}
	}
	insert(monitors[0], now.Add(-time.Hour)) // recent row, lowest id
	step := span / time.Duration(perMonitor)
	for i := 0; i < perMonitor; i++ {
		at := now.Add(-span + time.Duration(i)*step)
		if d := at.Sub(cutoff); d > -margin && d < margin {
			at = at.Add(2 * margin)
		}
		for _, mid := range monitors {
			insert(mid, at)
		}
	}
	insert(monitors[len(monitors)-1], cutoff.Add(-24*time.Hour)) // old row, highest id
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return old, kept
}

func countResults(t *testing.T, s *SQLiteStore, retention int) (old, kept int) {
	t.Helper()
	cutoff := retentionCutoff(retention)
	if err := s.db.QueryRow(`SELECT
		COALESCE(SUM(checked_at < ?), 0), COALESCE(SUM(checked_at >= ?), 0) FROM check_results`,
		cutoff, cutoff).Scan(&old, &kept); err != nil {
		t.Fatal(err)
	}
	return old, kept
}

func pruneMonitors(t *testing.T, s *SQLiteStore, n int) []int64 {
	t.Helper()
	uid, err := s.EnsureUser(context.Background(), "auth0|prune", "p@example.com")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := 0; i < n; i++ {
		ids = append(ids, createHeartbeat(t, s, uid, "prune-"+string(rune('a'+i)), 60))
	}
	return ids
}

// A backlog many batches long is pruned completely; rows inside retention,
// including a recent row stored before old ones, are kept.
func TestPruneCheckResultsBatches(t *testing.T) {
	s := newTestStore(t)
	s.pruneWindow = 100
	s.pruneMinPause = time.Microsecond
	var batches int
	s.pruneAfterBatch = func(int64) { batches++ }
	mons := pruneMonitors(t, s, 3)
	wantOld, wantKept := seedPruneData(t, s, mons, 800, 120*24*time.Hour, 90)
	if wantOld <= 3*s.pruneWindow {
		t.Fatalf("backlog %d not larger than a few batches", wantOld)
	}

	n, err := s.PruneCheckResults(context.Background(), 90)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(wantOld) {
		t.Errorf("deleted %d, want %d", n, wantOld)
	}
	if old, kept := countResults(t, s, 90); old != 0 || kept != wantKept {
		t.Errorf("after prune: %d old, %d kept; want 0, %d", old, kept, wantKept)
	}
	if batches < wantOld/s.pruneWindow {
		t.Errorf("%d batches for %d rows with window %d", batches, wantOld, s.pruneWindow)
	}

	// Nothing left: a second run deletes nothing and runs no batch.
	batches = 0
	if n, err := s.PruneCheckResults(context.Background(), 90); err != nil || n != 0 || batches != 0 {
		t.Errorf("second run: %d deleted, %d batches, %v", n, batches, err)
	}
}

func TestPruneAlertLogs(t *testing.T) {
	s := newTestStore(t)
	s.pruneWindow = 7
	s.pruneMinPause = time.Microsecond
	mons := pruneMonitors(t, s, 2)
	ac, err := s.CreateAlertContact(context.Background(), &model.AlertContact{UserID: 1, Type: "webhook", Value: "https://example.com/h", Name: "h"}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var old, kept int
	for i := 0; i < 60; i++ {
		at := now.AddDate(0, 0, -100).Add(time.Hour + time.Duration(i)*40*time.Hour) // -100d+1h .. ~-1.7d; none within an hour of the cutoff
		if err := s.InsertAlertLog(context.Background(), &model.AlertLog{MonitorID: mons[i%2], AlertContactID: ac.ID, Type: "down", SentAt: at}); err != nil {
			t.Fatal(err)
		}
		if at.Before(now.AddDate(0, 0, -90)) {
			old++
		} else {
			kept++
		}
	}
	n, err := s.PruneAlertLogs(context.Background(), 90)
	if err != nil || n != int64(old) {
		t.Fatalf("deleted %d, %v; want %d", n, err, old)
	}
	var left int
	s.db.QueryRow("SELECT COUNT(*) FROM alert_log").Scan(&left)
	if left != kept {
		t.Fatalf("%d alert logs left, want %d", left, kept)
	}
}

// A writer inserting check results while a long prune runs gets through
// between batches: every insert succeeds, none waits long, and writes land in
// most of the gaps between batches (a single long DELETE would hold the write
// lock for the whole prune and let none through).
func TestPruneDoesNotStarveWriter(t *testing.T) {
	s := newTestStore(t)
	s.pruneWindow = 500 // keep the default pause: it is what lets the writer in
	mons := pruneMonitors(t, s, 4)
	wantOld, _ := seedPruneData(t, s, mons, 5000, 200*24*time.Hour, 90) // ~22 windows

	var writes atomic.Int64
	var mu sync.Mutex
	var gaps, gapsWithWrite int
	last := int64(-1)
	s.pruneAfterBatch = func(int64) {
		mu.Lock()
		defer mu.Unlock()
		w := writes.Load()
		if last >= 0 {
			gaps++
			if w > last {
				gapsWithWrite++
			}
		}
		last = w
	}

	done := make(chan struct{})
	var maxWait time.Duration
	var writeErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			start := time.Now()
			err := s.InsertCheckResult(context.Background(), &model.CheckResult{
				MonitorID: mons[i%len(mons)], Status: "up", Region: "default", CheckedAt: time.Now(),
			})
			if d := time.Since(start); d > maxWait {
				maxWait = d
			}
			if err != nil {
				writeErr = err
				return
			}
			writes.Add(1)
			// Busy, but not a tight loop: a writer that never releases the
			// lock for more than microseconds starves the prune instead.
			time.Sleep(time.Millisecond)
		}
	}()

	n, err := s.PruneCheckResults(context.Background(), 90)
	close(done)
	wg.Wait()
	if err != nil || n != int64(wantOld) {
		t.Fatalf("prune: %d deleted, %v; want %d", n, err, wantOld)
	}
	if writeErr != nil {
		t.Fatalf("concurrent insert failed: %v", writeErr)
	}
	// busy_timeout is 5s; one batch holds the lock for milliseconds.
	if maxWait > time.Second {
		t.Errorf("an insert waited %v during the prune", maxWait)
	}
	mu.Lock()
	defer mu.Unlock()
	if gaps < 10 || gapsWithWrite*2 < gaps {
		t.Errorf("writes landed in %d of %d gaps between batches", gapsWithWrite, gaps)
	}
}

// Canceling ctx stops the prune promptly, also during the pause between
// batches, and a later run deletes the rest.
func TestPruneCancelAndResume(t *testing.T) {
	s := newTestStore(t)
	s.pruneWindow = 200
	s.pruneMinPause = time.Hour // a canceled prune must not sleep through it
	mons := pruneMonitors(t, s, 2)
	wantOld, wantKept := seedPruneData(t, s, mons, 2000, 100*24*time.Hour, 90)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	canceledAt := make(chan time.Time, 1)
	s.pruneAfterBatch = func(int64) {
		once.Do(func() {
			go func() {
				time.Sleep(20 * time.Millisecond) // inside the pause
				canceledAt <- time.Now()
				cancel()
			}()
		})
	}
	n, err := s.PruneCheckResults(ctx, 90)
	returned := time.Now()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if d := returned.Sub(<-canceledAt); d > 2*time.Second {
		t.Fatalf("returned %v after cancel", d)
	}
	if n <= 0 || n >= int64(wantOld) {
		t.Fatalf("canceled prune deleted %d of %d", n, wantOld)
	}
	if old, _ := countResults(t, s, 90); old != wantOld-int(n) {
		t.Fatalf("%d old rows left after deleting %d of %d", old, n, wantOld)
	}

	// Canceled before it starts: returns at once, deletes nothing.
	if n, err := s.PruneCheckResults(ctx, 90); !errors.Is(err, context.Canceled) || n != 0 {
		t.Fatalf("prune with a canceled ctx: %d, %v", n, err)
	}

	// The next run finishes the job.
	s.pruneMinPause = time.Microsecond
	s.pruneAfterBatch = nil
	n2, err := s.PruneCheckResults(context.Background(), 90)
	if err != nil {
		t.Fatal(err)
	}
	if n+n2 != int64(wantOld) {
		t.Errorf("deleted %d + %d, want %d", n, n2, wantOld)
	}
	if old, kept := countResults(t, s, 90); old != 0 || kept != wantKept {
		t.Errorf("after resume: %d old, %d kept; want 0, %d", old, kept, wantKept)
	}
}

// Wherever a deadline stops the prune (bound scan, during a DELETE, the
// pause), the count it returns is exact: a window that was started is
// completed and counted, and the error is the ctx error.
func TestPruneInterruptedCountIsExact(t *testing.T) {
	s := newTestStore(t)
	s.pruneWindow = 1000
	mons := pruneMonitors(t, s, 2)
	wantOld, _ := seedPruneData(t, s, mons, 4000, 100*24*time.Hour, 90)
	for _, d := range []time.Duration{0, time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond, 50 * time.Millisecond} {
		before, _ := countResults(t, s, 90)
		ctx, cancel := context.WithTimeout(context.Background(), d)
		n, err := s.PruneCheckResults(ctx, 90)
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("timeout %v: %v", d, err)
		}
		if after, _ := countResults(t, s, 90); after != before-int(n) {
			t.Fatalf("timeout %v: %d old rows before, %d reported deleted, %d after", d, before, n, after)
		}
	}
	if _, err := s.PruneCheckResults(context.Background(), 90); err != nil {
		t.Fatal(err)
	}
	if old, _ := countResults(t, s, 90); old != 0 || wantOld == 0 {
		t.Fatalf("%d old rows left (seeded %d)", old, wantOld)
	}
}

// A retention below 1 day is refused: 0 would put the cutoff at now and a
// negative value in the future, deleting recent data.
func TestPruneRefusesRetentionBelowOneDay(t *testing.T) {
	s := newTestStore(t)
	mons := pruneMonitors(t, s, 1)
	for i := 0; i < 10; i++ {
		if err := s.InsertCheckResult(context.Background(), &model.CheckResult{MonitorID: mons[0], Status: "up", Region: "default",
			CheckedAt: time.Now().Add(-time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, days := range []int{0, -1, -90} {
		if n, err := s.PruneCheckResults(context.Background(), days); err == nil || n != 0 {
			t.Errorf("PruneCheckResults(%d) = %d, %v; want refused", days, n, err)
		}
		if n, err := s.PruneAlertLogs(context.Background(), days); err == nil || n != 0 {
			t.Errorf("PruneAlertLogs(%d) = %d, %v; want refused", days, n, err)
		}
	}
	if _, kept := countResults(t, s, 1); kept != 10 {
		t.Fatalf("%d of 10 recent rows left", kept)
	}
}

// One old row with a high id (e.g. stored after the clock stepped
// backwards) behind many recent rows is deleted in one window: the recent
// rows below it are skipped by the read-only probe, not walked window by
// window in write transactions.
func TestPruneSkipsRangesWithoutOldRows(t *testing.T) {
	s := newTestStore(t)
	s.pruneWindow = 100
	s.pruneMinPause = time.Microsecond
	var batches int
	s.pruneAfterBatch = func(int64) { batches++ }
	mons := pruneMonitors(t, s, 2)
	// seedPruneData stores 1 recent row first, then a span of 10 days (all
	// inside retention), then one old row with the highest id.
	wantOld, wantKept := seedPruneData(t, s, mons, 2000, 10*24*time.Hour, 90)
	if wantOld != 1 || wantKept < 4000 {
		t.Fatalf("seed: %d old, %d kept", wantOld, wantKept)
	}
	n, err := s.PruneCheckResults(context.Background(), 90)
	if err != nil || n != 1 {
		t.Fatalf("prune: %d, %v", n, err)
	}
	if batches != 1 {
		t.Errorf("%d windows for one old row behind %d recent ones", batches, wantKept)
	}
	if old, kept := countResults(t, s, 90); old != 0 || kept != wantKept {
		t.Errorf("after prune: %d old, %d kept; want 0, %d", old, kept, wantKept)
	}
}

// With every pooled connection taken by other work, the prune waits for one
// only as long as its ctx: shutdown cannot hang on an exhausted pool.
func TestPruneWaitForConnectionFollowsCtx(t *testing.T) {
	s, err := NewSQLiteWithOptions(filepath.Join(t.TempDir(), "busy.db"), "", Options{MaxOpenConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	mons := pruneMonitors(t, s, 1)
	seedPruneData(t, s, mons, 100, 100*24*time.Hour, 90)

	// After the first window, another user takes the only connection.
	held := make(chan *sql.Conn, 1)
	s.pruneWindow = 5
	s.pruneMinPause = time.Microsecond
	var once sync.Once
	s.pruneAfterBatch = func(int64) {
		once.Do(func() {
			go func() {
				c, err := s.db.Conn(context.Background())
				if err == nil {
					held <- c
				}
			}()
			time.Sleep(50 * time.Millisecond) // let it take the connection
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = s.PruneCheckResults(ctx, 90)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the ctx deadline", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("returned after %v", d)
	}
	select {
	case c := <-held:
		c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the other user never got the connection")
	}
}

// The read-only probe before each window is a rowid range search bounded by
// hi on both tables, and if the row at hi disappears during the prune (its
// monitor deleted) the prune still ends with retention exact.
func TestPruneProbeBoundedByHi(t *testing.T) {
	s := newTestStore(t)
	for _, tc := range []struct{ table, col string }{{"check_results", "checked_at"}, {"alert_log", "sent_at"}} {
		rows, err := s.db.Query("EXPLAIN QUERY PLAN SELECT MIN(id) FROM "+tc.table+" WHERE id >= ? AND id <= ? AND "+tc.col+" < ?", 1, 2, "x")
		if err != nil {
			t.Fatal(err)
		}
		var plan string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			plan += detail + "; "
		}
		rows.Close()
		if !strings.Contains(plan, "INTEGER PRIMARY KEY (rowid>? AND rowid<?)") {
			t.Errorf("%s probe plan %q is not a bounded rowid range search", tc.table, plan)
		}
	}

	s.pruneWindow = 100
	s.pruneMinPause = time.Microsecond
	mons := pruneMonitors(t, s, 2)
	wantOld, wantKept := seedPruneData(t, s, mons, 1000, 120*24*time.Hour, 90)
	var maxID int64
	s.db.QueryRow("SELECT MAX(id) FROM check_results").Scan(&maxID) // the old row seeded last: hi
	var once sync.Once
	s.pruneAfterBatch = func(int64) {
		once.Do(func() {
			if _, err := s.db.Exec("DELETE FROM check_results WHERE id = ?", maxID); err != nil {
				t.Error(err)
			}
		})
	}
	n, err := s.PruneCheckResults(context.Background(), 90)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(wantOld-1) {
		t.Errorf("deleted %d, want %d (the row at hi went elsewhere)", n, wantOld-1)
	}
	if old, kept := countResults(t, s, 90); old != 0 || kept != wantKept {
		t.Errorf("after prune: %d old, %d kept; want 0, %d", old, kept, wantKept)
	}
}
