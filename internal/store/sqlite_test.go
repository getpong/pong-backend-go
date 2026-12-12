package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

func newTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	s, err := NewSQLite(filepath.Join(t.TempDir(), "test.db"), "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s
}

func ts(d time.Duration) string {
	return time.Now().UTC().Add(d).Format(timeFormat)
}

// nullable returns nil for an empty string so the column is set to NULL.
func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func createHeartbeat(t *testing.T, s *SQLiteStore, userID int64, token string, intervalSecs int) int64 {
	t.Helper()
	m, err := s.CreateMonitor(context.Background(), &model.Monitor{
		UserID: userID, Name: token, Type: "heartbeat", IntervalSecs: intervalSecs,
		TimeoutSecs: 5, HeartbeatToken: token, ConfirmationCount: 1, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	return m.ID
}

func setTimes(t *testing.T, s *SQLiteStore, id int64, lastPing, lastChecked string) {
	t.Helper()
	if _, err := s.db.Exec(
		"UPDATE monitors SET heartbeat_last_ping = ?, last_checked_at = ? WHERE id = ?",
		nullable(lastPing), nullable(lastChecked), id,
	); err != nil {
		t.Fatalf("set times: %v", err)
	}
}

func isDue(t *testing.T, s *SQLiteStore, id int64) bool {
	t.Helper()
	due, err := s.GetDueMonitors(context.Background(), 0)
	if err != nil {
		t.Fatalf("get due monitors: %v", err)
	}
	for _, m := range due {
		if m.ID == id {
			return true
		}
	}
	return false
}

func TestGetDueMonitorsHeartbeat(t *testing.T) {
	s := newTestStore(t)
	userID, err := s.EnsureUser(context.Background(), "auth0|test", "t@example.com")
	if err != nil {
		t.Fatalf("ensure user: %v", err)
	}
	const interval = 60 * time.Second

	tests := []struct {
		name        string
		lastPing    time.Duration // offset from now; 0 means NULL
		lastChecked time.Duration // offset from now; 0 means NULL
		nullPing    bool
		nullChecked bool
		want        bool
	}{
		{name: "never pinged", nullPing: true, nullChecked: true, want: false},
		{name: "pinged recently", lastPing: -30 * time.Second, lastChecked: -30 * time.Second, want: false},
		{name: "first time overdue (last check was the ping)", lastPing: -interval - time.Second, lastChecked: -interval - time.Second, want: true},
		{name: "first time overdue (ping handler wrote last_checked 1s after ping)", lastPing: -interval - 2*time.Second, lastChecked: -interval - time.Second, want: true},
		{name: "first time overdue, last_checked NULL (edited or check-now)", lastPing: -interval - time.Second, nullChecked: true, want: true},
		{name: "overdue and already evaluated 1s ago", lastPing: -interval - 2*time.Second, lastChecked: -time.Second, want: false},
		{name: "overdue and evaluated less than one interval ago", lastPing: -10 * interval, lastChecked: -interval + 5*time.Second, want: false},
		{name: "still overdue one interval after last evaluation", lastPing: -10 * interval, lastChecked: -interval - time.Second, want: true},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id := createHeartbeat(t, s, userID, "tok"+string(rune('a'+i)), int(interval/time.Second))
			ping, checked := "", ""
			if !tt.nullPing {
				ping = ts(tt.lastPing)
			}
			if !tt.nullChecked {
				checked = ts(tt.lastChecked)
			}
			setTimes(t, s, id, ping, checked)
			if got := isDue(t, s, id); got != tt.want {
				t.Fatalf("due = %v, want %v (ping=%q last_checked=%q)", got, tt.want, ping, checked)
			}
			// Remove it so it does not affect later subtests.
			if err := s.SetMonitorEnabled(context.Background(), id, userID, false); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestHeartbeatOverdueFlow replays the real sequence of store calls made by the
// ping handler, the scheduler tick and the worker for one dead heartbeat.
func TestHeartbeatOverdueFlow(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID, err := s.EnsureUser(ctx, "auth0|flow", "f@example.com")
	if err != nil {
		t.Fatal(err)
	}
	const intervalSecs = 60
	id := createHeartbeat(t, s, userID, "flowtok", intervalSecs)

	// Last ping (and the ping handler's last_checked_at write) 61s ago.
	setTimes(t, s, id, ts(-61*time.Second), ts(-61*time.Second))
	if _, err := s.db.Exec("UPDATE monitors SET status = 'up' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}

	// 1. First time overdue: due.
	if !isDue(t, s, id) {
		t.Fatal("overdue heartbeat not due")
	}
	// Scheduler tick marks it, worker saves a "down" result.
	if err := s.MarkMonitorChecked(ctx, id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SaveCheckResult(ctx, id, &model.CheckResult{MonitorID: id, Status: "down", Message: "overdue", CheckedAt: time.Now()},
		func(cur MonitorCheckState) CheckStateUpdate {
			return CheckStateUpdate{Status: "down", ConsecutiveFails: cur.ConsecutiveFails + 1}
		}); err != nil {
		t.Fatal(err)
	}

	// 2. Next ticks within the interval: not due (before the fix, due every second).
	if isDue(t, s, id) {
		t.Fatal("overdue heartbeat due again right after being evaluated")
	}

	// 3. One interval later, still overdue: due again.
	setTimes(t, s, id, ts(-121*time.Second), ts(-61*time.Second))
	if !isDue(t, s, id) {
		t.Fatal("still-overdue heartbeat not re-evaluated after one interval")
	}

	// 4. Ping arrives: the handler's store calls make it not due.
	if _, err := s.UpdateHeartbeatPing(ctx, "flowtok"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMonitorStatus(ctx, id, "up", time.Now()); err != nil {
		t.Fatal(err)
	}
	if isDue(t, s, id) {
		t.Fatal("heartbeat due right after a ping")
	}

	var rows int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM check_results WHERE monitor_id = ?", id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("check_results rows = %d, want 1", rows)
	}
}

func TestGetDueMonitorsNonHeartbeatUnchanged(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID, err := s.EnsureUser(ctx, "auth0|http", "h@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{
		UserID: userID, Name: "web", Type: "http", Target: "https://example.com",
		IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if !isDue(t, s, m.ID) {
		t.Fatal("never-checked http monitor not due")
	}
	setTimes(t, s, m.ID, "", ts(-10*time.Second))
	if isDue(t, s, m.ID) {
		t.Fatal("recently checked http monitor due")
	}
	setTimes(t, s, m.ID, "", ts(-61*time.Second))
	if !isDue(t, s, m.ID) {
		t.Fatal("http monitor not due after its interval")
	}
}

func createHTTP(t *testing.T, s *SQLiteStore, userID int64, name string, intervalSecs int) int64 {
	t.Helper()
	m, err := s.CreateMonitor(context.Background(), &model.Monitor{
		UserID: userID, Name: name, Type: "http", Target: "https://example.com",
		IntervalSecs: intervalSecs, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m.ID
}

type monitorRow struct {
	status      string
	fails       int
	lastChecked sql.NullString
}

func readRow(t *testing.T, s *SQLiteStore, id int64) monitorRow {
	t.Helper()
	var r monitorRow
	if err := s.db.QueryRow("SELECT status, consecutive_fails, last_checked_at FROM monitors WHERE id = ?", id).
		Scan(&r.status, &r.fails, &r.lastChecked); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMarkMonitorCheckedOnlyTouchesLastChecked(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID, _ := s.EnsureUser(ctx, "auth0|mark", "m@example.com")
	id := createHTTP(t, s, userID, "web", 60)
	if _, err := s.db.Exec("UPDATE monitors SET status = 'down', consecutive_fails = 4 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}

	at := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	if err := s.MarkMonitorChecked(ctx, id, at); err != nil {
		t.Fatal(err)
	}
	r := readRow(t, s, id)
	if r.status != "down" || r.fails != 4 {
		t.Fatalf("status/fails changed by mark: %+v", r)
	}
	if r.lastChecked.String != at.Format(timeFormat) {
		t.Fatalf("last_checked_at = %q, want %q", r.lastChecked.String, at.Format(timeFormat))
	}

	// Never moves backwards (a finished check may have written a later value).
	if err := s.MarkMonitorChecked(ctx, id, at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r := readRow(t, s, id); r.lastChecked.String != at.Format(timeFormat) {
		t.Fatalf("last_checked_at moved backwards to %q", r.lastChecked.String)
	}
}

func TestGetDueMonitorsNonPositiveInterval(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID, _ := s.EnsureUser(ctx, "auth0|legacy", "l@example.com")

	for _, interval := range []int{0, -5} {
		id := createHTTP(t, s, userID, "legacy", 60)
		hb := createHeartbeat(t, s, userID, "legacytok"+string(rune('a'-interval)), 60)
		if _, err := s.db.Exec("UPDATE monitors SET interval_secs = ? WHERE id IN (?, ?)", interval, id, hb); err != nil {
			t.Fatal(err)
		}

		// Checked just now: not due (before the fix, due on every tick
		// because "now - 0 seconds" >= last_checked_at). Stored one second
		// ahead: timestamps have one-second precision, so ts(0) would count
		// as due if the clock crossed a second boundary before the query.
		setTimes(t, s, id, "", ts(time.Second))
		if isDue(t, s, id) {
			t.Fatalf("interval %d: http monitor checked just now is due", interval)
		}
		setTimes(t, s, id, "", ts(-2*time.Second))
		if !isDue(t, s, id) {
			t.Fatalf("interval %d: http monitor not due after 1s", interval)
		}

		// Heartbeat pinged and evaluated just now (one second ahead, as above): not due.
		setTimes(t, s, hb, ts(time.Second), ts(time.Second))
		if isDue(t, s, hb) {
			t.Fatalf("interval %d: heartbeat pinged just now is due", interval)
		}
		// Overdue (treated as a 1s interval) and not evaluated since: due once.
		setTimes(t, s, hb, ts(-5*time.Second), ts(-5*time.Second))
		if !isDue(t, s, hb) {
			t.Fatalf("interval %d: overdue heartbeat not due", interval)
		}
		for _, mid := range []int64{id, hb} {
			if err := s.SetMonitorEnabled(ctx, mid, userID, false); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestGetDueMonitorsOrderAndLimit(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID, _ := s.EnsureUser(ctx, "auth0|order", "o@example.com")

	// Created in an order unrelated to how long they have been waiting.
	recent := createHTTP(t, s, userID, "recent", 60)
	never1 := createHTTP(t, s, userID, "never1", 60)
	oldest := createHTTP(t, s, userID, "oldest", 60)
	never2 := createHTTP(t, s, userID, "never2", 60)
	middle := createHTTP(t, s, userID, "middle", 60)
	setTimes(t, s, recent, "", ts(-2*time.Minute))
	setTimes(t, s, oldest, "", ts(-time.Hour))
	setTimes(t, s, middle, "", ts(-10*time.Minute))

	due, err := s.GetDueMonitors(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, m := range due {
		got = append(got, m.ID)
	}
	want := []int64{never1, never2, oldest, middle, recent}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("due order = %v, want %v (never checked, then oldest)", got, want)
	}

	due, err = s.GetDueMonitors(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 3 || due[2].ID != oldest {
		t.Fatalf("limit 3 returned %d monitors, want the 3 longest-waiting", len(due))
	}
}

func TestSaveCheckResultUsesCurrentState(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID, _ := s.EnsureUser(ctx, "auth0|save", "s@example.com")
	id := createHTTP(t, s, userID, "web", 60)
	if _, err := s.db.Exec("UPDATE monitors SET status = 'up', consecutive_fails = 2 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}

	checkedAt := time.Now().UTC().Truncate(time.Second)
	cur, upd, err := s.SaveCheckResult(ctx, id, &model.CheckResult{MonitorID: id, Status: "down", CheckedAt: checkedAt},
		func(cur MonitorCheckState) CheckStateUpdate {
			return CheckStateUpdate{Status: "down", ConsecutiveFails: cur.ConsecutiveFails + 1}
		})
	if err != nil {
		t.Fatal(err)
	}
	if cur.Status != "up" || cur.ConsecutiveFails != 2 {
		t.Fatalf("decide saw %+v, want the stored state", cur)
	}
	r := readRow(t, s, id)
	if r.status != "down" || r.fails != 3 || r.lastChecked.String != checkedAt.Format(timeFormat) {
		t.Fatalf("row = %+v, want down/3/%s (update %+v)", r, checkedAt.Format(timeFormat), upd)
	}
}

// TestSaveCheckResultHeartbeatPingAfterSnapshot replays a ping that lands
// between the scheduler's due query and the worker's save.
func TestSaveCheckResultHeartbeatPingAfterSnapshot(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID, _ := s.EnsureUser(ctx, "auth0|race", "r@example.com")
	id := createHeartbeat(t, s, userID, "racetok", 60)
	setTimes(t, s, id, ts(-61*time.Second), ts(-61*time.Second))
	if _, err := s.db.Exec("UPDATE monitors SET status = 'up' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}

	due, err := s.GetDueMonitors(ctx, 0)
	if err != nil || len(due) != 1 {
		t.Fatalf("due = %v, err %v", due, err)
	}
	snapshot := due[0]
	if err := s.MarkMonitorChecked(ctx, id, time.Now()); err != nil {
		t.Fatal(err)
	}

	// The ping handler's store calls.
	if _, err := s.UpdateHeartbeatPing(ctx, "racetok"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMonitorStatus(ctx, id, "up", time.Now()); err != nil {
		t.Fatal(err)
	}

	// The worker saves the "down" computed from the snapshot.
	var seen MonitorCheckState
	_, upd, err := s.SaveCheckResult(ctx, id, &model.CheckResult{MonitorID: id, Status: "down", CheckedAt: time.Now()},
		func(cur MonitorCheckState) CheckStateUpdate {
			seen = cur
			if cur.HeartbeatLastPing != nil && cur.HeartbeatLastPing.After(*snapshot.HeartbeatLastPing) {
				return CheckStateUpdate{Discard: true}
			}
			return CheckStateUpdate{Status: "down", ConsecutiveFails: 1}
		})
	if err != nil {
		t.Fatal(err)
	}
	if !upd.Discard {
		t.Fatalf("newer ping not visible inside the transaction: %+v", seen)
	}
	if r := readRow(t, s, id); r.status != "up" {
		t.Fatalf("status = %q after a ping, want up", r.status)
	}
	var rows int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM check_results WHERE monitor_id = ?", id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("discarded result was inserted (%d rows)", rows)
	}
}
