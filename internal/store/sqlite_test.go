package store

import (
	"context"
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
	due, err := s.GetDueMonitors(context.Background())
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
	if err := s.UpdateMonitorStatus(ctx, id, "up", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCheckResult(ctx, id, &model.CheckResult{MonitorID: id, Status: "down", Message: "overdue", CheckedAt: time.Now()}, "down", false, 1); err != nil {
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
