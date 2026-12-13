package store

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// legacyUptimeSQL is GetUptimePercentage's query before the rollup was used
// (every raw row of the window aggregated on every call), with SQLite's
// 'now' replaced by a parameter so a test can fix the instant.
const legacyUptimeSQL = `SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'up' THEN 1 ELSE 0 END), 0)
	FROM check_results
	WHERE monitor_id = ?
		AND checked_at >= strftime('%Y-%m-%dT%H:%M:%SZ', ?, ? || ' hours')`

// sqliteNow formats an instant as SQLite's 'now' is (millisecond precision),
// so legacyUptimeSQL sees the instant the old query would have seen.
func sqliteNow(now time.Time) string {
	return now.UTC().Format("2006-01-02 15:04:05.000")
}

func legacyUptimeCounts(ctx context.Context, s *SQLiteStore, monitorID int64, hours int, now time.Time) (total, up int, err error) {
	err = s.db.QueryRowContext(ctx, legacyUptimeSQL, monitorID, sqliteNow(now), fmt.Sprintf("-%d", hours)).Scan(&total, &up)
	return total, up, err
}

func uptimePct(total, up int) float64 {
	if total == 0 {
		return 100.0
	}
	return float64(up) / float64(total) * 100.0
}

// insertRaw writes a check result with checked_at stored verbatim (the
// trigger maintains the rollup as for every insert).
func insertRaw(t *testing.T, s *SQLiteStore, monitorID int64, checkedAt, status string) {
	t.Helper()
	if _, err := s.db.Exec("INSERT INTO check_results (monitor_id, status, checked_at) VALUES (?, ?, ?)",
		monitorID, status, checkedAt); err != nil {
		t.Fatal(err)
	}
}

// compareUptime fails unless uptimeCounts and the legacy query agree for the
// monitor, window and instant (counts and the percentage bit for bit).
func compareUptime(t *testing.T, s *SQLiteStore, monitorID int64, hours int, now time.Time) (total, up int) {
	t.Helper()
	ctx := context.Background()
	wt, wu, err := legacyUptimeCounts(ctx, s, monitorID, hours, now)
	if err != nil {
		t.Fatal(err)
	}
	gt, gu, err := s.uptimeCounts(ctx, monitorID, hours, now)
	if err != nil {
		t.Fatal(err)
	}
	if gt != wt || gu != wu || uptimePct(gt, gu) != uptimePct(wt, wu) {
		t.Fatalf("monitor %d, %d hours at %s: got %d/%d, legacy %d/%d", monitorID, hours, sqliteNow(now), gu, gt, wu, wt)
	}
	return gt, gu
}

var uptimeStatuses = []string{"up", "up", "up", "down", "degraded", "unknown", "UP"}

// The windows of the hourly endpoint: the frontend's, the bounds, and a few
// odd ones.
var uptimeHours = []int{-5, 0, 1, 2, 5, 23, 24, 25, 47, 48, 72, 168, 169, 720, 2160, 2161, 8784}

// Differential test: over random data sets (rows on and around every window
// edge and UTC midnight, other statuses, rows dated in the future, stored
// timestamps in other formats) and random instants (including exact UTC
// midnights and whole hours), the rollup-based count equals the raw query.
func TestUptimeCountsSameAsRaw(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, err := s.EnsureUser(ctx, "auth0|pct", "p@example.com")
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	for round := 0; round < 12; round++ {
		rng := rand.New(rand.NewSource(int64(round)))
		m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: fmt.Sprint("m", round), Type: "http",
			Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		empty, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: fmt.Sprint("e", round), Type: "http",
			Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}

		// The instants to evaluate, chosen before the data so rows can sit
		// exactly on their window edges.
		var instants []time.Time
		for i := 0; i < 6; i++ {
			at := base.Add(time.Duration(rng.Int63n(int64(30 * 24 * time.Hour))))
			switch i {
			case 0:
				at = at.Truncate(24 * time.Hour) // exactly UTC midnight
			case 1:
				at = at.Truncate(time.Hour) // a whole hour
			case 2:
				at = at.Truncate(time.Second) // a whole second
			}
			instants = append(instants, at)
		}

		// Random rows over ~400 days back from the last instant plus a few
		// days ahead, with clusters at the edges.
		end := base.Add(32 * 24 * time.Hour)
		n := 0
		write := func(at time.Time) {
			n++
			status := uptimeStatuses[rng.Intn(len(uptimeStatuses))]
			if n%5 == 0 {
				if err := s.InsertCheckResult(ctx, &model.CheckResult{MonitorID: m.ID, Status: status, Region: "default", CheckedAt: at}); err != nil {
					t.Fatal(err)
				}
				return
			}
			insertRaw(t, s, m.ID, at.UTC().Format(timeFormat), status)
		}
		for i := 0; i < 1500; i++ {
			write(end.Add(-time.Duration(rng.Int63n(int64(400 * 24 * time.Hour)))))
		}
		for _, now := range instants {
			for _, h := range uptimeHours {
				if h < 0 {
					continue
				}
				edge := now.Add(-time.Duration(h) * time.Hour)
				midnight := edge.Truncate(24 * time.Hour)
				for _, at := range []time.Time{edge, edge.Add(-time.Second), edge.Add(time.Second),
					edge.Add(-500 * time.Millisecond), midnight, midnight.Add(-time.Second),
					midnight.Add(24 * time.Hour), midnight.Add(24*time.Hour - time.Second)} {
					write(at)
				}
			}
			write(now)
			write(now.Add(36 * time.Hour)) // clock skew: dated in the future
		}
		// Stored strings in other formats (none of the code writes them,
		// the split must still be exact).
		for _, now := range instants[:2] {
			edge := now.Add(-24 * time.Hour)
			d := edge.Format(dayFormat)
			for _, v := range []string{d, d + " 23:59:59", d + "T00:00:00", edge.Format("2006-01-02T15:04:05.999Z"),
				edge.Format("2006-01-02 15:04:05"), d + "Tzz", d[:8], "x"} {
				insertRaw(t, s, m.ID, v, uptimeStatuses[rng.Intn(len(uptimeStatuses))])
			}
		}

		for _, now := range instants {
			for _, h := range append(uptimeHours, 1+rng.Intn(8784)) {
				wt, wu := compareUptime(t, s, m.ID, h, now)
				// A fractional instant inside the same second.
				compareUptime(t, s, m.ID, h, now.Add(time.Duration(rng.Int63n(int64(time.Second)))))
				if total, _ := compareUptime(t, s, empty.ID, h, now); total != 0 {
					t.Fatalf("monitor without data: %d checks", total)
				}
				compareUptime(t, s, 999999, h, now) // no such monitor
				// The same instant in other zones (GetUptimePercentage
				// passes time.Now() in local time): days are UTC days. The
				// legacy query sees the instant in UTC (sqliteNow), so its
				// answer is the one just compared: not run again (under
				// -race the legacy scans dominate this test's time).
				for _, z := range []*time.Location{time.FixedZone("UTC-11", -11*3600), time.FixedZone("UTC+14", 14*3600)} {
					gt, gu, err := s.uptimeCounts(ctx, m.ID, h, now.In(z))
					if err != nil {
						t.Fatal(err)
					}
					if gt != wt || gu != wu {
						t.Fatalf("monitor %d, %d hours at %s: got %d/%d, legacy %d/%d", m.ID, h, now.In(z), gu, gt, wu, wt)
					}
				}
			}
		}
	}
}

// Explicit edges, on hand-made data: the window start on a UTC midnight, a
// window inside today, rows exactly on the start and on midnight.
func TestUptimeCountsEdges(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, err := s.EnsureUser(ctx, "auth0|edges", "e@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "m", Type: "http",
		Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ at, status string }{
		{"2026-06-09T23:59:59Z", "up"},   // before every window below
		{"2026-06-10T00:00:00Z", "down"}, // on the 84h window's start (a midnight)
		{"2026-06-10T00:00:01Z", "up"},
		{"2026-06-11T12:00:00Z", "degraded"},
		{"2026-06-12T23:59:59Z", "up"},
		{"2026-06-13T00:00:00Z", "up"},   // on today's midnight
		{"2026-06-13T05:59:59Z", "down"}, // just before the 6h window
		{"2026-06-13T06:00:00Z", "up"},   // on the 6h window's start
		{"2026-06-13T11:59:59Z", "up"},
		{"2026-06-14T01:00:00Z", "down"}, // dated in the future
	} {
		insertRaw(t, s, m.ID, r.at, r.status)
	}
	now := time.Date(2026, 6, 13, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		hours, total, up int
	}{
		{-1, 0, 0},
		{0, 1, 0},  // from now on: the future row
		{6, 3, 2},  // 06:00:00 (included) .. future
		{12, 5, 3}, // from today's midnight exactly
		{13, 6, 4},
		{72, 7, 4},
		{84, 9, 5}, // start on 06-10 00:00:00 (a midnight), row on it included
		{85, 10, 6},
		{8784, 10, 6},
	} {
		total, up := compareUptime(t, s, m.ID, c.hours, now)
		if total != c.total || up != c.up {
			t.Errorf("%d hours: %d/%d, want %d/%d", c.hours, up, total, c.up, c.total)
		}
		// Within the same second the window does not move (whole seconds).
		compareUptime(t, s, m.ID, c.hours, now.Add(999*time.Millisecond))
	}
}

// For a window that reaches past the retention, the whole days come from the
// rollup (the counts the daily timeline shows) and the first day counts the
// raw rows left; a window that starts after the prune cutoff is exact.
func TestUptimeCountsAfterPruning(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, err := s.EnsureUser(ctx, "auth0|pruned", "x@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "m", Type: "http",
		Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 30, 15, 20, 30, 0, time.UTC)
	rng := rand.New(rand.NewSource(7))
	for at := now.AddDate(0, 0, -60); at.Before(now); at = at.Add(time.Duration(10+rng.Intn(50)) * time.Minute) {
		insertRaw(t, s, m.ID, at.Format(timeFormat), uptimeStatuses[rng.Intn(len(uptimeStatuses))])
	}
	// What the pruner deletes with a 30-day retention run 1 hour ago: raw
	// rows before its cutoff, the rollup untouched.
	cutoff := now.Add(-time.Hour).AddDate(0, 0, -30)
	if _, err := s.db.Exec("DELETE FROM check_results WHERE checked_at < ?", cutoff.Format(timeFormat)); err != nil {
		t.Fatal(err)
	}
	maxInside := int(now.Sub(cutoff) / time.Hour) // 721: starts after the cutoff
	for h := 0; h <= maxInside; h++ {
		compareUptime(t, s, m.ID, h, now)
	}
	for _, h := range []int{maxInside + 1, 24 * 40, 24 * 60, 24 * 90} {
		start := now.Add(-time.Duration(h) * time.Hour)
		first := start.Format(dayFormat)
		var wt, wu int
		if err := s.db.QueryRow(`SELECT
			(SELECT COUNT(*) FROM check_results WHERE monitor_id = ?1 AND checked_at >= ?2 AND substr(checked_at, 1, 10) = ?3)
				+ (SELECT COALESCE(SUM(total_checks), 0) FROM daily_uptime WHERE monitor_id = ?1 AND day > ?3),
			(SELECT COUNT(*) FROM check_results WHERE monitor_id = ?1 AND checked_at >= ?2 AND substr(checked_at, 1, 10) = ?3 AND status = 'up')
				+ (SELECT COALESCE(SUM(up_checks), 0) FROM daily_uptime WHERE monitor_id = ?1 AND day > ?3)`,
			m.ID, start.Format(timeFormat), first).Scan(&wt, &wu); err != nil {
			t.Fatal(err)
		}
		gt, gu, err := s.uptimeCounts(ctx, m.ID, h, now)
		if err != nil {
			t.Fatal(err)
		}
		if gt != wt || gu != wu {
			t.Fatalf("%d hours: %d/%d, want %d/%d", h, gu, gt, wu, wt)
		}
		lt, _, err := legacyUptimeCounts(ctx, s, m.ID, h, now)
		if err != nil {
			t.Fatal(err)
		}
		// Once a whole day after the first one was pruned, the rollup has
		// more than the raw rows left.
		if first < cutoff.Format(dayFormat) && gt <= lt {
			t.Fatalf("%d hours: %d checks, no more than the %d raw rows left", h, gt, lt)
		}
	}
}

// GetUptimePercentage: ownership, a monitor without data, a history reset
// and a deleted monitor; and on the wall clock, the same answer as the old
// query with SQLite's own 'now' (retried if the second changed in between,
// so the comparison never depends on timing).
func TestGetUptimePercentageSameAsBefore(t *testing.T) {
	f := newRollupFixture(t)
	ctx := context.Background()
	f.seed(t, f.mons[:2], 100, 9)
	oldNow := func(mid int64, hours int) float64 {
		var total, up int
		if err := f.s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN status = 'up' THEN 1 ELSE 0 END), 0)
			FROM check_results
			WHERE monitor_id = ?
				AND checked_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ? || ' hours')`,
			mid, fmt.Sprintf("-%d", hours)).Scan(&total, &up); err != nil {
			t.Fatal(err)
		}
		return uptimePct(total, up)
	}
	for _, mid := range f.mons {
		for _, h := range uptimeHours {
			for attempt := 0; ; attempt++ {
				sec := time.Now().Unix()
				want := oldNow(mid, h)
				got, err := f.s.GetUptimePercentage(ctx, mid, f.uid, h)
				if err != nil {
					t.Fatal(err)
				}
				if time.Now().Unix() != sec {
					if attempt == 5 {
						t.Fatal("the second changed five times")
					}
					continue
				}
				if got != want {
					t.Fatalf("monitor %d, %d hours: %v, before %v", mid, h, got, want)
				}
				if mid == f.mons[2] && got != 100 {
					t.Fatalf("monitor without data: %v", got)
				}
				break
			}
		}
	}
	if _, err := f.s.GetUptimePercentage(ctx, f.otherMon, f.uid, 24); err == nil {
		t.Fatal("another user's monitor accepted")
	}
	if _, err := f.s.GetUptimePercentage(ctx, 999999, f.uid, 24); err == nil {
		t.Fatal("unknown monitor accepted")
	}
	if err := f.s.ResetMonitorHistory(ctx, f.mons[0], f.uid); err != nil {
		t.Fatal(err)
	}
	for _, h := range uptimeHours {
		if got, err := f.s.GetUptimePercentage(ctx, f.mons[0], f.uid, h); err != nil || got != 100 {
			t.Fatalf("%d hours after reset: %v, %v", h, got, err)
		}
	}
	if err := f.s.DeleteMonitor(ctx, f.mons[1], f.uid); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.GetUptimePercentage(ctx, f.mons[1], f.uid, 2160); err == nil {
		t.Fatal("deleted monitor accepted")
	}
	// Its rows are gone from both tables (cascade): nothing to count.
	if total, _, err := f.s.uptimeCounts(ctx, f.mons[1], 2160, time.Now()); err != nil || total != 0 {
		t.Fatalf("deleted monitor: %d checks, %v", total, err)
	}
}
