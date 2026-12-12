package store

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

type rollupKey struct {
	monitorID int64
	day       string
}

// rawDaily aggregates check_results by monitor and UTC day, the way the
// rollup must.
func rawDaily(t *testing.T, s *SQLiteStore) map[rollupKey]dayCounts {
	t.Helper()
	return queryCounts(t, s, `SELECT monitor_id, substr(checked_at, 1, 10), COUNT(*), SUM(status = 'up')
		FROM check_results GROUP BY 1, 2`)
}

func rollupRows(t *testing.T, s *SQLiteStore) map[rollupKey]dayCounts {
	t.Helper()
	return queryCounts(t, s, `SELECT monitor_id, day, total_checks, up_checks FROM daily_uptime`)
}

func queryCounts(t *testing.T, s *SQLiteStore, q string) map[rollupKey]dayCounts {
	t.Helper()
	rows, err := s.db.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[rollupKey]dayCounts{}
	for rows.Next() {
		var k rollupKey
		var c dayCounts
		if err := rows.Scan(&k.monitorID, &k.day, &c.total, &c.up); err != nil {
			t.Fatal(err)
		}
		out[k] = c
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func assertRollupMatchesRaw(t *testing.T, s *SQLiteStore) {
	t.Helper()
	raw, roll := rawDaily(t, s), rollupRows(t, s)
	for k, c := range raw {
		if roll[k] != c {
			t.Errorf("monitor %d day %s: rollup %+v, raw %+v", k.monitorID, k.day, roll[k], c)
		}
	}
	for k, c := range roll {
		if _, ok := raw[k]; !ok {
			t.Errorf("monitor %d day %s: rollup %+v without raw rows", k.monitorID, k.day, c)
		}
	}
}

// legacyDailyUptime is GetDailyUptime as it was before the rollup (raw rows
// aggregated on every call), to compare the responses.
func legacyDailyUptime(ctx context.Context, s *SQLiteStore, monitorID int64, days int) ([]model.DailyUptime, error) {
	daysParam := fmt.Sprintf("-%d", days)
	rows, err := s.db.QueryContext(ctx,
		`SELECT
			substr(checked_at, 1, 10) as date,
			COUNT(*) as total,
			SUM(CASE WHEN status = 'up' THEN 1 ELSE 0 END) as up_count
		FROM check_results
		WHERE monitor_id = ?
			AND checked_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ? || ' days')
		GROUP BY substr(checked_at, 1, 10)
		ORDER BY date`,
		monitorID, daysParam,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	dataByDate := make(map[string]model.DailyUptime)
	for rows.Next() {
		var date string
		var total, upCount int
		if err := rows.Scan(&date, &total, &upCount); err != nil {
			return nil, err
		}
		pct := 100.0
		if total > 0 {
			pct = float64(upCount) / float64(total) * 100.0
		}
		dataByDate[date] = model.DailyUptime{Date: date, Percentage: pct, TotalChecks: total}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	start := now.AddDate(0, 0, -days+1)
	var result []model.DailyUptime
	for d := start; !d.After(now); d = d.AddDate(0, 0, 1) {
		dateStr := d.Format("2006-01-02")
		if entry, ok := dataByDate[dateStr]; ok {
			result = append(result, entry)
		} else {
			result = append(result, model.DailyUptime{Date: dateStr, Percentage: 100.0, TotalChecks: 0})
		}
	}
	return result, nil
}

// sameUTCDay runs f until it completes within one UTC day (a comparison of
// two "now"-relative answers is meaningless across midnight).
func sameUTCDay(t *testing.T, f func()) {
	t.Helper()
	for i := 0; i < 3; i++ {
		day := time.Now().UTC().Format(dayFormat)
		f()
		if time.Now().UTC().Format(dayFormat) == day {
			return
		}
	}
	t.Fatal("crossed UTC midnight three times")
}

type rollupFixture struct {
	s          *SQLiteStore
	uid, other int64
	mons       []int64 // uid's: [0], [1] with data, [2] without
	otherMon   int64
}

func newRollupFixture(t *testing.T) *rollupFixture {
	t.Helper()
	s := newTestStore(t)
	ctx := context.Background()
	f := &rollupFixture{s: s}
	var err error
	if f.uid, err = s.EnsureUser(ctx, "auth0|rollup", "r@example.com"); err != nil {
		t.Fatal(err)
	}
	if f.other, err = s.EnsureUser(ctx, "auth0|other", "o@example.com"); err != nil {
		t.Fatal(err)
	}
	mk := func(uid int64, name string) int64 {
		m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: name, Type: "http", Target: "https://example.com/",
			IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		return m.ID
	}
	f.mons = []int64{mk(f.uid, "a"), mk(f.uid, "b"), mk(f.uid, "empty")}
	f.otherMon = mk(f.other, "theirs")
	return f
}

var checkStatuses = []string{"up", "up", "up", "down", "degraded"}

// seed writes results for monitors over the last spanDays days through both
// insert paths (InsertCheckResult: heartbeat pings; SaveCheckResult:
// scheduler checks, check now and overdue heartbeats, including discarded
// results), with rows on both sides of UTC midnight, times given in another
// zone, days without data, and a row dated tomorrow.
func (f *rollupFixture) seed(t *testing.T, monitors []int64, spanDays int, seed int64) {
	t.Helper()
	ctx := context.Background()
	rng := rand.New(rand.NewSource(seed))
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	zone := time.FixedZone("UTC+2", 2*3600)
	n := 0
	write := func(mid int64, at time.Time, status string) {
		n++
		cr := &model.CheckResult{MonitorID: mid, Status: status, StatusCode: 200, Message: "m", Region: "default", CheckedAt: at}
		switch n % 3 {
		case 0:
			if err := f.s.InsertCheckResult(ctx, cr); err != nil {
				t.Fatal(err)
			}
		case 1:
			if _, _, err := f.s.SaveCheckResult(ctx, mid, cr, func(MonitorCheckState) CheckStateUpdate {
				return CheckStateUpdate{Status: status}
			}); err != nil {
				t.Fatal(err)
			}
		case 2:
			// A discarded result writes nothing, rollup included.
			if _, _, err := f.s.SaveCheckResult(ctx, mid, cr, func(MonitorCheckState) CheckStateUpdate {
				return CheckStateUpdate{Discard: true}
			}); err != nil {
				t.Fatal(err)
			}
			if err := f.s.InsertCheckResult(ctx, cr); err != nil {
				t.Fatal(err)
			}
		}
	}
	for d := spanDays; d >= 0; d-- {
		day := today.AddDate(0, 0, -d)
		for _, mid := range monitors {
			if rng.Intn(7) == 0 {
				continue // a day without data
			}
			// Both sides of midnight, plus random times; one in UTC+2
			// (01:30 there is 23:30 UTC the day before).
			write(mid, day, checkStatuses[rng.Intn(len(checkStatuses))])
			write(mid, day.Add(24*time.Hour-time.Second), checkStatuses[rng.Intn(len(checkStatuses))])
			write(mid, day.Add(23*time.Hour+30*time.Minute).In(zone), checkStatuses[rng.Intn(len(checkStatuses))])
			for i := rng.Intn(6); i > 0; i-- {
				at := day.Add(time.Duration(rng.Int63n(int64(24 * time.Hour))))
				if d == 0 && at.After(now) {
					at = now
				}
				write(mid, at, checkStatuses[rng.Intn(len(checkStatuses))])
			}
		}
	}
	write(monitors[0], now.Add(36*time.Hour), "down") // clock skew: dated tomorrow or later
}

// The rollup equals the aggregation of the raw rows for every monitor and
// UTC day, for every insert path, and after a history reset and a monitor
// deletion.
func TestDailyUptimeRollupMatchesRaw(t *testing.T) {
	f := newRollupFixture(t)
	ctx := context.Background()
	f.seed(t, append(f.mons[:2:2], f.otherMon), 40, 1)
	assertRollupMatchesRaw(t, f.s)

	// A UTC+2 time just after its midnight belongs to the UTC day before.
	zone := time.FixedZone("UTC+2", 2*3600)
	at := time.Date(2026, 3, 10, 1, 30, 0, 0, zone)
	if err := f.s.InsertCheckResult(ctx, &model.CheckResult{MonitorID: f.mons[2], Status: "up", CheckedAt: at}); err != nil {
		t.Fatal(err)
	}
	if got := rollupRows(t, f.s)[rollupKey{f.mons[2], "2026-03-09"}]; got != (dayCounts{1, 1}) {
		t.Fatalf("UTC+2 01:30 on 03-10: rollup of 2026-03-09 is %+v", got)
	}

	// Reset: the monitor's rollup goes with its results, the others stay.
	if err := f.s.ResetMonitorHistory(ctx, f.mons[0], f.uid); err != nil {
		t.Fatal(err)
	}
	assertRollupMatchesRaw(t, f.s)
	var n int
	f.s.db.QueryRow("SELECT COUNT(*) FROM daily_uptime WHERE monitor_id = ?", f.mons[0]).Scan(&n)
	if n != 0 {
		t.Fatalf("%d rollup rows after reset", n)
	}
	// New results after the reset count from zero.
	f.seed(t, f.mons[:1], 3, 2)
	assertRollupMatchesRaw(t, f.s)

	// Deleting a monitor cascades to its rollup.
	if err := f.s.DeleteMonitor(ctx, f.mons[1], f.uid); err != nil {
		t.Fatal(err)
	}
	f.s.db.QueryRow("SELECT COUNT(*) FROM daily_uptime WHERE monitor_id = ?", f.mons[1]).Scan(&n)
	if n != 0 {
		t.Fatalf("%d rollup rows of a deleted monitor", n)
	}
	assertRollupMatchesRaw(t, f.s)
}

// Concurrent writers on both insert paths, with a history reset in the
// middle, leave the rollup equal to the raw rows.
func TestDailyUptimeRollupConcurrentWrites(t *testing.T) {
	f := newRollupFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				mid := f.mons[(w+i)%2]
				cr := &model.CheckResult{MonitorID: mid, Status: checkStatuses[(w+i)%len(checkStatuses)], Region: "default",
					CheckedAt: now.Add(-time.Duration(i*7+w) * time.Hour)}
				var err error
				if i%2 == 0 {
					err = f.s.InsertCheckResult(ctx, cr)
				} else {
					_, _, err = f.s.SaveCheckResult(ctx, mid, cr, func(MonitorCheckState) CheckStateUpdate {
						return CheckStateUpdate{Status: cr.Status}
					})
				}
				if err != nil {
					errs <- err
					return
				}
				if w == 0 && i == 30 {
					if err := f.s.ResetMonitorHistory(ctx, f.mons[1], f.uid); err != nil {
						errs <- err
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	assertRollupMatchesRaw(t, f.s)
}

// GetDailyUptime returns exactly what the raw aggregation returned before,
// for every window, monitors with and without data, and an unknown monitor.
func TestGetDailyUptimeSameAsBefore(t *testing.T) {
	f := newRollupFixture(t)
	ctx := context.Background()
	f.seed(t, f.mons[:2], 120, 3)
	for _, mid := range append(f.mons, f.otherMon, 999999) {
		for _, days := range []int{1, 2, 7, 30, 90, 120, 121, 365} {
			sameUTCDay(t, func() {
				want, err := legacyDailyUptime(ctx, f.s, mid, days)
				if err != nil {
					t.Fatal(err)
				}
				got, err := f.s.GetDailyUptime(ctx, mid, days)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != days {
					t.Fatalf("monitor %d, %d days: %d entries", mid, days, len(got))
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("monitor %d, %d days:\n got %+v\nwant %+v", mid, days, got, want)
				}
			})
		}
	}
}

// Pruning keeps the rollup: days still inside retention match the raw rows,
// pruned days keep the counts their raw rows had, so the timeline shows them
// instead of the 100%/0 checks the raw aggregation gives once they are gone.
// PruneDailyUptime then deletes rollup rows past max(retention, 366 days).
func TestDailyUptimeSurvivesPruning(t *testing.T) {
	f := newRollupFixture(t)
	ctx := context.Background()
	f.seed(t, f.mons[:2], 60, 4)
	before := rollupRows(t, f.s)
	assertRollupMatchesRaw(t, f.s)

	// The prune's cutoff (its own now - 30 days) lies between the instants
	// taken just before and just after it, even across UTC midnight.
	beforePrune := time.Now().UTC()
	if _, err := f.s.PruneCheckResults(ctx, 30); err != nil {
		t.Fatal(err)
	}
	afterPrune := time.Now().UTC()
	if after := rollupRows(t, f.s); !reflect.DeepEqual(after, before) {
		t.Fatal("pruning check results changed the rollup")
	}
	raw := rawDaily(t, f.s)
	// Days after the cutoff's day are whole, days before it are gone.
	firstFull := afterPrune.AddDate(0, 0, -29).Format(dayFormat)
	lastGone := beforePrune.AddDate(0, 0, -31).Format(dayFormat)
	for k, c := range before {
		switch {
		case k.day >= firstFull && raw[k] != c:
			t.Errorf("monitor %d day %s inside retention: raw %+v, rollup %+v", k.monitorID, k.day, raw[k], c)
		case k.day <= lastGone && raw[k].total != 0:
			t.Errorf("monitor %d day %s was not pruned", k.monitorID, k.day)
		}
	}

	sameUTCDay(t, func() {
		got, err := f.s.GetDailyUptime(ctx, f.mons[0], 90)
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := legacyDailyUptime(ctx, f.s, f.mons[0], 90)
		if err != nil {
			t.Fatal(err)
		}
		improved := 0
		for i, d := range got {
			c := before[rollupKey{f.mons[0], d.Date}]
			if d.TotalChecks != c.total {
				t.Fatalf("%s: total %d, rollup had %d", d.Date, d.TotalChecks, c.total)
			}
			if d.Date >= firstFull && !reflect.DeepEqual(d, legacy[i]) {
				t.Fatalf("%s inside retention: %+v, before %+v", d.Date, d, legacy[i])
			}
			if d.Date < firstFull && c.total > 0 && legacy[i].TotalChecks == 0 {
				improved++
			}
		}
		if improved < 20 {
			t.Fatalf("only %d pruned days kept their counts", improved)
		}
	})

	// Rollup retention: max(retentionDays, DailyUptimeMinKeepDays).
	now := time.Now().UTC()
	for _, back := range []int{400, 367, 365} {
		if err := f.s.InsertCheckResult(ctx, &model.CheckResult{MonitorID: f.mons[1], Status: "up", CheckedAt: now.AddDate(0, 0, -back)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.s.PruneDailyUptime(ctx, 0); err == nil {
		t.Fatal("retention 0 accepted")
	}
	if n, err := f.s.PruneDailyUptime(ctx, 500); err != nil || n != 0 {
		t.Fatalf("retention 500: deleted %d, %v", n, err)
	}
	n, err := f.s.PruneDailyUptime(ctx, 30)
	if err != nil || n != 2 {
		t.Fatalf("retention 30: deleted %d, %v (want the 400- and 367-day-old rows)", n, err)
	}
	roll := rollupRows(t, f.s)
	if _, ok := roll[rollupKey{f.mons[1], now.AddDate(0, 0, -365).Format(dayFormat)}]; !ok {
		t.Fatal("the row 365 days old was deleted")
	}
	for k := range before {
		if _, ok := roll[k]; !ok {
			t.Fatalf("monitor %d day %s deleted", k.monitorID, k.day)
		}
	}
}

// GetDailyUptimeForUser: every monitor of the user (or those listed), in id
// order, each equal to GetDailyUptime; another user's or an unknown monitor
// is refused.
func TestGetDailyUptimeForUser(t *testing.T) {
	f := newRollupFixture(t)
	ctx := context.Background()
	f.seed(t, append(f.mons[:2:2], f.otherMon), 100, 5)

	check := func(got []MonitorDailyUptime, wantIDs []int64, days int) {
		t.Helper()
		if len(got) != len(wantIDs) {
			t.Fatalf("%d monitors, want %v", len(got), wantIDs)
		}
		for i, m := range got {
			if m.MonitorID != wantIDs[i] {
				t.Fatalf("monitor %d at %d, want %d", m.MonitorID, i, wantIDs[i])
			}
			want, err := f.s.GetDailyUptime(ctx, m.MonitorID, days)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(m.Daily, want) {
				t.Fatalf("monitor %d, %d days: differs from GetDailyUptime", m.MonitorID, days)
			}
		}
	}
	for _, days := range []int{1, 30, 90, 365} {
		sameUTCDay(t, func() {
			all, err := f.s.GetDailyUptimeForUser(ctx, f.uid, nil, days, 0)
			if err != nil {
				t.Fatal(err)
			}
			check(all, f.mons, days) // includes the monitor without data
			some, err := f.s.GetDailyUptimeForUser(ctx, f.uid, []int64{f.mons[2], f.mons[0], f.mons[2]}, days, 0)
			if err != nil {
				t.Fatal(err)
			}
			check(some, []int64{f.mons[0], f.mons[2]}, days)
		})
	}
	if got, err := f.s.GetDailyUptimeForUser(ctx, f.uid, []int64{}, 30, 0); err != nil || len(got) != 0 {
		t.Fatalf("no ids: %v, %v", got, err)
	}
	for _, ids := range [][]int64{{f.otherMon}, {f.mons[0], f.otherMon}, {999999}} {
		if _, err := f.s.GetDailyUptimeForUser(ctx, f.uid, ids, 30, 0); !errors.Is(err, ErrMonitorNotFound) {
			t.Fatalf("ids %v: err %v, want ErrMonitorNotFound", ids, err)
		}
	}
	// The other user sees only their monitor; a user without monitors none.
	theirs, err := f.s.GetDailyUptimeForUser(ctx, f.other, nil, 30, 0)
	if err != nil {
		t.Fatal(err)
	}
	check(theirs, []int64{f.otherMon}, 30)
	none, err := f.s.GetDailyUptimeForUser(ctx, 424242, nil, 30, 0)
	if err != nil || none == nil || len(none) != 0 {
		t.Fatalf("unknown user: %v, %v", none, err)
	}
}

// The entry bound (monitors x days) of GetDailyUptimeForUser: listed
// monitors are refused before any query, all monitors as soon as the rows
// read reach one monitor too many; an answer of exactly the bound is served.
// The query must stream in monitor id order (no temporary sort), or every
// row would be read before the first one is returned.
func TestGetDailyUptimeForUserBound(t *testing.T) {
	f := newRollupFixture(t)
	ctx := context.Background()
	f.seed(t, f.mons[:2], 40, 8)
	for _, tc := range []struct {
		ids        []int64
		days, max  int
		wantErr    bool
		wantMonits int
	}{
		{nil, 30, 90, false, 3}, // exactly 3 x 30
		{nil, 30, 89, true, 0},
		{nil, 30, 60, true, 0},
		{nil, 1, 3, false, 3},
		{nil, 365, 364, true, 0},
		{nil, 30, 0, false, 3}, // no bound
		{[]int64{f.mons[0], f.mons[1]}, 30, 60, false, 2},
		{[]int64{f.mons[0], f.mons[1]}, 30, 59, true, 0},
		{[]int64{f.mons[0], f.mons[0]}, 30, 30, false, 1}, // duplicates count once
		{[]int64{f.otherMon, f.mons[0]}, 30, 30, true, 0}, // the bound is checked first
	} {
		got, err := f.s.GetDailyUptimeForUser(ctx, f.uid, tc.ids, tc.days, tc.max)
		if tc.wantErr {
			if !errors.Is(err, ErrTooManyDailyEntries) {
				t.Errorf("%v %d days max %d: err %v, want ErrTooManyDailyEntries", tc.ids, tc.days, tc.max, err)
			}
			continue
		}
		if err != nil || len(got) != tc.wantMonits {
			t.Errorf("%v %d days max %d: %d monitors, %v", tc.ids, tc.days, tc.max, len(got), err)
		}
	}

	rows, err := f.s.db.Query(`EXPLAIN QUERY PLAN SELECT m.id, d.day, d.total_checks, d.up_checks
		FROM monitors m
		LEFT JOIN daily_uptime d ON d.monitor_id = m.id AND d.day >= ? AND d.day <= ?
		WHERE m.user_id = ? ORDER BY m.id, d.day`, "2026-01-01", "2026-12-31", f.uid)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		rows.Scan(&id, &parent, &unused, &detail)
		plan = append(plan, detail)
	}
	rows.Close()
	joined := fmt.Sprint(plan)
	if strings.Contains(joined, "TEMP B-TREE") || !strings.Contains(joined, "idx_monitors_user_id") ||
		!strings.Contains(joined, "PRIMARY KEY") {
		t.Fatalf("plan %v: want idx_monitors_user_id then the rollup primary key, no sort", plan)
	}
}
