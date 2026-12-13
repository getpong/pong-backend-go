package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// ListCheckResults with a day returns the results whose checked_at starts
// with that UTC date (the daily_uptime day), whatever the time part looks
// like, newest first, with total counting only that day.
func TestListCheckResultsDay(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, err := s.EnsureUser(ctx, "auth0|results", "results@example.com")
	if err != nil {
		t.Fatal(err)
	}
	uid2, err := s.EnsureUser(ctx, "auth0|results2", "results2@example.com")
	if err != nil {
		t.Fatal(err)
	}
	mon := createHTTP(t, s, uid, "mine", 60)
	other := createHTTP(t, s, uid2, "theirs", 60)

	stamps := []string{
		"2026-02-02T00:00:00Z",
		"2026-02-02T23:59:59Z",
		"2026-02-02T23:59:59.999Z",
		"2026-02-03T00:00:00Z",
		"2026-02-03T00:00:00.000Z",
		"2026-02-03 12:00:00",
		"2026-02-03T12:00:00Z",
		"2026-02-03T23:59:59Z",
		"2026-02-03T23:59:59.999999Z",
		"2026-02-04T00:00:00Z",
		"2026-02-04T00:00:00.5Z",
		"2026-02-28T23:59:59.9Z",
		"2026-03-01T00:00:00Z",
		"2026-12-31T23:59:59Z",
		"2027-01-01T00:00:00Z",
		"9999-12-30T23:59:59Z",
		"9999-12-31T00:00:00Z",
		"9999-12-31T23:59:59.999Z", // the last day: the next one has 5 digits
	}
	for _, at := range stamps {
		insertRaw(t, s, mon, at, "up")
		insertRaw(t, s, other, at, "up") // same days on another user's monitor
	}

	// want lists the ids of mon's results of the day as substr() selects
	// them, newest first, and checks the count against the rollup.
	want := func(day string) []int64 {
		t.Helper()
		rows, err := s.db.Query(`SELECT id FROM check_results WHERE monitor_id = ? AND substr(checked_at, 1, 10) = ?
			ORDER BY checked_at DESC`, mon, day)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		var rollup int
		if err := s.db.QueryRow("SELECT COALESCE(SUM(total_checks), 0) FROM daily_uptime WHERE monitor_id = ? AND day = ?",
			mon, day).Scan(&rollup); err != nil {
			t.Fatal(err)
		}
		if rollup != len(ids) {
			t.Fatalf("%s: rollup %d, raw %d", day, rollup, len(ids))
		}
		return ids
	}
	list := func(day string, limit, offset int) ([]int64, int) {
		t.Helper()
		d, err := time.Parse(DayFormat, day)
		if err != nil {
			t.Fatal(err)
		}
		rs, total, err := s.ListCheckResults(ctx, mon, uid, &d, limit, offset)
		if err != nil {
			t.Fatal(err)
		}
		var ids []int64
		for _, r := range rs {
			if r.MonitorID != mon {
				t.Fatalf("%s: result of monitor %d", day, r.MonitorID)
			}
			ids = append(ids, r.ID)
		}
		return ids, total
	}

	for day, n := range map[string]int{
		"2026-02-02": 3, "2026-02-03": 6, "2026-02-04": 2,
		"2026-02-28": 1, "2026-03-01": 1, "2026-12-31": 1, "2027-01-01": 1,
		"2026-02-05": 0, "2025-02-03": 0, "9999-12-30": 1, "9999-12-31": 2,
	} {
		w := want(day)
		got, total := list(day, 100, 0)
		if total != n || len(w) != n || !reflect.DeepEqual(got, w) {
			t.Fatalf("%s: got %v (total %d), want %v (%d)", day, got, total, w, n)
		}
	}

	// Paging within the day: pages of 4 give the whole day once, in order,
	// each with the day's total.
	w := want("2026-02-03")
	var paged []int64
	for off := 0; off < 8; off += 4 {
		ids, total := list("2026-02-03", 4, off)
		if total != 6 {
			t.Fatalf("offset %d: total %d", off, total)
		}
		paged = append(paged, ids...)
	}
	if !reflect.DeepEqual(paged, w) {
		t.Fatalf("pages %v, want %v", paged, w)
	}
	if ids, total := list("2026-02-03", 4, 6); len(ids) != 0 || total != 6 {
		t.Fatalf("past the end: %v, total %d", ids, total)
	}

	// Without a day: every result, as before.
	rs, total, err := s.ListCheckResults(ctx, mon, uid, nil, 100, 0)
	if err != nil || total != len(stamps) || len(rs) != len(stamps) {
		t.Fatalf("all: %d of %d, %v", len(rs), total, err)
	}

	// Another user's monitor and an unknown one, with or without a day.
	d := time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
	for _, day := range []*time.Time{nil, &d} {
		if _, _, err := s.ListCheckResults(ctx, other, uid, day, 10, 0); !errors.Is(err, ErrMonitorNotFound) {
			t.Fatalf("other user's monitor (day %v): %v", day, err)
		}
		if _, _, err := s.ListCheckResults(ctx, 999999, uid, day, 10, 0); !errors.Is(err, ErrMonitorNotFound) {
			t.Fatalf("unknown monitor (day %v): %v", day, err)
		}
	}
}
