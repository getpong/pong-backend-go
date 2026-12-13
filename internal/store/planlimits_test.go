package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/getpong/pong-backend-go/internal/model"
)

func planMonitor(uid int64, i int) *model.Monitor {
	return &model.Monitor{UserID: uid, Name: fmt.Sprint("m", i), Type: "http", Target: "https://example.com/",
		IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true}
}

// runPlanCalls runs n calls of fn concurrently and counts successes, plan
// refusals and other errors.
func runPlanCalls(n int, fn func(i int) error) (ok, refused int, other []error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := fn(i)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrPlanLimit):
				refused++
			default:
				other = append(other, err)
			}
		}()
	}
	wg.Wait()
	return ok, refused, other
}

// Concurrent creations cannot exceed the monitor limit: the count is part of
// the insert. A count-then-insert would let several requests see the same
// count and all insert.
func TestCreateMonitorWithinLimitConcurrent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|lim", "l@example.com")
	other, _ := s.EnsureUser(ctx, "auth0|other", "o@example.com")
	// Another user's monitors do not count.
	for i := range 3 {
		if _, err := s.CreateMonitor(ctx, planMonitor(other, i)); err != nil {
			t.Fatal(err)
		}
	}
	const limit, n = 5, 30
	ok, refused, errs := runPlanCalls(n, func(i int) error {
		_, err := s.CreateMonitorWithinLimit(ctx, planMonitor(uid, i), limit)
		return err
	})
	if len(errs) > 0 || ok != limit || refused != n-limit {
		t.Fatalf("ok %d refused %d errors %v, want %d/%d", ok, refused, errs, limit, n-limit)
	}
	if c, _ := s.CountMonitors(ctx, uid); c != limit {
		t.Fatalf("count = %d, want %d", c, limit)
	}
	// Paused monitors count too.
	ms, _ := s.ListMonitors(ctx, uid)
	if err := s.SetMonitorEnabled(ctx, ms[0].ID, uid, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMonitorWithinLimit(ctx, planMonitor(uid, 99), limit); !errors.Is(err, ErrPlanLimit) {
		t.Fatalf("create with a paused monitor at the limit = %v", err)
	}
	// No limit.
	if _, err := s.CreateMonitorWithinLimit(ctx, planMonitor(uid, 100), -1); err != nil {
		t.Fatal(err)
	}
	// CreateMonitor is unlimited.
	if _, err := s.CreateMonitor(ctx, planMonitor(uid, 101)); err != nil {
		t.Fatal(err)
	}
}

func TestCreateAlertContactWithinLimitConcurrent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|lim", "l@example.com")
	const limit, n = 3, 20
	ok, refused, errs := runPlanCalls(n, func(i int) error {
		_, err := s.CreateAlertContactWithinLimit(ctx, &model.AlertContact{UserID: uid, Type: "webhook", Value: fmt.Sprintf("https://example.com/%d", i)}, "", 10, limit)
		return err
	})
	if len(errs) > 0 || ok != limit || refused != n-limit {
		t.Fatalf("ok %d refused %d errors %v, want %d/%d", ok, refused, errs, limit, n-limit)
	}
	// The unverified cap still answers ErrTooManyUnverified under the plan
	// limit.
	uid2, _ := s.EnsureUser(ctx, "auth0|cap", "c@example.com")
	if _, err := s.CreateAlertContactWithinLimit(ctx, &model.AlertContact{UserID: uid2, Type: "email", Value: "a@example.com"}, "h1", 1, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAlertContactWithinLimit(ctx, &model.AlertContact{UserID: uid2, Type: "email", Value: "b@example.com"}, "h2", 1, 5); !errors.Is(err, ErrTooManyUnverified) {
		t.Fatalf("unverified cap = %v", err)
	}
}

func TestResumeMonitorWithinLimit(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|lim", "l@example.com")
	other, _ := s.EnsureUser(ctx, "auth0|other", "o@example.com")
	var ids []int64
	for i := range 6 {
		m, err := s.CreateMonitor(ctx, planMonitor(uid, i))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.ID)
		if err := s.SetMonitorEnabled(ctx, m.ID, uid, false); err != nil {
			t.Fatal(err)
		}
	}
	// 2 enabled at most, resumed concurrently.
	ok, refused, errs := runPlanCalls(len(ids), func(i int) error {
		return s.ResumeMonitorWithinLimit(ctx, ids[i], uid, 2)
	})
	if len(errs) > 0 || ok != 2 || refused != 4 {
		t.Fatalf("ok %d refused %d errors %v", ok, refused, errs)
	}
	var enabled int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM monitors WHERE user_id = ? AND enabled = 1", uid).Scan(&enabled); err != nil || enabled != 2 {
		t.Fatalf("enabled = %d (%v)", enabled, err)
	}
	// An enabled monitor is accepted even at the limit.
	ms, _ := s.ListMonitors(ctx, uid)
	for _, m := range ms {
		if m.Enabled {
			if err := s.ResumeMonitorWithinLimit(ctx, m.ID, uid, 2); err != nil {
				t.Fatalf("resume enabled: %v", err)
			}
		}
	}
	// Another user's monitor: not found, not a plan refusal.
	if err := s.ResumeMonitorWithinLimit(ctx, ids[0], other, 100); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other user = %v", err)
	}
	if err := s.ResumeMonitorWithinLimit(ctx, ids[0], other, 0); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other user at limit = %v", err)
	}
}

// UpdateMonitor does not write enabled: an edit based on a read made before a
// pause must not resume the monitor (it would bypass the resume limit).
func TestUpdateMonitorKeepsEnabled(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|lim", "l@example.com")
	m, err := s.CreateMonitor(ctx, planMonitor(uid, 0))
	if err != nil {
		t.Fatal(err)
	}
	stale, _ := s.GetMonitor(ctx, m.ID, uid) // enabled
	if err := s.SetMonitorEnabled(ctx, m.ID, uid, false); err != nil {
		t.Fatal(err)
	}
	stale.Name = "renamed"
	if err := s.UpdateMonitor(ctx, stale); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetMonitor(ctx, m.ID, uid)
	if got.Enabled || got.Name != "renamed" {
		t.Fatalf("after stale update: enabled %v name %q", got.Enabled, got.Name)
	}
}

func TestSetUserPlanMinInterval(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid, _ := s.EnsureUser(ctx, "auth0|lim", "l@example.com")
	other, _ := s.EnsureUser(ctx, "auth0|other", "o@example.com")
	mk := func(u int64, interval, timeout int, typ string) int64 {
		m := planMonitor(u, interval)
		m.IntervalSecs, m.TimeoutSecs = interval, timeout
		if typ == "heartbeat" {
			m.Type, m.Target, m.HeartbeatToken = "heartbeat", "", fmt.Sprint("hb", u, interval)
		}
		c, err := s.CreateMonitor(ctx, m)
		if err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	fast := mk(uid, 30, 30, "http")
	hb := mk(uid, 60, 0, "heartbeat")
	slow := mk(uid, 600, 5, "http")
	otherFast := mk(other, 30, 5, "http")
	if err := s.SetMonitorEnabled(ctx, hb, uid, false); err != nil {
		t.Fatal(err)
	}

	n, err := s.SetUserPlanMinInterval(ctx, uid, "free", 300)
	if err != nil || n != 2 {
		t.Fatalf("raised %d, %v", n, err)
	}
	if p, _ := s.GetUserPlan(ctx, uid); p != "free" {
		t.Fatalf("plan %q", p)
	}
	for id, want := range map[int64]int{fast: 300, hb: 300, slow: 600} {
		m, _ := s.GetMonitor(ctx, id, uid)
		if m.IntervalSecs != want {
			t.Errorf("monitor %d interval %d, want %d", id, m.IntervalSecs, want)
		}
	}
	if m, _ := s.GetMonitor(ctx, fast, uid); m.TimeoutSecs != 30 {
		t.Errorf("timeout changed to %d", m.TimeoutSecs)
	}
	if m, _ := s.GetMonitor(ctx, otherFast, other); m.IntervalSecs != 30 {
		t.Errorf("other user's monitor changed to %d", m.IntervalSecs)
	}
	if _, err := s.SetUserPlanMinInterval(ctx, 99999, "free", 300); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown user = %v", err)
	}
}
