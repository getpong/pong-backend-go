package store

import (
	"context"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// A history reset deletes the monitor's alert log except its deferred
// alerts (they still go out in a summary); a summary reads the monitor's
// state from the monitor (here: unknown after the reset, then paused), never
// from the deferred rows; deleting the monitor takes its rows with it.
func TestDeferredAlertsResetAndMonitorState(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	uid, err := s.EnsureUser(ctx, "auth0|deferred", "deferred@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "api", Type: "http", Target: "https://example.com/",
		IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: uid, Type: "email", Value: "a@example.com", Name: "a"}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, st := range []string{model.AlertStatusSent, model.AlertStatusDeferred, model.AlertStatusDeferred} {
		// The deferred rows say "down"; the monitor is up.
		if err := s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: m.ID, AlertContactID: c.ID, Type: "down", Status: st, Channel: "email", SentAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec("UPDATE monitors SET status = 'up' WHERE id = ?", m.ID); err != nil {
		t.Fatal(err)
	}
	b, err := s.GetDeferredAlerts(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Monitors[0]; !got.Exists || got.Status != "up" || !got.Enabled || got.Name != "api" || got.Count != 2 {
		t.Fatalf("entry %+v, want the monitor's own state (up)", got)
	}

	if err := s.ResetMonitorHistory(ctx, m.ID, uid); err != nil {
		t.Fatal(err)
	}
	var sent, deferred int
	s.db.QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = 'sent'").Scan(&sent)
	s.db.QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = 'deferred'").Scan(&deferred)
	if sent != 0 || deferred != 2 {
		t.Fatalf("after reset: %d sent, %d deferred; want 0, 2", sent, deferred)
	}
	if _, err := s.db.Exec("UPDATE monitors SET enabled = 0 WHERE id = ?", m.ID); err != nil {
		t.Fatal(err)
	}
	b, err = s.GetDeferredAlerts(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Monitors[0]; got.Status != "unknown" || got.Enabled || got.Message != "" {
		t.Fatalf("entry after reset and pause %+v", got)
	}

	if err := s.DeleteMonitor(ctx, m.ID, uid); err != nil {
		t.Fatal(err)
	}
	if b, err = s.GetDeferredAlerts(ctx, c.ID, 10); err != nil || len(b.Monitors) != 0 {
		t.Fatalf("after delete: %+v %v", b, err)
	}
}

// A summary shows only the contact owner's monitors: a deferred row linking
// a contact to another account's monitor shows as a deleted monitor.
func TestDeferredAlertsOnlyOwnersMonitors(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	owner, err := s.EnsureUser(ctx, "auth0|owner", "owner@example.com")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.EnsureUser(ctx, "auth0|other", "other@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: other, Name: "secret", Type: "http", Target: "https://other.example.com/",
		IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: owner, Type: "email", Value: "a@example.com", Name: "a"}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: m.ID, AlertContactID: c.ID, Type: "down", Status: model.AlertStatusDeferred, Channel: "email", SentAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	b, err := s.GetDeferredAlerts(ctx, c.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Monitors[0]; got.Exists || got.Name != "" || got.Target != "" {
		t.Fatalf("entry %+v shows another account's monitor", got)
	}
}
