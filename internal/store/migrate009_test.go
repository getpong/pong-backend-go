package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// migration009Baseline maps what migration 009 added to 001_init.sql to the
// text before it.
var migration009Baseline = [][2]string{
	{"    sent_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),\n    status TEXT NOT NULL DEFAULT 'unknown',\n    detail TEXT NOT NULL DEFAULT '',\n    channel TEXT NOT NULL DEFAULT '',\n",
		"    sent_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),\n"},
	{"CREATE INDEX IF NOT EXISTS idx_alert_log_contact_sent ON alert_log(alert_contact_id, sent_at);\n", ""},
	{"CREATE INDEX IF NOT EXISTS idx_alert_log_deferred ON alert_log(alert_contact_id, monitor_id) WHERE status = 'deferred';\n", ""},
}

// withoutMigration009 returns the baseline content as it was before
// migration 009, for tests that build a database of an older version.
func withoutMigration009(t *testing.T, content string) string {
	t.Helper()
	for _, r := range migration009Baseline {
		if strings.Count(content, r[0]) != 1 {
			t.Fatalf("baseline does not have %q exactly once", r[0])
		}
		content = strings.Replace(content, r[0], r[1], 1)
	}
	return content
}

// Migration 009 on a database of the previous version: existing alert log
// rows get status 'unknown' (they recorded failed deliveries too), the
// schema equals a fresh install's, and new rows record their outcome.
func TestAlertLogStatusMigration(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join("..", "..", "migrations")
	old := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() >= "009" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		content := string(b)
		if strings.HasPrefix(e.Name(), "001") {
			content = withoutMigration009(t, content)
		}
		if err := os.WriteFile(filepath.Join(old, e.Name()), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewSQLite(filepath.Join(t.TempDir(), "old.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(old); err != nil {
		t.Fatal(err)
	}
	uid, err := s.EnsureUser(ctx, "auth0|old", "old@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "m", Type: "http", Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5})
	if err != nil {
		t.Fatal(err)
	}
	ac, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: uid, Type: "email", Value: "a@example.com", Name: "a"}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	// A row as the previous version wrote it (no outcome).
	if _, err := s.db.Exec("INSERT INTO alert_log (monitor_id, alert_contact_id, type, message, sent_at) VALUES (?, ?, 'down', 'old', ?)",
		m.ID, ac.ID, time.Now().UTC().Format(timeFormat)); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ { // the second run is a no-op
		if err := s.Migrate(src); err != nil {
			t.Fatalf("upgrade (run %d): %v", i+1, err)
		}
	}
	var status, detail string
	if err := s.db.QueryRow("SELECT status, detail FROM alert_log WHERE message = 'old'").Scan(&status, &detail); err != nil {
		t.Fatal(err)
	}
	if status != model.AlertStatusUnknown || detail != "" {
		t.Fatalf("old row: status %q detail %q, want unknown and empty", status, detail)
	}
	// Old rows are not counted as sent.
	if n, _, err := s.CountAlertEmailsSentSince(ctx, ac.ID, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("count after upgrade = %d, %v; want 0", n, err)
	}

	upgraded := schemaWithTriggers(t, s)
	fresh := schemaWithTriggers(t, newTestStore(t))
	for _, name := range []string{"table alert_log", "index idx_alert_log_contact_sent", "index idx_alert_log_deferred"} {
		if upgraded[name] == "" || upgraded[name] != fresh[name] {
			t.Errorf("%s:\n fresh    %q\n upgraded %q", name, fresh[name], upgraded[name])
		}
	}
}

// The alert log records each outcome, and only "sent" rows of the contact
// inside the window count towards the email cap.
func TestCountAlertEmailsSentSince(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	uid, err := s.EnsureUser(ctx, "auth0|cap", "cap@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "m", Type: "http", Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5})
	if err != nil {
		t.Fatal(err)
	}
	var contacts []int64
	for _, v := range []string{"a@example.com", "b@example.com"} {
		ac, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: uid, Type: "email", Value: v, Name: "c"}, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		contacts = append(contacts, ac.ID)
	}
	now := time.Now().UTC().Truncate(time.Second)
	since := now.Add(-time.Hour)
	rows := []struct {
		contact int64
		status  string
		at      time.Time
	}{
		{contacts[0], model.AlertStatusSent, since},                  // at the window's start: outside
		{contacts[0], model.AlertStatusSent, since.Add(time.Second)}, // oldest inside
		{contacts[0], model.AlertStatusSent, now},
		{contacts[0], model.AlertStatusFailed, now},
		{contacts[0], model.AlertStatusDeferred, now},
		{contacts[0], model.AlertStatusSummarized, now},
		{contacts[0], model.AlertStatusRefused, now},
		{contacts[0], "", now}, // stored as unknown
		{contacts[1], model.AlertStatusSent, now},
	}
	for _, r := range rows {
		if err := s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: m.ID, AlertContactID: r.contact, Type: "down", Status: r.status, Detail: "d", Channel: "email", SentAt: r.at}); err != nil {
			t.Fatal(err)
		}
	}
	// The contact's alerts while it was a webhook contact do not count.
	if err := s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: m.ID, AlertContactID: contacts[0], Type: "down", Status: model.AlertStatusSent, Channel: "webhook", SentAt: now}); err != nil {
		t.Fatal(err)
	}
	n, oldest, err := s.CountAlertEmailsSentSince(ctx, contacts[0], since)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || !oldest.Equal(since.Add(time.Second)) {
		t.Fatalf("count %d oldest %v; want 2, %v", n, oldest, since.Add(time.Second))
	}
	var unknown int
	s.db.QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = 'unknown'").Scan(&unknown)
	if unknown != 1 {
		t.Fatalf("%d unknown rows, want 1", unknown)
	}
	if n, oldest, err := s.CountAlertEmailsSentSince(ctx, contacts[1]+100, since); err != nil || n != 0 || !oldest.IsZero() {
		t.Fatalf("no rows: %d %v %v", n, oldest, err)
	}
}
