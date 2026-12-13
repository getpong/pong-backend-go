package api

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// hbErrStore fails the heartbeat lookup or the write with a storage error.
type hbErrStore struct {
	store.APIStore
	lookupErr, writeErr error
	writes              int
}

func (f *hbErrStore) GetMonitorByHeartbeatToken(_ context.Context, token string) (*model.Monitor, error) {
	if f.lookupErr != nil {
		return nil, f.lookupErr
	}
	return &model.Monitor{ID: 1, Type: "heartbeat", HeartbeatToken: token}, nil
}

func (f *hbErrStore) RecordHeartbeatPing(context.Context, string) (int64, error) {
	f.writes++
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return 1, nil
}

func ping(h *HeartbeatHandler, token string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat/"+token, nil)
	r.SetPathValue("token", token)
	h.Ping(rec, r)
	return rec
}

// Only an unknown token is a 404; a storage error on the lookup or on the
// write is a retriable 503 with Retry-After.
func TestHeartbeatStorageErrorIsRetriable(t *testing.T) {
	busy := errors.New("database is locked (5) (SQLITE_BUSY)")
	cases := []struct {
		name              string
		lookupErr, wrErr  error
		wantCode, wantWrs int
	}{
		{"unknown token", store.ErrMonitorNotFound, nil, http.StatusNotFound, 0},
		{"lookup fails", busy, nil, http.StatusServiceUnavailable, 0},
		{"write fails", nil, busy, http.StatusServiceUnavailable, 1},
		{"deleted between lookup and write", nil, store.ErrMonitorNotFound, http.StatusNotFound, 1},
		{"recorded", nil, nil, http.StatusOK, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := &hbErrStore{lookupErr: c.lookupErr, writeErr: c.wrErr}
			rec := ping(NewHeartbeatHandler(fs), "hb-token-123")
			if rec.Code != c.wantCode || fs.writes != c.wantWrs {
				t.Fatalf("status %d, writes %d (%s); want %d, %d", rec.Code, fs.writes, rec.Body.String(), c.wantCode, c.wantWrs)
			}
			ra := rec.Header().Get("Retry-After")
			if (c.wantCode == http.StatusServiceUnavailable) != (ra != "") {
				t.Fatalf("Retry-After %q with status %d", ra, rec.Code)
			}
		})
	}
}

// With the real store: a ping while another connection holds the write lock
// past busy_timeout answers 503 and writes nothing; once the lock is gone the
// same ping is recorded in full (status, fails, last ping, one check result).
func TestHeartbeatPingWithLockedDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "hb.db")
	// One connection, so the short busy_timeout set below stays in force.
	s, err := store.NewSQLiteWithOptions(path, "", store.Options{MaxOpenConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(filepath.Join(repoRoot, "migrations")); err != nil {
		t.Fatal(err)
	}
	uid, err := s.EnsureUser(ctx, "auth0|hb", "hb@example.com")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "job", Type: "heartbeat", HeartbeatToken: "hb-locked-token",
		IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE monitors SET status = 'down', consecutive_fails = 3 WHERE id = ?", m.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("PRAGMA busy_timeout = 20"); err != nil {
		t.Fatal(err)
	}

	// Another process (here another pool) holds the write lock.
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	locker, err := other.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := locker.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}

	h := NewHeartbeatHandler(s)
	rec := ping(h, "hb-locked-token")
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("locked: status %d, Retry-After %q (%s); want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if _, err := locker.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	locker.Close()

	state := func() (status string, fails, results int, pinged bool) {
		var last sql.NullString
		if err := s.DB().QueryRow("SELECT status, consecutive_fails, heartbeat_last_ping FROM monitors WHERE id = ?", m.ID).
			Scan(&status, &fails, &last); err != nil {
			t.Fatal(err)
		}
		if err := s.DB().QueryRow("SELECT COUNT(*) FROM check_results WHERE monitor_id = ?", m.ID).Scan(&results); err != nil {
			t.Fatal(err)
		}
		return status, fails, results, last.Valid
	}
	if st, f, n, p := state(); st != "down" || f != 3 || n != 0 || p {
		t.Fatalf("after the refused ping: status %q fails %d results %d pinged %v; want nothing written", st, f, n, p)
	}

	if rec := ping(h, "hb-locked-token"); rec.Code != http.StatusOK {
		t.Fatalf("unlocked: status %d (%s)", rec.Code, rec.Body.String())
	}
	if st, f, n, p := state(); st != "up" || f != 0 || n != 1 || !p {
		t.Fatalf("after the ping: status %q fails %d results %d pinged %v", st, f, n, p)
	}
	if rec := ping(h, "no-such-token"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown token: status %d", rec.Code)
	}
}

// deletingStore deletes the monitor right after the token lookup, as a user
// deleting it during a ping would.
type deletingStore struct {
	*store.SQLiteStore
	uid int64
}

func (d deletingStore) GetMonitorByHeartbeatToken(ctx context.Context, token string) (*model.Monitor, error) {
	m, err := d.SQLiteStore.GetMonitorByHeartbeatToken(ctx, token)
	if err == nil {
		if err := d.DeleteMonitor(ctx, m.ID, d.uid); err != nil {
			return nil, err
		}
	}
	return m, err
}

// A monitor deleted between the lookup and the write: 404, not 503.
func TestHeartbeatMonitorDeletedDuringPing(t *testing.T) {
	ctx := context.Background()
	s, err := store.NewSQLite(filepath.Join(t.TempDir(), "hb.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(filepath.Join(repoRoot, "migrations")); err != nil {
		t.Fatal(err)
	}
	uid, err := s.EnsureUser(ctx, "auth0|hbdel", "hbdel@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMonitor(ctx, &model.Monitor{UserID: uid, Name: "job", Type: "heartbeat", HeartbeatToken: "hb-deleted-token",
		IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordHeartbeatPing(ctx, "no-such-token"); !errors.Is(err, store.ErrMonitorNotFound) {
		t.Fatalf("unknown token: %v, want ErrMonitorNotFound", err)
	}
	rec := ping(NewHeartbeatHandler(deletingStore{SQLiteStore: s, uid: uid}), "hb-deleted-token")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d (%s), want 404", rec.Code, rec.Body.String())
	}
}

// A ping whose client went away is logged below Error level.
func TestHeartbeatCancelledRequestNotLoggedAsError(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	h := NewHeartbeatHandler(&hbErrStore{writeErr: context.Canceled})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/heartbeat/hb-token-123", nil).WithContext(ctx)
	r.SetPathValue("token", "hb-token-123")
	h.Ping(rec, r)
	if strings.Contains(buf.String(), "level=ERROR") || !strings.Contains(buf.String(), "request cancelled") {
		t.Fatalf("log:\n%s", buf.String())
	}
	buf.Reset()
	ping(NewHeartbeatHandler(&hbErrStore{writeErr: errors.New("disk I/O error")}), "hb-token-123")
	if !strings.Contains(buf.String(), "level=ERROR") {
		t.Fatalf("a real storage error must be logged as an error:\n%s", buf.String())
	}
	// The token is never logged, not even a prefix: the monitor id when the
	// lookup found it, nothing about the monitor otherwise.
	if !strings.Contains(buf.String(), "monitor_id=1") || strings.Contains(buf.String(), "hb-tok") {
		t.Fatalf("write failure log must name monitor_id and not the token:\n%s", buf.String())
	}
	buf.Reset()
	ping(NewHeartbeatHandler(&hbErrStore{lookupErr: errors.New("disk I/O error")}), "hb-token-123")
	if !strings.Contains(buf.String(), "level=ERROR") || strings.Contains(buf.String(), "monitor_id") || strings.Contains(buf.String(), "hb-tok") {
		t.Fatalf("lookup failure log must carry neither a monitor id nor the token:\n%s", buf.String())
	}
}
