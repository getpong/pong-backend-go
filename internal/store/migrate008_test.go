package store

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// schemaWithTriggers lists tables, indexes and triggers with their SQL.
func schemaWithTriggers(t *testing.T, s *SQLiteStore) map[string]string {
	t.Helper()
	rows, err := s.db.Query(`SELECT type || ' ' || name, COALESCE(sql, '') FROM sqlite_master
		WHERE type IN ('table', 'index', 'trigger') AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, sql string
		if err := rows.Scan(&name, &sql); err != nil {
			t.Fatal(err)
		}
		out[name] = strings.Join(strings.Fields(sql), " ")
	}
	return out
}

// preRollupMigrations writes the migrations as they were before 008 (the
// baseline without the daily_uptime table and trigger) to a directory.
func preRollupMigrations(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "migrations")
	old := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() >= "008" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		content := string(b)
		if strings.HasPrefix(e.Name(), "001") {
			content = withoutMigration009(t, content)
			start := strings.Index(content, "-- Daily uptime rollup")
			end := strings.Index(content, "END;\n")
			if start < 0 || end < start {
				t.Fatal("baseline has no daily uptime block")
			}
			content = content[:start] + content[end+len("END;\n"):]
			if strings.Contains(content, "daily_uptime") {
				t.Fatal("daily_uptime left in the old baseline")
			}
		}
		if err := os.WriteFile(filepath.Join(old, e.Name()), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return old
}

// Migration 008 on a database created by the previous schema, with data:
// an interrupted run leaves nothing behind, the upgrade backfills the rollup
// from the existing results (skipping orphans), is idempotent, the trigger
// works afterwards, and the schema equals a fresh install's.
func TestDailyUptimeMigration(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join("..", "..", "migrations")
	s, err := NewSQLite(filepath.Join(t.TempDir(), "old.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(preRollupMigrations(t)); err != nil {
		t.Fatal(err)
	}
	if _, ok := schemaWithTriggers(t, s)["table daily_uptime"]; ok {
		t.Fatal("old schema already has daily_uptime")
	}

	// Data written by the previous version (no trigger yet).
	f := &rollupFixture{s: s}
	if f.uid, err = s.EnsureUser(ctx, "auth0|old", "old@example.com"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: f.uid, Name: "m", Type: "http", Target: "https://example.com/",
			IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1})
		if err != nil {
			t.Fatal(err)
		}
		f.mons = append(f.mons, m.ID)
	}
	f.seed(t, f.mons[:2], 100, 6)
	// An orphan result, as a database written with foreign keys off can hold.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO check_results (monitor_id, status, checked_at) VALUES (424242, 'up', ?)`,
		time.Now().UTC().Format(timeFormat)); err != nil {
		t.Fatal(err)
	}
	conn.ExecContext(ctx, "PRAGMA foreign_keys = ON")
	conn.Close()
	raw := rawDaily(t, s)

	// An upgrade interrupted before its commit (killed, power loss) is
	// rolled back as a whole: nothing recorded, no table, no trigger.
	sql008, err := os.ReadFile(filepath.Join(src, "008_daily_uptime.sql"))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(string(sql008)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	sch := schemaWithTriggers(t, s)
	if _, ok := sch["table daily_uptime"]; ok {
		t.Fatal("rolled-back upgrade left the table")
	}
	if _, ok := sch["trigger check_results_daily_uptime"]; ok {
		t.Fatal("rolled-back upgrade left the trigger")
	}

	for i := 0; i < 2; i++ { // the second run is a no-op
		if err := s.Migrate(src); err != nil {
			t.Fatalf("upgrade (run %d): %v", i+1, err)
		}
	}
	var applied int
	s.db.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE filename = '008_daily_uptime.sql'").Scan(&applied)
	if applied != 1 {
		t.Fatalf("008 recorded %d times", applied)
	}
	roll := rollupRows(t, s)
	for k, c := range raw {
		if k.monitorID == 424242 {
			if _, ok := roll[k]; ok {
				t.Fatal("orphan result backfilled")
			}
			continue
		}
		if roll[k] != c {
			t.Errorf("monitor %d day %s: backfilled %+v, raw %+v", k.monitorID, k.day, roll[k], c)
		}
	}
	if len(roll) != len(raw)-1 || len(roll) < 100 {
		t.Fatalf("%d rollup rows for %d raw groups", len(roll), len(raw))
	}
	if _, err := s.db.Exec("DELETE FROM check_results WHERE monitor_id = 424242"); err != nil {
		t.Fatal(err)
	}

	// Running the statements again changes nothing.
	if _, err := s.db.Exec(string(sql008)); err != nil {
		t.Fatalf("re-running 008: %v", err)
	}
	if again := rollupRows(t, s); !reflect.DeepEqual(again, roll) {
		t.Fatal("re-running 008 changed the rollup")
	}

	// The trigger maintains it from now on, on every path.
	f.seed(t, f.mons, 2, 7)
	assertRollupMatchesRaw(t, s)
	var integrity string
	if err := s.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity_check: %q, %v", integrity, err)
	}
	var fkViolations int
	rows, err := s.db.Query("PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		fkViolations++
	}
	rows.Close()
	if fkViolations != 0 {
		t.Fatalf("%d foreign key violations", fkViolations)
	}

	// Same tables, indexes and triggers, with the same SQL, as a fresh
	// install (which runs only the baseline).
	upgraded := schemaWithTriggers(t, s)
	fresh := schemaWithTriggers(t, newTestStore(t))
	if !reflect.DeepEqual(upgraded, fresh) {
		for name, sql := range fresh {
			if upgraded[name] != sql {
				t.Errorf("%s:\n fresh    %q\n upgraded %q", name, sql, upgraded[name])
			}
		}
		for name := range upgraded {
			if _, ok := fresh[name]; !ok {
				t.Errorf("upgraded database has %s, fresh install does not", name)
			}
		}
	}
}
