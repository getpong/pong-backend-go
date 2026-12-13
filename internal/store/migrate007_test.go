package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// schemaObjects lists the indexes and tables of the database with their SQL,
// to compare an upgraded database with a fresh one.
func schemaObjects(t *testing.T, s *SQLiteStore) map[string]string {
	t.Helper()
	rows, err := s.db.Query(`SELECT name, COALESCE(sql, '') FROM sqlite_master
		WHERE type IN ('table', 'index') AND name NOT LIKE 'sqlite_%'`)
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
		out[name] = sql
	}
	return out
}

// Migration 007 drops the redundant (monitor_id) index of check_results on a
// database created before it (with data), keeps the data, leaves the same
// indexes as a fresh install, and is idempotent.
func TestDropRedundantIndexMigration(t *testing.T) {
	src := filepath.Join("..", "..", "migrations")
	old := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() >= "007" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		content := string(b)
		if strings.HasPrefix(e.Name(), "001") {
			content = withoutMigration009(t, content)
			// The baseline before this change had the index.
			const composite = "CREATE INDEX IF NOT EXISTS idx_check_results_checked_at"
			if !strings.Contains(content, composite) {
				t.Fatal("baseline has no composite index")
			}
			content = strings.Replace(content, composite,
				"CREATE INDEX IF NOT EXISTS idx_check_results_monitor_id ON check_results(monitor_id);\n"+composite, 1)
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
	if _, ok := schemaObjects(t, s)["idx_check_results_monitor_id"]; !ok {
		t.Fatal("old schema has no idx_check_results_monitor_id")
	}
	mons := pruneMonitors(t, s, 2)
	_, _ = seedPruneData(t, s, mons, 100, 10*24*time.Hour, 90)
	var before int
	s.db.QueryRow("SELECT COUNT(*) FROM check_results").Scan(&before)

	for i := 0; i < 2; i++ { // the second run must be a no-op
		if err := s.Migrate(src); err != nil {
			t.Fatalf("upgrade (run %d): %v", i+1, err)
		}
	}
	// The statement itself is idempotent too.
	b, err := os.ReadFile(filepath.Join(src, "007_drop_redundant_check_results_index.sql"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(string(b)); err != nil {
		t.Fatalf("re-running 007: %v", err)
	}

	upgraded := schemaObjects(t, s)
	if _, ok := upgraded["idx_check_results_monitor_id"]; ok {
		t.Fatal("idx_check_results_monitor_id still present")
	}
	var after int
	s.db.QueryRow("SELECT COUNT(*) FROM check_results").Scan(&after)
	if after != before || before == 0 {
		t.Fatalf("rows %d -> %d", before, after)
	}
	var integrity string
	if err := s.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity_check: %q, %v", integrity, err)
	}

	// Same tables and indexes as a fresh install.
	fresh := schemaObjects(t, newTestStore(t))
	for name := range fresh {
		if _, ok := upgraded[name]; !ok {
			t.Errorf("fresh install has %s, upgraded database does not", name)
		}
	}
	for name := range upgraded {
		if _, ok := fresh[name]; !ok {
			t.Errorf("upgraded database has %s, fresh install does not", name)
		}
	}

	// Lookups by monitor still use an index (the composite one), and
	// deleting a monitor still cascades to its results.
	for _, q := range []string{
		"SELECT COUNT(*) FROM check_results WHERE monitor_id = 1",
		"SELECT id FROM check_results WHERE monitor_id = 1 ORDER BY checked_at DESC LIMIT 10",
		"SELECT MIN(monitor_id) FROM check_results WHERE monitor_id > 0",
		"SELECT MAX(id) FROM check_results WHERE monitor_id = 1 AND checked_at < 'x'",
	} {
		var plan strings.Builder
		rows, err := s.db.Query("EXPLAIN QUERY PLAN " + q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id, parent, notused int
			var detail string
			rows.Scan(&id, &parent, &notused, &detail)
			plan.WriteString(detail + "; ")
		}
		rows.Close()
		if !strings.Contains(plan.String(), "idx_check_results_checked_at") {
			t.Errorf("%s: plan %q does not use the composite index", q, plan.String())
		}
	}
	if err := s.DeleteMonitor(context.Background(), mons[0], 1); err != nil {
		t.Fatal(err)
	}
	var orphans int
	s.db.QueryRow("SELECT COUNT(*) FROM check_results WHERE monitor_id = ?", mons[0]).Scan(&orphans)
	if orphans != 0 {
		t.Fatalf("%d results left for a deleted monitor", orphans)
	}
}
