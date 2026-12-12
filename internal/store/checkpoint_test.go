package store

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// resultsInMainFile copies the database file alone (not its -wal) and counts the
// check results that copy holds: what survives if the WAL is lost.
func resultsInMainFile(t *testing.T, path string) int {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "copy.db")
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	in.Close()
	out.Close()
	c, err := NewSQLite(dst, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var n int
	if err := c.db.QueryRow("SELECT COUNT(*) FROM check_results").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// With synchronous=NORMAL a commit lives only in the WAL until a checkpoint
// (SQLite fsyncs the WAL, copies the frames into the database file, fsyncs
// it). Checkpoint moves committed rows into the database file; a reader that
// started before a commit holds that commit back without blocking the writer
// or the checkpoint, and the next checkpoint after it ends catches up.
// RunCheckpoints stops when its ctx is done.
func TestCheckpointMovesCommitsIntoDatabaseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ck.db")
	s, err := NewSQLite(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := s.Checkpoint(ctx); err != nil { // schema into the main file
		t.Fatal(err)
	}
	mons := pruneMonitors(t, s, 1)
	insert := func(n int) {
		for i := 0; i < n; i++ {
			if err := s.InsertCheckResult(ctx, &model.CheckResult{MonitorID: mons[0], Status: "up", Region: "default", CheckedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
	}

	insert(5)
	if n := resultsInMainFile(t, path); n != 0 {
		t.Fatalf("%d rows in the database file before any checkpoint (test assumption)", n)
	}
	frames, done, err := s.Checkpoint(ctx)
	if err != nil || frames == 0 || done != frames {
		t.Fatalf("checkpoint: %d of %d frames, %v", done, frames, err)
	}
	if n := resultsInMainFile(t, path); n != 5 {
		t.Fatalf("%d of 5 rows in the database file after the checkpoint", n)
	}

	// A long reader: its snapshot predates the next commits.
	reader, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ExecContext(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	var seen int
	if err := reader.QueryRowContext(ctx, "SELECT COUNT(*) FROM check_results").Scan(&seen); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	insert(5) // the writer is not blocked by the reader
	frames, done, err = s.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("writes and checkpoint took %v with a reader open", d)
	}
	if done >= frames {
		t.Errorf("checkpoint copied %d of %d frames past an open reader's snapshot", done, frames)
	}
	if _, err := reader.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatal(err)
	}
	reader.Close()
	if frames, done, err = s.Checkpoint(ctx); err != nil || done != frames {
		t.Fatalf("checkpoint after the reader: %d of %d frames, %v", done, frames, err)
	}
	if n := resultsInMainFile(t, path); n != 10 {
		t.Fatalf("%d of 10 rows in the database file", n)
	}

	// The loop checkpoints and stops with its ctx.
	insert(3)
	runCtx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { s.RunCheckpoints(runCtx, 10*time.Millisecond); close(stopped) }()
	deadline := time.Now().Add(5 * time.Second)
	for resultsInMainFile(t, path) != 13 {
		if time.Now().After(deadline) {
			t.Fatal("RunCheckpoints did not checkpoint")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("RunCheckpoints did not stop")
	}
}
