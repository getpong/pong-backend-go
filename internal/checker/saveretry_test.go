package checker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// sqliteBusy is an error carrying SQLITE_BUSY, like the driver's.
type sqliteBusy struct{}

func (sqliteBusy) Error() string { return "database is locked (5) (SQLITE_BUSY)" }
func (sqliteBusy) Code() int     { return 5 }

// flakySaveStore fails SaveCheckResult with the scripted errors (one per
// call, in order; nil or an exhausted script means the fake store's normal
// save) and counts the calls.
type flakySaveStore struct {
	*fakeCheckerStore
	mu     sync.Mutex
	script []error
	calls  int
	always error // when set, every call fails with it
}

func (f *flakySaveStore) SaveCheckResult(ctx context.Context, id int64, r *model.CheckResult, decide func(store.MonitorCheckState) store.CheckStateUpdate) (store.MonitorCheckState, store.CheckStateUpdate, error) {
	f.mu.Lock()
	f.calls++
	err := f.always
	if err == nil && len(f.script) > 0 {
		err, f.script = f.script[0], f.script[1:]
	}
	f.mu.Unlock()
	if err != nil {
		return store.MonitorCheckState{}, store.CheckStateUpdate{}, err
	}
	return f.fakeCheckerStore.SaveCheckResult(ctx, id, r, decide)
}

func (f *flakySaveStore) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.calls
	f.calls = 0
	return n
}

// newRetryScheduler returns a scheduler on a flaky store whose pauses are
// recorded instead of slept (no wall clock).
func newRetryScheduler(t *testing.T, checker Checker) (*Scheduler, *flakySaveStore, *[]time.Duration) {
	t.Helper()
	fs := &flakySaveStore{fakeCheckerStore: newFakeStore(nil)}
	s := NewScheduler(fs, nil, checker, make(chan model.StateChangeEvent, 10), 1, 1)
	var pauses []time.Duration
	s.sleep = func(ctx context.Context, d time.Duration) bool {
		pauses = append(pauses, d)
		return ctx.Err() == nil
	}
	return s, fs, &pauses
}

func busyNotCommitted() error { return store.NotCommitted(sqliteBusy{}) }

// A result that hit a busy database is saved by a retry, once, and its
// state change still raises the alert.
func TestRunJobRetriesBusySave(t *testing.T) {
	s, fs, pauses := newRetryScheduler(t, staticChecker{"down"})
	fs.state[1] = store.MonitorCheckState{Status: "up"}
	fs.script = []error{busyNotCommitted(), busyNotCommitted()}

	s.runJob(context.Background(), 0, model.Monitor{ID: 1, Type: "http", Status: "up", ConfirmationCount: 1})

	if n := fs.callCount(); n != 3 {
		t.Fatalf("%d save attempts, want 3", n)
	}
	if fs.savedCount() != 1 {
		t.Fatalf("%d results saved, want exactly 1", fs.savedCount())
	}
	if len(*pauses) != 2 || (*pauses)[0] != defaultSaveRetryDelays[0] || (*pauses)[1] != defaultSaveRetryDelays[1] {
		t.Fatalf("pauses %v, want %v", *pauses, defaultSaveRetryDelays)
	}
	select {
	case ev := <-s.alertCh:
		if ev.OldStatus != "up" || ev.NewStatus != "down" {
			t.Fatalf("alert %s->%s", ev.OldStatus, ev.NewStatus)
		}
	default:
		t.Fatal("state change lost: no alert")
	}
}

// Errors that are not "busy before commit" are not retried: a plain error,
// a busy error that was not marked as not committed (e.g. from COMMIT, whose
// outcome is unknown: a retry could insert the result twice), a cancelled
// context.
func TestRunJobDoesNotRetryOtherErrors(t *testing.T) {
	for name, err := range map[string]error{
		"plain":            errors.New("disk I/O error"),
		"commit busy":      sqliteBusy{},
		"not committed IO": store.NotCommitted(errors.New("disk I/O error")),
		"cancelled":        store.NotCommitted(context.Canceled),
	} {
		t.Run(name, func(t *testing.T) {
			s, fs, pauses := newRetryScheduler(t, staticChecker{"down"})
			fs.script = []error{err}
			s.runJob(context.Background(), 0, model.Monitor{ID: 1, Type: "http", Status: "up", ConfirmationCount: 1})
			if n := fs.callCount(); n != 1 || len(*pauses) != 0 || fs.savedCount() != 0 {
				t.Fatalf("%d attempts, pauses %v, %d saved; want 1 attempt, no retry", n, *pauses, fs.savedCount())
			}
		})
	}
}

// When a result used all its retries, the database is failing for a lasting
// reason: later results get a single attempt (no extra load) until one is
// saved, then retries resume.
func TestRunJobStopsRetryingWhileDatabaseFails(t *testing.T) {
	s, fs, pauses := newRetryScheduler(t, staticChecker{"up"})
	fs.always = busyNotCommitted()
	m := model.Monitor{ID: 1, Type: "http", Status: "up", ConfirmationCount: 1}

	s.runJob(context.Background(), 0, m)
	if n := fs.callCount(); n != 1+len(defaultSaveRetryDelays) {
		t.Fatalf("first result: %d attempts, want %d", n, 1+len(defaultSaveRetryDelays))
	}
	if fs.savedCount() != 0 || !s.saveFailing.Load() {
		t.Fatal("exhausted result must be dropped and mark the database as failing")
	}
	*pauses = nil
	for range 3 {
		s.runJob(context.Background(), 0, m)
	}
	if n := fs.callCount(); n != 3 || len(*pauses) != 0 {
		t.Fatalf("while failing: %d attempts for 3 results, pauses %v; want one attempt each", n, *pauses)
	}

	fs.always = nil
	s.runJob(context.Background(), 0, m)
	if s.saveFailing.Load() || fs.savedCount() != 1 {
		t.Fatal("a successful save must clear the failing state")
	}
	fs.callCount()
	fs.script = []error{busyNotCommitted()}
	s.runJob(context.Background(), 0, m)
	if n := fs.callCount(); n != 2 || fs.savedCount() != 2 {
		t.Fatalf("after recovery: %d attempts, %d saved; want a retry again", n, fs.savedCount())
	}
}

// Shutdown during a retry pause: no further attempt, the job returns at
// once (the scheduler's stop bound is not extended).
func TestRunJobRetryStopsOnShutdown(t *testing.T) {
	s, fs, _ := newRetryScheduler(t, staticChecker{"up"})
	fs.always = busyNotCommitted()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.sleep = func(ctx context.Context, d time.Duration) bool {
		cancel() // shutdown begins during the pause
		<-ctx.Done()
		return false
	}
	s.runJob(ctx, 0, model.Monitor{ID: 1, Type: "http", Status: "up", ConfirmationCount: 1})
	if n := fs.callCount(); n != 1 {
		t.Fatalf("%d attempts, want 1 (no attempt after shutdown)", n)
	}
	if s.isInFlight(1) {
		t.Fatal("in-flight mark not released")
	}
}

// The real pause ends at once when ctx is done.
func TestSleepCtx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepCtx(ctx, time.Hour) {
		t.Fatal("sleepCtx on a done context reported a full wait")
	}
	if !sleepCtx(context.Background(), 0) {
		t.Fatal("zero pause")
	}
}
