package checker

import (
	"context"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// blockingPrunerStore simulates a long prune: PruneCheckResults runs until
// ctx is canceled, as the SQLite store does between batches.
type blockingPrunerStore struct {
	started     chan struct{}
	alertLogs   atomic.Int32
	dailyUptime atomic.Int32
}

func (s *blockingPrunerStore) PruneCheckResults(ctx context.Context, retentionDays int) (int64, error) {
	close(s.started)
	<-ctx.Done()
	return 42, ctx.Err()
}

func (s *blockingPrunerStore) PruneAlertLogs(ctx context.Context, retentionDays int) (int64, error) {
	s.alertLogs.Add(1)
	return 0, nil
}

func (s *blockingPrunerStore) PruneDailyUptime(ctx context.Context, retentionDays int) (int64, error) {
	s.dailyUptime.Add(1)
	return 0, nil
}

// Shutdown during a long prune stops the pruner promptly and skips the
// remaining steps (the next start continues).
func TestPrunerStopsOnCancel(t *testing.T) {
	st := &blockingPrunerStore{started: make(chan struct{})}
	p := NewPruner(st, 90, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	go p.Start(ctx)
	select {
	case <-st.started:
	case <-time.After(5 * time.Second):
		t.Fatal("prune did not start")
	}
	cancel()
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("pruner did not stop after cancel")
	}
	if n := st.alertLogs.Load(); n != 0 {
		t.Fatalf("alert logs pruned %d times after cancel", n)
	}
	if n := st.dailyUptime.Load(); n != 0 {
		t.Fatalf("daily uptime pruned %d times after cancel", n)
	}
}

// countingPrunerStore records calls.
type countingPrunerStore struct{ calls atomic.Int32 }

func (s *countingPrunerStore) PruneCheckResults(context.Context, int) (int64, error) {
	s.calls.Add(1)
	return 0, nil
}

func (s *countingPrunerStore) PruneAlertLogs(context.Context, int) (int64, error) {
	s.calls.Add(1)
	return 0, nil
}

func (s *countingPrunerStore) PruneDailyUptime(context.Context, int) (int64, error) {
	s.calls.Add(1)
	return 0, nil
}

// A retention below 1 day disables pruning: nothing is deleted, and the
// pruner still stops on cancel.
func TestPrunerDisabledBelowOneDay(t *testing.T) {
	for _, days := range []int{0, -1} {
		st := &countingPrunerStore{}
		p := NewPruner(st, days, time.Millisecond)
		ctx, cancel := context.WithCancel(context.Background())
		go p.Start(ctx)
		time.Sleep(50 * time.Millisecond)
		cancel()
		select {
		case <-p.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("pruner did not stop")
		}
		if n := st.calls.Load(); n != 0 {
			t.Errorf("retention %d: %d prune calls", days, n)
		}
	}
}

// recordingPrunerStore records the order of the prune steps.
type recordingPrunerStore struct {
	mu    sync.Mutex
	steps []string
	days  []int
}

func (s *recordingPrunerStore) record(step string, days int) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.steps = append(s.steps, step)
	s.days = append(s.days, days)
	return 0, nil
}

func (s *recordingPrunerStore) PruneCheckResults(_ context.Context, d int) (int64, error) {
	return s.record("check_results", d)
}

func (s *recordingPrunerStore) PruneAlertLogs(_ context.Context, d int) (int64, error) {
	return s.record("alert_log", d)
}

func (s *recordingPrunerStore) PruneDailyUptime(_ context.Context, d int) (int64, error) {
	return s.record("daily_uptime", d)
}

// Each run prunes check results, alert logs, then the daily uptime rollup,
// with the configured retention (the store keeps the rollup longer).
func TestPrunerPrunesDailyUptime(t *testing.T) {
	st := &recordingPrunerStore{}
	p := NewPruner(st, 30, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	go p.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		st.mu.Lock()
		n := len(st.steps)
		st.mu.Unlock()
		if n == 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-p.Done()
	st.mu.Lock()
	defer st.mu.Unlock()
	if want := []string{"check_results", "alert_log", "daily_uptime"}; !reflect.DeepEqual(st.steps, want) {
		t.Fatalf("steps %v, want %v", st.steps, want)
	}
	if !reflect.DeepEqual(st.days, []int{30, 30, 30}) {
		t.Fatalf("retention %v", st.days)
	}
}
