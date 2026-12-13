package checker

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/store"
)

// fakeCheckerStore is an in-memory store.CheckerStore.
//
// GetDueMonitors returns the configured monitors that have not been marked
// yet, or all of them when alwaysDue is set (simulating monitors that stay due,
// e.g. a check that takes longer than the interval). Like the SQLite store it
// returns never-marked monitors first, then the least recently marked, and
// honours the limit.
type fakeCheckerStore struct {
	mu        sync.Mutex
	due       []model.Monitor
	alwaysDue bool
	markSeq   map[int64]int // monitor ID -> order in which it was last marked
	seq       int
	marked    []int64
	saved     []int64
	queries   int
	maxLimit  int // largest limit passed to GetDueMonitors; -1 after an unbounded one
	markErr   error
	state     map[int64]store.MonitorCheckState
	savedCond chan int64
}

func newFakeStore(due []model.Monitor) *fakeCheckerStore {
	return &fakeCheckerStore{
		due:     due,
		markSeq: make(map[int64]int),
		state:   make(map[int64]store.MonitorCheckState),
	}
}

func (f *fakeCheckerStore) GetDueMonitors(ctx context.Context, limit int) ([]model.Monitor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries++
	if f.maxLimit >= 0 { // -1 (sticky) once an unbounded query was made
		if limit <= 0 {
			f.maxLimit = -1
		} else if limit > f.maxLimit {
			f.maxLimit = limit
		}
	}
	var out []model.Monitor
	for _, m := range f.due {
		if _, marked := f.markSeq[m.ID]; marked && !f.alwaysDue {
			continue
		}
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool {
		si, oki := f.markSeq[out[i].ID]
		sj, okj := f.markSeq[out[j].ID]
		if oki != okj {
			return !oki // never marked first
		}
		return si < sj
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeCheckerStore) MarkMonitorChecked(ctx context.Context, id int64, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.markErr != nil {
		return f.markErr
	}
	f.seq++
	f.markSeq[id] = f.seq
	f.marked = append(f.marked, id)
	return nil
}

func (f *fakeCheckerStore) SaveCheckResult(ctx context.Context, monitorID int64, result *model.CheckResult, decide func(cur store.MonitorCheckState) store.CheckStateUpdate) (store.MonitorCheckState, store.CheckStateUpdate, error) {
	f.mu.Lock()
	cur := f.state[monitorID]
	upd := decide(cur)
	if !upd.Discard {
		f.state[monitorID] = store.MonitorCheckState{
			Status:            upd.Status,
			ConsecutiveFails:  upd.ConsecutiveFails,
			HeartbeatLastPing: cur.HeartbeatLastPing,
		}
		f.saved = append(f.saved, monitorID)
	}
	f.mu.Unlock()
	if f.savedCond != nil {
		f.savedCond <- monitorID
	}
	return cur, upd, nil
}

func (f *fakeCheckerStore) InsertCheckResult(ctx context.Context, cr *model.CheckResult) error {
	return nil
}
func (f *fakeCheckerStore) IncrementConsecutiveFails(ctx context.Context, monitorID int64) (int, error) {
	return 0, nil
}
func (f *fakeCheckerStore) ResetConsecutiveFails(ctx context.Context, monitorID int64) error {
	return nil
}
func (f *fakeCheckerStore) UpdateSSLExpiry(ctx context.Context, monitorID int64, expiryAt time.Time) error {
	return nil
}
func (f *fakeCheckerStore) DecryptMonitorAuth(m *model.Monitor) (string, error) { return "", nil }

func (f *fakeCheckerStore) markedIDs() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.marked...)
}

func (f *fakeCheckerStore) markedCount() int { return len(f.markedIDs()) }

func (f *fakeCheckerStore) savedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.saved)
}

// blockingChecker blocks every check until release is closed or receives a
// value (one value releases one check).
type blockingChecker struct {
	calls   atomic.Int32
	started chan int64
	release chan struct{}
}

func (b *blockingChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	b.calls.Add(1)
	if b.started != nil {
		b.started <- m.ID
	}
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return model.CheckResult{MonitorID: m.ID, Status: "up", CheckedAt: time.Now()}
}

// staticChecker returns a fixed status immediately.
type staticChecker struct{ status string }

func (c staticChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	return model.CheckResult{MonitorID: m.ID, Status: c.status, CheckedAt: time.Now()}
}

// sleepChecker takes the given duration per check.
type sleepChecker time.Duration

func (d sleepChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	select {
	case <-time.After(time.Duration(d)):
	case <-ctx.Done():
	}
	return model.CheckResult{MonitorID: m.ID, Status: "up", CheckedAt: time.Now()}
}

type panicChecker struct{}

func (panicChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	panic("boom")
}

func httpMonitors(n int) []model.Monitor {
	var ms []model.Monitor
	for i := 1; i <= n; i++ {
		ms = append(ms, model.Monitor{ID: int64(i), Type: "http", Status: "up"})
	}
	return ms
}

// newTestScheduler returns a scheduler with the given number of workers (not
// started; queue size 2*workers) and dispatch window.
func newTestScheduler(fs *fakeCheckerStore, c Checker, workers int, window time.Duration) *Scheduler {
	s := NewScheduler(fs, netguard.Strict(), c, make(chan model.StateChangeEvent, 10), workers, 1)
	s.dispatchWindow = window
	return s
}

// startWorkers runs n workers on s.jobs and returns a function that closes
// the queue and waits for them.
func startWorkers(ctx context.Context, s *Scheduler, n int) func() {
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() { defer wg.Done(); s.worker(ctx, i) }()
	}
	return func() { close(s.jobs); wg.Wait() }
}

// tickWithin runs tick and fails the test if it does not return within max.
// It returns how long tick took.
func tickWithin(t *testing.T, s *Scheduler, ctx context.Context, max time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	done := make(chan struct{})
	go func() {
		s.tick(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(max):
		t.Fatalf("tick did not return within %v", max)
	}
	return time.Since(start)
}

func TestNewSchedulerDispatchWindow(t *testing.T) {
	s := NewScheduler(newFakeStore(nil), netguard.Strict(), staticChecker{"up"}, nil, 20, 1)
	if s.dispatchWindow != 900*time.Millisecond {
		t.Errorf("1s tick: window = %v, want 900ms", s.dispatchWindow)
	}
	if cap(s.jobs) != 40 || cap(s.slots) != 40 {
		t.Errorf("queue = %d, slots = %d, want 40", cap(s.jobs), cap(s.slots))
	}
	s = NewScheduler(newFakeStore(nil), netguard.Strict(), staticChecker{"up"}, nil, 0, 5)
	if s.dispatchWindow != 4900*time.Millisecond {
		t.Errorf("5s tick: window = %v, want 4.9s", s.dispatchWindow)
	}
	if s.workerCount != 1 {
		t.Errorf("workerCount = %d, want 1", s.workerCount)
	}
}

func TestTickDoesNotDispatchInFlightMonitor(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fs := newFakeStore([]model.Monitor{{ID: 1, Type: "http", Status: "up"}})
	fs.alwaysDue = true
	fs.savedCond = make(chan int64, 10)
	bc := &blockingChecker{started: make(chan int64, 10), release: make(chan struct{})}
	s := newTestScheduler(fs, bc, 1, 50*time.Millisecond)
	stop := startWorkers(ctx, s, 1)

	// First tick dispatches; the worker blocks inside the check.
	tickWithin(t, s, ctx, 2*time.Second)
	select {
	case <-bc.started:
	case <-time.After(2 * time.Second):
		t.Fatal("check never started")
	}

	// The monitor is still reported due (check slower than the interval),
	// but must not be queued again while in flight.
	for range 5 {
		tickWithin(t, s, ctx, 2*time.Second)
	}
	if n := len(s.jobs); n != 0 {
		t.Fatalf("monitor queued again while in flight: %d jobs queued", n)
	}
	if n := fs.markedCount(); n != 1 {
		t.Fatalf("monitor marked %d times, want 1", n)
	}

	// Finish the check; the in-flight mark must be cleared.
	close(bc.release)
	select {
	case <-fs.savedCond:
	case <-time.After(2 * time.Second):
		t.Fatal("result never saved")
	}
	waitFor(t, func() bool { return !s.isInFlight(1) })

	// Now it can be dispatched again.
	tickWithin(t, s, ctx, 2*time.Second)
	select {
	case <-fs.savedCond:
	case <-time.After(2 * time.Second):
		t.Fatal("second check never ran")
	}
	if got := bc.calls.Load(); got != 2 {
		t.Fatalf("checker called %d times, want 2", got)
	}

	stop()
}

// TestTickRefillsQueueAsWorkersFreeUp checks that one tick keeps feeding the
// queue as slots free up, instead of dispatching only what fits in the queue.
func TestTickRefillsQueueAsWorkersFreeUp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const n = 7
	fs := newFakeStore(httpMonitors(n))
	bc := &blockingChecker{started: make(chan int64, n), release: make(chan struct{})}
	// 1 worker, queue of 2: at most 3 monitors are in the pipeline at once.
	s := newTestScheduler(fs, bc, 1, 5*time.Second)
	stop := startWorkers(ctx, s, 1)

	done := make(chan struct{})
	go func() { s.tick(ctx); close(done) }()

	// 1 running + 2 queued, then the tick waits for a slot.
	<-bc.started
	waitFor(t, func() bool { return fs.markedCount() == 3 })

	// Each finished check frees a slot that the same tick refills.
	for want := 4; want <= n; want++ {
		select {
		case <-done:
			t.Fatalf("tick returned after %d of %d dispatches", want-1, n)
		default:
		}
		bc.release <- struct{}{}
		<-bc.started
		waitFor(t, func() bool { return fs.markedCount() == want })
	}

	// All dispatched and the due set is exhausted: tick returns long before
	// the 5s window.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("tick did not return once every due monitor was dispatched")
	}
	close(bc.release)
	stop()

	if got := fs.markedIDs(); len(got) != n {
		t.Fatalf("marked %v, want %d monitors", got, n)
	}
	if fs.savedCount() != n {
		t.Fatalf("saved %d results, want %d", fs.savedCount(), n)
	}
}

// countingChecker runs inner and calls onCount with the number of checks
// completed so far after each one.
type countingChecker struct {
	inner   Checker
	n       atomic.Int64
	onCount func(n int64)
}

func (c *countingChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	r := c.inner.Check(ctx, m)
	c.onCount(c.n.Add(1))
	return r
}

// TestTickSustainedThroughput runs a real worker pool against a large backlog
// of always-due monitors with short checks: one tick must keep the workers
// fed while its window lasts, far beyond the queue size, reading the backlog
// in batches and longest-waiting first.
//
// It is driven by counts, not by how many checks fit in a wall-clock window
// (that depends on the machine): the window is far longer than the test, and
// the tick is stopped (its context cancelled) once the workers have completed
// target checks, 50 times the queue size. A tick that dispatched only what
// fits in the queue, or stopped refilling it, never gets there: it returns
// after a handful of dispatches and the count check fails.
func TestTickSustainedThroughput(t *testing.T) {
	workerCtx, cancelWorkers := context.WithCancel(context.Background())
	defer cancelWorkers()
	tickCtx, stopTick := context.WithCancel(context.Background())
	defer stopTick()

	const workers = 4
	fs := newFakeStore(httpMonitors(5000))
	fs.alwaysDue = true
	c := &countingChecker{inner: sleepChecker(time.Millisecond)}
	s := newTestScheduler(fs, c, workers, time.Hour)
	queue := cap(s.jobs)
	target := int64(50 * queue)
	c.onCount = func(n int64) {
		if n == target {
			stopTick()
		}
	}
	stop := startWorkers(workerCtx, s, workers)

	// Failure bound only: about 1 s locally under -race.
	tickWithin(t, s, tickCtx, time.Minute)
	stop()

	// target checks completed, so at least that many dispatched by one tick.
	dispatched := fs.markedCount()
	if int64(dispatched) < target || c.n.Load() < target {
		t.Fatalf("one tick dispatched only %d monitors (%d checked, queue %d), want >= %d: the queue was not refilled continuously",
			dispatched, c.n.Load(), queue, target)
	}
	// Batches, not the whole backlog: about one query per batch, each
	// limited to a batch plus the monitors in flight (queued or running).
	fs.mu.Lock()
	queries, maxLimit := fs.queries, fs.maxLimit
	fs.mu.Unlock()
	if maxQ := dispatched/s.dueBatch + 2; queries > maxQ {
		t.Fatalf("%d due queries for %d dispatches (batch %d), want <= %d", queries, dispatched, s.dueBatch, maxQ)
	}
	if maxL := s.dueBatch + queue + workers; maxLimit <= 0 || maxLimit > maxL {
		t.Fatalf("due query limit up to %d, want 1..%d (a batch, not the backlog)", maxLimit, maxL)
	}
	// Longest-waiting first: never-marked monitors are dispatched in order.
	for i, id := range fs.markedIDs() {
		if id != int64(i+1) {
			t.Fatalf("dispatch #%d was monitor %d, want %d", i, id, i+1)
		}
	}
}

// TestTickBoundedWhenWorkersStuck checks that tick returns at the end of the
// window when every worker is stuck, and that only monitors actually handed
// to the queue are marked.
func TestTickBoundedWhenWorkersStuck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fs := newFakeStore(httpMonitors(10))
	bc := &blockingChecker{started: make(chan int64, 10), release: make(chan struct{})}
	const window = 100 * time.Millisecond
	s := newTestScheduler(fs, bc, 1, window)
	stop := startWorkers(ctx, s, 1)

	took := tickWithin(t, s, ctx, 2*time.Second)
	if took < window {
		t.Fatalf("tick returned after %v, before the %v window with monitors still due", took, window)
	}
	<-bc.started

	// 1 running + 2 queued.
	marked := fs.markedIDs()
	if len(marked) != 3 {
		t.Fatalf("marked %v, want exactly the 3 dispatched monitors", marked)
	}
	for id := int64(1); id <= 3; id++ {
		if !s.isInFlight(id) {
			t.Fatalf("dispatched monitor %d not in flight", id)
		}
	}
	for id := int64(4); id <= 10; id++ {
		if s.isInFlight(id) {
			t.Fatalf("undispatched monitor %d left in flight", id)
		}
	}

	// Still stuck: the next tick is bounded too and marks nothing.
	tickWithin(t, s, ctx, 2*time.Second)
	if n := fs.markedCount(); n != 3 {
		t.Fatalf("marked %d monitors after second tick, want 3", n)
	}

	// Every marked monitor was actually sent: the worker runs exactly them.
	close(bc.release)
	stop()
	if got := bc.calls.Load(); got != 3 {
		t.Fatalf("checker ran %d times, want 3 (marked == sent)", got)
	}
}

func TestTickReturnsOnCancelWhileWaitingForSlot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fs := newFakeStore(httpMonitors(10))
	s := newTestScheduler(fs, staticChecker{"up"}, 1, time.Hour)

	// No workers: the queue fills after 2 dispatches and tick waits.
	done := make(chan struct{})
	go func() { s.tick(ctx); close(done) }()
	waitFor(t, func() bool { return fs.markedCount() == 2 })
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("tick did not return after cancel")
	}
	if n := s.inFlightCount(); n != 2 {
		t.Fatalf("in flight = %d, want only the 2 queued monitors", n)
	}
	if n := fs.markedCount(); n != 2 {
		t.Fatalf("marked = %d, want 2", n)
	}
}

func TestTickSkipsMonitorWhenMarkFails(t *testing.T) {
	ctx := context.Background()
	fs := newFakeStore([]model.Monitor{{ID: 7, Type: "http"}})
	fs.markErr = errors.New("database is locked")
	s := newTestScheduler(fs, &blockingChecker{release: make(chan struct{})}, 1, 50*time.Millisecond)

	tickWithin(t, s, ctx, 2*time.Second)
	if len(s.jobs) != 0 {
		t.Fatal("monitor dispatched although marking it failed")
	}
	if len(s.slots) != 0 {
		t.Fatal("queue slot not returned after failed mark")
	}
	if s.isInFlight(7) {
		t.Fatal("in-flight mark not released after failed mark")
	}

	fs.mu.Lock()
	fs.markErr = nil
	fs.mu.Unlock()
	tickWithin(t, s, ctx, 2*time.Second)
	if len(s.jobs) != 1 {
		t.Fatal("monitor not dispatched once marking succeeds")
	}
}

func TestRunJobReleasesInFlightOnPanicAndCancel(t *testing.T) {
	fs := newFakeStore(nil)
	s := newTestScheduler(fs, panicChecker{}, 1, time.Second)

	if !s.tryAcquire(3) {
		t.Fatal("acquire failed")
	}
	s.runJob(context.Background(), 0, model.Monitor{ID: 3, Type: "http"})
	if s.isInFlight(3) {
		t.Fatal("in-flight mark not released after panic")
	}

	// Early return on cancelled context.
	s.httpChecker = &blockingChecker{release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !s.tryAcquire(4) {
		t.Fatal("acquire failed")
	}
	s.runJob(ctx, 0, model.Monitor{ID: 4, Type: "http"})
	if s.isInFlight(4) {
		t.Fatal("in-flight mark not released after early return")
	}
	if fs.savedCount() != 0 {
		t.Fatal("result saved despite cancelled context")
	}
}

func TestNextCheckState(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(30 * time.Second)
	tests := []struct {
		name   string
		m      model.Monitor
		result string
		cur    store.MonitorCheckState
		want   store.CheckStateUpdate
	}{
		{"up resets fails", model.Monitor{ConfirmationCount: 3}, "up",
			store.MonitorCheckState{Status: "down", ConsecutiveFails: 5}, store.CheckStateUpdate{Status: "up"}},
		{"unconfirmed failure keeps current status", model.Monitor{ConfirmationCount: 3, Status: "unknown"}, "down",
			store.MonitorCheckState{Status: "up"}, store.CheckStateUpdate{Status: "up", ConsecutiveFails: 1}},
		{"confirmed failure uses fresh fail count", model.Monitor{ConfirmationCount: 3, ConsecutiveFails: 0}, "down",
			store.MonitorCheckState{Status: "up", ConsecutiveFails: 2}, store.CheckStateUpdate{Status: "down", ConsecutiveFails: 3}},
		{"fails reset in between are respected", model.Monitor{ConfirmationCount: 2, ConsecutiveFails: 1}, "down",
			store.MonitorCheckState{Status: "up", ConsecutiveFails: 0}, store.CheckStateUpdate{Status: "up", ConsecutiveFails: 1}},
		{"confirmation count below 1 means 1", model.Monitor{ConfirmationCount: 0}, "down",
			store.MonitorCheckState{Status: "up"}, store.CheckStateUpdate{Status: "down", ConsecutiveFails: 1}},
		{"heartbeat down superseded by newer ping", model.Monitor{Type: "heartbeat", HeartbeatLastPing: &t0, ConfirmationCount: 1}, "down",
			store.MonitorCheckState{Status: "up", HeartbeatLastPing: &t1}, store.CheckStateUpdate{Discard: true}},
		{"heartbeat down with same ping applies", model.Monitor{Type: "heartbeat", HeartbeatLastPing: &t0, ConfirmationCount: 1}, "down",
			store.MonitorCheckState{Status: "up", HeartbeatLastPing: &t0}, store.CheckStateUpdate{Status: "down", ConsecutiveFails: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := nextCheckState(tt.m, model.CheckResult{Status: tt.result}, tt.cur)
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestRunJobAlertsFromFreshState checks that the alert transition is computed
// from the monitor's current row, not from the dispatch snapshot.
func TestRunJobAlertsFromFreshState(t *testing.T) {
	ctx := context.Background()
	fs := newFakeStore(nil)
	s := newTestScheduler(fs, staticChecker{"up"}, 1, time.Second)

	// Snapshot says up, but the row was set down in between: an up result is
	// a down->up recovery.
	fs.state[1] = store.MonitorCheckState{Status: "down", ConsecutiveFails: 3}
	s.runJob(ctx, 0, model.Monitor{ID: 1, Type: "http", Status: "up", ConfirmationCount: 1})
	select {
	case ev := <-s.alertCh:
		if ev.OldStatus != "down" || ev.NewStatus != "up" {
			t.Fatalf("alert %s->%s, want down->up", ev.OldStatus, ev.NewStatus)
		}
	default:
		t.Fatal("no recovery alert")
	}
	if st := fs.state[1]; st.Status != "up" || st.ConsecutiveFails != 0 {
		t.Fatalf("state = %+v", st)
	}

	// Snapshot says down, row is already up: no alert.
	s.runJob(ctx, 0, model.Monitor{ID: 1, Type: "http", Status: "down", ConfirmationCount: 1})
	select {
	case ev := <-s.alertCh:
		t.Fatalf("unexpected alert %s->%s", ev.OldStatus, ev.NewStatus)
	default:
	}

	// Heartbeat: a ping arrived after the snapshot, so the overdue "down"
	// result is discarded and no alert fires.
	t0 := time.Now().Add(-2 * time.Minute)
	t1 := time.Now()
	fs.state[2] = store.MonitorCheckState{Status: "up", HeartbeatLastPing: &t1}
	s.runJob(ctx, 0, model.Monitor{ID: 2, Type: "heartbeat", Status: "up", IntervalSecs: 60, HeartbeatLastPing: &t0, ConfirmationCount: 1})
	if st := fs.state[2]; st.Status != "up" || st.ConsecutiveFails != 0 {
		t.Fatalf("heartbeat state overwritten: %+v", st)
	}
	select {
	case ev := <-s.alertCh:
		t.Fatalf("unexpected alert %s->%s", ev.OldStatus, ev.NewStatus)
	default:
	}
}

func TestEffectiveTimeout(t *testing.T) {
	tests := []struct {
		secs int
		want time.Duration
	}{
		{-100, DefaultCheckTimeout},
		{-1, DefaultCheckTimeout},
		{0, DefaultCheckTimeout},
		{1, time.Second},
		{30, 30 * time.Second},
		{60, 60 * time.Second},
		{61, MaxCheckTimeout},
		{86400, MaxCheckTimeout},
		{1 << 40, MaxCheckTimeout},
	}
	for _, tt := range tests {
		if got := effectiveTimeout(tt.secs); got != tt.want {
			t.Errorf("effectiveTimeout(%d) = %v, want %v", tt.secs, got, tt.want)
		}
	}
}

func (s *Scheduler) isInFlight(id int64) bool {
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	_, ok := s.inFlight[id]
	return ok
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(time.Millisecond)
	}
}
