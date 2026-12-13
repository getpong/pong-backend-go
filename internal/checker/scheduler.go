package checker

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/store"
)

// Scheduler periodically fetches due monitors and dispatches health checks
// across a pool of worker goroutines.
//
// Dispatch model: every tick, the scheduler feeds the job queue for up to
// dispatchWindow (slightly less than the tick interval), handing a monitor to
// the queue as soon as a slot frees up, so workers never idle while monitors
// are due. When the window ends, the monitors not yet dispatched are simply
// left due (their last_checked_at is untouched) and picked up by a later tick,
// longest-waiting first. The tick therefore never blocks for longer than the
// window, however slow the checks are.
type Scheduler struct {
	store            store.CheckerStore
	httpChecker      Checker
	sslChecker       Checker
	heartbeatChecker Checker
	portChecker      Checker
	dnsChecker       Checker
	alertCh          chan model.StateChangeEvent
	workerCount      int
	tickInterval     time.Duration
	done             chan struct{}

	// jobs is the work queue. slots holds one token per job that is queued
	// (or about to be queued): the dispatcher takes a token before sending
	// and a worker returns it when it receives the job. Since jobs and slots
	// have the same capacity, holding a token guarantees the send on jobs
	// never blocks, so a monitor can be marked as checked first and then sent
	// without the risk of it being left marked but unsent.
	jobs  chan model.Monitor
	slots chan struct{}

	// dispatchWindow bounds how long a tick keeps feeding the queue.
	dispatchWindow time.Duration
	// dueBatch is the number of due monitors fetched per query (plus the
	// number in flight, which may be returned again but are skipped).
	dueBatch int

	// inFlight holds the IDs of monitors that are queued or being checked.
	// A monitor is never dispatched again while its previous check is still
	// queued or running, so a slow target cannot pile up duplicate jobs.
	inFlightMu sync.Mutex
	inFlight   map[int64]struct{}

	// Rate limiting for the "scheduler saturated" warning (tick goroutine only).
	lastSaturationWarn time.Time
	saturatedTicks     int

	// Check result save retries (see saveResult). saveRetryDelays holds the
	// pause before each retry (its length is the number of retries); sleep
	// waits (tests replace it); saveFailing is set when a result exhausted
	// its retries and cleared by the next successful save: while it is set,
	// results get a single attempt.
	saveRetryDelays []time.Duration
	sleep           func(ctx context.Context, d time.Duration) bool
	saveFailing     atomic.Bool
}

// defaultSaveRetryDelays are the pauses before the retries of a check result
// that could not be saved because the database was busy (another connection
// held the write lock past busy_timeout, 5 s). Two retries: with busy_timeout
// per attempt a result is given up at most about 17 s after its first
// attempt began. Each pause gets up to 50% random jitter so busy workers do
// not retry in step.
var defaultSaveRetryDelays = []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond}

// saturationWarnEvery is the minimum interval between two "scheduler
// saturated" warnings. Saturated ticks are counted in between.
const saturationWarnEvery = 30 * time.Second

// maxDispatchMargin is the most a tick stops dispatching before the next tick
// is due, leaving time for the next due query.
const maxDispatchMargin = 100 * time.Millisecond

// NewScheduler creates a new Scheduler. It accepts an HTTP checker (used for
// "http" and "keyword" monitor types) and creates the SSL, heartbeat, port
// and DNS checkers internally; their outbound connections are checked by
// guard (nil is strict). The HTTP checker should be built on the same guard
// (NewHTTPChecker).
func NewScheduler(s store.CheckerStore, guard *netguard.Guard, checker Checker, alertCh chan model.StateChangeEvent, workerCount int, tickSeconds int) *Scheduler {
	if workerCount < 1 {
		workerCount = 1
	}
	if tickSeconds < 1 {
		tickSeconds = 1
	}
	tickInterval := time.Duration(tickSeconds) * time.Second
	queueSize := workerCount * 2
	return &Scheduler{
		store:            s,
		httpChecker:      checker,
		sslChecker:       &SSLChecker{Guard: guard},
		heartbeatChecker: &HeartbeatChecker{},
		portChecker:      &PortChecker{Guard: guard},
		dnsChecker:       &DNSChecker{Guard: guard},
		alertCh:          alertCh,
		workerCount:      workerCount,
		tickInterval:     tickInterval,
		done:             make(chan struct{}),
		jobs:             make(chan model.Monitor, queueSize),
		slots:            make(chan struct{}, queueSize),
		dispatchWindow:   tickInterval - min(tickInterval/10, maxDispatchMargin),
		dueBatch:         queueSize,
		inFlight:         make(map[int64]struct{}),
		saveRetryDelays:  defaultSaveRetryDelays,
		sleep:            sleepCtx,
	}
}

// sleepCtx waits for d plus up to 50% jitter, or until ctx is done. It
// reports whether the full wait elapsed.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d > 0 {
		d += rand.N(d/2 + 1)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Start begins the tick loop and worker pool. It blocks until ctx is cancelled.
func (s *Scheduler) Start(ctx context.Context) {
	var wg sync.WaitGroup

	// Start worker pool.
	for i := range s.workerCount {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			s.worker(ctx, id)
		}(i)
	}

	slog.Info("scheduler started", "workers", s.workerCount, "queue_size", cap(s.jobs), "tick_interval", s.tickInterval)

	ticker := time.NewTicker(s.tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("scheduler stopping: context cancelled")
			close(s.jobs)
			wg.Wait()
			close(s.done)
			return
		case <-ticker.C:
			s.tick(ctx)
		}
	}
}

// Done returns a channel that is closed when the scheduler has fully stopped.
func (s *Scheduler) Done() <-chan struct{} {
	return s.done
}

// tryAcquire marks a monitor as in flight. It returns false if a previous
// check of the same monitor is still queued or running.
func (s *Scheduler) tryAcquire(id int64) bool {
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	if _, busy := s.inFlight[id]; busy {
		return false
	}
	s.inFlight[id] = struct{}{}
	return true
}

// release clears the in-flight mark of a monitor.
func (s *Scheduler) release(id int64) {
	s.inFlightMu.Lock()
	delete(s.inFlight, id)
	s.inFlightMu.Unlock()
}

func (s *Scheduler) inFlightCount() int {
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	return len(s.inFlight)
}

// tick dispatches due monitors for at most dispatchWindow. It fetches the due
// monitors in batches, longest-waiting first, and hands each one to the queue
// as soon as a slot is free, so the queue is refilled as workers free up
// rather than once per tick. A batch is only fetched once the previous one
// has been dispatched, so a large backlog is never read in full.
//
// For each monitor: skip it if its previous check is still in flight; wait
// (bounded by the window) for a queue slot; mark it as checked; send it. If
// the window ends or ctx is cancelled while waiting, the monitor is released
// unmarked and stays due, like every monitor after it. tick is the only
// sender on jobs.
func (s *Scheduler) tick(ctx context.Context) {
	deadline := time.NewTimer(s.dispatchWindow)
	defer deadline.Stop()

	dispatched := 0
	for {
		// Monitors in flight may be returned again (still due) and are
		// skipped, so over-fetch by their number to get a full batch.
		limit := s.dueBatch + s.inFlightCount()
		monitors, err := s.store.GetDueMonitors(ctx, limit)
		if err != nil {
			if ctx.Err() == nil {
				slog.Error("failed to get due monitors", "error", err)
			}
			return
		}

		sent := 0
		for _, m := range monitors {
			if ctx.Err() != nil {
				return
			}

			// A previous check of this monitor is still queued or running.
			if !s.tryAcquire(m.ID) {
				slog.Debug("monitor check still in flight, skipping", "monitor_id", m.ID)
				continue
			}

			if !s.acquireSlot(ctx, deadline.C) {
				// Window over (or shutting down): this monitor and the rest
				// stay due for a later tick.
				s.release(m.ID)
				if ctx.Err() == nil {
					s.warnSaturated(dispatched)
				}
				return
			}

			// Mark as checked so the next due query does not return it while
			// the check is pending. Only last_checked_at is written.
			if err := s.store.MarkMonitorChecked(ctx, m.ID, time.Now()); err != nil {
				<-s.slots
				s.release(m.ID)
				slog.Error("failed to mark monitor as checked, skipping",
					"monitor_id", m.ID,
					"error", err,
				)
				continue
			}

			// Never blocks: we hold a slot token (see Scheduler.slots).
			s.jobs <- m
			sent++
			dispatched++
		}

		// Done when the due set is exhausted, or when a whole batch yielded
		// nothing to send (every mark failed): retrying now would spin.
		if len(monitors) < limit || sent == 0 {
			if dispatched > 0 {
				slog.Debug("dispatched monitors", "count", dispatched)
			}
			return
		}
	}
}

// acquireSlot takes a queue slot, waiting until one frees up, the window
// ends or ctx is cancelled. It reports whether a slot was taken.
func (s *Scheduler) acquireSlot(ctx context.Context, windowEnd <-chan time.Time) bool {
	// Prefer a free slot even if the window has just ended.
	select {
	case s.slots <- struct{}{}:
		return true
	default:
	}
	select {
	case s.slots <- struct{}{}:
		return true
	case <-windowEnd:
		return false
	case <-ctx.Done():
		return false
	}
}

// warnSaturated logs, at most once per saturationWarnEvery, that due monitors
// could not all be dispatched within a tick.
func (s *Scheduler) warnSaturated(dispatched int) {
	s.saturatedTicks++
	now := time.Now()
	if now.Sub(s.lastSaturationWarn) < saturationWarnEvery {
		return
	}
	slog.Warn("scheduler saturated: due monitors left for a later tick; checks are running late (consider more workers or longer intervals)",
		"dispatched_this_tick", dispatched,
		"saturated_ticks_since_last_warning", s.saturatedTicks,
		"workers", s.workerCount,
		"queue_size", cap(s.jobs),
	)
	s.lastSaturationWarn = now
	s.saturatedTicks = 0
}

// checkerFor returns the appropriate Checker for the given monitor type.
func (s *Scheduler) checkerFor(monitorType string) Checker {
	switch monitorType {
	case "ssl":
		return s.sslChecker
	case "heartbeat":
		return s.heartbeatChecker
	case "port":
		return s.portChecker
	case "dns":
		return s.dnsChecker
	default:
		// "http", "keyword" and any future types default to HTTP.
		return s.httpChecker
	}
}

func (s *Scheduler) worker(ctx context.Context, id int) {
	slog.Debug("worker started", "worker_id", id)

	for m := range s.jobs {
		<-s.slots // free the queue slot for the dispatcher
		s.runJob(ctx, id, m)
	}

	slog.Debug("worker stopped", "worker_id", id)
}

// runJob checks one monitor and persists the result. The monitor's in-flight
// mark is always cleared when runJob returns, including on early return or
// panic; a panic is recovered so that one bad check cannot kill the worker.
func (s *Scheduler) runJob(ctx context.Context, workerID int, m model.Monitor) {
	defer s.release(m.ID)
	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic while checking monitor",
				"worker_id", workerID,
				"monitor_id", m.ID,
				"panic", r,
			)
		}
	}()

	checker := s.checkerFor(m.Type)
	result := checker.Check(ctx, m)

	// Skip DB writes if context is cancelled (graceful shutdown).
	if ctx.Err() != nil {
		return
	}

	// For SSL monitors, extract and persist the certificate expiry date.
	if m.Type == "ssl" {
		if expiryAt, ok := parseSSLExpiry(result.Message); ok {
			if err := s.store.UpdateSSLExpiry(ctx, m.ID, expiryAt); err != nil {
				slog.Error("failed to update SSL expiry",
					"monitor_id", m.ID,
					"error", err,
				)
			}
		}
	}

	// Persist check result + monitor state update in a single transaction.
	// The new state is computed from the monitor's current row, not from the
	// snapshot m was dispatched with, so a heartbeat ping or other write that
	// landed in between is not overwritten.
	cur, upd, err := s.saveResult(ctx, m, &result)
	if err != nil {
		return // logged by saveResult
	}
	if upd.Discard {
		slog.Debug("check result superseded by a newer heartbeat ping, discarded", "monitor_id", m.ID)
		return
	}
	if result.Status == "down" && upd.Status != "down" {
		slog.Debug("failure not yet confirmed",
			"monitor_id", m.ID,
			"consecutive_fails", upd.ConsecutiveFails,
			"confirmation_count", m.ConfirmationCount,
		)
	}

	// Detect state change. Only fire alerts on transitions between "up" and "down".
	// Skip the initial transition from "unknown" — it's not a real state change.
	if cur.Status != upd.Status && cur.Status != "" && cur.Status != "unknown" {
		event := model.StateChangeEvent{
			Monitor:   m,
			OldStatus: cur.Status,
			NewStatus: upd.Status,
			Result:    result,
		}
		slog.Info("monitor state changed",
			"monitor_id", m.ID,
			"name", m.Name,
			"old_status", cur.Status,
			"new_status", upd.Status,
		)
		select {
		case s.alertCh <- event:
		default:
			slog.Warn("alert channel full, dropping state change event",
				"monitor_id", m.ID,
			)
		}
	}
}

// saveResult saves a check result with SaveCheckResult, retrying (see
// defaultSaveRetryDelays) when the database was busy and nothing was written
// (store.RetryableSaveError), so a single attempt cannot insert the result
// twice. A retry is made with the monitor still in flight, so no newer check
// of it is saved in between, and decide reads the monitor's state again.
//
// It does not retry once ctx is done (shutdown: the pause is cut short and no
// new attempt starts), on any other error (including a COMMIT error, whose
// outcome is unknown), or while saveFailing is set: when a result has used
// all its retries, the database is failing for a lasting reason, and results
// get one attempt each, as before retries existed, until one is saved.
//
// A result that is not saved is dropped: no row, no state change, no alert.
// The next check of the monitor (one interval later) sees the same condition
// and records it; with a confirmation count, the dropped failure is not
// counted.
func (s *Scheduler) saveResult(ctx context.Context, m model.Monitor, result *model.CheckResult) (store.MonitorCheckState, store.CheckStateUpdate, error) {
	decide := func(cur store.MonitorCheckState) store.CheckStateUpdate {
		return nextCheckState(m, *result, cur)
	}
	for attempt := 0; ; attempt++ {
		cur, upd, err := s.store.SaveCheckResult(ctx, m.ID, result, decide)
		if err == nil {
			if s.saveFailing.Swap(false) {
				slog.Info("check results are being saved again", "monitor_id", m.ID)
			}
			return cur, upd, nil
		}
		retryable := store.RetryableSaveError(err) && ctx.Err() == nil
		switch {
		case !retryable:
			if ctx.Err() == nil {
				slog.Error("failed to save check result, dropped",
					"monitor_id", m.ID,
					"attempts", attempt+1,
					"error", err,
				)
			}
			return cur, upd, err
		case s.saveFailing.Load():
			slog.Error("failed to save check result, dropped (database busy; not retried until a save succeeds)",
				"monitor_id", m.ID,
				"attempts", attempt+1,
				"error", err,
			)
			return cur, upd, err
		case attempt >= len(s.saveRetryDelays):
			s.saveFailing.Store(true)
			slog.Error("failed to save check result after retries, dropped; further results get one attempt until a save succeeds",
				"monitor_id", m.ID,
				"attempts", attempt+1,
				"error", err,
			)
			return cur, upd, err
		}
		slog.Warn("check result not saved (database busy), retrying",
			"monitor_id", m.ID,
			"attempt", attempt+1,
			"error", err,
		)
		if !s.sleep(ctx, s.saveRetryDelays[attempt]) {
			return cur, upd, err // shutting down
		}
	}
}

// nextCheckState applies a check result to the monitor's current state.
//
// Confirmation count: a "down" result increments consecutive_fails and only
// changes the status to "down" once consecutive_fails >= confirmation_count;
// any other result resets consecutive_fails and is applied immediately.
//
// Heartbeat: a "down" result computed from snapshot m is discarded when a
// newer ping has been recorded since (cur.HeartbeatLastPing after
// m.HeartbeatLastPing): the ping handler has already marked the monitor up.
func nextCheckState(m model.Monitor, result model.CheckResult, cur store.MonitorCheckState) store.CheckStateUpdate {
	if m.Type == "heartbeat" && result.Status == "down" && cur.HeartbeatLastPing != nil &&
		(m.HeartbeatLastPing == nil || cur.HeartbeatLastPing.After(*m.HeartbeatLastPing)) {
		return store.CheckStateUpdate{Discard: true}
	}

	if result.Status != "down" {
		return store.CheckStateUpdate{Status: result.Status, ConsecutiveFails: 0}
	}

	confirmationCount := max(m.ConfirmationCount, 1)
	fails := cur.ConsecutiveFails + 1
	status := "down"
	if fails < confirmationCount {
		status = cur.Status
	}
	return store.CheckStateUpdate{Status: status, ConsecutiveFails: fails}
}

// parseSSLExpiry extracts the certificate expiry time from an SSLChecker
// result message. The message format is "SSL_EXPIRY:<RFC3339> ...".
func parseSSLExpiry(msg string) (time.Time, bool) {
	const prefix = "SSL_EXPIRY:"
	if !strings.HasPrefix(msg, prefix) {
		return time.Time{}, false
	}
	rest := msg[len(prefix):]
	// The RFC3339 timestamp ends at the first space.
	if idx := strings.Index(rest, " "); idx != -1 {
		rest = rest[:idx]
	}
	t, err := time.Parse(time.RFC3339, rest)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}
