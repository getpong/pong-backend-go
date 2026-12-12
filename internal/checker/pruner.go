package checker

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/getpong/pong-backend-go/internal/store"
)

// Pruner periodically deletes old check results and alert logs.
type Pruner struct {
	store         store.PrunerStore
	retentionDays int
	interval      time.Duration
	done          chan struct{}
}

// NewPruner creates a pruner that runs every interval and deletes data older than retentionDays.
func NewPruner(s store.PrunerStore, retentionDays int, interval time.Duration) *Pruner {
	return &Pruner{
		store:         s,
		retentionDays: retentionDays,
		interval:      interval,
		done:          make(chan struct{}),
	}
}

// Start runs the pruning loop. It blocks until ctx is cancelled. A
// retention below 1 day disables pruning (data is kept forever).
func (p *Pruner) Start(ctx context.Context) {
	defer close(p.done)
	if p.retentionDays < 1 {
		slog.Warn("pruning disabled (RETENTION_DAYS < 1): check results and alert logs are kept forever")
		<-ctx.Done()
		return
	}
	slog.Info("pruner started", "retention_days", p.retentionDays, "interval", p.interval)

	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	// Run once at startup.
	p.prune(ctx)

	for {
		select {
		case <-ctx.Done():
			slog.Info("pruner stopping")
			return
		case <-ticker.C:
			p.prune(ctx)
		}
	}
}

// Done returns a channel that closes when the pruner has stopped.
func (p *Pruner) Done() <-chan struct{} {
	return p.done
}

// prune deletes expired check results, then expired alert logs, then old
// daily uptime rows. The store deletes in short batches and stops when ctx is
// canceled (shutdown); what is left is deleted by the next run, so a canceled
// run is not an error.
func (p *Pruner) prune(ctx context.Context) {
	start := time.Now()
	results, err := p.store.PruneCheckResults(ctx, p.retentionDays)
	if !p.report("check results", results, err, start) {
		return
	}

	start = time.Now()
	logs, err := p.store.PruneAlertLogs(ctx, p.retentionDays)
	if !p.report("alert logs", logs, err, start) {
		return
	}

	// The daily uptime rollup outlives the raw results (see
	// store.DailyUptimeMinKeepDays).
	start = time.Now()
	days, err := p.store.PruneDailyUptime(ctx, p.retentionDays)
	p.report("daily uptime", days, err, start)
}

// report logs the outcome of one prune step and reports whether to go on.
func (p *Pruner) report(what string, deleted int64, err error, start time.Time) bool {
	elapsed := time.Since(start).Round(time.Millisecond)
	switch {
	case err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)):
		slog.Info("pruning interrupted, the next run continues", "what", what, "deleted", deleted, "elapsed", elapsed)
		return false
	case err != nil:
		slog.Error("failed to prune "+what, "error", err, "deleted", deleted, "elapsed", elapsed)
	case deleted > 0:
		slog.Info("pruned "+what, "deleted", deleted, "elapsed", elapsed)
	}
	return true
}
