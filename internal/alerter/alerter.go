package alerter

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

const (
	// defaultMaxConcurrentSends bounds how many sends may be in flight at once
	// across all tenants.
	defaultMaxConcurrentSends = 64

	// defaultMaxSendsPerTenant bounds how many sends of one tenant (the monitor
	// owner) may be in flight at once, so a tenant whose contacts hang holds
	// only a small share of the global capacity.
	defaultMaxSendsPerTenant = 4

	// defaultTenantBacklog bounds how many deliveries of one tenant may wait
	// for a free slot. Beyond that, new deliveries of that tenant are dropped.
	defaultTenantBacklog = 100

	// defaultLaneBacklog bounds how many deliveries may be queued for one
	// contact of a tenant (one more, already dequeued, may be waiting for a
	// send slot), so a hanging contact cannot fill the whole tenant backlog
	// and cause drops for the tenant's healthy contacts.
	defaultLaneBacklog = 16

	// defaultTotalBacklog bounds the waiting deliveries across all tenants, so
	// memory stays bounded however many tenants are affected at once.
	defaultTotalBacklog = 10000

	// dropWarnInterval rate-limits the "dropping alerts" warning per tenant.
	dropWarnInterval = 10 * time.Second

	// alertLogWriteTimeout bounds the alert log insert after a delivery. It is
	// detached from the alerter context so a delivery that completed just as
	// shutdown began is still recorded.
	alertLogWriteTimeout = 5 * time.Second
)

// delivery is one alert to one contact.
type delivery struct {
	event   model.StateChangeEvent
	contact model.AlertContact
	message string
}

// lane holds the queued deliveries for one contact of a tenant. At most one
// delivery of a lane is in flight at a time, so a contact receives its alerts
// in event order (a "down" never overtakes the following "up").
type lane struct {
	contactID int64
	queue     []delivery
	active    bool // a delivery of this lane is in flight
}

// tenant is the delivery state of one user. It exists only while the user has
// deliveries queued or in flight; the last worker to exit removes it.
type tenant struct {
	userID   int64
	lanes    map[int64]*lane // by contact ID; only lanes that are queued or active
	ready    []*lane         // lanes with queued deliveries and none in flight, FIFO
	pending  int             // deliveries not yet holding a global slot: queued + waiting
	waiting  int             // dequeued by a worker, waiting for a global slot
	workers  int             // running worker goroutines (<= Alerter.maxPerTenant)
	inFlight int             // workers currently delivering

	dropped      int // drops not yet reported in a warning
	lastDropWarn time.Time
}

// Alerter consumes state change events and dispatches notifications
// to the appropriate alert contacts.
//
// Scheduling: the consume loop never waits for a delivery. Each event becomes
// one delivery per contact, appended to the owning tenant's lane for that
// contact. A tenant runs at most maxPerTenant worker goroutines, each of which
// also needs a global slot (sem) to send, and a lane has at most one delivery
// in flight. Deliveries not yet holding a global slot are capped at
// laneBacklog per contact, tenantBacklog per tenant and totalBacklog overall.
// A newer event for a monitor replaces its queued delivery to the same
// contact; other overflow is dropped with a rate-limited warning.
type Alerter struct {
	store   store.AlerterStore
	alertCh chan model.StateChangeEvent
	cfg     *config.Config
	sender  *HTTPSender // webhook and Slack deliveries
	done    chan struct{}

	// Limits; fields rather than constants so tests can shrink them before Start.
	maxPerTenant  int
	laneBacklog   int
	tenantBacklog int
	totalBacklog  int

	sem chan struct{}  // global concurrency limiter for sends
	wg  sync.WaitGroup // worker goroutines

	mu           sync.Mutex
	tenants      map[int64]*tenant // by user ID; only tenants with work
	totalPending int
	dropped      int64 // deliveries dropped (backlog overflow or shutdown)

	// Drop-warning limiter for tenants that are not tracked in tenants.
	untrackedDropped  int
	untrackedDropWarn time.Time
}

// NewAlerter creates a new Alerter. Webhook and Slack alerts are delivered
// through sender, whose guard decides which destinations are allowed; a nil
// sender gets a strict guard.
func NewAlerter(s store.AlerterStore, alertCh chan model.StateChangeEvent, cfg *config.Config, sender *HTTPSender) *Alerter {
	if sender == nil {
		sender = NewHTTPSender(nil)
	}
	return &Alerter{
		store:         s,
		alertCh:       alertCh,
		cfg:           cfg,
		sender:        sender,
		done:          make(chan struct{}),
		maxPerTenant:  defaultMaxSendsPerTenant,
		laneBacklog:   defaultLaneBacklog,
		tenantBacklog: defaultTenantBacklog,
		totalBacklog:  defaultTotalBacklog,
		sem:           make(chan struct{}, defaultMaxConcurrentSends),
		tenants:       make(map[int64]*tenant),
	}
}

// Start begins consuming events from the alert channel. It blocks until ctx is
// cancelled or the channel is closed, then waits for the workers: after
// cancellation they abort in-flight sends and drop queued deliveries; after the
// channel is closed they drain the queues (each send bounded by its timeout).
func (a *Alerter) Start(ctx context.Context) {
	slog.Info("alerter started")
	defer close(a.done)
	defer a.wg.Wait()

	for {
		select {
		case <-ctx.Done():
			slog.Info("alerter stopping: context cancelled")
			return
		case event, ok := <-a.alertCh:
			if !ok {
				slog.Info("alerter stopping: channel closed")
				return
			}
			a.handleEvent(ctx, event)
		}
	}
}

// Done returns a channel that is closed when the alerter has fully stopped.
func (a *Alerter) Done() <-chan struct{} {
	return a.done
}

// handleEvent looks up the event's contacts and queues one delivery per
// contact. It never waits for a delivery slot.
func (a *Alerter) handleEvent(ctx context.Context, event model.StateChangeEvent) {
	contacts, err := a.store.GetAlertContactsForMonitor(ctx, event.Monitor.ID)
	if err != nil {
		slog.Error("failed to get alert contacts",
			"monitor_id", event.Monitor.ID,
			"error", err,
		)
		return
	}

	if len(contacts) == 0 {
		slog.Debug("no alert contacts for monitor", "monitor_id", event.Monitor.ID)
		return
	}

	message := fmt.Sprintf("Monitor %q (%s) changed from %s to %s: %s",
		event.Monitor.Name,
		event.Monitor.Target,
		event.OldStatus,
		event.NewStatus,
		event.Result.Message,
	)

	for _, contact := range contacts {
		switch contact.Type {
		case "email":
			if !contact.Verified {
				slog.Debug("skipping unverified email contact", "contact_id", contact.ID)
				continue
			}
		case "slack", "webhook":
		default:
			slog.Warn("unknown alert contact type",
				"type", contact.Type,
				"contact_id", contact.ID,
			)
			continue
		}

		if ctx.Err() != nil {
			return // shutting down: start no new deliveries
		}
		a.enqueue(ctx, delivery{event: event, contact: contact, message: message})
	}
}

// enqueue appends d to its tenant's lane for the contact and starts a worker
// for the tenant if needed and allowed. If the lane already queues a delivery
// for the same monitor, d replaces it. It never blocks on delivery; when a
// backlog (lane, tenant or global) is full, d is dropped.
func (a *Alerter) enqueue(ctx context.Context, d delivery) {
	userID := d.event.Monitor.UserID

	a.mu.Lock()
	defer a.mu.Unlock()

	t := a.tenants[userID]
	if t == nil {
		t = &tenant{userID: userID, lanes: make(map[int64]*lane)}
	}

	l := t.lanes[d.contact.ID]
	if l != nil {
		// Coalesce: a queued, not yet started delivery for the same monitor
		// is replaced in place (same position, counters unchanged), so a slow
		// contact gets the latest state of each monitor instead of every
		// flap. Only l.queue is searched: the delivery in flight (or waiting
		// for a slot) has left it and is never replaced. Trade-off: the
		// contact may skip intermediate states, and may receive a state equal
		// to the one it last got (in flight "down", queued "up" replaced by
		// "down": it gets down, then down with old_status "up"). Consumers
		// must treat each alert as the monitor's current state, not as one
		// link of a transition chain; the last state delivered is always the
		// latest, unless that event was dropped by a backlog cap.
		for i := range l.queue {
			if l.queue[i].event.Monitor.ID == d.event.Monitor.ID {
				l.queue[i] = d
				return
			}
		}
	}

	if (l != nil && len(l.queue) >= a.laneBacklog) ||
		t.pending >= a.tenantBacklog || a.totalPending >= a.totalBacklog {
		// t is only stored if it has work; a tenant over its own backlog
		// always has (pending > 0 implies a worker), an idle tenant hitting
		// the global cap is not kept, so the map does not grow.
		a.dropLocked(t, d, t.workers > 0)
		return
	}
	a.tenants[userID] = t

	if l == nil {
		l = &lane{contactID: d.contact.ID}
		t.lanes[d.contact.ID] = l
	}
	l.queue = append(l.queue, d)
	t.pending++
	a.totalPending++
	if !l.active && len(l.queue) == 1 {
		t.ready = append(t.ready, l)
	}

	// Workers that are not delivering are about to take a ready lane; start
	// another only if there are more ready lanes than that.
	if t.workers < a.maxPerTenant && len(t.ready) > t.workers-t.inFlight {
		t.workers++
		a.wg.Add(1)
		go a.runWorker(ctx, t)
	}
}

// dropLocked records a dropped delivery and emits a warning, rate-limited per
// tenant (or, for a tenant that is not tracked because it has no work of its
// own, by one shared limiter). a.mu must be held.
func (a *Alerter) dropLocked(t *tenant, d delivery, tracked bool) {
	a.dropped++
	count, last := &t.dropped, &t.lastDropWarn
	if !tracked {
		count, last = &a.untrackedDropped, &a.untrackedDropWarn
	}
	*count++
	now := time.Now()
	if now.Sub(*last) < dropWarnInterval {
		return
	}
	slog.Warn("alert backlog full, dropping alerts",
		"user_id", t.userID,
		"monitor_id", d.event.Monitor.ID,
		"contact_id", d.contact.ID,
		"new_status", d.event.NewStatus,
		"dropped_since_last_warning", *count,
		"tenant_pending", t.pending,
		"total_pending", a.totalPending,
	)
	*count = 0
	*last = now
}

// runWorker delivers the tenant's queued deliveries, taking the next ready lane
// each time, until no lane is ready. The last worker of a tenant removes it.
func (a *Alerter) runWorker(ctx context.Context, t *tenant) {
	defer a.wg.Done()
	for {
		a.mu.Lock()
		if ctx.Err() != nil {
			a.discardQueuedLocked(t)
		}
		if len(t.ready) == 0 {
			t.workers--
			if t.workers == 0 {
				a.removeTenantLocked(t)
			}
			a.mu.Unlock()
			return
		}
		l := t.ready[0]
		t.ready[0] = nil
		t.ready = t.ready[1:]
		d := l.queue[0]
		l.queue[0] = delivery{}
		l.queue = l.queue[1:]
		l.active = true
		t.waiting++ // still counted in pending until it holds a global slot
		t.inFlight++
		a.mu.Unlock()

		a.acquireAndDeliver(ctx, t, d)

		a.mu.Lock()
		t.inFlight--
		l.active = false
		if len(l.queue) > 0 {
			t.ready = append(t.ready, l)
		} else {
			delete(t.lanes, l.contactID)
		}
		a.mu.Unlock()
	}
}

// acquireAndDeliver waits for a global send slot and delivers d, unless ctx is
// cancelled first. d, dequeued by a worker of t, counts in the pending
// counters until the wait ends either way; the counters are released here,
// exactly once.
func (a *Alerter) acquireAndDeliver(ctx context.Context, t *tenant, d delivery) {
	var acquired bool
	select {
	case a.sem <- struct{}{}:
		acquired = true
	case <-ctx.Done():
	}
	a.mu.Lock()
	t.waiting--
	t.pending--
	a.totalPending--
	if !acquired {
		a.dropped++
	}
	a.mu.Unlock()
	if !acquired {
		return
	}
	defer func() { <-a.sem }()
	if ctx.Err() != nil {
		a.countDropped(1)
		return
	}
	a.deliver(ctx, d.event, d.contact, d.message)
}

func (a *Alerter) countDropped(n int) {
	a.mu.Lock()
	a.dropped += int64(n)
	a.mu.Unlock()
}

// discardQueuedLocked drops every queued delivery of t (used on shutdown).
// Lanes with a delivery in flight are kept until that delivery returns.
// Deliveries waiting for a global slot are not queued: acquireAndDeliver
// releases their counters. a.mu must be held.
func (a *Alerter) discardQueuedLocked(t *tenant) {
	queued := t.pending - t.waiting
	if queued == 0 {
		return
	}
	slog.Warn("alerter stopping: dropping queued alerts",
		"user_id", t.userID,
		"dropped", queued,
	)
	for id, l := range t.lanes {
		l.queue = nil
		if !l.active {
			delete(t.lanes, id)
		}
	}
	t.ready = nil
	a.dropped += int64(queued)
	a.totalPending -= queued
	t.pending = t.waiting
}

// removeTenantLocked forgets a tenant whose last worker is exiting; at that
// point it has nothing queued or in flight. a.mu must be held.
func (a *Alerter) removeTenantLocked(t *tenant) {
	if t.dropped > 0 {
		slog.Warn("alert backlog full, dropped alerts",
			"user_id", t.userID,
			"dropped_since_last_warning", t.dropped,
		)
	}
	if a.tenants[t.userID] == t {
		delete(a.tenants, t.userID)
	}
}

// deliver sends one alert to one contact and records it in the alert log.
// A send that failed while ctx was cancelled (shutdown) is not logged: the
// alert log has no success field, so a row would read as "sent".
func (a *Alerter) deliver(ctx context.Context, event model.StateChangeEvent, contact model.AlertContact, message string) {
	var sendErr error
	switch contact.Type {
	case "email":
		sendErr = sendEmail(ctx, a.cfg, contact.Value, event)
	case "slack":
		sendErr = a.sender.SendSlack(ctx, contact.Value, event)
	case "webhook":
		sendErr = a.sender.SendWebhook(ctx, contact.Value, event)
	}

	if sendErr != nil && ctx.Err() != nil {
		a.countDropped(1)
		slog.Warn("alert aborted by shutdown, not logged",
			"type", contact.Type,
			"contact_id", contact.ID,
			"monitor_id", event.Monitor.ID,
			"error", sendErr,
		)
		return
	}

	if sendErr != nil {
		slog.Error("failed to send alert",
			"type", contact.Type,
			"contact_id", contact.ID,
			"monitor_id", event.Monitor.ID,
			"error", sendErr,
		)
	} else {
		slog.Info("alert sent",
			"type", contact.Type,
			"contact_id", contact.ID,
			"monitor_id", event.Monitor.ID,
		)
	}

	alertLog := &model.AlertLog{
		MonitorID:      event.Monitor.ID,
		AlertContactID: contact.ID,
		Type:           event.NewStatus,
		Message:        message,
		SentAt:         time.Now(),
	}
	logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), alertLogWriteTimeout)
	defer cancel()
	if err := a.store.InsertAlertLog(logCtx, alertLog); err != nil {
		slog.Error("failed to insert alert log",
			"monitor_id", event.Monitor.ID,
			"contact_id", contact.ID,
			"error", err,
		)
	}
}
