package alerter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// Per-contact email cap (MAX_ALERT_EMAILS_PER_HOUR = limit, 0 = off).
//
// Rule: an alert email goes out on its own while the contact was sent fewer
// than limit alert emails (channel email, status sent) in the last hour and
// has no deferred alert. Otherwise it is recorded in the alert log as
// deferred (nothing is dropped) and delivered in a summary email. While any
// alert is deferred, new ones are deferred too, so an individual email does
// not overtake a deferred one.
//
// Summary emails (runSummaries): one line per monitor with deferred alerts,
// giving the monitor's state when the summary is built (read from the
// monitor, not from the deferred rows, whose order is the order they were
// written, not always the order of the events), and how many alerts were
// deferred and when. Per contact, not before the oldest deferred alert is
// summaryBatchDelay old (a burst goes into one summary), and at least
// summaryInterval after the previous attempt, whatever its outcome (a relay
// that accepts the message but answers too late must not get one copy a
// minute). After consecutive failures the spacing doubles, up to
// summaryMaxBackoff. At most summaryMaxMonitors monitors per summary, the
// monitor deferred first first (the rest follow in the next), so a noisy
// monitor takes one line. Deferred alerts become summarized only once the
// SMTP server accepted the summary, and only those read for it. They live
// in the database, so a restart delivers them; after deferredMaxAge they
// are given up (failed) and the contact gets individual emails again.
//
// Bounds. Emails per contact in any rolling hour: at most limit individual
// emails plus 12 summary attempts (plus one per restart: the spacing is in
// memory), whatever the SMTP server does. Delay, with the SMTP server
// answering within a few seconds: an alert is in the inbox at most
// summaryInterval + summaryTick (5.5 min) after it was deferred, plus
// summaryInterval per further summaryMaxMonitors monitors waiting for the
// same contact. Summaries share the alerts' send slots (64) and a round
// does not wait for slow sends, so with a slow server (each send taking its
// 15 s timeout) N contacts due at once take about N/64 x 15 s more. With a
// failing server: retries after 5, 10, 20, 40, 60, 60, ... minutes, and
// given up after deferredMaxAge.
const (
	emailCapWindow      = time.Hour
	summaryInterval     = 5 * time.Minute
	summaryMaxBackoff   = time.Hour
	summaryBatchDelay   = time.Minute
	summaryTick         = 30 * time.Second
	summaryMaxInFlight  = 256
	summaryMaxMonitors  = 100
	summaryLineMaxRunes = 500
	deferredMaxAge      = 24 * time.Hour
	summaryBuildMax     = 16 // summaries reading their batch at once

	// resolveShutdownTimeout bounds recording a summary's outcome once
	// shutdown began (a statement already in SQLite's busy wait still
	// finishes it).
	resolveShutdownTimeout = time.Second
)

// summaryState is the in-memory spacing of summary emails, by contact.
type summaryState struct {
	build    chan struct{} // summaryBuildMax slots for reading batches
	mu       sync.Mutex
	next     map[int64]time.Time // no attempt before
	fails    map[int64]int       // consecutive failed attempts
	inFlight map[int64]bool      // a summary is being built or sent
}

func newSummaryState() summaryState {
	return summaryState{build: make(chan struct{}, summaryBuildMax),
		next: map[int64]time.Time{}, fails: map[int64]int{}, inFlight: map[int64]bool{}}
}

// summarySpacing is the wait after an attempt that ended with fails
// consecutive failures (0: it succeeded).
func summarySpacing(fails int) time.Duration {
	d := summaryInterval
	for i := 1; i < fails && d < summaryMaxBackoff; i++ {
		d *= 2
	}
	return min(d, summaryMaxBackoff)
}

// deferEmail applies the cap to one alert email for a verified contact (SMTP
// configured). It records row as deferred and returns true when the email
// must wait for a summary. Otherwise it returns false and, for the last
// email the cap allows, a note for its body.
//
// Failures never lose an alert: if the deferred alerts cannot be checked,
// the alert is deferred (an individual email could overtake one); if the
// count cannot be read and nothing is pending, it is sent; if the deferred
// row cannot be written, it is sent.
func (a *Alerter) deferEmail(ctx context.Context, contact model.AlertContact, row *model.AlertLog) (bool, string) {
	limit := a.cfg.MaxAlertEmailsPerHour
	if limit <= 0 || !contact.Verified || !a.cfg.SMTPConfigured() {
		return false, ""
	}
	now := a.clock()
	qctx, cancel := context.WithTimeout(ctx, alertLogWriteTimeout)
	defer cancel()
	pending, err := a.store.HasDeferredAlerts(qctx, contact.ID)
	if err != nil {
		slog.Warn("cannot check deferred alerts, deferring this one", "contact_id", contact.ID, "error", err)
		pending = true
	}
	if !pending {
		n, oldest, err := a.store.CountAlertEmailsSentSince(qctx, contact.ID, now.Add(-emailCapWindow))
		if err != nil {
			slog.Warn("cannot count recent alert emails, sending without the cap", "contact_id", contact.ID, "error", err)
			return false, ""
		}
		if n < limit {
			if n == limit-1 {
				resume := now.Add(emailCapWindow)
				if n > 0 {
					resume = oldest.Add(emailCapWindow)
				}
				return false, capNote(limit, resume)
			}
			return false, ""
		}
	}
	row.SentAt = now
	row.Status = model.AlertStatusDeferred
	row.Detail = "over the hourly alert email cap: waits for the next summary email"
	if !a.insertLog(ctx, row) {
		slog.Warn("could not record a deferred alert, sending it now instead", "contact_id", contact.ID, "monitor_id", row.MonitorID)
		return false, ""
	}
	slog.Info("alert email deferred to a summary (contact over its hourly cap)",
		"contact_id", contact.ID, "monitor_id", row.MonitorID)
	return true, ""
}

// capNote is the paragraph ending the last alert email the cap allows.
func capNote(limit int, resume time.Time) string {
	return fmt.Sprintf("Note: this is alert email %d of the %d per hour that this server sends to this address one by one. "+
		"Until about %s, further alerts to this address are grouped into summary emails, at most one every %d minutes, "+
		"each giving the current state of every monitor that changed. No alert is dropped.",
		limit, limit, resume.UTC().Format("2006-01-02 15:04 UTC"), int(summaryInterval/time.Minute))
}

// runSummaries sends the summary emails of deferred alerts at every tick
// (summaryTick, or the summaryTicks test hook) until ctx is done, then waits
// for the summaries in flight (they abort with ctx; their alerts stay
// deferred). It first runs at once, so alerts deferred before a restart are
// not delayed further.
func (a *Alerter) runSummaries(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	ticks := a.summaryTicks
	if ticks == nil {
		t := time.NewTicker(summaryTick)
		defer t.Stop()
		ticks = t.C
	}
	for {
		a.flushSummaries(ctx, &wg)
		select {
		case <-ctx.Done():
			return
		case <-ticks:
		}
	}
}

// flushSummaries gives up deferred alerts older than deferredMaxAge, then
// starts a summary for every contact that is due and has none in flight
// (at most summaryMaxInFlight at once), tracked by wg. It does not wait for
// them: a slow SMTP server delays only its own sends.
func (a *Alerter) flushSummaries(ctx context.Context, wg *sync.WaitGroup) {
	if ctx.Err() != nil {
		return
	}
	now := a.clock()
	list := func() ([]store.DeferredContact, bool) {
		lctx, cancel := context.WithTimeout(ctx, alertLogWriteTimeout)
		defer cancel()
		contacts, err := a.store.ListDeferredAlertContacts(lctx)
		if err != nil && ctx.Err() == nil {
			slog.Warn("cannot list deferred alerts, retrying at the next tick", "error", err)
		}
		return contacts, err == nil
	}
	// A plain read; nothing deferred (the usual case) means no write.
	contacts, ok := list()
	if !ok {
		return
	}
	expireBefore := now.Add(-deferredMaxAge)
	for _, dc := range contacts {
		if !dc.Oldest.Before(expireBefore) {
			continue
		}
		ectx, cancel := context.WithTimeout(ctx, alertLogWriteTimeout)
		n, err := a.store.ExpireDeferredAlerts(ectx, expireBefore,
			fmt.Sprintf("given up: not delivered within %d hours (the summary emails failed)", int(deferredMaxAge/time.Hour)))
		cancel()
		switch {
		case err != nil:
			if ctx.Err() == nil {
				slog.Warn("cannot expire old deferred alerts", "error", err)
			}
		case n > 0:
			slog.Error("deferred alert emails given up: not delivered within the age limit", "alerts", n, "age_limit", deferredMaxAge)
		}
		if contacts, ok = list(); !ok {
			return
		}
		break
	}
	st := &a.summaries
	st.mu.Lock()
	pending := make(map[int64]bool, len(contacts))
	var due []int64
	for _, dc := range contacts {
		pending[dc.ContactID] = true
		at := dc.Oldest.Add(summaryBatchDelay)
		if next, ok := st.next[dc.ContactID]; ok && next.After(at) {
			at = next
		}
		if !now.Before(at) && !st.inFlight[dc.ContactID] && len(st.inFlight) < summaryMaxInFlight {
			st.inFlight[dc.ContactID] = true
			due = append(due, dc.ContactID)
		}
	}
	for id := range st.fails { // nothing pending any more: start afresh
		if !pending[id] && !st.inFlight[id] {
			delete(st.fails, id)
		}
	}
	for id, next := range st.next {
		if !pending[id] && !st.inFlight[id] && !now.Before(next) {
			delete(st.next, id)
		}
	}
	st.mu.Unlock()

	for _, id := range due {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.summarize(ctx, id)
			st.mu.Lock()
			delete(st.inFlight, id)
			st.mu.Unlock()
		}()
	}
}

// summarize sends one summary to the contact, or resolves its deferred
// alerts without sending when the contact can no longer receive email.
func (a *Alerter) summarize(ctx context.Context, contactID int64) {
	select {
	case a.summaries.build <- struct{}{}:
	case <-ctx.Done():
		return
	}
	rctx, cancel := context.WithTimeout(ctx, alertLogWriteTimeout)
	batch, err := a.store.GetDeferredAlerts(rctx, contactID, summaryMaxMonitors)
	cancel()
	<-a.summaries.build
	if err != nil || batch == nil || len(batch.Monitors) == 0 {
		if err != nil && ctx.Err() == nil {
			slog.Warn("cannot read deferred alerts", "contact_id", contactID, "error", err)
		}
		return
	}
	ids := make([]int64, len(batch.Monitors))
	for i, m := range batch.Monitors {
		ids[i] = m.MonitorID
	}
	resolve := func(status, detail string) {
		timeout := alertLogWriteTimeout
		if ctx.Err() != nil {
			timeout = resolveShutdownTimeout // keep within the shutdown bound
		}
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		// Only the rows read for this summary (ids <= MaxID): alerts deferred
		// meanwhile are not in it and stay pending.
		if _, err := a.store.ResolveDeferredAlerts(wctx, contactID, ids, batch.MaxID, status, detail); err != nil {
			// They stay deferred: the next due round sends or resolves them again.
			slog.Error("cannot record the outcome of deferred alerts", "contact_id", contactID, "status", status, "error", err)
		}
	}

	c := batch.Contact
	switch {
	case c == nil:
		return // deleted: its alert log rows went with it
	case c.Type != "email":
		resolve(model.AlertStatusRefused, "contact is no longer an email contact")
		return
	case !c.Verified:
		resolve(model.AlertStatusRefused, "email address not verified")
		return
	case !a.cfg.SMTPConfigured():
		resolve(model.AlertStatusFailed, "email (SMTP) is not configured on this server")
		return
	}

	subject, body := summaryMessage(batch, a.cfg.MaxAlertEmailsPerHour)
	select {
	case a.sem <- struct{}{}:
	case <-ctx.Done():
		return
	}
	err = a.sendSummary(ctx, c.Value, subject, body)
	<-a.sem
	if err != nil && ctx.Err() != nil && !isRecipientRefused(err) {
		return // shutdown: they stay deferred and go out after the restart
	}
	now := a.clock()
	st := &a.summaries
	st.mu.Lock()
	fails := 0
	if err != nil && !isRecipientRefused(err) {
		st.fails[contactID]++
		fails = st.fails[contactID]
	} else {
		delete(st.fails, contactID)
	}
	st.next[contactID] = now.Add(summarySpacing(fails))
	st.mu.Unlock()
	switch {
	case err == nil:
		resolve(model.AlertStatusSummarized, "delivered in the summary email of "+now.UTC().Format("2006-01-02 15:04:05 UTC"))
		slog.Info("alert summary email sent", "contact_id", contactID,
			"monitors", len(batch.Monitors), "monitors_left", batch.More)
	case isRecipientRefused(err):
		resolve(model.AlertStatusRefused, truncateRunes(err.Error(), maxDetailRunes))
	default:
		lvl := slog.LevelWarn
		if fails >= 3 {
			lvl = slog.LevelError
		}
		slog.Log(ctx, lvl, "failed to send alert summary email, retrying later", "contact_id", contactID,
			"retry_in", summarySpacing(fails), "consecutive_failures", fails, "error", redactRecipientErr(err, c.Value))
	}
}

// sendSummary sends a summary email under the same recipient rules as alert
// emails.
func (a *Alerter) sendSummary(ctx context.Context, to, subject, body string) error {
	rcpt, err := ParseRecipient(to)
	if err != nil {
		return &RecipientRefusedError{Err: err}
	}
	if err := CheckRecipientPolicy(a.cfg.AllowPrivateTargets(), rcpt); err != nil {
		return &RecipientRefusedError{Err: err}
	}
	from, msg, err := ComposeMail(a.cfg.SMTPFrom, rcpt, subject, body)
	if err != nil {
		return fmt.Errorf("compose summary: %w", err)
	}
	send := a.sendRaw
	if send == nil {
		send = SendRawMail
	}
	return send(ctx, a.cfg, from, rcpt, msg)
}

func isRecipientRefused(err error) bool {
	var r *RecipientRefusedError
	return errors.As(err, &r)
}

// summaryMessage is the subject and body of a summary email: one entry per
// monitor (its state now and its latest check message, then how many alerts
// were deferred and when), then how many monitors follow in the next
// summary. It is bounded: at most summaryMaxMonitors entries of at most
// summaryLineMaxRunes runes.
func summaryMessage(b *store.DeferredBatch, limit int) (subject, body string) {
	down := 0
	for _, m := range b.Monitors {
		if m.Exists && m.Enabled && m.Status == "down" {
			down++
		}
	}
	n := len(b.Monitors) + b.More
	subject = fmt.Sprintf("[Pong Monitor] Alert summary: %d monitor(s) changed, %d down now", len(b.Monitors), down)
	if b.More > 0 {
		subject = fmt.Sprintf("[Pong Monitor] Alert summary: %d of %d monitors changed, %d down now", len(b.Monitors), n, down)
	}
	var sb strings.Builder
	if limit > 0 {
		fmt.Fprintf(&sb, "This address reached the limit of %d alert emails per hour that this server sends one by one, "+
			"so its alerts are grouped into summary emails. ", limit)
	} else {
		sb.WriteString("These alerts were held for a summary email (an hourly alert email limit was in effect when they were recorded). ")
	}
	sb.WriteString("Each entry gives a monitor's state when this email was written, then the alerts not emailed before.\n\n")
	const tf = "2006-01-02 15:04:05 UTC"
	for _, m := range b.Monitors {
		sb.WriteString(truncateRunes(summaryLine(m), summaryLineMaxRunes))
		sb.WriteString("\n")
		if m.Count == 1 {
			fmt.Fprintf(&sb, "  1 alert, at %s\n\n", m.Last.UTC().Format(tf))
		} else {
			fmt.Fprintf(&sb, "  %d alerts, from %s to %s\n\n", m.Count, m.First.UTC().Format(tf), m.Last.UTC().Format(tf))
		}
	}
	if b.More > 0 {
		fmt.Fprintf(&sb, "%d more monitor(s) changed: they follow in the next summary.\n\n", b.More)
	}
	if limit > 0 {
		fmt.Fprintf(&sb, "Alerts are emailed one by one again once fewer than %d were sent to this address in the last hour and no alert is waiting for a summary.\n", limit)
	}
	return subject, sb.String()
}

// summaryLine is the first line of a monitor's entry: "DOWN: Monitor "api"
// (https://...): <latest check message>", or PAUSED, DELETED, or the
// monitor's other state (UNKNOWN after a history reset).
func summaryLine(m store.DeferredMonitor) string {
	if !m.Exists {
		return fmt.Sprintf("DELETED: monitor #%d was deleted", m.MonitorID)
	}
	name := fmt.Sprintf("Monitor %q (%s)", OneLine(m.Name), OneLine(m.Target))
	if !m.Enabled {
		return fmt.Sprintf("PAUSED: %s is paused; its state when paused: %s", name, OneLine(m.Status))
	}
	state := strings.ToUpper(OneLine(m.Status))
	if m.Message == "" {
		return fmt.Sprintf("%s: %s, no check result yet", state, name)
	}
	return fmt.Sprintf("%s: %s: %s", state, name, OneLine(m.Message))
}
