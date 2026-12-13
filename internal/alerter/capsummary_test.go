package alerter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// capEnv is a real SQLite store with one user, monitors named "m<index>",
// one verified email contact, and an alerter with a manual clock whose
// individual and summary emails are recorded as an inbox.
type capEnv struct {
	t       *testing.T
	s       *store.SQLiteStore
	a       *Alerter
	clk     *testClock
	start   time.Time
	uid     int64
	mons    []int64
	contact model.AlertContact
	cfg     *config.Config

	mu         sync.Mutex
	emails     []inboxEmail
	summaryErr error // summaries fail with it while set
	attempts   int   // summary sends attempted
	truth      map[int]string
	events     []capEvent
}

// inboxEmail is one email the contact received: what it said about which
// monitor (index -> state), in order.
type inboxEmail struct {
	at      time.Time
	summary bool
	states  map[int]string
	order   []int
	size    int
}

type capEvent struct {
	at      time.Time
	monitor int
	status  string
}

func newCapEnv(t *testing.T, monitors, capPerHour int) *capEnv {
	t.Helper()
	ctx := context.Background()
	s, err := store.NewSQLite(filepath.Join(t.TempDir(), "cap.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	e := &capEnv{t: t, s: s, truth: map[int]string{}}
	if e.uid, err = s.EnsureUser(ctx, "auth0|cap", "cap@example.com"); err != nil {
		t.Fatal(err)
	}
	for i := range monitors {
		m, err := s.CreateMonitor(ctx, &model.Monitor{UserID: e.uid, Name: fmt.Sprintf("m%d", i), Type: "http",
			Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		e.mons = append(e.mons, m.ID)
	}
	ac, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: e.uid, Type: "email", Value: "oncall@example.com", Name: "c"}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	e.contact = *ac
	e.start = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	e.clk = &testClock{t: e.start}
	e.cfg = smtpCfg(capPerHour)
	e.a = e.newAlerter()
	return e
}

var summaryLineRE = regexp.MustCompile(`(?m)^([A-Z]+): Monitor "m(\d+)"`)

// newAlerter returns an alerter on the env's store (a fresh one is a
// restart: nothing in memory).
func (e *capEnv) newAlerter() *Alerter {
	a := NewAlerter(e.s, make(chan model.StateChangeEvent), e.cfg, nil)
	a.now = e.clk.now
	a.sendMail = func(_ context.Context, _ *config.Config, _ string, ev model.StateChangeEvent, _ string) error {
		idx, _ := strconv.Atoi(ev.Monitor.Name[1:])
		e.mu.Lock()
		defer e.mu.Unlock()
		e.emails = append(e.emails, inboxEmail{at: e.clk.now(), states: map[int]string{idx: ev.NewStatus}, order: []int{idx}})
		return nil
	}
	a.sendRaw = func(_ context.Context, _ *config.Config, _, _ string, msg []byte) error {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.attempts++
		if e.summaryErr != nil {
			return e.summaryErr
		}
		em := inboxEmail{at: e.clk.now(), summary: true, states: map[int]string{}, size: len(msg)}
		for _, m := range summaryLineRE.FindAllStringSubmatch(decodeQP(e.t, msg), -1) {
			idx, _ := strconv.Atoi(m[2])
			em.states[idx] = strings.ToLower(m[1])
			em.order = append(em.order, idx)
		}
		e.emails = append(e.emails, em)
		return nil
	}
	return a
}

// flush runs one round of the summary sender and waits for its sends.
func (e *capEnv) flush() {
	var wg sync.WaitGroup
	e.a.flushSummaries(context.Background(), &wg)
	wg.Wait()
}

// setState records monitor idx's state in the database, as the scheduler
// does before it emits the state change.
func (e *capEnv) setState(idx int, status string) {
	e.t.Helper()
	if _, err := e.s.DB().Exec("UPDATE monitors SET status = ? WHERE id = ?", status, e.mons[idx]); err != nil {
		e.t.Fatal(err)
	}
	e.truth[idx] = status
}

// alert delivers a state change of monitor idx now, as a lane worker would.
func (e *capEnv) alert(idx int, status string) {
	old := map[string]string{"up": "down", "down": "up"}[status]
	ev := model.StateChangeEvent{
		Monitor:   model.Monitor{ID: e.mons[idx], UserID: e.uid, Name: fmt.Sprintf("m%d", idx), Target: "https://example.com/"},
		OldStatus: old, NewStatus: status,
		Result: model.CheckResult{Message: "x", CheckedAt: e.clk.now()},
	}
	msg := fmt.Sprintf("Monitor %q (%s) changed from %s to %s: %s", ev.Monitor.Name, ev.Monitor.Target, old, status, "x")
	e.setState(idx, status)
	e.events = append(e.events, capEvent{at: e.clk.now(), monitor: idx, status: status})
	e.a.deliver(context.Background(), ev, e.contact, msg)
}

// run advances the clock in 10 s steps until end (from start), firing the
// scheduled alerts and running the summary sender every summaryTick, as
// runSummaries does.
func (e *capEnv) run(end time.Duration, schedule map[time.Duration][]capEvent) {
	for at := time.Duration(0); at <= end; at += 10 * time.Second {
		e.clk.set(e.start.Add(at))
		for _, ev := range schedule[at] {
			e.alert(ev.monitor, ev.status)
		}
		if at%summaryTick == 0 {
			e.flush()
		}
	}
}

// check asserts the cap's guarantees: every alert reaches the inbox (an
// email about that monitor, individual or summary) within maxDelay; the
// inbox ends with every monitor's real state; at most cap + 13 emails in any
// rolling hour; nothing is left deferred.
func (e *capEnv) check(maxDelay time.Duration) {
	t := e.t
	t.Helper()
	for _, ev := range e.events {
		ok := false
		for _, em := range e.emails {
			if _, told := em.states[ev.monitor]; told && !em.at.Before(ev.at) && !em.at.After(ev.at.Add(maxDelay)) {
				ok = true
				break
			}
		}
		if !ok {
			t.Fatalf("alert m%d %s at +%v not in the inbox within %v", ev.monitor, ev.status, ev.at.Sub(e.start), maxDelay)
		}
	}
	inbox := map[int]string{}
	for _, em := range e.emails {
		for _, idx := range em.order {
			inbox[idx] = em.states[idx]
		}
	}
	for idx, st := range e.truth {
		if inbox[idx] != st {
			t.Fatalf("inbox says m%d is %q, it is %q", idx, inbox[idx], st)
		}
	}
	limit := e.cfg.MaxAlertEmailsPerHour
	for i, first := range e.emails {
		n := 0
		for _, em := range e.emails[i:] {
			if em.at.Sub(first.at) < time.Hour {
				n++
			}
		}
		if n > limit+13 {
			t.Fatalf("%d emails in the hour from +%v, bound %d", n, first.at.Sub(e.start), limit+13)
		}
	}
	var pending int
	e.s.DB().QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = 'deferred'").Scan(&pending)
	if pending != 0 {
		t.Fatalf("%d alerts still deferred", pending)
	}
}

func (e *capEnv) summaryAttempts() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.attempts
}

func (e *capEnv) summaries() int {
	n := 0
	for _, em := range e.emails {
		if em.summary {
			n++
		}
	}
	return n
}

// The stated delay bound for up to summaryMaxMonitors waiting monitors.
const capDelayBound = summaryInterval + summaryTick

// A monitor flapping every 3 minutes uses the contact's 20 emails; a
// critical monitor going down then still reaches the inbox within the
// bound, and the inbox ends right about both.
func TestCapFlappingMonitorDoesNotHideCriticalAlert(t *testing.T) {
	e := newCapEnv(t, 2, 20)
	sched := map[time.Duration][]capEvent{}
	st := "down"
	for at := time.Duration(0); at < 2*time.Hour; at += 3 * time.Minute {
		sched[at] = append(sched[at], capEvent{monitor: 0, status: st})
		st = map[string]string{"up": "down", "down": "up"}[st]
	}
	sched[70*time.Minute+20*time.Second] = append(sched[70*time.Minute+20*time.Second], capEvent{monitor: 1, status: "down"})
	e.run(3*time.Hour, sched)
	e.check(capDelayBound)
	if e.summaries() == 0 {
		t.Fatal("no summary sent: the cap was never reached")
	}
}

// 15 monitors down, then up 20 minutes later: 30 alerts within the hour.
// Nothing is lost, the inbox ends with all 15 up.
func TestCapFifteenDownAndUpWithinTheHour(t *testing.T) {
	e := newCapEnv(t, 15, 20)
	sched := map[time.Duration][]capEvent{}
	for i := range 15 {
		sched[0] = append(sched[0], capEvent{monitor: i, status: "down"})
		sched[20*time.Minute] = append(sched[20*time.Minute], capEvent{monitor: i, status: "up"})
	}
	e.run(time.Hour, sched)
	e.check(capDelayBound)
}

// 15 down, and up more than an hour later: 30 individual emails, no summary.
func TestCapFifteenDownAndUpAfterAnHour(t *testing.T) {
	e := newCapEnv(t, 15, 20)
	sched := map[time.Duration][]capEvent{}
	for i := range 15 {
		sched[0] = append(sched[0], capEvent{monitor: i, status: "down"})
		sched[61*time.Minute] = append(sched[61*time.Minute], capEvent{monitor: i, status: "up"})
	}
	e.run(2*time.Hour, sched)
	e.check(0)
	if e.summaries() != 0 || len(e.emails) != 30 {
		t.Fatalf("%d emails, %d summaries; want 30 individual", len(e.emails), e.summaries())
	}
}

// 100 monitors down at once (and 150, over the per-summary bound): 20
// individual emails, the rest in bounded summaries within the stated delay.
func TestCapManyMonitorsDownAtOnce(t *testing.T) {
	for _, n := range []int{100, 150} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			e := newCapEnv(t, n, 20)
			sched := map[time.Duration][]capEvent{}
			for i := range n {
				sched[0] = append(sched[0], capEvent{monitor: i, status: "down"})
			}
			e.run(30*time.Minute, sched)
			waiting := n - 20
			batches := (waiting + summaryMaxMonitors - 1) / summaryMaxMonitors
			e.check(capDelayBound + time.Duration(batches-1)*summaryInterval)
			if e.summaries() != batches {
				t.Fatalf("%d summaries, want %d", e.summaries(), batches)
			}
			for _, em := range e.emails {
				if em.summary && (len(em.order) > summaryMaxMonitors || em.size > 200_000) {
					t.Fatalf("summary of %d monitors, %d bytes", len(em.order), em.size)
				}
			}
		})
	}
}

// A monitor flapping for an hour that finally stays down: the inbox says
// down.
func TestCapFlappingMonitorFinallyDown(t *testing.T) {
	e := newCapEnv(t, 1, 20)
	sched := map[time.Duration][]capEvent{}
	st := "down"
	for at := time.Duration(0); at <= 90*time.Minute; at += 2 * time.Minute {
		sched[at] = append(sched[at], capEvent{monitor: 0, status: st})
		st = map[string]string{"up": "down", "down": "up"}[st]
	}
	if st == "down" { // end on down
		sched[92*time.Minute] = append(sched[92*time.Minute], capEvent{monitor: 0, status: "down"})
	}
	e.run(2*time.Hour, sched)
	e.check(capDelayBound)
	if e.truth[0] != "down" {
		t.Fatal("test setup: last state must be down")
	}
}

// Deferred alerts live in the database: after a restart (a new alerter,
// nothing in memory) the summary carries them; a failed summary leaves them
// deferred and is retried; the history reset of a monitor keeps them.
func TestCapDeferredSurviveRestartFailureAndReset(t *testing.T) {
	e := newCapEnv(t, 3, 1)
	ctx := context.Background()
	e.alert(0, "down") // the one individual email of the hour
	e.alert(1, "down") // deferred
	e.alert(2, "down") // deferred
	if err := e.s.ResetMonitorHistory(ctx, e.mons[2], e.uid); err != nil {
		t.Fatal(err)
	}
	e.truth[2] = "unknown" // what the reset left; the summary says so

	e.a = e.newAlerter() // restart
	e.summaryErr = errors.New("421 service not available")
	attempts := 0
	deferred := func() int {
		var n int
		e.s.DB().QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = 'deferred'").Scan(&n)
		return n
	}
	// Two failures: the next attempt waits 5, then 10 minutes.
	e.clk.advance(summaryBatchDelay)
	for _, wait := range []time.Duration{summaryInterval, 2 * summaryInterval} {
		before := e.summaryAttempts()
		e.flush()
		if e.summaryAttempts() != before+1 || e.summaries() != 0 || deferred() != 2 {
			t.Fatalf("attempt %d: attempts %d, summaries %d, deferred %d", attempts, e.summaryAttempts(), e.summaries(), deferred())
		}
		attempts++
		e.clk.advance(wait - time.Second)
		e.flush()
		if e.summaryAttempts() != before+1 {
			t.Fatalf("retried before %v", wait)
		}
		e.clk.advance(time.Second)
	}
	e.summaryErr = nil
	e.flush()
	if e.summaries() != 1 || len(e.emails[1].order) != 2 {
		t.Fatalf("summaries %d, emails %+v", e.summaries(), e.emails)
	}
	e.check(summaryBatchDelay + 3*summaryInterval)
	var summarized int
	e.s.DB().QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = 'summarized' AND channel = 'email'").Scan(&summarized)
	if summarized != 2 {
		t.Fatalf("%d summarized rows, want 2", summarized)
	}
}

// Pending alerts of a contact that changed type, became unverified or was
// deleted are resolved without an email (refused) or disappear with it.
func TestCapPendingWhenContactChanges(t *testing.T) {
	for _, change := range []string{"webhook", "unverified", "deleted"} {
		t.Run(change, func(t *testing.T) {
			e := newCapEnv(t, 2, 1)
			ctx := context.Background()
			e.alert(0, "down")
			e.alert(1, "down") // deferred
			c := e.contact
			switch change {
			case "webhook":
				c.Type, c.Value = "webhook", "https://hooks.example.com/x"
				if err := e.s.UpdateAlertContact(ctx, &c, 1, "", 0); err != nil {
					t.Fatal(err)
				}
			case "unverified":
				if err := e.s.UpdateAlertContact(ctx, &c, 0, "tok", 0); err != nil {
					t.Fatal(err)
				}
			case "deleted":
				if err := e.s.DeleteAlertContact(ctx, c.ID, e.uid); err != nil {
					t.Fatal(err)
				}
			}
			e.clk.advance(summaryBatchDelay)
			e.flush()
			if e.summaries() != 0 {
				t.Fatal("summary sent")
			}
			var deferred, refused int
			e.s.DB().QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = 'deferred'").Scan(&deferred)
			e.s.DB().QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = 'refused'").Scan(&refused)
			want := 1
			if change == "deleted" {
				want = 0
			}
			if deferred != 0 || refused != want {
				t.Fatalf("deferred %d refused %d; want 0, %d", deferred, refused, want)
			}
		})
	}
}

// Only emails count: a contact that was a webhook contact (same id) and was
// sent many webhook alerts gets its alert emails one by one.
func TestCapCountsOnlyEmails(t *testing.T) {
	e := newCapEnv(t, 1, 2)
	ctx := context.Background()
	for range 10 {
		if err := e.s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: e.mons[0], AlertContactID: e.contact.ID, Type: "down",
			Status: model.AlertStatusSent, Channel: "webhook", SentAt: e.clk.now()}); err != nil {
			t.Fatal(err)
		}
	}
	e.alert(0, "down")
	e.alert(0, "up")
	if len(e.emails) != 2 || e.summaries() != 0 {
		t.Fatalf("%d emails, %d summaries; webhook rows were counted", len(e.emails), e.summaries())
	}
}

// decodeQP returns the decoded body of a composed message.
func decodeQP(t *testing.T, msg []byte) string {
	t.Helper()
	i := bytes.Index(msg, []byte("\r\n\r\n"))
	if i < 0 {
		t.Fatal("message without body")
	}
	b, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(msg[i+4:])))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// A monitor flapping every 20 s for two hours, next to a monitor that goes
// down once: summaries stay at most one per summaryInterval, so at most cap
// + 13 emails in any hour, and both monitors' alerts arrive within the bound.
func TestCapFastFlappingKeepsSummarySpacing(t *testing.T) {
	e := newCapEnv(t, 2, 20)
	sched := map[time.Duration][]capEvent{}
	st := "down"
	for at := time.Duration(0); at < 2*time.Hour; at += 20 * time.Second {
		sched[at] = append(sched[at], capEvent{monitor: 0, status: st})
		st = map[string]string{"up": "down", "down": "up"}[st]
	}
	sched[47*time.Minute+10*time.Second] = append(sched[47*time.Minute+10*time.Second], capEvent{monitor: 1, status: "down"})
	e.run(3*time.Hour, sched)
	e.check(capDelayBound)
	var prev time.Time
	for _, em := range e.emails {
		if !em.summary {
			continue
		}
		if !prev.IsZero() && em.at.Sub(prev) < summaryInterval {
			t.Fatalf("summaries %v apart", em.at.Sub(prev))
		}
		prev = em.at
	}
}

// queueEnv drives the real queue without Start: events go through
// handleEvent on the test goroutine (so each is queued when it returns), the
// log writer runs on its own goroutine, and the store reports every insert
// and can hold the writer's (overflow) inserts.
type queueEnv struct {
	*capEnv
	qs       *queueStore
	stop     chan struct{}
	writerWG sync.WaitGroup
	release  chan struct{} // closes: individual sends proceed
	entered  chan struct{} // one value per individual send started
}

func newQueueEnv(t *testing.T, monitors, capPerHour int) *queueEnv {
	q := &queueEnv{capEnv: newCapEnv(t, monitors, capPerHour), stop: make(chan struct{}),
		release: make(chan struct{}), entered: make(chan struct{}, 1000)}
	q.qs = &queueStore{contactsFor: contactsFor{SQLiteStore: q.s, contact: q.contact}, inserted: make(chan model.AlertLog, 1000)}
	q.a.store = q.qs
	send := q.a.sendMail
	q.a.sendMail = func(ctx context.Context, cfg *config.Config, to string, ev model.StateChangeEvent, note string) error {
		q.entered <- struct{}{}
		<-q.release
		return send(ctx, cfg, to, ev, note)
	}
	q.writerWG.Add(1)
	go func() { defer q.writerWG.Done(); q.a.runLogWriter(q.stop) }()
	t.Cleanup(q.stopWriter)
	return q
}

func (q *queueEnv) stopWriter() {
	select {
	case <-q.stop:
	default:
		close(q.stop)
	}
	q.writerWG.Wait()
}

// event queues a state change of monitor idx (recorded as the real state).
func (q *queueEnv) event(idx int, status string) {
	old := map[string]string{"up": "down", "down": "up"}[status]
	q.setState(idx, status)
	q.events = append(q.events, capEvent{at: q.clk.now(), monitor: idx, status: status})
	q.a.handleEvent(context.Background(), model.StateChangeEvent{
		Monitor:   model.Monitor{ID: q.mons[idx], UserID: q.uid, Name: fmt.Sprintf("m%d", idx), Target: "https://example.com/"},
		OldStatus: old, NewStatus: status, Result: model.CheckResult{Message: "x"},
	})
}

// firstInFlight queues m0's "down" and waits until its email is being
// sent (held by release): the lane then has room for defaultLaneBacklog.
func (q *queueEnv) firstInFlight() {
	q.t.Helper()
	q.event(0, "down")
	select {
	case <-q.entered:
	case <-time.After(20 * time.Second): // failure bound only
		q.t.Fatal("m0 was not sent")
	}
}

// waitInserted waits for n alert log inserts (any status).
func (q *queueEnv) waitInserted(n int) {
	q.t.Helper()
	timeout := time.After(20 * time.Second) // failure bound only
	for range n {
		select {
		case <-q.qs.inserted:
		case <-timeout:
			q.t.Fatalf("alert log inserts did not happen")
		}
	}
}

// summarize sends the summary after a restart and checks the inbox.
func (q *queueEnv) summarize(maxEmails int) {
	q.t.Helper()
	q.stopWriter()
	q.a = q.newAlerter()
	q.clk.advance(summaryBatchDelay)
	q.flush()
	if q.summaries() != 1 || len(q.emails) > maxEmails {
		q.t.Fatalf("%d emails, %d summaries", len(q.emails), q.summaries())
	}
	q.check(summaryBatchDelay)
}

// contactsFor serves one contact for every monitor.
type contactsFor struct {
	*store.SQLiteStore
	contact model.AlertContact
}

func (c *contactsFor) GetAlertContactsForMonitor(context.Context, int64) ([]model.AlertContact, error) {
	return []model.AlertContact{c.contact}, nil
}

// queueStore reports each alert log insert on inserted, and holds the
// overflow rows of the log writer while gate is set and not closed.
type queueStore struct {
	contactsFor
	mu       sync.Mutex
	gate     chan struct{}
	inserted chan model.AlertLog
}

func (q *queueStore) InsertAlertLog(ctx context.Context, al *model.AlertLog) error {
	q.mu.Lock()
	gate := q.gate
	q.mu.Unlock()
	if gate != nil && strings.HasPrefix(al.Detail, "alert backlog full") {
		<-gate
	}
	err := q.SQLiteStore.InsertAlertLog(ctx, al)
	q.inserted <- *al
	return err
}

// 100 monitors down at once through the real queue: the contact's lane
// holds 16, and with the cap on the overflow is deferred instead of
// dropped, so every monitor reaches the inbox (one email, then one summary
// of the rest) and nothing is left waiting.
func TestCapManyMonitorsDownThroughQueue(t *testing.T) {
	q := newQueueEnv(t, 100, 20)
	q.firstInFlight()
	for i := 1; i < 100; i++ {
		q.event(i, "down")
	}
	// m0 is in flight, m1-m16 queued: the 83 others go to the writer.
	q.waitInserted(100 - 1 - defaultLaneBacklog)
	close(q.release)
	q.a.wg.Wait()
	q.waitInserted(1 + defaultLaneBacklog)
	q.summarize(2)
	if q.emails[0].summary || q.emails[0].order[0] != 0 {
		t.Fatalf("first email %+v, want m0 alone", q.emails[0])
	}
}

// Regression (a): an overflow row written late. Y's "down" overflows a full
// lane and waits in the log writer (database busy); Y's "up" goes through
// the lane and is emailed; then the "down" row is written. The summary must
// say Y is up (its state now), not down (the deferred row written last).
func TestCapSummaryStateWhenOverflowRowIsLate(t *testing.T) {
	q := newQueueEnv(t, 18, 20)
	gate := make(chan struct{})
	q.qs.mu.Lock()
	q.qs.gate = gate
	q.qs.mu.Unlock()
	q.firstInFlight()
	for i := 1; i < 17; i++ { // m1-m16 queued: the lane is full
		q.event(i, "down")
	}
	q.event(17, "down") // overflows: held in the writer
	close(q.release)
	q.a.wg.Wait()
	q.waitInserted(17)
	q.event(17, "up") // emailed on its own: nothing deferred is written yet
	q.a.wg.Wait()
	q.waitInserted(1)
	close(gate)
	q.waitInserted(1) // the late "down" row, now deferred
	q.summarize(19)
}

// Regression (b): an older delivery reaches the cap check after a newer
// overflow. Y's "down" has left the lane and waits for a send slot; the
// lane fills, Y's "up" overflows and is deferred; then "down" gets its slot,
// finds a deferred alert and is deferred with a higher id. The summary must
// say Y is up.
func TestCapSummaryStateWhenOlderDeliveryIsDeferredLast(t *testing.T) {
	q := newQueueEnv(t, 17, 20)
	close(q.release)
	for range cap(q.a.sem) { // every send slot taken
		q.a.sem <- struct{}{}
	}
	q.event(0, "down")                           // Y: dequeued by the worker, waits for a slot
	deadline := time.Now().Add(20 * time.Second) // failure bound only
	for {
		q.a.mu.Lock()
		waiting := 0
		for _, t := range q.a.tenants {
			waiting += t.inFlight
		}
		q.a.mu.Unlock()
		if waiting == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker did not take Y's delivery")
		}
		runtime.Gosched()
	}
	for i := 1; i <= defaultLaneBacklog; i++ {
		q.event(i, "down")
	}
	q.event(0, "up") // overflows: deferred by the writer
	q.waitInserted(1)
	for range cap(q.a.sem) {
		<-q.a.sem
	}
	q.a.wg.Wait()
	q.waitInserted(1 + defaultLaneBacklog)
	q.summarize(1)
}

func (e *capEnv) countStatus(status string) int {
	var n int
	e.s.DB().QueryRow("SELECT COUNT(*) FROM alert_log WHERE status = ?", status).Scan(&n)
	return n
}

// Alerts deferred while a summary is being sent are not in it and stay
// deferred (only the rows read for it are resolved); the next summary
// carries them.
func TestCapSummaryResolvesOnlyItsBatch(t *testing.T) {
	e := newCapEnv(t, 3, 1)
	e.alert(0, "down")
	e.alert(1, "down") // deferred
	inner := e.a.sendRaw
	once := true
	e.a.sendRaw = func(ctx context.Context, cfg *config.Config, from, to string, msg []byte) error {
		if once {
			once = false
			e.alert(1, "up")   // same monitor, deferred during the send
			e.alert(2, "down") // another monitor
		}
		return inner(ctx, cfg, from, to, msg)
	}
	e.clk.advance(summaryBatchDelay)
	e.flush()
	if e.summaries() != 1 || e.countStatus(model.AlertStatusDeferred) != 2 || e.countStatus(model.AlertStatusSummarized) != 1 {
		t.Fatalf("summaries %d, deferred %d, summarized %d", e.summaries(), e.countStatus(model.AlertStatusDeferred), e.countStatus(model.AlertStatusSummarized))
	}
	e.clk.advance(summaryInterval)
	e.flush()
	e.check(summaryInterval + summaryBatchDelay)
}

// A shutdown while a summary is being sent leaves its alerts deferred and
// does not count as a failed attempt.
func TestCapShutdownDuringSummaryKeepsAlertsDeferred(t *testing.T) {
	e := newCapEnv(t, 2, 1)
	e.alert(0, "down")
	e.alert(1, "down")
	ctx, cancel := context.WithCancel(context.Background())
	e.a.sendRaw = func(ctx context.Context, _ *config.Config, _, _ string, _ []byte) error {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	e.clk.advance(summaryBatchDelay)
	var wg sync.WaitGroup
	e.a.flushSummaries(ctx, &wg)
	wg.Wait()
	if e.countStatus(model.AlertStatusDeferred) != 1 {
		t.Fatalf("deferred %d, want 1", e.countStatus(model.AlertStatusDeferred))
	}
	e.a.summaries.mu.Lock()
	defer e.a.summaries.mu.Unlock()
	if len(e.a.summaries.fails) != 0 || len(e.a.summaries.next) != 0 || len(e.a.summaries.inFlight) != 0 {
		t.Fatalf("state fails %v next %v inFlight %v", e.a.summaries.fails, e.a.summaries.next, e.a.summaries.inFlight)
	}
}

// A summary lists monitors in the order they were first deferred, one entry
// per monitor however many alerts it has.
func TestCapSummaryOrder(t *testing.T) {
	e := newCapEnv(t, 4, 1)
	e.alert(3, "down") // individual
	for _, idx := range []int{2, 0, 1, 2, 0} {
		e.alert(idx, map[bool]string{true: "down", false: "up"}[e.truth[idx] != "down"])
		e.clk.advance(time.Second)
	}
	e.clk.advance(summaryBatchDelay)
	e.flush()
	if got := fmt.Sprint(e.emails[1].order); got != "[2 0 1]" {
		t.Fatalf("summary order %s, want [2 0 1]", got)
	}
	e.check(summaryBatchDelay + 5*time.Second)
}

// runSummaries runs a round at once when it starts (alerts deferred before a
// restart), then one at every tick (driven here, not by a timer).
func TestCapRunSummariesTicks(t *testing.T) {
	e := newCapEnv(t, 2, 1)
	ticks := make(chan time.Time)
	sent := make(chan struct{}, 2)
	inner := e.a.sendRaw
	e.a.sendRaw = func(ctx context.Context, cfg *config.Config, from, to string, msg []byte) error {
		err := inner(ctx, cfg, from, to, msg)
		sent <- struct{}{}
		return err
	}
	e.a.summaryTicks = ticks
	waitSent := func(what string) {
		select {
		case <-sent:
		case <-time.After(20 * time.Second): // failure bound only
			t.Fatalf("no summary %s", what)
		}
		// Then until the round recorded it (spacing, rows resolved).
		deadline := time.Now().Add(20 * time.Second)
		for {
			e.a.summaries.mu.Lock()
			busy := len(e.a.summaries.inFlight)
			e.a.summaries.mu.Unlock()
			if busy == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("summary %s did not finish", what)
			}
			runtime.Gosched()
		}
	}
	e.alert(0, "down")
	e.alert(1, "down") // deferred
	e.clk.advance(summaryBatchDelay)
	ctx, cancel := context.WithCancel(context.Background())
	go e.a.Start(ctx)
	waitSent("at start")
	e.alert(1, "up") // deferred again: the hour's one email was sent
	e.clk.advance(summaryInterval)
	ticks <- time.Time{}
	waitSent("after one tick")
	cancel()
	<-e.a.Done()
	if e.summaries() != 2 {
		t.Fatalf("%d summaries", e.summaries())
	}
	e.check(summaryInterval + summaryBatchDelay)
}

// Deferred alerts not delivered within deferredMaxAge are given up
// (failed, logged once) and the contact gets individual emails again.
func TestCapDeferredAlertsExpire(t *testing.T) {
	e := newCapEnv(t, 2, 1)
	e.alert(0, "down")
	e.alert(1, "down")
	e.summaryErr = errors.New("421 try later")
	e.clk.advance(summaryBatchDelay)
	e.flush()
	e.clk.advance(deferredMaxAge)
	e.flush()
	var detail string
	e.s.DB().QueryRow("SELECT detail FROM alert_log WHERE status = 'failed'").Scan(&detail)
	if e.countStatus(model.AlertStatusDeferred) != 0 || !strings.Contains(detail, "given up") {
		t.Fatalf("deferred %d, failed detail %q", e.countStatus(model.AlertStatusDeferred), detail)
	}
	e.alert(1, "up")
	if n := len(e.emails); n != 2 || e.emails[1].summary {
		t.Fatalf("emails %+v, want the recovery emailed alone", e.emails)
	}
}

// A round does not wait for a slow summary: another contact's summary goes
// out while the first one hangs.
func TestCapSummaryRoundDoesNotWaitForSlowContact(t *testing.T) {
	e := newCapEnv(t, 2, 1)
	ctx := context.Background()
	other, err := e.s.CreateAlertContact(ctx, &model.AlertContact{UserID: e.uid, Type: "email", Value: "second@example.com", Name: "d"}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	e.alert(0, "down")
	e.alert(1, "down") // deferred for the first contact
	first := e.contact
	e.contact = *other
	e.alert(0, "down")
	e.alert(1, "down") // deferred for the second contact
	e.contact = first
	hang, done := make(chan struct{}), make(chan string, 10)
	var mu sync.Mutex
	concurrent, maxConcurrent := 0, 0
	inner := e.a.sendRaw
	e.a.sendRaw = func(ctx context.Context, cfg *config.Config, from, to string, msg []byte) error {
		if to == first.Value {
			mu.Lock()
			concurrent++
			maxConcurrent = max(maxConcurrent, concurrent)
			mu.Unlock()
			<-hang
			mu.Lock()
			concurrent--
			mu.Unlock()
		}
		err := inner(ctx, cfg, from, to, msg)
		done <- to
		return err
	}
	e.clk.advance(summaryBatchDelay)
	var wg sync.WaitGroup
	e.a.flushSummaries(ctx, &wg) // returns at once
	if got := <-done; got != other.Value {
		t.Fatalf("first summary to %s", got)
	}
	e.a.flushSummaries(ctx, &wg) // the hanging contact is not started twice
	e.a.flushSummaries(ctx, &wg)
	close(hang)
	wg.Wait()
	if got := <-done; got != first.Value || e.summaryAttempts() != 2 || maxConcurrent != 1 || len(done) != 0 {
		t.Fatalf("second summary to %s, %d attempts, %d at once for one contact", got, e.summaryAttempts(), maxConcurrent)
	}
}

// The entry of a paused or deleted monitor says so instead of a stale state.
func TestSummaryLineStates(t *testing.T) {
	for _, c := range []struct {
		m    store.DeferredMonitor
		want string
	}{
		{store.DeferredMonitor{MonitorID: 4, Exists: true, Name: "api", Target: "https://a/", Enabled: true, Status: "up", Message: "HTTP 200"}, `UP: Monitor "api" (https://a/): HTTP 200`},
		{store.DeferredMonitor{MonitorID: 4, Exists: true, Name: "api", Target: "https://a/", Enabled: false, Status: "down"}, `PAUSED: Monitor "api" (https://a/) is paused; its state when paused: down`},
		{store.DeferredMonitor{MonitorID: 4, Exists: true, Name: "api", Target: "https://a/", Enabled: true, Status: "unknown"}, `UNKNOWN: Monitor "api" (https://a/), no check result yet`},
		{store.DeferredMonitor{MonitorID: 4}, `DELETED: monitor #4 was deleted`},
	} {
		if got := summaryLine(c.m); got != c.want {
			t.Errorf("got %q\nwant %q", got, c.want)
		}
	}
}

// The spacing after failures doubles from 5 minutes and stops at 60.
func TestSummarySpacing(t *testing.T) {
	want := []time.Duration{5, 5, 10, 20, 40, 60, 60, 60}
	for fails, w := range want {
		if got := summarySpacing(fails); got != w*time.Minute {
			t.Errorf("summarySpacing(%d) = %v, want %v", fails, got, w*time.Minute)
		}
	}
	if got := summarySpacing(1000); got != time.Hour {
		t.Errorf("summarySpacing(1000) = %v", got)
	}
}

// A success resets the failure count: the next failure waits 5 minutes,
// not 10.
func TestCapSummaryFailuresResetAfterSuccess(t *testing.T) {
	e := newCapEnv(t, 2, 1)
	e.alert(0, "down")
	e.alert(1, "down")
	e.summaryErr = errors.New("421 try later")
	e.clk.advance(summaryBatchDelay)
	e.flush() // fails: next in 5 min
	e.summaryErr = nil
	e.clk.advance(summaryInterval)
	e.flush() // succeeds
	if e.summaries() != 1 {
		t.Fatalf("%d summaries", e.summaries())
	}
	e.alert(1, "up") // deferred
	e.summaryErr = errors.New("421 try later")
	e.clk.advance(summaryInterval)
	e.flush() // fails once more
	attempts := e.summaryAttempts()
	e.summaryErr = nil
	e.clk.advance(summaryInterval)
	e.flush()
	if e.summaryAttempts() != attempts+1 || e.summaries() != 2 {
		t.Fatalf("no retry 5 minutes after the first failure following a success (attempts %d -> %d)", attempts, e.summaryAttempts())
	}
}

// The subject counts as down only monitors that are down and checked now.
func TestSummarySubjectDownCount(t *testing.T) {
	b := &store.DeferredBatch{Monitors: []store.DeferredMonitor{
		{MonitorID: 1, Exists: true, Enabled: true, Status: "down", Name: "a"},
		{MonitorID: 2, Exists: true, Enabled: false, Status: "down", Name: "b"},
		{MonitorID: 3, Status: "down"},
		{MonitorID: 4, Exists: true, Enabled: true, Status: "up", Name: "d"},
	}}
	subject, _ := summaryMessage(b, 20)
	if !strings.Contains(subject, "4 monitor(s) changed, 1 down now") {
		t.Fatalf("subject %q", subject)
	}
}

// With the cap turned off, alerts deferred before still go out in a summary
// (worded without a limit), and new alerts are emailed one by one.
func TestCapTurnedOffWithDeferredAlerts(t *testing.T) {
	e := newCapEnv(t, 2, 1)
	e.alert(0, "down")
	e.alert(1, "down") // deferred
	e.cfg.MaxAlertEmailsPerHour = 0
	e.alert(0, "up") // emailed: no cap
	if len(e.emails) != 2 || e.emails[1].summary {
		t.Fatalf("emails %+v", e.emails)
	}
	var body string
	inner := e.a.sendRaw
	e.a.sendRaw = func(ctx context.Context, cfg *config.Config, from, to string, msg []byte) error {
		body = decodeQP(t, msg)
		return inner(ctx, cfg, from, to, msg)
	}
	e.clk.advance(summaryBatchDelay)
	e.flush()
	if e.summaries() != 1 || strings.Contains(body, "limit of 0") || strings.Contains(body, "fewer than 0") {
		t.Fatalf("summaries %d, body:\n%s", e.summaries(), body)
	}
	e.check(summaryBatchDelay)
}

// idleStore records writes from the summary loop.
type idleStore struct {
	*fakeStore
	oldest  []store.DeferredContact
	expires int
}

func (s *idleStore) ListDeferredAlertContacts(context.Context) ([]store.DeferredContact, error) {
	return s.oldest, nil
}

func (s *idleStore) ExpireDeferredAlerts(context.Context, time.Time, string) (int64, error) {
	s.expires++
	s.oldest = nil
	return 1, nil
}

// The summary loop writes nothing while nothing is old enough to expire.
func TestSummaryLoopExpiresOnlyWhenNeeded(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	is := &idleStore{fakeStore: &fakeStore{}}
	a := newOutcomeAlerter(is, smtpCfg(0), nil, &mailRecorder{}, &testClock{t: now})
	var wg sync.WaitGroup
	a.flushSummaries(context.Background(), &wg)
	is.oldest = []store.DeferredContact{{ContactID: 1, Oldest: now.Add(-time.Hour)}}
	a.flushSummaries(context.Background(), &wg)
	wg.Wait()
	if is.expires != 0 {
		t.Fatalf("%d expiry writes with nothing old", is.expires)
	}
	is.oldest = []store.DeferredContact{{ContactID: 1, Oldest: now.Add(-deferredMaxAge - time.Second)}}
	a.flushSummaries(context.Background(), &wg)
	wg.Wait()
	if is.expires != 1 {
		t.Fatalf("%d expiry writes, want 1", is.expires)
	}
}
