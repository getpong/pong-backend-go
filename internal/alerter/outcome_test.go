package alerter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/store"
)

// mailRecorder is an Alerter.sendMail hook: it records each email and
// answers with err (nil: accepted).
type mailRecorder struct {
	mu    sync.Mutex
	to    []string
	notes []string
	err   func(to string) error
}

func (m *mailRecorder) send(_ context.Context, _ *config.Config, to string, _ model.StateChangeEvent, note string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.to = append(m.to, to)
	m.notes = append(m.notes, note)
	if m.err != nil {
		return m.err(to)
	}
	return nil
}

func (m *mailRecorder) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.to)
}

// testClock is a manually advanced clock.
// testClock is a manual clock, safe for concurrent use.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) { c.set(c.now().Add(d)) }

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func smtpCfg(capPerHour int) *config.Config {
	return &config.Config{SMTPHost: "smtp.example.com", SMTPPort: "25", SMTPFrom: "pong@example.com", MaxAlertEmailsPerHour: capPerHour}
}

func newOutcomeAlerter(s store.AlerterStore, cfg *config.Config, sender *HTTPSender, mails *mailRecorder, clk *testClock) *Alerter {
	a := NewAlerter(s, make(chan model.StateChangeEvent), cfg, sender)
	a.sendMail = mails.send
	a.now = clk.now
	return a
}

func emailContact(id int64, addr string) model.AlertContact {
	return model.AlertContact{ID: id, Type: "email", Value: addr, Verified: true}
}

// Every delivery outcome is recorded as what happened, not as sent.
func TestAlertLogRecordsOutcome(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ok.Close()

	mails := &mailRecorder{err: func(to string) error {
		switch to {
		case "refused@example.com":
			return &RecipientRefusedError{Err: errors.New("email domain not allowed")}
		case "broken@example.com":
			return errors.New("send email to broken@example.com: 550 mailbox unavailable")
		}
		return nil
	}}
	clk := &testClock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	unverified := emailContact(2, "new@example.com")
	unverified.Verified = false
	cases := []struct {
		contact model.AlertContact
		cfg     *config.Config
		sender  *HTTPSender
		status  string
		detail  string
		mailed  bool
	}{
		{emailContact(1, "ok@example.com"), smtpCfg(0), nil, model.AlertStatusSent, "", true},
		{unverified, smtpCfg(0), nil, model.AlertStatusRefused, "not verified", false},
		{emailContact(3, "refused@example.com"), smtpCfg(0), nil, model.AlertStatusRefused, "domain not allowed", true},
		{emailContact(4, "broken@example.com"), smtpCfg(0), nil, model.AlertStatusFailed, "550 mailbox unavailable", true},
		{emailContact(5, "ok@example.com"), &config.Config{}, nil, model.AlertStatusFailed, "not configured", false},
		{model.AlertContact{ID: 6, Type: "webhook", Value: ok.URL}, smtpCfg(0), permissiveSender(), model.AlertStatusSent, "", false},
		{model.AlertContact{ID: 7, Type: "webhook", Value: failing.URL}, smtpCfg(0), permissiveSender(), model.AlertStatusFailed, "500", false},
		{model.AlertContact{ID: 8, Type: "slack", Value: failing.URL}, smtpCfg(0), permissiveSender(), model.AlertStatusFailed, "500", false},
		// Strict guard: the test server's loopback address is refused.
		{model.AlertContact{ID: 9, Type: "webhook", Value: ok.URL}, smtpCfg(0), NewHTTPSender(netguard.Strict()), model.AlertStatusRefused, netguard.BlockedMessage, false},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%d %s %s", c.contact.ID, c.contact.Type, c.status), func(t *testing.T) {
			fs := &fakeStore{}
			before := mails.count()
			a := newOutcomeAlerter(fs, c.cfg, c.sender, mails, clk)
			a.deliver(context.Background(), testEvent(1), c.contact, "msg")
			if len(fs.logs) != 1 {
				t.Fatalf("%d alert log rows, want 1", len(fs.logs))
			}
			l := fs.logs[0]
			if l.Status != c.status || !strings.Contains(l.Detail, c.detail) || (c.detail == "" && l.Detail != "") {
				t.Fatalf("logged status %q detail %q; want %q containing %q", l.Status, l.Detail, c.status, c.detail)
			}
			if l.AlertContactID != c.contact.ID || l.Type != "down" || !l.SentAt.Equal(clk.now()) {
				t.Fatalf("row %+v", l)
			}
			if mailed := mails.count() > before; mailed != c.mailed {
				t.Fatalf("email attempted = %v, want %v", mailed, c.mailed)
			}
		})
	}
}

// Unverified email contacts are not skipped silently any more: the event
// reaches deliver, which records them as refused.
func TestUnverifiedContactLoggedAsRefused(t *testing.T) {
	unverified := emailContact(2, "new@example.com")
	unverified.Verified = false
	fs := &fakeStore{contacts: map[int64][]model.AlertContact{1: {unverified}}}
	mails := &mailRecorder{}
	ch := make(chan model.StateChangeEvent, 1)
	a := NewAlerter(fs, ch, smtpCfg(0), nil)
	a.sendMail = mails.send
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Start(ctx)
	ch <- testEvent(1)
	eventually(t, "the refused delivery to be logged", func() bool { return fs.logCount() == 1 })
	fs.mu.Lock()
	st := fs.logs[0].Status
	fs.mu.Unlock()
	if st != model.AlertStatusRefused || mails.count() != 0 {
		t.Fatalf("status %q, %d emails; want refused and none", st, mails.count())
	}
}

// When the sent-email count cannot be read and nothing is pending, the alert
// is emailed anyway: an alert is worth more than the cap.
func TestAlertEmailCapCountErrorSendsAnyway(t *testing.T) {
	fs := &fakeStore{countErr: errors.New("database is locked")}
	mails := &mailRecorder{}
	clk := &testClock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	a := newOutcomeAlerter(fs, smtpCfg(1), nil, mails, clk)
	for i := range 3 {
		a.deliver(context.Background(), testEvent(int64(i)), emailContact(1, "a@example.com"), "m")
	}
	if mails.count() != 3 {
		t.Fatalf("%d emails, want 3", mails.count())
	}
	for _, l := range fs.logs {
		if l.Status != model.AlertStatusSent || l.Channel != "email" {
			t.Fatalf("row %+v", l)
		}
	}
}

// blockingRefusedStore blocks the insert of refused rows until release is
// closed.
type blockingRefusedStore struct {
	*fakeStore
	release chan struct{}
}

func (s *blockingRefusedStore) InsertAlertLog(ctx context.Context, al *model.AlertLog) error {
	if al.Status == model.AlertStatusRefused {
		<-s.release
	}
	return s.fakeStore.InsertAlertLog(ctx, al)
}

// Recording an alert to an unverified contact takes no tenant worker: with a
// single worker per tenant and that record stuck on a busy database, the
// tenant's webhook alert is still delivered.
func TestUnverifiedRefusalDoesNotHoldTenantWorker(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ok.Close()
	unverified := emailContact(2, "new@example.com")
	unverified.Verified = false
	fs := &blockingRefusedStore{
		fakeStore: &fakeStore{contacts: map[int64][]model.AlertContact{1: {unverified, {ID: 3, Type: "webhook", Value: ok.URL}}}},
		release:   make(chan struct{}),
	}
	ch := make(chan model.StateChangeEvent, 1)
	a := NewAlerter(fs, ch, smtpCfg(0), permissiveSender())
	a.maxPerTenant = 1
	ctx, cancel := context.WithCancel(context.Background())
	go a.Start(ctx)
	ch <- testEventFor(7, 1)
	eventually(t, "the webhook alert while the refused record is stuck", func() bool { return fs.logCount() == 1 })
	close(fs.release)
	eventually(t, "the refused record", func() bool { return fs.logCount() == 2 })
	cancel()
	<-a.Done()
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.logs[0].Status != model.AlertStatusSent || fs.logs[1].Status != model.AlertStatusRefused || fs.logs[1].Channel != "email" {
		t.Fatalf("logs %+v", fs.logs)
	}
}

// When the deferred alerts cannot be checked, the alert is deferred, not
// sent: an individual email could overtake a deferred one.
func TestAlertEmailCapPendingCheckErrorDefers(t *testing.T) {
	fs := &fakeStore{hasErr: errors.New("database is locked")}
	mails := &mailRecorder{}
	clk := &testClock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	a := newOutcomeAlerter(fs, smtpCfg(20), nil, mails, clk)
	a.deliver(context.Background(), testEvent(1), emailContact(1, "a@example.com"), "m")
	if mails.count() != 0 || len(fs.logs) != 1 || fs.logs[0].Status != model.AlertStatusDeferred {
		t.Fatalf("%d emails, logs %+v", mails.count(), fs.logs)
	}
}

// When the deferred row cannot be written, the alert is emailed instead:
// nothing is lost.
func TestAlertEmailCapDeferredWriteErrorSends(t *testing.T) {
	fs := &fakeStore{deferredInsertErr: errors.New("disk I/O error")}
	mails := &mailRecorder{}
	clk := &testClock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	a := newOutcomeAlerter(fs, smtpCfg(1), nil, mails, clk)
	for i := range 3 {
		a.deliver(context.Background(), testEvent(int64(i)), emailContact(1, "a@example.com"), "m")
	}
	if mails.count() != 3 {
		t.Fatalf("%d emails, want 3", mails.count())
	}
}

// The cap note ends exactly the last email the cap allows.
func TestAlertEmailCapNoteOnLastAllowedEmail(t *testing.T) {
	fs := &fakeStore{}
	mails := &mailRecorder{}
	clk := &testClock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	a := newOutcomeAlerter(fs, smtpCfg(3), nil, mails, clk)
	for i := range 4 {
		a.deliver(context.Background(), testEvent(int64(i)), emailContact(1, "a@example.com"), "m")
		clk.advance(time.Minute)
	}
	if mails.count() != 3 {
		t.Fatalf("%d emails, want 3", mails.count())
	}
	for i, note := range mails.notes {
		if (note != "") != (i == 2) {
			t.Fatalf("email %d note %q", i+1, note)
		}
	}
	if !strings.Contains(mails.notes[2], "Until about 2026-03-01 13:00 UTC") || strings.Contains(strings.ToLower(mails.notes[2]), "dashboard") {
		t.Fatalf("note %q", mails.notes[2])
	}
}

// At shutdown the log writer, stopped after the workers, writes the rows
// still queued.
func TestLogWriterDrainsAtStop(t *testing.T) {
	fs := &fakeStore{}
	a := newOutcomeAlerter(fs, smtpCfg(1), nil, &mailRecorder{}, &testClock{t: time.Now()})
	for i := range 5 {
		a.bgLogs <- model.AlertLog{MonitorID: int64(i), Status: model.AlertStatusDeferred}
	}
	stop := make(chan struct{})
	close(stop)
	a.runLogWriter(stop)
	if fs.logCount() != 5 {
		t.Fatalf("%d rows written, want 5", fs.logCount())
	}
}
