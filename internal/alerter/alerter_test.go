package alerter

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
)

// fakeStore implements store.AlerterStore in memory.
type fakeStore struct {
	mu       sync.Mutex
	contacts map[int64][]model.AlertContact
	logs     []model.AlertLog
}

func (s *fakeStore) GetAlertContactsForMonitor(_ context.Context, monitorID int64) ([]model.AlertContact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.contacts[monitorID], nil
}

func (s *fakeStore) InsertAlertLog(_ context.Context, al *model.AlertLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, *al)
	return nil
}

func (s *fakeStore) logCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.logs)
}

func setTimeouts(t *testing.T, httpTimeout, smtpTimeout time.Duration) {
	t.Helper()
	oldHTTP, oldSMTP := httpSendTimeout, smtpSendTimeout
	httpSendTimeout, smtpSendTimeout = httpTimeout, smtpTimeout
	t.Cleanup(func() { httpSendTimeout, smtpSendTimeout = oldHTTP, oldSMTP })
}

// hangingServer accepts requests and never answers until the client gives up
// or the test ends. started receives one value per request received.
func hangingServer(t *testing.T) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	release := make(chan struct{})
	started := make(chan struct{}, 256)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default: // never block the handler; tests read at most cap(started)
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs before srv.Close
	return srv, started
}

func testEvent(monitorID int64) model.StateChangeEvent {
	return testEventFor(0, monitorID)
}

func testEventFor(userID, monitorID int64) model.StateChangeEvent {
	return model.StateChangeEvent{
		Monitor:   model.Monitor{ID: monitorID, UserID: userID, Name: "m", Target: "https://example.invalid"},
		OldStatus: "up",
		NewStatus: "down",
		Result:    model.CheckResult{Message: "boom", CheckedAt: time.Now()},
	}
}

func TestSendWebhookHangingEndpointTimesOut(t *testing.T) {
	setTimeouts(t, 300*time.Millisecond, 300*time.Millisecond)
	srv, _ := hangingServer(t)

	start := time.Now()
	err := SendWebhook(context.Background(), srv.URL, testEvent(1))
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected error from hanging webhook, got nil")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("SendWebhook took %s, expected it to be bounded by the timeout", elapsed)
	}
}

func TestSendSlackHangingEndpointTimesOut(t *testing.T) {
	setTimeouts(t, 300*time.Millisecond, 300*time.Millisecond)
	srv, _ := hangingServer(t)

	start := time.Now()
	if err := SendSlack(context.Background(), srv.URL, testEvent(1)); err == nil {
		t.Fatal("expected error from hanging slack endpoint, got nil")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SendSlack took %s", elapsed)
	}
}

func TestSendWebhookRedirectLoopIsCapped(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/again", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	if err := SendWebhook(context.Background(), srv.URL, testEvent(1)); err == nil {
		t.Fatal("expected error for redirect loop")
	}
	if n := hits.Load(); n > maxRedirects+1 {
		t.Fatalf("followed %d requests, cap is %d redirects", n, maxRedirects)
	}
}

func TestHangingContactDoesNotBlockOtherMonitors(t *testing.T) {
	// Long send timeout: the hanging delivery stays in flight for the whole test.
	setTimeouts(t, 30*time.Second, 30*time.Second)
	hang, hangStarted := hangingServer(t)

	delivered := make(chan struct{}, 1)
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delivered <- struct{}{}
	}))
	defer good.Close()

	fs := &fakeStore{contacts: map[int64][]model.AlertContact{
		1: {{ID: 10, Type: "webhook", Value: hang.URL}},
		2: {{ID: 20, Type: "webhook", Value: good.URL}},
	}}
	ch := make(chan model.StateChangeEvent, 10)
	a := NewAlerter(fs, ch, &config.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Start(ctx)

	ch <- testEvent(1)
	select {
	case <-hangStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("hanging webhook never received the request")
	}

	ch <- testEvent(2)
	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("alert for monitor 2 was blocked by the hanging contact of monitor 1")
	}

	eventually(t, "the successful delivery to be logged", func() bool { return fs.logCount() == 1 })
	cancel()
	select {
	case <-a.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("alerter did not stop after cancel")
	}
	// Only the successful delivery is logged; the hanging one was aborted by
	// shutdown and must not appear as sent.
	if n := fs.logCount(); n != 1 {
		t.Fatalf("expected 1 alert log, got %d", n)
	}
}

func TestShutdownWhileSendHanging(t *testing.T) {
	setTimeouts(t, 30*time.Second, 30*time.Second)
	hang, hangStarted := hangingServer(t)

	fs := &fakeStore{contacts: map[int64][]model.AlertContact{
		1: {{ID: 10, Type: "webhook", Value: hang.URL}},
	}}
	ch := make(chan model.StateChangeEvent, 10)
	a := NewAlerter(fs, ch, &config.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	go a.Start(ctx)

	ch <- testEvent(1)
	select {
	case <-hangStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("hanging webhook never received the request")
	}

	start := time.Now()
	cancel()
	select {
	case <-a.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done() did not close while a send was hanging")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("shutdown took %s", elapsed)
	}
	if n := fs.logCount(); n != 0 {
		t.Fatalf("send aborted by shutdown wrote %d alert log rows, want 0", n)
	}
}

func TestPerTenantConcurrencyIsBounded(t *testing.T) {
	setTimeouts(t, 30*time.Second, 30*time.Second)
	hang, hangStarted := hangingServer(t)

	var contacts []model.AlertContact
	for i := 0; i < defaultMaxSendsPerTenant+5; i++ {
		contacts = append(contacts, model.AlertContact{ID: int64(i), Type: "webhook", Value: hang.URL})
	}
	fs := &fakeStore{contacts: map[int64][]model.AlertContact{1: contacts}}
	ch := make(chan model.StateChangeEvent, 1)
	a := NewAlerter(fs, ch, &config.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	go a.Start(ctx)

	ch <- testEvent(1)
	for i := 0; i < defaultMaxSendsPerTenant; i++ {
		select {
		case <-hangStarted:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d deliveries started", i)
		}
	}
	select {
	case <-hangStarted:
		t.Fatal("more deliveries of one tenant in flight than the per-tenant limit")
	case <-time.After(200 * time.Millisecond):
	}

	cancel()
	select {
	case <-a.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("alerter did not stop")
	}
}

func TestSendEmailHangingServerTimesOut(t *testing.T) {
	setTimeouts(t, 300*time.Millisecond, 300*time.Millisecond)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c) // accept, never greet
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	cfg := &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "pong@example.com"}

	start := time.Now()
	if err := SendEmail(cfg, "user@example.com", testEvent(1)); err == nil {
		t.Fatal("expected error from hanging SMTP server")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SendEmail took %s", elapsed)
	}
}

func TestSendEmailPlainServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type result struct {
		cmds []string
		data string
	}
	resCh := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		var res result
		write := func(s string) { c.Write([]byte(s + "\r\n")) }
		write("220 localhost ESMTP fake")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				resCh <- res
				return
			}
			line = strings.TrimRight(line, "\r\n")
			res.cmds = append(res.cmds, line)
			switch {
			case strings.HasPrefix(line, "EHLO"):
				write("250-localhost")
				write("250 8BITMIME")
			case strings.HasPrefix(line, "DATA"):
				write("354 go ahead")
				var sb strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					sb.WriteString(l)
				}
				res.data = sb.String()
				write("250 ok")
			case strings.HasPrefix(line, "QUIT"):
				write("221 bye")
				resCh <- res
				return
			default:
				write("250 ok")
			}
		}
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	cfg := &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "pong@example.com"}
	if err := SendEmail(cfg, "user@example.com", testEvent(1)); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}

	res := <-resCh
	joined := strings.Join(res.cmds, "\n")
	for _, want := range []string{"EHLO localhost", "MAIL FROM:<pong@example.com>", "RCPT TO:<user@example.com>", "DATA", "QUIT"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing SMTP command %q in:\n%s", want, joined)
		}
	}
	for _, want := range []string{"From: Pong <pong@example.com>\r\n", "To: user@example.com\r\n", "Subject: [Pong Monitor] m is DOWN\r\n"} {
		if !strings.Contains(res.data, want) {
			t.Errorf("message missing %q:\n%s", want, res.data)
		}
	}
}

func TestSendEmailRequiresAuthWhenCredentialsConfigured(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		c.Write([]byte("220 localhost ESMTP fake\r\n"))
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "EHLO") {
				c.Write([]byte("250 localhost\r\n")) // no AUTH advertised
			} else {
				c.Write([]byte("250 ok\r\n"))
			}
		}
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	cfg := &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "pong@example.com", SMTPUser: "u", SMTPPass: "p"}
	err = SendEmail(cfg, "user@example.com", testEvent(1))
	if err == nil || !strings.Contains(err.Error(), "AUTH") {
		t.Fatalf("expected AUTH error, got %v", err)
	}
}

// sendWithin sends ev on ch, failing the test if the alerter does not accept
// it within d (i.e. the consume loop is blocked).
func sendWithin(t *testing.T, ch chan<- model.StateChangeEvent, ev model.StateChangeEvent, d time.Duration) {
	t.Helper()
	select {
	case ch <- ev:
	case <-time.After(d):
		t.Fatalf("alert channel blocked: consume loop did not accept event for monitor %d", ev.Monitor.ID)
	}
}

func stopAlerter(t *testing.T, a *Alerter, cancel context.CancelFunc) {
	t.Helper()
	cancel()
	select {
	case <-a.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("alerter did not stop promptly after cancel")
	}
}

func (a *Alerter) snapshot() (tenants, totalPending int, dropped int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.tenants), a.totalPending, a.dropped
}

func (a *Alerter) tenantPending(userID int64) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t := a.tenants[userID]; t != nil {
		return t.pending
	}
	return 0
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSlowTenantDoesNotStarveOtherTenants(t *testing.T) {
	setTimeouts(t, 30*time.Second, 30*time.Second)
	hang, hangStarted := hangingServer(t)

	delivered := make(chan struct{}, 1)
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case delivered <- struct{}{}:
		default:
		}
	}))
	defer good.Close()

	// User 1: three flapping monitors, each with the same 25 blackhole contacts.
	var bad []model.AlertContact
	for i := 0; i < 25; i++ {
		bad = append(bad, model.AlertContact{ID: int64(100 + i), Type: "webhook", Value: hang.URL})
	}
	fs := &fakeStore{contacts: map[int64][]model.AlertContact{
		1: bad, 2: bad, 3: bad,
		50: {{ID: 900, Type: "webhook", Value: good.URL}}, // user 2
	}}
	ch := make(chan model.StateChangeEvent) // unbuffered: every send needs the consume loop
	a := NewAlerter(fs, ch, &config.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Start(ctx)

	for i := 0; i < 40; i++ {
		sendWithin(t, ch, testEventFor(1, int64(1+i%3)), time.Second)
	}
	eventually(t, "user 1 to reach its concurrency limit", func() bool {
		return len(hangStarted) == defaultMaxSendsPerTenant
	})

	sendWithin(t, ch, testEventFor(2, 50), time.Second)
	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("user 2's alert was starved by user 1's hanging contacts")
	}
	eventually(t, "user 2's alert to be logged", func() bool { return fs.logCount() == 1 })

	if n := len(hangStarted); n != defaultMaxSendsPerTenant {
		t.Fatalf("user 1 has %d sends in flight, limit is %d", n, defaultMaxSendsPerTenant)
	}
	if p := a.tenantPending(1); p > defaultTenantBacklog {
		t.Fatalf("user 1 backlog is %d, limit is %d", p, defaultTenantBacklog)
	}
	if _, _, dropped := a.snapshot(); dropped == 0 {
		t.Fatal("expected user 1's overflow to be dropped")
	}

	stopAlerter(t, a, cancel)
	if n := fs.logCount(); n != 1 {
		t.Fatalf("expected only user 2's alert to be logged, got %d rows", n)
	}
}

func TestPerContactOrderingPreserved(t *testing.T) {
	setTimeouts(t, 5*time.Second, 5*time.Second)

	got := make(chan string, 10)
	releaseFirst := make(chan struct{})
	var first atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p webhookPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode: %v", err)
		}
		got <- p.Status
		if first.CompareAndSwap(false, true) {
			<-releaseFirst // the first delivery is slow
		}
	}))
	defer srv.Close()

	fs := &fakeStore{contacts: map[int64][]model.AlertContact{
		1: {{ID: 10, Type: "webhook", Value: srv.URL}},
	}}
	ch := make(chan model.StateChangeEvent, 10)
	a := NewAlerter(fs, ch, &config.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Start(ctx)

	down := testEventFor(1, 1)
	up := testEventFor(1, 1)
	up.OldStatus, up.NewStatus = "down", "up"
	downAgain := testEventFor(1, 1)

	ch <- down
	if s := <-got; s != "down" {
		t.Fatalf("first delivery: got %q, want down", s)
	}
	ch <- up
	ch <- downAgain
	select {
	case s := <-got:
		close(releaseFirst)
		t.Fatalf("%q delivered while the earlier delivery to the same contact was in flight", s)
	case <-time.After(200 * time.Millisecond):
	}
	close(releaseFirst)

	for _, want := range []string{"up", "down"} {
		select {
		case s := <-got:
			if s != want {
				t.Fatalf("out of order: got %q, want %q", s, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("delivery %q never arrived", want)
		}
	}
	eventually(t, "3 alert logs", func() bool { return fs.logCount() == 3 })
	stopAlerter(t, a, cancel)
}

func TestTenantBacklogBoundedAndOverflowDropped(t *testing.T) {
	setTimeouts(t, 30*time.Second, 30*time.Second)
	hang, hangStarted := hangingServer(t)

	fs := &fakeStore{contacts: map[int64][]model.AlertContact{
		1: {{ID: 10, Type: "webhook", Value: hang.URL}},
	}}
	ch := make(chan model.StateChangeEvent) // unbuffered
	a := NewAlerter(fs, ch, &config.Config{})
	a.tenantBacklog = 5
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Start(ctx)

	const events = 30
	for i := 0; i < events; i++ {
		sendWithin(t, ch, testEventFor(7, 1), time.Second)
	}
	// One in flight, 5 queued, the rest dropped.
	eventually(t, "overflow to be dropped", func() bool {
		_, total, dropped := a.snapshot()
		return dropped == events-1-5 && total == 5
	})
	if p := a.tenantPending(7); p != 5 {
		t.Fatalf("tenant backlog = %d, want 5", p)
	}
	eventually(t, "the first send to start", func() bool { return len(hangStarted) == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := len(hangStarted); n != 1 {
		t.Fatalf("%d sends started for a single contact, want 1", n)
	}

	stopAlerter(t, a, cancel)
	tenants, total, dropped := a.snapshot()
	if tenants != 0 || total != 0 {
		t.Fatalf("after shutdown: %d tenants, %d pending; want 0, 0", tenants, total)
	}
	if dropped != events {
		t.Fatalf("dropped = %d, want %d (overflow + queued + aborted)", dropped, events)
	}
	if n := len(hangStarted); n != 1 {
		t.Fatalf("queued deliveries were started after shutdown: %d sends", n)
	}
	if n := fs.logCount(); n != 0 {
		t.Fatalf("%d alert log rows for deliveries that never completed", n)
	}
}

func TestGlobalBacklogBounded(t *testing.T) {
	setTimeouts(t, 30*time.Second, 30*time.Second)
	hang, hangStarted := hangingServer(t)

	contacts := map[int64][]model.AlertContact{}
	for m := int64(1); m <= 20; m++ {
		contacts[m] = []model.AlertContact{{ID: m, Type: "webhook", Value: hang.URL}}
	}
	fs := &fakeStore{contacts: contacts}
	ch := make(chan model.StateChangeEvent)
	a := NewAlerter(fs, ch, &config.Config{})
	a.totalBacklog = 3
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Start(ctx)

	// 20 tenants, 3 events each: one in flight per tenant, then the global
	// backlog of 3 fills and every other delivery is dropped.
	// The first event of each tenant is sent once the previous one is in
	// flight, so none of them meets a full global backlog.
	for m := int64(1); m <= 20; m++ {
		sendWithin(t, ch, testEventFor(m, m), time.Second)
		eventually(t, "the tenant's first send to start", func() bool { return len(hangStarted) == int(m) })
	}
	for round := 0; round < 2; round++ {
		for m := int64(1); m <= 20; m++ {
			sendWithin(t, ch, testEventFor(m, m), time.Second)
		}
	}
	eventually(t, "global backlog to fill", func() bool {
		_, total, dropped := a.snapshot()
		return total == 3 && dropped == 60-20-3
	})
	if tenants, _, _ := a.snapshot(); tenants != 20 {
		t.Fatalf("%d tenants tracked, want 20 (only tenants with work)", tenants)
	}
	stopAlerter(t, a, cancel)
	if tenants, total, _ := a.snapshot(); tenants != 0 || total != 0 {
		t.Fatalf("after shutdown: %d tenants, %d pending", tenants, total)
	}
}

func TestTenantStateReleasedWhenIdle(t *testing.T) {
	setTimeouts(t, 5*time.Second, 5*time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	const users = 50
	contacts := map[int64][]model.AlertContact{}
	for u := int64(1); u <= users; u++ {
		contacts[u] = []model.AlertContact{
			{ID: u * 10, Type: "webhook", Value: srv.URL},
			{ID: u*10 + 1, Type: "slack", Value: srv.URL}, // non-200 from slack is fine: still logged
		}
	}
	fs := &fakeStore{contacts: contacts}
	ch := make(chan model.StateChangeEvent, users)
	a := NewAlerter(fs, ch, &config.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Start(ctx)

	for u := int64(1); u <= users; u++ {
		ch <- testEventFor(u, u)
		ch <- testEventFor(u, u)
	}
	eventually(t, "all deliveries", func() bool { return fs.logCount() == users*4 })
	eventually(t, "tenant state to be released", func() bool {
		tenants, total, _ := a.snapshot()
		return tenants == 0 && total == 0
	})

	// A released tenant is recreated on its next event.
	ch <- testEventFor(1, 1)
	eventually(t, "delivery after release", func() bool { return fs.logCount() == users*4+2 })
	eventually(t, "tenant state to be released again", func() bool {
		tenants, _, _ := a.snapshot()
		return tenants == 0
	})
	stopAlerter(t, a, cancel)
}

func TestNoDeliveriesStartAfterCancel(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()

	fs := &fakeStore{contacts: map[int64][]model.AlertContact{
		1: {{ID: 10, Type: "webhook", Value: srv.URL}},
	}}
	a := NewAlerter(fs, make(chan model.StateChangeEvent), &config.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.handleEvent(ctx, testEventFor(1, 1))
	a.wg.Wait()
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d deliveries started after cancel", n)
	}
	if n := fs.logCount(); n != 0 {
		t.Fatalf("%d alert log rows after cancel", n)
	}
}

// fakeSMTP serves one SMTP session. ehloOK controls whether EHLO is accepted
// (advertising extra extensions) or rejected so the client falls back to
// HELO. It returns the commands the client sent.
func fakeSMTP(t *testing.T, ehloOK bool, ehloExt ...string) (host, port string, cmds <-chan []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	out := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		var got []string
		defer func() { out <- got }()
		write := func(s string) { c.Write([]byte(s + "\r\n")) }
		write("220 localhost SMTP fake")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			got = append(got, line)
			switch {
			case strings.HasPrefix(line, "EHLO"):
				if !ehloOK {
					write("502 5.5.1 command not implemented")
					continue
				}
				lines := append([]string{"localhost"}, ehloExt...)
				for i, l := range lines {
					sep := "-"
					if i == len(lines)-1 {
						sep = " "
					}
					write("250" + sep + l)
				}
			case strings.HasPrefix(line, "AUTH"):
				write("235 ok")
			case strings.HasPrefix(line, "DATA"):
				write("354 go ahead")
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
				}
				write("250 ok")
			case strings.HasPrefix(line, "QUIT"):
				write("221 bye")
				return
			default:
				write("250 ok")
			}
		}
	}()
	host, port, _ = net.SplitHostPort(ln.Addr().String())
	return host, port, out
}

func TestSendEmailHELOOnlyServerSkipsAuth(t *testing.T) {
	host, port, cmds := fakeSMTP(t, false)
	cfg := &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "pong@example.com", SMTPUser: "u", SMTPPass: "p"}
	if err := SendEmail(cfg, "user@example.com", testEvent(1)); err != nil {
		t.Fatalf("SendEmail to HELO-only server with credentials: %v (net/smtp.SendMail skips AUTH here)", err)
	}
	joined := strings.Join(<-cmds, "\n")
	if !strings.Contains(joined, "HELO localhost") {
		t.Fatalf("expected HELO fallback, got:\n%s", joined)
	}
	if strings.Contains(joined, "AUTH") {
		t.Fatalf("AUTH sent to a HELO-only server:\n%s", joined)
	}
}

func TestSendEmailAuthWhenAdvertised(t *testing.T) {
	// PlainAuth allows an unencrypted connection when the host is "localhost".
	_, port, cmds := fakeSMTP(t, true, "AUTH PLAIN")
	cfg := &config.Config{SMTPHost: "localhost", SMTPPort: port, SMTPFrom: "pong@example.com", SMTPUser: "u", SMTPPass: "p"}
	if err := SendRawMail(context.Background(), cfg, "noreply@example.com", "user@example.com", []byte("Subject: hi\r\n\r\nbody")); err != nil {
		t.Fatalf("SendRawMail: %v", err)
	}
	joined := strings.Join(<-cmds, "\n")
	for _, want := range []string{"EHLO localhost", "AUTH PLAIN", "MAIL FROM:<noreply@example.com>", "RCPT TO:<user@example.com>"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestSendRawMailNoCredentialsSkipsAuth(t *testing.T) {
	host, port, cmds := fakeSMTP(t, true, "AUTH PLAIN")
	cfg := &config.Config{SMTPHost: host, SMTPPort: port}
	if err := SendRawMail(context.Background(), cfg, "noreply@example.com", "user@example.com", []byte("Subject: hi\r\n\r\nbody")); err != nil {
		t.Fatalf("SendRawMail: %v", err)
	}
	if joined := strings.Join(<-cmds, "\n"); strings.Contains(joined, "AUTH") {
		t.Fatalf("AUTH attempted without credentials:\n%s", joined)
	}
}

func TestSendRawMailHonoursContext(t *testing.T) {
	setTimeouts(t, 30*time.Second, 30*time.Second)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c // never greet
		}
	}()
	defer func() {
		select {
		case c := <-accepted:
			c.Close()
		default:
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	cfg := &config.Config{SMTPHost: host, SMTPPort: port}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := SendRawMail(ctx, cfg, "a@example.com", "b@example.com", []byte("x")); err == nil {
		t.Fatal("expected error from silent server")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SendRawMail ignored its context: took %s", elapsed)
	}
}
