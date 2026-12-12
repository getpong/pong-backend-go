package netguard

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/netguard/fakedns"
)

// silentResolver returns the address of a local UDP listener that reads
// queries and never answers.
func silentResolver(t *testing.T) netip.AddrPort {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen: %v", err)
	}
	t.Cleanup(func() { silent.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := silent.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return netip.MustParseAddrPort(silent.LocalAddr().String())
}

// pinnedTestGuard returns a strict guard (127.0.0.1 allowed) pinned to
// resolvers, with Go's per-attempt timeout taken as 5s.
func pinnedTestGuard(resolvers ...netip.AddrPort) *Guard {
	g := NewWithOptions(Options{
		Exceptions: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Resolvers:  resolvers,
	})
	g.pinned.attemptTimeout = 5 * time.Second
	return g
}

func lookupTXT(g *Guard, name string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := g.Resolver().LookupTXT(ctx, name)
	return err
}

// TestPinnedResolverTimeoutAttribution checks that one query cut short by
// the caller's deadline does not mark the resolver as failing, while one
// that had its full per-attempt time does.
func TestPinnedResolverTimeoutAttribution(t *testing.T) {
	good := fakedns.Start(t, map[string]fakedns.Records{"txt.example": {TXT: []string{"ok"}}})
	g := pinnedTestGuard(silentResolver(t), good.AddrPort())
	p := g.pinned

	// The caller's 200ms deadline is shorter than the per-attempt timeout
	// and the resolver has no earlier timeout: it is not held responsible.
	if err := lookupTXT(g, "txt.example.", 200*time.Millisecond); err == nil {
		t.Fatal("lookup through the silent resolver succeeded")
	}
	if p.failedAt[0].Load() != 0 || p.failedAt[1].Load() != 0 {
		t.Fatal("one caller timeout marked a resolver as failing")
	}

	// The query had its full (here 100ms) attempt time: the silent resolver
	// is marked and the next lookup goes to the other one first.
	p.attemptTimeout = 100 * time.Millisecond
	p.silentAt[0].Store(0) // only the full-attempt rule applies
	if err := lookupTXT(g, "txt.example.", 300*time.Millisecond); err == nil {
		t.Fatal("lookup through the silent resolver succeeded")
	}
	if p.failedAt[0].Load() == 0 {
		t.Fatal("full-attempt timeout did not mark the resolver")
	}
	if err := lookupTXT(g, "txt.example.", 2*time.Second); err != nil {
		t.Fatalf("lookup after failover: %v", err)
	}
}

// TestPinnedResolverRefusedFailover checks that a resolver whose host
// rejects queries (closed UDP port: "connection refused") is marked, so
// that lookups go to the next one.
func TestPinnedResolverRefusedFailover(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen: %v", err)
	}
	closed := netip.MustParseAddrPort(pc.LocalAddr().String())
	pc.Close()
	good := fakedns.Start(t, map[string]fakedns.Records{"txt.example": {TXT: []string{"ok"}}})
	g := pinnedTestGuard(closed, good.AddrPort())

	// Go retries the query (next attempt or resolv.conf server), which
	// goes to the other resolver once the first is marked.
	err = lookupTXT(g, "txt.example.", 2*time.Second)
	if g.pinned.failedAt[0].Load() == 0 {
		t.Fatalf("refused resolver not marked (lookup error: %v)", err)
	}
	if err != nil {
		if err := lookupTXT(g, "txt.example.", 2*time.Second); err != nil {
			t.Fatalf("lookup after failover: %v", err)
		}
	}
	if g.pinned.failedAt[1].Load() != 0 {
		t.Fatal("working resolver marked")
	}
}

// TestPinnedResolverSilentShortDeadlines checks that a dead resolver is
// marked even when every caller's deadline is shorter than the per-attempt
// timeout: after the second lookup that times out on it.
func TestPinnedResolverSilentShortDeadlines(t *testing.T) {
	good := fakedns.Start(t, map[string]fakedns.Records{"txt.example": {TXT: []string{"ok"}}})
	g := pinnedTestGuard(silentResolver(t), good.AddrPort())
	p := g.pinned

	if err := lookupTXT(g, "txt.example.", 200*time.Millisecond); err == nil {
		t.Fatal("lookup through the silent resolver succeeded")
	}
	if p.failedAt[0].Load() != 0 {
		t.Fatal("marked after the first short timeout")
	}
	if err := lookupTXT(g, "txt.example.", 200*time.Millisecond); err == nil {
		t.Fatal("lookup through the silent resolver succeeded")
	}
	if p.failedAt[0].Load() == 0 {
		t.Fatal("not marked after the second short timeout")
	}
	// A generous deadline: the secondary answers at once, while a lookup
	// sent to the silent resolver first would still time out.
	for range 3 {
		if err := lookupTXT(g, "txt.example.", 2*time.Second); err != nil {
			t.Fatalf("lookup after failover: %v", err)
		}
	}
	if p.failedAt[1].Load() != 0 {
		t.Fatal("working resolver marked")
	}
}

// TestPinnedResolverBusyNotDemoted checks that short-deadline timeouts on a
// black-holed name do not mark a resolver that keeps answering other
// queries, nor does a single one mark an idle resolver.
func TestPinnedResolverBusyNotDemoted(t *testing.T) {
	primary := fakedns.Start(t, map[string]fakedns.Records{
		"txt.example":  {TXT: []string{"ok"}},
		"slow.example": {Drop: true},
	})
	secondary := fakedns.Start(t, map[string]fakedns.Records{"txt.example": {TXT: []string{"ok"}}})
	g := pinnedTestGuard(primary.AddrPort(), secondary.AddrPort())
	p := g.pinned
	slow := func() {
		if err := lookupTXT(g, "slow.example.", 200*time.Millisecond); err == nil {
			t.Fatal("black-holed name resolved")
		}
	}

	// Idle: one slow lookup.
	slow()
	if p.silentAt[0].Load() == 0 {
		t.Fatal("read timeout not seen")
	}
	if p.failedAt[0].Load() != 0 {
		t.Fatal("one slow lookup marked an idle resolver")
	}

	// Busy: other lookups keep succeeding meanwhile.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			if err := lookupTXT(g, "txt.example.", time.Second); err != nil {
				t.Errorf("lookup: %v", err)
			}
		}
	}()
	for range 4 {
		slow()
		if p.failedAt[0].Load() != 0 {
			break
		}
	}
	close(stop)
	wg.Wait()
	if p.failedAt[0].Load() != 0 {
		t.Fatal("short timeouts on a black-holed name marked a busy resolver")
	}
	if n := len(secondary.Questions()); n != 0 {
		t.Fatalf("secondary resolver queried %d times", n)
	}
}

// expiredContext is a context whose deadline has passed but whose timer has
// not fired yet: Err is still nil, as happens between the deadline and the
// context's timer goroutine running.
type expiredContext struct{ context.Context }

func (expiredContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

// TestPinnedResolverDialAfterDeadline checks that dials made once the
// caller's deadline has passed, before ctx.Err() reports it (Go's resolver
// moves on to its next server and attempt right after a read timeout), do
// not mark the resolvers.
func TestPinnedResolverDialAfterDeadline(t *testing.T) {
	good := fakedns.Start(t, map[string]fakedns.Records{})
	g := pinnedTestGuard(silentResolver(t), good.AddrPort())
	c, err := g.pinned.dial(expiredContext{context.Background()}, "udp", "")
	if err == nil {
		c.Close()
		t.Fatal("dial after the deadline succeeded")
	}
	if g.pinned.failedAt[0].Load() != 0 || g.pinned.failedAt[1].Load() != 0 {
		t.Fatalf("dial after the deadline (%v) marked a resolver", err)
	}
}

// TestPinnedResolverTimeoutRules drives track directly with in-memory
// connections whose reads time out.
func TestPinnedResolverTimeoutRules(t *testing.T) {
	p := newPinnedResolver(NewWithOptions(Options{}), []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")})
	read := func(ctx context.Context, fullAttempt, answer bool) {
		c, peer := net.Pipe()
		defer c.Close()
		defer peer.Close()
		tc := p.track(ctx, c, 0, fullAttempt)
		if answer {
			go peer.Write([]byte{0})
		} else {
			c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		}
		tc.Read(make([]byte, 1))
	}
	reset := func() {
		p.failedAt[0].Store(0)
		p.okAt[0].Store(0)
		p.silentAt[0].Store(0)
	}
	marked := func() bool { return p.failedAt[0].Load() != 0 }
	live := context.Background()
	canceled, cancel := context.WithCancel(live)
	cancel()

	// A full attempt that times out marks the resolver.
	read(live, true, false)
	if !marked() {
		t.Fatal("full-attempt timeout did not mark")
	}
	// An answer clears the mark.
	read(live, true, true)
	if marked() {
		t.Fatal("answer did not clear the mark")
	}

	// Not if the resolver answered another query meanwhile.
	reset()
	c, peer := net.Pipe()
	tc := p.track(live, c, 0, true)
	read(live, true, true)
	c.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	tc.Read(make([]byte, 1))
	c.Close()
	peer.Close()
	if marked() {
		t.Fatal("timeout marked a resolver that answered meanwhile")
	}

	// A canceled address lookup keeps the per-attempt deadline but is not a
	// full attempt: the first such timeout does not mark, the next does.
	reset()
	read(canceled, true, false)
	if marked() {
		t.Fatal("first canceled timeout marked")
	}
	read(canceled, true, false)
	if !marked() {
		t.Fatal("second canceled timeout did not mark")
	}

	// Likewise for timeouts cut short by the caller's deadline; an answer
	// in between starts over.
	reset()
	read(live, false, false)
	read(live, false, true)
	read(live, false, false)
	if marked() {
		t.Fatal("timeouts separated by an answer marked")
	}
	read(live, false, false)
	if !marked() {
		t.Fatal("second consecutive short timeout did not mark")
	}
}

func TestResolvConfTimeout(t *testing.T) {
	dir := t.TempDir()
	for content, want := range map[string]time.Duration{
		"nameserver 1.1.1.1\n":                   5 * time.Second,
		"options ndots:2 timeout:2 attempts:3\n": 2 * time.Second,
		"options timeout:0\n":                    time.Second,
		"# options timeout:9\noptions rotate\n":  5 * time.Second,
		"options timeout:3\noptions timeout:7\n": 7 * time.Second,
		"search corp.example\noptions timeout:1": time.Second,
	} {
		path := filepath.Join(dir, "resolv.conf")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := resolvConfTimeout(path); got != want {
			t.Errorf("%q: timeout = %v, want %v", content, got, want)
		}
	}
	if got := resolvConfTimeout(filepath.Join(dir, "missing")); got != 5*time.Second {
		t.Errorf("missing file: timeout = %v", got)
	}
}
