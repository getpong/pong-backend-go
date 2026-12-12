package checker

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
)

// localOnly is a strict guard that lets the test's 127.0.0.1 listeners
// through and blocks everything else.
func localOnly() *netguard.Guard {
	return netguard.Strict(netip.MustParsePrefix("127.0.0.1/32"))
}

func assertBlocked(t *testing.T, res model.CheckResult) {
	t.Helper()
	if res.Status != "down" || res.Message != netguard.BlockedMessage || res.LatencyMs != 0 || res.StatusCode != 0 {
		t.Fatalf("result = %+v, want down / %q with no latency or status code", res, netguard.BlockedMessage)
	}
}

func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("hello secret world"))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestHTTPCheckerGuard(t *testing.T) {
	srv, hits := countingServer(t)
	m := model.Monitor{ID: 1, Type: "keyword", Target: srv.URL, TimeoutSecs: 2, Keyword: "secret", KeywordType: "contains"}

	assertBlocked(t, NewHTTPChecker(netguard.Strict(), nil).Check(context.Background(), m))
	assertBlocked(t, NewHTTPChecker(nil, nil).Check(context.Background(), m)) // nil guard is strict
	if n := hits.Load(); n != 0 {
		t.Fatalf("strict checker reached the server %d times", n)
	}

	// Same result whatever is behind the address: a closed port too.
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	assertBlocked(t, NewHTTPChecker(netguard.Strict(), nil).Check(context.Background(), model.Monitor{Target: closedURL, TimeoutSecs: 2}))
	assertBlocked(t, NewHTTPChecker(netguard.Strict(), nil).Check(context.Background(), model.Monitor{Target: "http://169.254.169.254/latest/meta-data/", TimeoutSecs: 2}))
	assertBlocked(t, NewHTTPChecker(netguard.Strict(), nil).Check(context.Background(), model.Monitor{Target: "http://localhost:1/", TimeoutSecs: 2}))

	for name, g := range map[string]*netguard.Guard{"permissive": netguard.Permissive(), "exception": localOnly()} {
		res := NewHTTPChecker(g, nil).Check(context.Background(), m)
		if res.Status != "up" {
			t.Fatalf("%s: status = %q (%s), want up", name, res.Status, res.Message)
		}
	}
}

func TestHTTPCheckerRedirectToBlockedRefused(t *testing.T) {
	// The blocked destination is a real local listener on another loopback
	// address (or ::1), so the test also proves no connection is made.
	var internalHits atomic.Int32
	internal := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHits.Add(1)
	})}
	var internalURL string
	if ln, err := net.Listen("tcp", "[::1]:0"); err == nil {
		go internal.Serve(ln)
		t.Cleanup(func() { internal.Close() })
		internalURL = "http://" + ln.Addr().String() + "/"
	}

	targets := []string{"http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/"}
	if internalURL != "" {
		targets = append(targets, internalURL)
	}
	for _, target := range targets {
		var publicHits atomic.Int32
		public := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			publicHits.Add(1)
			http.Redirect(w, r, target, http.StatusFound)
		}))
		m := model.Monitor{ID: 1, Type: "http", Target: public.URL, TimeoutSecs: 2}
		res := NewHTTPChecker(localOnly(), nil).Check(context.Background(), m)
		public.Close()
		assertBlocked(t, res)
		if publicHits.Load() != 1 {
			t.Fatalf("allowed listener hit %d times, want 1", publicHits.Load())
		}
	}
	if n := internalHits.Load(); n != 0 {
		t.Fatalf("blocked listener reached %d times through a redirect", n)
	}

	// Permissive: the same redirect is followed.
	if internalURL != "" {
		public := httptest.NewServer(http.RedirectHandler(internalURL, http.StatusFound))
		defer public.Close()
		res := NewHTTPChecker(netguard.Permissive(), nil).Check(context.Background(), model.Monitor{Target: public.URL, TimeoutSecs: 2})
		if res.Status != "up" || internalHits.Load() != 1 {
			t.Fatalf("permissive redirect: %+v, internal hits %d", res, internalHits.Load())
		}
	}
}

func TestHTTPCheckerRedirectCap(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/again", http.StatusFound)
	}))
	defer srv.Close()
	res := NewHTTPChecker(localOnly(), nil).Check(context.Background(), model.Monitor{Target: srv.URL, TimeoutSecs: 2})
	if res.Status != "down" || !strings.Contains(res.Message, "stopped after 10 redirects") {
		t.Fatalf("result = %+v", res)
	}
	if n := hits.Load(); n != maxHTTPRedirects {
		t.Fatalf("%d requests, want %d", n, maxHTTPRedirects)
	}
}

func TestHTTPCheckerCredentialsNotForwardedCrossOrigin(t *testing.T) {
	for _, auth := range []struct{ name, blob, header string }{
		{"header", `{"type":"header","header":"X-Api-Key","value":"s3cret"}`, "X-Api-Key"},
		{"basic", `{"type":"basic","username":"u","password":"p"}`, "Authorization"},
	} {
		t.Run(auth.name, func(t *testing.T) {
			var mu sync.Mutex
			seen := map[string]string{}
			record := func(who string, r *http.Request) {
				mu.Lock()
				seen[who] = r.Header.Get(auth.header)
				mu.Unlock()
			}
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { record("other", r) }))
			defer other.Close()
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					record("origin", r)
					http.Redirect(w, r, "/same", http.StatusFound)
				case "/same":
					record("same", r)
					http.Redirect(w, r, other.URL+"/", http.StatusFound)
				}
			}))
			defer origin.Close()

			c := NewHTTPChecker(localOnly(), func(*model.Monitor) (string, error) { return auth.blob, nil })
			res := c.Check(context.Background(), model.Monitor{Target: origin.URL + "/", TimeoutSecs: 2, HttpAuthType: auth.name})
			if res.Status != "up" {
				t.Fatalf("result = %+v", res)
			}
			mu.Lock()
			defer mu.Unlock()
			if seen["origin"] == "" || seen["same"] == "" {
				t.Fatalf("credentials missing on the origin: %v", seen)
			}
			if v, ok := seen["other"]; !ok || v != "" {
				t.Fatalf("credentials forwarded to another origin: %q (seen %v)", v, seen)
			}
		})
	}
}

func TestSSLCheckerGuard(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "https://")
	m := model.Monitor{ID: 1, Type: "ssl", Target: target, TimeoutSecs: 2}

	assertBlocked(t, (&SSLChecker{Guard: netguard.Strict()}).Check(context.Background(), m))
	assertBlocked(t, (&SSLChecker{}).Check(context.Background(), m))
	assertBlocked(t, (&SSLChecker{Guard: netguard.Strict()}).Check(context.Background(), model.Monitor{Target: "https://169.254.169.254/", TimeoutSecs: 2}))

	// Permissive: the handshake happens (the test certificate is not trusted).
	res := (&SSLChecker{Guard: netguard.Permissive()}).Check(context.Background(), m)
	if res.Status != "down" || !strings.Contains(res.Message, "certificate") {
		t.Fatalf("permissive result = %+v, want a certificate error", res)
	}
	if strings.Contains(res.Message, "127.0.0.1") {
		t.Fatalf("message leaks the address: %q", res.Message)
	}
}

func TestPortCheckerGuard(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	tcp := model.Monitor{ID: 1, Type: "port", Protocol: "tcp", Target: ln.Addr().String(), TimeoutSecs: 2}

	assertBlocked(t, (&PortChecker{Guard: netguard.Strict()}).Check(context.Background(), tcp))
	assertBlocked(t, (&PortChecker{}).Check(context.Background(), tcp))
	assertBlocked(t, (&PortChecker{Guard: netguard.Strict()}).Check(context.Background(), model.Monitor{Protocol: "tcp", Target: "127.0.0.1:1", TimeoutSecs: 2}))
	assertBlocked(t, (&PortChecker{Guard: netguard.Strict()}).Check(context.Background(), model.Monitor{Protocol: "tcp", Target: "[::ffff:169.254.169.254]:80", TimeoutSecs: 2}))

	udpAddr := silentUDP(t)
	assertBlocked(t, (&PortChecker{Guard: netguard.Strict()}).Check(context.Background(), model.Monitor{Protocol: "udp", Target: udpAddr, TimeoutSecs: 1}))

	time.Sleep(20 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("strict port checker connected %d times", n)
	}

	res := (&PortChecker{Guard: netguard.Permissive()}).Check(context.Background(), tcp)
	if res.Status != "up" {
		t.Fatalf("permissive tcp = %+v", res)
	}
	res = (&PortChecker{Guard: localOnly()}).Check(context.Background(), tcp)
	if res.Status != "up" {
		t.Fatalf("exception tcp = %+v", res)
	}

	// Error messages do not carry dial details.
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := closed.Addr().String()
	closed.Close()
	res = (&PortChecker{Guard: netguard.Permissive()}).Check(context.Background(), model.Monitor{Protocol: "tcp", Target: addr, TimeoutSecs: 2})
	if res.Status != "down" || res.Message != "connection failed: connection refused" {
		t.Fatalf("closed port = %+v", res)
	}
}

// fakeDNS is a minimal UDP DNS server on 127.0.0.1 that answers every A query
// with the configured address.
type fakeDNS struct {
	addr    string
	answer  [4]byte
	queries atomic.Int32
}

func newFakeDNS(t *testing.T, answer string) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	f := &fakeDNS{addr: pc.LocalAddr().String(), answer: netip.MustParseAddr(answer).As4()}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			f.queries.Add(1)
			if resp := f.respond(buf[:n]); resp != nil {
				pc.WriteTo(resp, from)
			}
		}
	}()
	return f
}

func (f *fakeDNS) respond(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	// Question: QNAME labels, then QTYPE and QCLASS.
	i := 12
	for i < len(q) && q[i] != 0 {
		i += int(q[i]) + 1
	}
	i += 5
	if i > len(q) {
		return nil
	}
	question := q[12:i]
	qtype := binary.BigEndian.Uint16(q[i-4 : i-2])

	resp := make([]byte, 12, 64)
	copy(resp[0:2], q[0:2])                      // ID
	binary.BigEndian.PutUint16(resp[2:], 0x8180) // response, RD, RA, NOERROR
	binary.BigEndian.PutUint16(resp[4:], 1)      // QDCOUNT
	resp = append(resp, question...)
	if qtype == 1 { // A
		binary.BigEndian.PutUint16(resp[6:], 1) // ANCOUNT
		resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		resp = append(resp, f.answer[:]...)
	}
	return resp
}

func (f *fakeDNS) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", f.addr)
	}}
}

func TestDNSCheckerStrictHidesNonPublicAnswers(t *testing.T) {
	private := newFakeDNS(t, "10.0.0.5")
	public := newFakeDNS(t, "93.184.216.34")

	for _, path := range []string{"system", "custom"} {
		t.Run(path, func(t *testing.T) {
			check := func(g *netguard.Guard, f *fakeDNS, m model.Monitor) model.CheckResult {
				m.Type, m.DnsRecordType, m.TimeoutSecs = "dns", "A", 2
				c := &DNSChecker{Guard: g}
				if path == "system" {
					c.resolver = f.resolver()
				} else {
					m.DnsResolver = f.addr
				}
				return c.Check(context.Background(), m)
			}

			for _, expected := range []string{"", "10.0.0.5", "nothing"} {
				res := check(localOnly(), private, model.Monitor{Target: "internal.example.com", DnsExpectedValue: expected})
				if res.Status != "down" || res.Message != StrictDNSFailureMessage || res.LatencyMs != 0 {
					t.Fatalf("strict, expected %q: %+v", expected, res)
				}
			}

			res := check(localOnly(), public, model.Monitor{Target: "www.example.com"})
			if res.Status != "up" || !strings.Contains(res.Message, "93.184.216.34") {
				t.Fatalf("strict, public answer: %+v", res)
			}

			res = check(netguard.Permissive(), private, model.Monitor{Target: "internal.example.com"})
			if res.Status != "up" || !strings.Contains(res.Message, "10.0.0.5") {
				t.Fatalf("permissive: %+v", res)
			}

			// Names that can only be internal are refused before any query.
			before := private.queries.Load()
			for _, name := range []string{"local", "metadata.google.internal", "printer.local", "localhost", "10.0.0.1"} {
				assertBlocked(t, check(localOnly(), private, model.Monitor{Target: name}))
			}
			if private.queries.Load() != before {
				t.Fatal("internal names were queried")
			}
		})
	}
}

func TestDNSCheckerCustomResolverMustBePublic(t *testing.T) {
	f := newFakeDNS(t, "93.184.216.34")
	for _, resolver := range []string{f.addr, "169.254.169.254", "10.0.0.2:53", "[::1]:53", "localhost"} {
		m := model.Monitor{Type: "dns", DnsRecordType: "A", Target: "www.example.com", DnsResolver: resolver, TimeoutSecs: 2}
		assertBlocked(t, (&DNSChecker{Guard: netguard.Strict()}).Check(context.Background(), m))
		assertBlocked(t, (&DNSChecker{}).Check(context.Background(), m))
	}
	if n := f.queries.Load(); n != 0 {
		t.Fatalf("blocked resolver received %d queries", n)
	}

	m := model.Monitor{Type: "dns", DnsRecordType: "A", Target: "www.example.com", DnsResolver: f.addr, TimeoutSecs: 2}
	if res := (&DNSChecker{Guard: netguard.Permissive()}).Check(context.Background(), m); res.Status != "up" {
		t.Fatalf("permissive custom resolver: %+v", res)
	}
}
