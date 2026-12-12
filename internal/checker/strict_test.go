package checker

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/netguard/fakedns"
)

// pinnedGuard is a strict guard that lets 127.0.0.1 through and resolves
// names only through dns.
func pinnedGuard(dns *fakedns.Server) *netguard.Guard {
	return netguard.NewWithOptions(netguard.Options{
		Exceptions: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Resolvers:  []netip.AddrPort{dns.AddrPort()},
	})
}

// testZone maps names to loopback (allowed by pinnedGuard) or to a private
// address (refused); "missing.example" does not exist.
func testZone(t *testing.T) *fakedns.Server {
	return fakedns.Start(t, map[string]fakedns.Records{
		"api.example":     {A: []string{"127.0.0.1"}, MX: []string{"mail.example"}},
		"sub.api.example": {A: []string{"127.0.0.1"}},
		"other.example":   {A: []string{"127.0.0.1"}},
		"internal.example": {
			A:   []string{"10.0.0.5"},
			TXT: []string{"internal secret"},
			MX:  []string{"mail.example"},
			NS:  []string{"ns.example"},
		},
		"mixed.example":          {A: []string{"127.0.0.1", "10.0.0.6"}, TXT: []string{"mixed"}},
		"alias.example":          {CNAME: "api.example"},      // public target
		"internal-alias.example": {CNAME: "internal.example"}, // private target
		"mixed-alias.example":    {CNAME: "mixed.example"},
		"dangling.example":       {CNAME: "missing.example"},
		// DKIM delegation: an alias to a provider's TXT-only name.
		"sel._domainkey.example":    {CNAME: "sel.dkim.provider.example"},
		"sel.dkim.provider.example": {TXT: []string{"v=DKIM1; p=abc"}},
		// Alias chains x -> y -> z, to a private and a public address.
		"chain-x.example":     {CNAME: "chain-y.example"},
		"chain-y.example":     {CNAME: "chain-z.example"},
		"chain-z.example":     {A: []string{"10.0.0.7"}},
		"pub-chain-x.example": {CNAME: "pub-chain-y.example"},
		"pub-chain-y.example": {CNAME: "api.example"},
		"txt.example":         {TXT: []string{"v=spf1 -all"}, MX: []string{"mail.example"}},
		"com":                 {NS: []string{"a.gtld-servers.net"}},
	})
}

func u(t *testing.T, s string) *url.URL {
	t.Helper()
	v, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCredentialsAllowed(t *testing.T) {
	tests := []struct {
		orig, dest string
		keep       bool
	}{
		{"http://api.example.com/health", "https://api.example.com/health", true},      // upgrade
		{"http://api.example.com:80/health", "https://api.example.com:443/x", true},    // explicit default ports
		{"http://api.example.com/health", "http://api.example.com/other", true},        // same origin
		{"https://API.example.com/health", "https://api.example.com:443/v2", true},     // case, explicit default port
		{"https://api.example.com/health", "http://api.example.com/health", false},     // downgrade
		{"http://api.example.com/health", "http://other.example.com/health", false},    // host change
		{"http://example.com/health", "http://api.example.com/health", false},          // subdomain
		{"http://api.example.com/health", "http://example.com/health", false},          // parent domain
		{"http://api.example.com/health", "http://api.example.com:8080/health", false}, // port change
		{"http://api.example.com:8080/", "https://api.example.com:8443/", false},       // upgrade on non-default ports
		{"http://api.example.com:8080/", "https://api.example.com/", false},            // upgrade from a non-default port
		{"https://api.example.com:8443/", "https://api.example.com:8443/x", true},      // same explicit port
	}
	for _, tt := range tests {
		if got := credentialsAllowed(u(t, tt.orig), u(t, tt.dest)); got != tt.keep {
			t.Errorf("credentialsAllowed(%s -> %s) = %v, want %v", tt.orig, tt.dest, got, tt.keep)
		}
	}
}

// TestCheckRedirectHeaders drives checkRedirect the way net/http does: each
// hop's headers are copied from the original request first.
func TestCheckRedirectHeaders(t *testing.T) {
	tests := []struct {
		name  string
		chain []string // original target, then each hop
		keep  bool     // credentials on the last hop
	}{
		{"http to https upgrade", []string{"http://api.example.com/health", "https://api.example.com/health"}, true},
		{"same host path", []string{"https://api.example.com/health", "https://api.example.com/v2/health"}, true},
		{"upgrade then path", []string{"http://api.example.com/", "https://api.example.com/", "https://api.example.com/v2"}, true},
		{"host change", []string{"https://api.example.com/", "https://cdn.example.net/"}, false},
		{"subdomain change", []string{"https://example.com/", "https://www.example.com/"}, false},
		{"port change", []string{"https://api.example.com/", "https://api.example.com:8443/"}, false},
		{"downgrade", []string{"https://api.example.com/", "http://api.example.com/"}, false},
		{"back to origin after leaving", []string{"https://api.example.com/", "https://evil.example.net/", "https://api.example.com/admin"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), authHeaderKey{}, "X-Api-Key")
			var via []*http.Request
			for i, hop := range tt.chain {
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, hop, nil)
				req.SetBasicAuth("u", "p")
				req.Header.Set("X-Api-Key", "s3cret")
				if i > 0 {
					if err := checkRedirect(req, via); err != nil {
						t.Fatal(err)
					}
				}
				if i == len(tt.chain)-1 {
					hasAuth := req.Header.Get("Authorization") != ""
					hasKey := req.Header.Get("X-Api-Key") != ""
					if hasAuth != tt.keep || hasKey != tt.keep {
						t.Fatalf("last hop: Authorization %v, X-Api-Key %v, want both %v", hasAuth, hasKey, tt.keep)
					}
				}
				via = append(via, req)
			}
		})
	}
}

// TestHTTPCheckerRedirectCredentials runs real redirect chains through the
// checker. Host names are resolved by a fake resolver to the local servers.
func TestHTTPCheckerRedirectCredentials(t *testing.T) {
	dns := testZone(t)
	var mu sync.Mutex
	seen := map[string][2]string{} // "host/path" -> [Authorization, X-Api-Key]
	handler := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Host+r.URL.Path] = [2]string{r.Header.Get("Authorization"), r.Header.Get("X-Api-Key")}
		mu.Unlock()
		if to := r.URL.Query().Get("to"); to != "" {
			http.Redirect(w, r, to, http.StatusFound)
		}
	}
	main := httptest.NewServer(http.HandlerFunc(handler))
	defer main.Close()
	alt := httptest.NewServer(http.HandlerFunc(handler))
	defer alt.Close()
	_, mainPort, _ := net.SplitHostPort(main.Listener.Addr().String())
	_, altPort, _ := net.SplitHostPort(alt.Listener.Addr().String())
	at := func(host, port, path string) string { return "http://" + net.JoinHostPort(host, port) + path }

	tests := []struct {
		name     string
		target   string
		finalKey string // host/path of the last hop
		keep     bool
	}{
		{"same host path", at("api.example", mainPort, "/?to=/final"), net.JoinHostPort("api.example", mainPort) + "/final", true},
		{"host change", at("api.example", mainPort, "/?to="+url.QueryEscape(at("other.example", mainPort, "/final"))), net.JoinHostPort("other.example", mainPort) + "/final", false},
		{"subdomain change", at("api.example", mainPort, "/?to="+url.QueryEscape(at("sub.api.example", mainPort, "/final"))), net.JoinHostPort("sub.api.example", mainPort) + "/final", false},
		{"port change", at("api.example", mainPort, "/?to="+url.QueryEscape(at("api.example", altPort, "/final"))), net.JoinHostPort("api.example", altPort) + "/final", false},
		{"back to origin", at("api.example", mainPort, "/?to="+url.QueryEscape(at("other.example", mainPort, "/bounce?to="+url.QueryEscape(at("api.example", mainPort, "/final"))))), net.JoinHostPort("api.example", mainPort) + "/final", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, auth := range []string{"basic", "header"} {
				mu.Lock()
				clear(seen)
				mu.Unlock()
				blob := `{"type":"basic","username":"u","password":"p"}`
				if auth == "header" {
					blob = `{"type":"header","header":"X-Api-Key","value":"s3cret"}`
				}
				c := NewHTTPChecker(pinnedGuard(dns), func(*model.Monitor) (string, error) { return blob, nil })
				res := c.Check(context.Background(), model.Monitor{Target: tt.target, TimeoutSecs: 2, HttpAuthType: auth})
				if res.Status != "up" {
					t.Fatalf("%s: result = %+v", auth, res)
				}
				mu.Lock()
				first := seen[net.JoinHostPort("api.example", mainPort)+"/"]
				final, ok := seen[tt.finalKey]
				mu.Unlock()
				idx := 0
				if auth == "header" {
					idx = 1
				}
				if first[idx] == "" {
					t.Fatalf("%s: no credentials on the target itself", auth)
				}
				if !ok {
					t.Fatalf("%s: final hop %s not reached", auth, tt.finalKey)
				}
				if (final[idx] != "") != tt.keep {
					t.Fatalf("%s: credentials on final hop = %q, want present %v", auth, final[idx], tt.keep)
				}
			}
		})
	}
}

// strictPair runs the same check against a missing name and a name that
// resolves only to a private address and requires identical, fixed results.
func strictPair(t *testing.T, kind string, check func(host string) model.CheckResult) {
	t.Helper()
	missing := check("missing.example")
	internal := check("internal.example")
	for name, res := range map[string]model.CheckResult{"missing": missing, "internal": internal} {
		if res.Status != "down" || res.Message != netguard.HostUnavailableMessage || res.LatencyMs != 0 || res.StatusCode != 0 {
			t.Fatalf("%s %s: result = %+v, want down / %q, no latency or status", kind, name, res, netguard.HostUnavailableMessage)
		}
	}
}

func TestStrictUnavailableHostsLookAlike(t *testing.T) {
	dns := testZone(t)
	g := pinnedGuard(dns)

	strictPair(t, "http", func(host string) model.CheckResult {
		return NewHTTPChecker(g, nil).Check(context.Background(), model.Monitor{Type: "http", Target: "http://" + host + "/", TimeoutSecs: 2})
	})
	strictPair(t, "ssl", func(host string) model.CheckResult {
		return (&SSLChecker{Guard: g}).Check(context.Background(), model.Monitor{Type: "ssl", Target: host, TimeoutSecs: 2})
	})
	strictPair(t, "port tcp", func(host string) model.CheckResult {
		return (&PortChecker{Guard: g}).Check(context.Background(), model.Monitor{Type: "port", Protocol: "tcp", Target: host + ":443", TimeoutSecs: 2})
	})
	strictPair(t, "port udp", func(host string) model.CheckResult {
		return (&PortChecker{Guard: g}).Check(context.Background(), model.Monitor{Type: "port", Protocol: "udp", Target: host + ":53", TimeoutSecs: 1})
	})

	// After a redirect from an allowed server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.URL.Query().Get("host")+"/", http.StatusFound)
	}))
	defer srv.Close()
	strictPair(t, "http redirect", func(host string) model.CheckResult {
		return NewHTTPChecker(g, nil).Check(context.Background(), model.Monitor{Type: "http", Target: srv.URL + "/?host=" + host, TimeoutSecs: 2})
	})

	// Names were looked up rooted only.
	for _, n := range dns.Names() {
		if n != "missing.example." && n != "internal.example." {
			t.Fatalf("unexpected name queried: %q (all: %v)", n, dns.Names())
		}
	}
}

func TestDNSCheckerUsesPinnedResolver(t *testing.T) {
	dns := testZone(t)
	for name, g := range map[string]*netguard.Guard{
		"strict":     pinnedGuard(dns),
		"permissive": netguard.NewWithOptions(netguard.Options{AllowPrivate: true, Resolvers: []netip.AddrPort{dns.AddrPort()}}),
	} {
		before := len(dns.Questions())
		res := (&DNSChecker{Guard: g}).Check(context.Background(), model.Monitor{Type: "dns", DnsRecordType: "TXT", Target: "txt.example", TimeoutSecs: 2})
		if res.Status != "up" || !strings.Contains(res.Message, "v=spf1 -all") {
			t.Fatalf("%s: result = %+v", name, res)
		}
		qs := dns.Questions()[before:]
		// Strict also resolves the name's addresses (none here).
		if name == "strict" && (!slices.Contains(qs, "txt.example. TXT") || slices.ContainsFunc(qs, func(q string) bool { return !strings.HasPrefix(q, "txt.example. ") })) {
			t.Fatalf("strict: questions = %v, want only the rooted name", qs)
		}
		if name == "permissive" && !slices.Contains(qs, "txt.example. TXT") {
			t.Fatalf("permissive: questions = %v", qs)
		}
	}
}

func TestDNSCheckerStrictFailuresLookAlike(t *testing.T) {
	dns := testZone(t)
	g := pinnedGuard(dns)
	check := func(target, rtype, expected string) model.CheckResult {
		return (&DNSChecker{Guard: g}).Check(context.Background(), model.Monitor{Type: "dns", DnsRecordType: rtype, Target: target, DnsExpectedValue: expected, TimeoutSecs: 2})
	}
	for _, tc := range []struct{ target, rtype, expected string }{
		{"missing.example", "A", ""},      // NXDOMAIN
		{"internal.example", "A", ""},     // private answer
		{"internal.example", "A", "10.0"}, // ... whatever the expected value
		{"missing.example", "TXT", ""},    // NXDOMAIN
		{"txt.example", "A", ""},          // exists, no A records
		{"other.example", "MX", ""},       // exists, no MX records
		// The queried name, or the canonical name, has a private address:
		// LookupCNAME returns the name itself when it has addresses only.
		{"internal.example", "CNAME", ""},
		{"internal.example", "CNAME", "internal"},
		{"internal-alias.example", "CNAME", ""}, // CNAME to a private name
		{"mixed-alias.example", "CNAME", ""},    // ... to public and private
		{"mixed.example", "CNAME", ""},
		{"chain-x.example", "CNAME", ""}, // x -> y -> z, z private (Go returns y or z)
		{"chain-y.example", "CNAME", ""},
		{"missing.example", "CNAME", ""},
		{"internal.example", "TXT", ""},
		{"internal.example", "TXT", "secret"},
		{"mixed.example", "TXT", ""},
		{"internal.example", "MX", ""},
		{"internal.example", "NS", ""},
		{"internal-alias.example", "TXT", ""}, // TXT of the target, via the CNAME
	} {
		res := check(tc.target, tc.rtype, tc.expected)
		if res.Status != "down" || res.Message != StrictDNSFailureMessage || res.LatencyMs != 0 {
			t.Fatalf("%s %s: result = %+v, want %q", tc.target, tc.rtype, res, StrictDNSFailureMessage)
		}
	}

	// Public names keep working, with the same messages as before.
	for _, tc := range []struct{ target, rtype, expected, msg string }{
		{"alias.example", "CNAME", "", "CNAME records: api.example."},
		{"alias.example", "CNAME", "API.example", "CNAME records: api.example."},
		{"api.example", "CNAME", "", "CNAME records: api.example."}, // no CNAME: the name itself
		// The canonical name has no address records: DKIM delegation, and
		// a dangling alias.
		{"sel._domainkey.example", "CNAME", "", "CNAME records: sel.dkim.provider.example."},
		{"dangling.example", "CNAME", "", "CNAME records: missing.example."},
		{"api.example", "MX", "", "MX records: 10 mail.example."},
		{"txt.example", "MX", "", "MX records: 10 mail.example."}, // no address records
		{"txt.example", "TXT", "spf1", "TXT records: v=spf1 -all"},
	} {
		if res := check(tc.target, tc.rtype, tc.expected); res.Status != "up" || res.Message != tc.msg {
			t.Fatalf("%s %s: result = %+v, want up / %q", tc.target, tc.rtype, res, tc.msg)
		}
	}

	// An alias chain x -> y -> z to a public address: Go returns y or z,
	// depending on which of its queries is answered first.
	for range 5 {
		if res := check("pub-chain-x.example", "CNAME", ""); res.Status != "up" ||
			(res.Message != "CNAME records: pub-chain-y.example." && res.Message != "CNAME records: api.example.") {
			t.Fatalf("pub-chain-x.example CNAME: result = %+v", res)
		}
	}

	// Permissive keeps descriptive messages and echoes private answers.
	p := netguard.NewWithOptions(netguard.Options{AllowPrivate: true, Resolvers: []netip.AddrPort{dns.AddrPort()}})
	pcheck := func(target, rtype string) model.CheckResult {
		return (&DNSChecker{Guard: p}).Check(context.Background(), model.Monitor{Type: "dns", DnsRecordType: rtype, Target: target, TimeoutSecs: 2})
	}
	res := pcheck("missing.example", "A")
	if res.Status != "down" || !strings.Contains(res.Message, "no such host") {
		t.Fatalf("permissive missing: %+v", res)
	}
	for _, tc := range []struct{ target, rtype, msg string }{
		{"internal.example", "CNAME", "CNAME records: internal.example."},
		{"internal-alias.example", "CNAME", "CNAME records: internal.example."},
		{"dangling.example", "CNAME", "CNAME records: missing.example."},
		{"internal.example", "TXT", "TXT records: internal secret"},
		{"internal.example", "MX", "MX records: 10 mail.example."},
	} {
		if res := pcheck(tc.target, tc.rtype); res.Status != "up" || res.Message != tc.msg {
			t.Fatalf("permissive %s %s: result = %+v, want up / %q", tc.target, tc.rtype, res, tc.msg)
		}
	}
}

func TestDNSCheckerLiteralAndSingleLabelTargets(t *testing.T) {
	dns := testZone(t)
	g := pinnedGuard(dns)
	check := func(target, rtype string) model.CheckResult {
		return (&DNSChecker{Guard: g}).Check(context.Background(), model.Monitor{Type: "dns", DnsRecordType: rtype, Target: target, TimeoutSecs: 2})
	}

	// A public IP literal is answered without a query and without the
	// trailing dot.
	before := len(dns.Questions())
	if res := check("1.1.1.1", "A"); res.Status != "up" || res.Message != "A records: 1.1.1.1" {
		t.Fatalf("1.1.1.1 A: %+v", res)
	}
	if res := check("2606:4700:4700::1111", "AAAA"); res.Status != "up" || res.Message != "AAAA records: 2606:4700:4700::1111" {
		t.Fatalf("IPv6 literal AAAA: %+v", res)
	}
	if n := len(dns.Questions()) - before; n != 0 {
		t.Fatalf("IP literal caused %d queries", n)
	}
	// A non-public literal is refused.
	assertBlocked(t, check("10.0.0.1", "A"))
	assertBlocked(t, check("169.254.169.254", "TXT"))

	// Single-label public names are allowed and queried rooted (NS, then
	// the name's own addresses, which it has none of).
	before = len(dns.Questions())
	res := check("com", "NS")
	if res.Status != "up" || !strings.Contains(res.Message, "a.gtld-servers.net") {
		t.Fatalf("com NS: %+v", res)
	}
	if qs := dns.Questions()[before:]; !slices.Contains(qs, "com. NS") || slices.ContainsFunc(qs, func(q string) bool { return !strings.HasPrefix(q, "com. ") }) {
		t.Fatalf("questions = %v", qs)
	}
	// Internal single labels are still refused, without a query.
	before = len(dns.Questions())
	for _, name := range []string{"localhost", "local", "internal", "corp"} {
		assertBlocked(t, check(name, "TXT"))
	}
	if n := len(dns.Questions()) - before; n != 0 {
		t.Fatalf("internal single labels caused %d queries", n)
	}
}

// TestDNSCheckerStrictFollowUpTimeout checks that, with a strict guard, a
// timeout of the follow-up address lookup (made only after the main lookup
// succeeded) looks like a missing name, while a timeout of the main lookup
// is still reported as a timeout.
func TestDNSCheckerStrictFollowUpTimeout(t *testing.T) {
	dns := fakedns.Start(t, map[string]fakedns.Records{
		"slow.example":       {A: []string{"10.0.0.5"}, TXT: []string{"secret"}, Delay: time.Hour},
		"slow-alias.example": {CNAME: "slow.example"},
	})
	g := pinnedGuard(dns)
	check := func(target, rtype string) model.CheckResult {
		// The monitor timeout is whole seconds: the caller's deadline is
		// the shorter one here.
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		return (&DNSChecker{Guard: g}).Check(ctx, model.Monitor{Type: "dns", DnsRecordType: rtype, Target: target, TimeoutSecs: 2})
	}
	for _, tc := range []struct{ target, rtype string }{
		{"slow.example", "TXT"},
		{"missing.example", "TXT"},
		{"slow-alias.example", "CNAME"},
	} {
		if res := check(tc.target, tc.rtype); res.Status != "down" || res.Message != StrictDNSFailureMessage || res.LatencyMs != 0 {
			t.Fatalf("%s %s: result = %+v, want %q", tc.target, tc.rtype, res, StrictDNSFailureMessage)
		}
	}
	if res := check("slow.example", "A"); res.Status != "down" || !strings.Contains(res.Message, "timed out") || res.LatencyMs == 0 {
		t.Fatalf("main lookup timeout: result = %+v", res)
	}
}
