package netguard_test

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/netguard/fakedns"
)

var loopback = netip.MustParsePrefix("127.0.0.1/32")

func listenLocal(t *testing.T) (port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port
}

// systemSearchDomains returns the search domains of /etc/resolv.conf, which
// Go's resolver would append to unrooted names.
func systemSearchDomains() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 1 && (fields[0] == "search" || fields[0] == "domain") {
			out = fields[1:]
		}
	}
	return out
}

func TestPinnedResolverDialFunc(t *testing.T) {
	dns := fakedns.Start(t, map[string]fakedns.Records{
		"pinned.example":   {A: []string{"127.0.0.1"}},
		"internal.example": {A: []string{"10.0.0.5"}},
		"nodots":           {A: []string{"127.0.0.1"}},
	})
	port := listenLocal(t)
	g := netguard.NewWithOptions(netguard.Options{
		Exceptions: []netip.Prefix{loopback},
		Resolvers:  []netip.AddrPort{dns.AddrPort()},
	})
	if !g.HasPinnedResolvers() || g.Resolver() == net.DefaultResolver {
		t.Fatal("resolver not pinned")
	}
	dial := g.DialFunc(2 * time.Second)

	// The name only exists in the fake resolver: success proves the system
	// resolver was not used.
	c, err := dial(context.Background(), "tcp", net.JoinHostPort("pinned.example", port))
	if err != nil {
		t.Fatalf("dial through pinned resolver: %v", err)
	}
	c.Close()
	if c, err := dial(context.Background(), "tcp", net.JoinHostPort("nodots", port)); err != nil {
		t.Fatalf("single label through pinned resolver: %v", err)
	} else {
		c.Close()
	}

	// Missing and internal names give the same, detail-free error.
	_, errMissing := dial(context.Background(), "tcp", net.JoinHostPort("missing.example", port))
	_, errInternal := dial(context.Background(), "tcp", net.JoinHostPort("internal.example", port))
	for name, err := range map[string]error{"missing": errMissing, "internal": errInternal} {
		if !errors.Is(err, netguard.ErrHostUnavailable) || !netguard.IsRefused(err) {
			t.Fatalf("%s: err = %v, want ErrHostUnavailable", name, err)
		}
		if got := netguard.DescribeError(err); got != netguard.HostUnavailableMessage {
			t.Fatalf("%s: DescribeError = %q", name, got)
		}
	}
	if !netguard.IsBlocked(errInternal) {
		t.Fatalf("internal: %v should also match ErrBlockedDestination", errInternal)
	}

	// Only the rooted names were queried: no search domain was appended,
	// even for the NXDOMAIN and the single-label name.
	want := []string{"pinned.example.", "nodots.", "missing.example.", "internal.example."}
	got := dns.Names()
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("queried names = %v, want %v (search domains appended?)", got, want)
	}

	// Contrast: Go's resolver does apply resolv.conf search domains to an
	// unrooted name even with a custom Dial, which is why names are rooted.
	if search := systemSearchDomains(); len(search) > 0 {
		before := len(dns.Names())
		g.Resolver().LookupHost(context.Background(), "contrast.example")
		names := dns.Names()[before:]
		t.Logf("unrooted lookup of contrast.example queried %v", names)
		if !slices.Contains(names, "contrast.example."+strings.ToLower(strings.TrimSuffix(search[0], "."))+".") {
			t.Fatalf("unrooted lookup queried %v, expected the search domain %q to be tried (Go resolver behaviour changed?)", names, search[0])
		}
	}
}

func TestPinnedResolverDNSLookupAndOrder(t *testing.T) {
	dns := fakedns.Start(t, map[string]fakedns.Records{
		"txt.example": {TXT: []string{"v=spf1 -all"}},
	})
	// The first resolver is refused by the guard (not in the exceptions):
	// the second is used.
	g := netguard.NewWithOptions(netguard.Options{
		Exceptions: []netip.Prefix{loopback},
		Resolvers:  []netip.AddrPort{netip.MustParseAddrPort("127.0.0.9:53"), dns.AddrPort()},
	})
	txts, err := g.Resolver().LookupTXT(context.Background(), "txt.example.")
	if err != nil || len(txts) != 1 || txts[0] != "v=spf1 -all" {
		t.Fatalf("LookupTXT = %v, %v", txts, err)
	}

	// Permissive guards use the pinned resolvers too.
	p := netguard.NewWithOptions(netguard.Options{AllowPrivate: true, Resolvers: []netip.AddrPort{dns.AddrPort()}})
	if _, err := p.Resolver().LookupTXT(context.Background(), "txt.example."); err != nil {
		t.Fatalf("permissive pinned lookup: %v", err)
	}
	if n := len(dns.Questions()); n < 2 {
		t.Fatalf("fake resolver got %d questions", n)
	}
}

func TestPinnedResolverRefusedWhenNotAllowed(t *testing.T) {
	dns := fakedns.Start(t, map[string]fakedns.Records{"pinned.example": {A: []string{"8.8.8.8"}}})
	// Strict guard without exception: the loopback resolver is refused, so
	// nothing reaches it.
	g := netguard.NewWithOptions(netguard.Options{Resolvers: []netip.AddrPort{dns.AddrPort()}})
	_, err := g.DialFunc(time.Second)(context.Background(), "tcp", "pinned.example:80")
	if !netguard.IsHostUnavailable(err) {
		t.Fatalf("err = %v", err)
	}
	if n := len(dns.Questions()); n != 0 {
		t.Fatalf("refused resolver got %d questions", n)
	}
}

func TestStrictDialFuncSystemResolverHidesOutcome(t *testing.T) {
	// No pinned resolver: "localhost" resolves (via /etc/hosts or the system
	// resolver) to loopback only; it must be reported like a missing name.
	port := listenLocal(t)
	_, err := netguard.Strict().DialFunc(time.Second)(context.Background(), "tcp", "localhost:"+port)
	if !netguard.IsHostUnavailable(err) || netguard.DescribeError(err) != netguard.HostUnavailableMessage {
		t.Fatalf("err = %v (%q)", err, netguard.DescribeError(err))
	}
	// A literal refused address keeps BlockedMessage (it reveals nothing).
	_, err = netguard.Strict().DialFunc(time.Second)(context.Background(), "tcp", "127.0.0.1:"+port)
	if netguard.IsHostUnavailable(err) || netguard.DescribeError(err) != netguard.BlockedMessage {
		t.Fatalf("literal: err = %v", err)
	}
	// Permissive: plain dial.
	c, err := netguard.Permissive().DialFunc(time.Second)(context.Background(), "tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestRootName(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":   "example.com.",
		"example.com.":  "example.com.",
		"com":           "com.",
		"1.1.1.1":       "1.1.1.1",
		"[2001:db8::1]": "[2001:db8::1]",
		"2001:db8::1":   "2001:db8::1",
		"":              "",
	} {
		if got := netguard.RootName(in); got != want {
			t.Errorf("RootName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseResolvers(t *testing.T) {
	got, err := netguard.ParseResolvers(" 1.1.1.1, 8.8.8.8:5353,2606:4700:4700::1111,[2001:4860:4860::8888]:53,, [::ffff:9.9.9.9]")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.1.1.1:53", "8.8.8.8:5353", "[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53", "9.9.9.9:53"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("resolver %d = %s, want %s", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"dns.google", "1.1.1.1:0", "1.1.1.1:abc", "0.0.0.0", "fe80::1%en0", "1.1.1.1/32"} {
		if _, err := netguard.ParseResolvers(bad); err == nil {
			t.Errorf("ParseResolvers(%q) accepted", bad)
		}
	}
}

func TestParsePrefixes(t *testing.T) {
	got, err := netguard.ParsePrefixes("93.184.216.0/24, 203.0.114.7,2001:4860::/32,10.1.2.3/8")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"93.184.216.0/24", "203.0.114.7/32", "2001:4860::/32", "10.0.0.0/8"}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("prefix %d = %s, want %s", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"example.com", "10.0.0.0/33", "1.2.3"} {
		if _, err := netguard.ParsePrefixes(bad); err == nil {
			t.Errorf("ParsePrefixes(%q) accepted", bad)
		}
	}
}

func TestExtraBlocked(t *testing.T) {
	g := netguard.NewWithOptions(netguard.Options{ExtraBlocked: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}})
	for _, a := range []string{"93.184.216.34", "::ffff:93.184.216.34", "64:ff9b::5db8:d822", "2002:5db8:d822::1"} {
		if g.AllowAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s allowed despite the extra blocklist", a)
		}
	}
	if !g.AllowAddr(netip.MustParseAddr("8.8.8.8")) {
		t.Error("public address outside the extra blocklist refused")
	}
	if err := g.CheckHost("93.184.216.34"); !errors.Is(err, netguard.ErrBlockedDestination) {
		t.Errorf("CheckHost = %v", err)
	}
	if err := g.Control("tcp4", "93.184.216.34:443", nil); !errors.Is(err, netguard.ErrBlockedDestination) {
		t.Errorf("Control = %v", err)
	}
	// Built-in list still applies; permissive ignores the extra list.
	if g.AllowAddr(netip.MustParseAddr("10.0.0.1")) {
		t.Error("built-in range allowed")
	}
	p := netguard.NewWithOptions(netguard.Options{AllowPrivate: true, ExtraBlocked: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}})
	if !p.AllowAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Error("permissive guard applied the extra blocklist")
	}
}

func TestAzureWireServerBlocked(t *testing.T) {
	if !netguard.IsBlockedAddr(netip.MustParseAddr("168.63.129.16")) || !netguard.IsBlockedAddr(netip.MustParseAddr("::ffff:168.63.129.16")) {
		t.Fatal("168.63.129.16 not blocked")
	}
	for _, a := range []string{"168.63.129.15", "168.63.129.17"} {
		if netguard.IsBlockedAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s blocked", a)
		}
	}
	if err := netguard.Strict().CheckHost("168.63.129.16"); err == nil {
		t.Fatal("CheckHost allowed the Azure platform address")
	}
}

func TestCheckDNSName(t *testing.T) {
	tests := []struct {
		name    string
		blocked bool
	}{
		{"com", false},
		{"COM.", false},
		{"example.com", false},
		{"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
		{"localhost", true},
		{"local", true},
		{"internal", true},
		{"lan", true},
		{"foo.internal", true},
		{"printer.local", true},
		{"10.0.0.1", true},
		{"127.1", true},
		{"2130706433", true},
		{"::1", true},
	}
	for _, tt := range tests {
		err := netguard.Strict().CheckDNSName(tt.name)
		if tt.blocked != (err != nil) {
			t.Errorf("CheckDNSName(%q) = %v, blocked want %v", tt.name, err, tt.blocked)
		}
		if err := netguard.Permissive().CheckDNSName(tt.name); err != nil {
			t.Errorf("permissive CheckDNSName(%q) = %v", tt.name, err)
		}
	}
	// CheckHost (all other monitor types) still refuses single labels.
	if netguard.Strict().CheckHost("com") == nil {
		t.Error("CheckHost accepted a single label")
	}
}
