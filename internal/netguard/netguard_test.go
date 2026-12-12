package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"syscall"
	"testing"
	"time"
)

func TestIsBlockedAddr(t *testing.T) {
	tests := []struct {
		ip      string
		blocked bool
	}{
		// IPv4 special-purpose ranges.
		{"0.0.0.0", true},
		{"0.1.2.3", true},
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"127.0.0.1", true},
		{"127.255.0.1", true},
		{"169.254.169.254", true}, // cloud metadata
		{"169.254.0.1", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.0.0.170", true},
		{"192.0.2.1", true},
		{"192.88.99.1", true},
		{"192.168.1.1", true},
		{"198.18.0.1", true},
		{"198.19.255.255", true},
		{"198.51.100.7", true},
		{"203.0.113.9", true},
		{"224.0.0.1", true},
		{"239.255.255.250", true},
		{"240.0.0.1", true},
		{"255.255.255.255", true},
		// IPv4 public, including neighbours of blocked ranges.
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"100.63.255.255", false},
		{"100.128.0.0", false},
		{"172.15.255.255", false},
		{"172.32.0.0", false},
		{"169.253.255.255", false},
		{"192.169.0.1", false},
		{"198.17.255.255", false},
		{"223.255.255.255", false},
		// IPv6 special-purpose ranges.
		{"::", true},
		{"::1", true},
		{"::127.0.0.1", true},      // IPv4-compatible
		{"::8.8.8.8", true},        // IPv4-compatible, whole range blocked
		{"::ffff:0:8.8.8.8", true}, // IPv4-translated
		{"64:ff9b:1::1", true},     // NAT64 local use
		{"100::1", true},
		{"2001::1", true}, // Teredo
		{"2001:2::1", true},
		{"2001:db8::1", true},
		{"3fff::1", true},
		{"5f00::1", true},
		{"fc00::1", true},
		{"fd12:3456::1", true},
		{"fe80::1", true},
		{"fe80::1%en0", true},
		{"fec0::1", true},
		{"ff02::1", true},
		{"fd00:ec2::254", true}, // AWS IMDS IPv6
		// Embedded IPv4.
		{"::ffff:127.0.0.1", true},
		{"::ffff:169.254.169.254", true},
		{"::ffff:10.0.0.1", true},
		{"::ffff:8.8.8.8", false},
		{"64:ff9b::a9fe:a9fe", true}, // NAT64 of 169.254.169.254
		{"64:ff9b::7f00:1", true},    // NAT64 of 127.0.0.1
		{"64:ff9b::808:808", false},  // NAT64 of 8.8.8.8
		{"2002:7f00:1::1", true},     // 6to4 of 127.0.0.1
		{"2002:a9fe:a9fe::", true},   // 6to4 of 169.254.169.254
		{"2002:808:808::1", false},   // 6to4 of 8.8.8.8
		// IPv6 public.
		{"2001:4860:4860::8888", false},
		{"2606:4700:4700::1111", false},
		{"2a00:1450:4001::1", false},
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			ip, err := netip.ParseAddr(tt.ip)
			if err != nil {
				t.Fatalf("parse %q: %v", tt.ip, err)
			}
			if got := IsBlockedAddr(ip); got != tt.blocked {
				t.Fatalf("IsBlockedAddr(%s) = %v, want %v", tt.ip, got, tt.blocked)
			}
		})
	}
	if !IsBlockedAddr(netip.Addr{}) {
		t.Fatal("invalid address must be blocked")
	}
}

func TestGuardPolicy(t *testing.T) {
	metadata := netip.MustParseAddr("169.254.169.254")
	loop := netip.MustParseAddr("127.0.0.1")
	public := netip.MustParseAddr("8.8.8.8")

	if !Permissive().AllowAddr(metadata) || !New(true).AllowAddr(loop) {
		t.Fatal("permissive guard must allow private addresses")
	}
	for name, g := range map[string]*Guard{"strict": Strict(), "new(false)": New(false), "nil": nil} {
		if g.AllowAddr(metadata) || g.AllowAddr(loop) {
			t.Fatalf("%s guard allowed a blocked address", name)
		}
		if !g.AllowAddr(public) {
			t.Fatalf("%s guard refused a public address", name)
		}
		if g.AllowsPrivate() {
			t.Fatalf("%s guard reports AllowsPrivate", name)
		}
	}

	g := Strict(netip.MustParsePrefix("127.0.0.1/32"))
	if !g.AllowAddr(loop) || !g.AllowAddr(netip.MustParseAddr("::ffff:127.0.0.1")) {
		t.Fatal("exception not honoured")
	}
	if g.AllowAddr(netip.MustParseAddr("127.0.0.2")) || g.AllowAddr(metadata) {
		t.Fatal("exception too broad")
	}
}

func TestControl(t *testing.T) {
	g := Strict()
	tests := []struct {
		network, address string
		blocked          bool
	}{
		{"tcp4", "169.254.169.254:80", true},
		{"tcp6", "[::1]:443", true},
		{"tcp6", "[fe80::1%en0]:443", true},
		{"tcp6", "[::ffff:10.0.0.1]:80", true},
		{"udp4", "127.0.0.1:53", true},
		{"tcp4", "8.8.8.8:443", false},
		{"udp6", "[2001:4860:4860::8888]:53", false},
		{"tcp", "not-an-ip:80", true},
		{"unix", "/tmp/sock", true},
	}
	for _, tt := range tests {
		err := g.Control(tt.network, tt.address, nil)
		if tt.blocked != errors.Is(err, ErrBlockedDestination) {
			t.Errorf("Control(%s, %s) = %v, blocked want %v", tt.network, tt.address, err, tt.blocked)
		}
	}
	if err := Permissive().Control("tcp4", "127.0.0.1:80", nil); err != nil {
		t.Fatalf("permissive Control: %v", err)
	}
}

func TestGuardedDialerRefusesBeforeConnecting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case accepted <- struct{}{}:
			default:
			}
			c.Close()
		}
	}()

	_, err = Strict().Dialer(time.Second).DialContext(context.Background(), "tcp", ln.Addr().String())
	if !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("strict dial = %v, want ErrBlockedDestination", err)
	}
	if DescribeError(err) != BlockedMessage {
		t.Fatalf("DescribeError = %q", DescribeError(err))
	}
	select {
	case <-accepted:
		t.Fatal("strict dialer connected to a blocked address")
	case <-time.After(50 * time.Millisecond):
	}

	// "localhost" resolves to loopback addresses only: every one is refused.
	if _, err := Strict().Dialer(time.Second).DialContext(context.Background(), "tcp", "localhost:"+portOf(ln)); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("strict dial to localhost = %v, want ErrBlockedDestination", err)
	}

	for _, g := range []*Guard{Permissive(), Strict(netip.MustParsePrefix("127.0.0.1/32"))} {
		c, err := g.Dialer(time.Second).DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("allowed dial: %v", err)
		}
		c.Close()
	}
}

func portOf(ln net.Listener) string {
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p
}

func TestCheckHost(t *testing.T) {
	tests := []struct {
		host    string
		blocked bool
	}{
		{"example.com", false},
		{"8.8.8.8", false},
		{"[2001:4860:4860::8888]", false},
		{"cafe.example", false},
		{"127.0.0.1", true},
		{"169.254.169.254", true},
		{"[::1]", true},
		{"::ffff:169.254.169.254", true},
		{"localhost", true},
		{"LOCALHOST.", true},
		{"foo.localhost", true},
		{"localhost.localdomain", true},
		{"printer.local", true},
		{"metadata.google.internal", true},
		{"nas.home.arpa", true},
		{"db", true},
		{"127.1", true},
		{"2130706433", true},
		{"0x7f000001", true},
		{"0177.0.0.1", true},
		{"", false},
	}
	for _, tt := range tests {
		err := Strict().CheckHost(tt.host)
		if tt.blocked != errors.Is(err, ErrBlockedDestination) {
			t.Errorf("CheckHost(%q) = %v, blocked want %v", tt.host, err, tt.blocked)
		}
		if err := Permissive().CheckHost(tt.host); err != nil {
			t.Errorf("permissive CheckHost(%q) = %v", tt.host, err)
		}
	}
}

func TestProxy(t *testing.T) {
	if Strict().Proxy() != nil {
		t.Fatal("strict guard must not use a proxy")
	}
	if Permissive().Proxy() == nil {
		t.Fatal("permissive guard keeps the environment proxy")
	}
}

func TestDescribeError(t *testing.T) {
	opErr := func(e error) error {
		return &url.Error{Op: "Get", URL: "http://x", Err: &net.OpError{Op: "dial", Net: "tcp",
			Addr: &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 80}, Err: e}}
	}
	tests := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("send webhook: %w", opErr(ErrBlockedDestination)), BlockedMessage},
		{opErr(context.DeadlineExceeded), "timed out"},
		{opErr(&net.DNSError{Err: "no such host", Name: "x", Server: "10.0.0.2:53", IsNotFound: true}), "DNS lookup failed: no such host"},
		{&net.DNSError{Err: "server misbehaving", Server: "10.0.0.2:53"}, "DNS lookup failed: server misbehaving"},
		{&net.DNSError{Err: "dial udp 10.0.0.2:53: connect: refused", Server: "10.0.0.2:53"}, "DNS lookup failed"},
		{opErr(syscall.ECONNREFUSED), "connection refused"},
		{opErr(syscall.ECONNRESET), "connection reset by peer"},
		{fmt.Errorf("webhook returned status %d", 500), "webhook returned status 500"},
		{&url.Error{Op: "Get", URL: "http://x", Err: errors.New("stopped after 10 redirects")}, "stopped after 10 redirects"},
	}
	for _, tt := range tests {
		if got := DescribeError(tt.err); got != tt.want {
			t.Errorf("DescribeError(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}

func TestGuardedDialerUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen: %v", err)
	}
	defer pc.Close()
	if _, err := Strict().Dialer(time.Second).DialContext(context.Background(), "udp", pc.LocalAddr().String()); !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("strict udp dial = %v, want ErrBlockedDestination", err)
	}
	c, err := Strict(netip.MustParsePrefix("127.0.0.1/32")).Dialer(time.Second).DialContext(context.Background(), "udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("allowed udp dial: %v", err)
	}
	c.Close()
}
