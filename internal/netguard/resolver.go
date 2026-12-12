package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Options configures a Guard built with NewWithOptions.
type Options struct {
	// AllowPrivate makes the guard permissive (every destination allowed).
	AllowPrivate bool
	// Resolvers, if not empty, pins tenant-driven name resolution (dials made
	// through Dialer and DialFunc, and Resolver) to these DNS servers instead
	// of the system resolver. They are tried in order; one that fails (see
	// pinnedResolver) is tried last for resolverRetryAfter. They are dialled
	// through the guard's Control hook, so with a strict guard they must be
	// allowed addresses (config validates this at startup).
	Resolvers []netip.AddrPort
	// ExtraBlocked lists prefixes a strict guard refuses in addition to the
	// built-in list (e.g. internal services on public-range addresses).
	ExtraBlocked []netip.Prefix
	// Exceptions lists prefixes a strict guard allows anyway. Tests only.
	Exceptions []netip.Prefix
}

// NewWithOptions returns a guard configured by o.
func NewWithOptions(o Options) *Guard {
	g := &Guard{
		allowPrivate: o.AllowPrivate,
		exceptions:   slices.Clone(o.Exceptions),
	}
	for _, p := range o.ExtraBlocked {
		g.extraBlocked = append(g.extraBlocked, p.Masked())
	}
	if len(o.Resolvers) > 0 {
		g.pinned = newPinnedResolver(g, o.Resolvers)
	}
	return g
}

// Resolver returns the resolver for tenant-driven lookups: the pinned
// resolvers (Options.Resolvers) when configured, the system resolver
// otherwise.
func (g *Guard) Resolver() *net.Resolver {
	if g != nil && g.pinned != nil {
		return g.pinned.resolver
	}
	return net.DefaultResolver
}

// HasPinnedResolvers reports whether name resolution is pinned to
// Options.Resolvers.
func (g *Guard) HasPinnedResolvers() bool {
	return g != nil && g.pinned != nil
}

// DialFunc returns a DialContext function for tenant-chosen destinations: a
// Dialer(timeout) whose connections are checked by the guard. With a strict
// guard, a host name in address is
//   - resolved fully qualified (a trailing dot is added), so neither Go's
//     resolver nor the system's applies resolv.conf search domains or ndots,
//     and
//   - when the lookup fails (except on timeout) or every address it returns
//     is refused, reported as an error matching ErrHostUnavailable (and, when
//     refused, also ErrBlockedDestination), whose DescribeError text is the
//     fixed HostUnavailableMessage: "no such name" and "internal name" look
//     the same to the tenant.
//
// A literal IP is dialled as is. A permissive guard dials everything as is.
func (g *Guard) DialFunc(timeout time.Duration) func(ctx context.Context, network, address string) (net.Conn, error) {
	d := g.Dialer(timeout)
	if g.AllowsPrivate() {
		return d.DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || host == "" {
			return d.DialContext(ctx, network, address)
		}
		if _, perr := netip.ParseAddr(host); perr == nil {
			return d.DialContext(ctx, network, address)
		}
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(RootName(host), port))
		if err != nil && ctx.Err() == nil && hideNameError(err) {
			return nil, &hostError{err: err}
		}
		return conn, err
	}
}

// RootName returns name fully qualified (with a trailing dot), so that no
// search domain is appended when it is resolved. Literal IPs and names that
// are already rooted are returned unchanged.
func RootName(name string) string {
	if name == "" || strings.HasSuffix(name, ".") {
		return name
	}
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return name
	}
	return name + "."
}

// hideNameError reports whether a dial error for a host name must be reported
// as ErrHostUnavailable: the guard refused every address, or the lookup failed
// for a reason other than a timeout (no such host, no addresses, server
// failure), since these outcomes can differ between names that exist only in
// the server's DNS and names that do not exist.
func hideNameError(err error) bool {
	if IsBlocked(err) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return !dnsErr.IsTimeout && !IsTimeout(err)
	}
	var addrErr *net.AddrError
	return errors.As(err, &addrErr) // e.g. "no suitable address found"
}

// hostError is returned by DialFunc when a host name is unavailable (see
// hideNameError). Its Error text carries the cause for server logs; tenants
// only ever see DescribeError's HostUnavailableMessage.
type hostError struct{ err error }

func (e *hostError) Error() string        { return HostUnavailableMessage + ": " + e.err.Error() }
func (e *hostError) Unwrap() error        { return e.err }
func (e *hostError) Is(target error) bool { return target == ErrHostUnavailable }

// resolverRetryAfter is how long a pinned resolver marked as failing (see
// pinnedResolver) is tried only after the others.
const resolverRetryAfter = 30 * time.Second

// attemptSlack is how much shorter than the full per-attempt timeout a
// query's deadline may be, at dial time, and still count as a full attempt
// (see pinnedResolver.dial).
const attemptSlack = 100 * time.Millisecond

// pinnedResolver is a Go resolver (PreferGo) whose every query goes to the
// configured servers, through the guard, instead of those in resolv.conf.
//
// Go's resolver still reads resolv.conf for its options when Dial is set
// (search list, ndots, timeout, attempts, rotate; see net/dnsconfig_unix.go
// and dnsConfig.nameList in net/dnsclient_unix.go), and it calls Dial once
// per resolv.conf server and attempt, passing that server's address, which
// is ignored here. Search domains are therefore only avoided for rooted
// names: DialFunc and the DNS checker root the names they resolve. Go's
// resolver also consults /etc/hosts first (files,dns order) whatever Dial is.
//
// A resolver is marked as failing only for failures that are not caused by
// the caller's own context, so that a tenant check with a short timeout
// cannot make everyone fail over:
//   - a dial, read or write error other than a timeout while the context is
//     still alive (e.g. "connection refused" from a host whose DNS service
//     is down);
//   - a read timeout, if nothing was read from the resolver since that
//     connection was opened (so a resolver that keeps answering other
//     queries is never marked: a tenant monitoring a black-holed name
//     cannot demote it), and either
//   - the query had its full per-attempt time and was not canceled. Go
//     gives each query a deadline that is the earlier of its per-attempt
//     timeout (resolv.conf "options timeout:n", default 5s) and the
//     caller's deadline, and sets it on the connection; when, at dial time,
//     less than the per-attempt timeout is left, the caller's deadline is
//     the one that applies. Address lookups (LookupIP, dials) run detached
//     from the caller's deadline and are canceled when the caller gives up,
//     but their connection keeps the per-attempt deadline;
//   - or, for a timeout cut short or canceled by the caller, the
//     resolver's previous timeout happened after its last successful read
//     and before this connection was opened. So a dead resolver is marked
//     after two lookups that time out one after the other, however short
//     their deadlines, while one slow answer does not mark an idle
//     resolver.
//
// A successful read clears the mark.
type pinnedResolver struct {
	guard    *Guard
	addrs    []netip.AddrPort
	failedAt []atomic.Int64 // unix nanoseconds of the last failure, 0 if none
	okAt     []atomic.Int64 // unix nanoseconds of the last successful read
	silentAt []atomic.Int64 // unix nanoseconds of the last read timeout
	resolver *net.Resolver
	// attemptTimeout is Go's per-attempt timeout, read from resolv.conf
	// once at startup (Go rereads it; a later change is not seen here).
	attemptTimeout time.Duration
}

func newPinnedResolver(g *Guard, addrs []netip.AddrPort) *pinnedResolver {
	p := &pinnedResolver{
		guard:          g,
		addrs:          slices.Clone(addrs),
		failedAt:       make([]atomic.Int64, len(addrs)),
		okAt:           make([]atomic.Int64, len(addrs)),
		silentAt:       make([]atomic.Int64, len(addrs)),
		attemptTimeout: resolvConfTimeout("/etc/resolv.conf"),
	}
	p.resolver = &net.Resolver{PreferGo: true, Dial: p.dial}
	return p
}

// order returns the resolver indexes to try: those without a recent failure
// in configured order, then the others in configured order.
func (p *pinnedResolver) order() []int {
	now := time.Now().UnixNano()
	healthy := make([]int, 0, len(p.addrs))
	var failing []int
	for i := range p.addrs {
		if f := p.failedAt[i].Load(); f != 0 && now-f < int64(resolverRetryAfter) {
			failing = append(failing, i)
		} else {
			healthy = append(healthy, i)
		}
	}
	return append(healthy, failing...)
}

func (p *pinnedResolver) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	if !p.guard.AllowsPrivate() {
		d.Control = p.guard.Control
	}
	// A read timeout counts against the resolver at once only if the query
	// had its full per-attempt time (see pinnedResolver).
	fullAttempt := true
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < p.attemptTimeout-attemptSlack {
		fullAttempt = false
	}
	var firstErr error
	for _, i := range p.order() {
		c, err := d.DialContext(ctx, network, p.addrs[i].String())
		if err == nil {
			return p.track(ctx, c, i, fullAttempt), nil
		}
		// A dial timeout is the context's deadline (a UDP dial does not wait
		// for the server, and a TCP connect cannot outlast the deadline).
		// net.Dialer checks the deadline itself, before the context's timer
		// has set ctx.Err(), so ctx.Err() alone would miss it and mark every
		// resolver tried after the caller's deadline passed.
		if ctx.Err() != nil || IsTimeout(err) {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		p.failedAt[i].Store(time.Now().UnixNano())
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

// track wraps c, a connection to resolver i made for ctx, so that its reads
// and writes update the resolver's failure mark (see pinnedResolver). A UDP
// connection stays a net.PacketConn, which Go's resolver uses to choose
// datagram rather than stream framing.
func (p *pinnedResolver) track(ctx context.Context, c net.Conn, i int, fullAttempt bool) net.Conn {
	opened := time.Now().UnixNano()
	mark := func(err error) {
		now := time.Now().UnixNano()
		var ne net.Error
		switch {
		case err == nil:
			p.okAt[i].Store(now)
			p.failedAt[i].Store(0)
		case errors.As(err, &ne) && ne.Timeout():
			prev := p.silentAt[i].Swap(now)
			ok := p.okAt[i].Load()
			full := fullAttempt && !errors.Is(ctx.Err(), context.Canceled)
			if ok < opened && (full || (prev > ok && prev < opened)) {
				p.failedAt[i].Store(now)
			}
		case ctx.Err() == nil && !errors.Is(err, net.ErrClosed):
			p.failedAt[i].Store(now)
		}
	}
	if uc, ok := c.(*net.UDPConn); ok {
		return &trackedUDPConn{UDPConn: uc, mark: mark}
	}
	return &trackedConn{Conn: c, mark: mark}
}

type trackedUDPConn struct {
	*net.UDPConn
	mark func(error)
}

func (c *trackedUDPConn) Read(b []byte) (int, error) {
	n, err := c.UDPConn.Read(b)
	c.mark(err)
	return n, err
}

func (c *trackedUDPConn) Write(b []byte) (int, error) {
	n, err := c.UDPConn.Write(b)
	if err != nil {
		c.mark(err)
	}
	return n, err
}

type trackedConn struct {
	net.Conn
	mark func(error)
}

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mark(err)
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil {
		c.mark(err)
	}
	return n, err
}

// resolvConfTimeout returns the per-attempt query timeout Go's resolver reads
// from path ("options timeout:n", at least 1s), or its default of 5s.
func resolvConfTimeout(path string) time.Duration {
	timeout := 5 * time.Second
	data, err := os.ReadFile(path)
	if err != nil {
		return timeout
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "options" {
			continue
		}
		for _, f := range fields[1:] {
			if v, ok := strings.CutPrefix(f, "timeout:"); ok {
				n, _ := strconv.Atoi(v)
				timeout = time.Duration(max(n, 1)) * time.Second
			}
		}
	}
	return timeout
}

// ParseResolvers parses a comma-separated list of DNS server addresses, each
// an IP literal with an optional port ("1.1.1.1", "1.1.1.1:53",
// "2606:4700:4700::1111", "[2606:4700:4700::1111]:53"); the default port is
// 53. Empty items are ignored. Host names and zones are refused.
func ParseResolvers(s string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(item)
		if err != nil {
			a, aerr := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(item, "["), "]"))
			if aerr != nil {
				return nil, fmt.Errorf("%q is not an IP address or IP:port", item)
			}
			ap = netip.AddrPortFrom(a, 53)
		}
		if ap.Addr().Zone() != "" || ap.Port() == 0 || ap.Addr().IsUnspecified() {
			return nil, fmt.Errorf("%q is not a usable resolver address", item)
		}
		out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	return out, nil
}

// ParsePrefixes parses a comma-separated list of CIDR prefixes ("10.1.0.0/16",
// "2001:db8::/32"); a bare IP is taken as a single-address prefix. Empty items
// are ignored.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			a, aerr := netip.ParseAddr(item)
			if aerr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%q is not a CIDR prefix or IP address", item)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
