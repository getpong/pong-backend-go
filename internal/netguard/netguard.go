// Package netguard decides which network destinations the server may connect
// to on behalf of tenants (monitor checks, webhook and Slack alerts), so that
// a tenant cannot use the server to reach private or special-purpose networks
// (server-side request forgery).
//
// Enforcement happens at connection time: Guard.Control is installed as the
// net.Dialer Control hook, which the runtime calls with the resolved IP of
// every connection attempt, after DNS resolution and before connect(2). This
// covers every HTTP redirect hop, every address of a multi-address hostname
// (each attempt is checked separately, so a blocked address is never
// connected to) and DNS rebinding (the address checked is the one actually
// dialled). Request-time validation (CheckHost, CheckDNSName) only gives
// early feedback.
//
// The policy is chosen once by the caller: a permissive Guard (New(true),
// Permissive) allows every destination, as needed when self-hosting and
// monitoring a private network; a strict Guard (New(false), Strict) refuses
// the ranges below plus any operator-configured extra prefixes
// (Options.ExtraBlocked, BLOCKED_TARGET_CIDRS). A nil *Guard behaves as a
// strict Guard, so forgetting to configure one fails closed.
//
// Name resolution for tenant-driven traffic (Guard.Dialer, Guard.DialFunc,
// Guard.Resolver) uses the system resolver unless Options.Resolvers
// (TENANT_DNS_RESOLVERS) pins it to fixed resolvers, reached through the
// guard. With a strict guard, DialFunc queries host names fully qualified
// (rooted), so the server's resolv.conf search domains are never appended,
// and reports "name does not exist" and "name resolves only to refused
// addresses" with the same error (ErrHostUnavailable, HostUnavailableMessage),
// so a tenant cannot use the outcome to learn which names exist in the
// server's DNS. What this does not hide: when the system resolver is an
// internal (split-horizon) resolver and no resolvers are pinned, names that
// only it can resolve to public addresses are reachable, and the record data
// it returns for such names (e.g. TXT records, CNAME/MX/NS targets outside
// the internal suffixes) is visible to DNS monitors. Pinning public resolvers
// closes that; /etc/hosts is still consulted by Go's resolver (it holds
// mostly loopback and private addresses, which are refused).
//
// Blocked ranges (strict guard), see IsBlockedAddr:
//
// IPv4:
//   - 0.0.0.0/8          "this network" (includes the unspecified address)
//   - 10.0.0.0/8         private (RFC 1918)
//   - 100.64.0.0/10      carrier-grade NAT shared space (RFC 6598)
//   - 127.0.0.0/8        loopback
//   - 168.63.129.16/32   Azure platform address (WireServer, Azure internal DNS)
//   - 169.254.0.0/16     link-local, including cloud metadata 169.254.169.254
//   - 172.16.0.0/12      private (RFC 1918)
//   - 192.0.0.0/24       IETF protocol assignments (DS-Lite, NAT64 discovery, ...)
//   - 192.0.2.0/24       documentation TEST-NET-1
//   - 192.88.99.0/24     deprecated 6to4 relay anycast
//   - 192.168.0.0/16     private (RFC 1918)
//   - 198.18.0.0/15      benchmarking
//   - 198.51.100.0/24    documentation TEST-NET-2
//   - 203.0.113.0/24     documentation TEST-NET-3
//   - 224.0.0.0/4        multicast
//   - 240.0.0.0/4        reserved, including broadcast 255.255.255.255
//
// IPv6:
//   - ::/128, ::1/128    unspecified, loopback
//   - ::/96              deprecated IPv4-compatible addresses (whole range)
//   - ::ffff:0:0/96      IPv4-mapped: classified by the embedded IPv4 address
//   - ::ffff:0:0:0/96    IPv4-translated (SIIT) (whole range)
//   - 64:ff9b::/96       NAT64 well-known prefix: classified by the embedded IPv4 address
//   - 64:ff9b:1::/48     NAT64 local-use prefix (whole range)
//   - 100::/64           discard-only
//   - 2001::/23          IETF protocol assignments (Teredo, ORCHID, benchmarking, ...)
//   - 2001:db8::/32      documentation
//   - 2002::/16          6to4: classified by the embedded IPv4 address
//   - 3fff::/20          documentation
//   - 5f00::/16          SRv6 SIDs
//   - fc00::/7           unique local
//   - fe80::/10          link-local
//   - fec0::/10          deprecated site-local
//   - ff00::/8           multicast
//
// Anything that cannot be parsed as an IP address at dial time is refused.
package netguard

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// BlockedMessage is the fixed, detail-free text shown to tenants when a
// destination is refused.
const BlockedMessage = "destination not allowed"

// ErrBlockedDestination is returned (wrapped) by dials and checks that the
// guard refuses. Test for it with errors.Is.
var ErrBlockedDestination = errors.New(BlockedMessage)

// Guard holds the destination policy. Construct it with New, Permissive or
// Strict; a nil *Guard is strict.
type Guard struct {
	allowPrivate bool
	// exceptions are prefixes a strict guard allows anyway (tests only).
	exceptions []netip.Prefix
	// extraBlocked are operator-configured prefixes a strict guard refuses
	// in addition to the built-in list.
	extraBlocked []netip.Prefix
	// pinned, if set, replaces the system resolver for tenant-driven name
	// resolution.
	pinned *pinnedResolver
}

// New returns a permissive guard when allowPrivate is true, a strict one
// otherwise.
func New(allowPrivate bool) *Guard {
	return NewWithOptions(Options{AllowPrivate: allowPrivate})
}

// Permissive returns a guard that allows every destination.
func Permissive() *Guard { return New(true) }

// Strict returns a guard that refuses the blocked ranges. exceptions lists
// prefixes allowed anyway; production code passes none, tests use it to let
// local listeners (e.g. 127.0.0.1/32) through while still exercising the
// blocking of everything else.
func Strict(exceptions ...netip.Prefix) *Guard {
	return NewWithOptions(Options{Exceptions: exceptions})
}

// AllowsPrivate reports whether the guard is permissive.
func (g *Guard) AllowsPrivate() bool {
	return g != nil && g.allowPrivate
}

// AllowAddr reports whether a connection to ip is allowed.
func (g *Guard) AllowAddr(ip netip.Addr) bool {
	if g.AllowsPrivate() {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("")
	if g != nil {
		for _, p := range g.exceptions {
			if p.Contains(ip) || p.Contains(ip.Unmap()) {
				return true
			}
		}
		if g.inExtraBlocked(ip) {
			return false
		}
	}
	return !IsBlockedAddr(ip)
}

// inExtraBlocked reports whether ip, or the IPv4 address it embeds
// (IPv4-mapped, NAT64 well-known prefix, 6to4), is in an operator-configured
// extra blocked prefix.
func (g *Guard) inExtraBlocked(ip netip.Addr) bool {
	if len(g.extraBlocked) == 0 {
		return false
	}
	candidates := []netip.Addr{ip, ip.Unmap()}
	if ip.Is6() && !ip.Is4In6() {
		b := ip.As16()
		switch {
		case nat64WellKnown.Contains(ip):
			candidates = append(candidates, netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		case sixToFour.Contains(ip):
			candidates = append(candidates, netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	for _, p := range g.extraBlocked {
		for _, c := range candidates {
			if p.Contains(c) {
				return true
			}
		}
	}
	return false
}

// CheckAddr checks a dial address ("ip:port", "[ip]:port" or a bare IP) and
// returns an error wrapping ErrBlockedDestination if it is refused. An
// address that is not a literal IP is refused by a strict guard.
func (g *Guard) CheckAddr(address string) error {
	if g.AllowsPrivate() {
		return nil
	}
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !g.AllowAddr(ip) {
		return ErrBlockedDestination
	}
	return nil
}

// Control is a net.Dialer Control hook. It is called with the resolved
// address of each connection attempt, before the connection is made, and
// refuses blocked destinations with ErrBlockedDestination.
func (g *Guard) Control(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		if !g.AllowsPrivate() {
			return ErrBlockedDestination
		}
	}
	return g.CheckAddr(address)
}

// Dialer returns a net.Dialer with the given timeout (and a 30s TCP
// keep-alive) whose connections are checked by the guard and whose names are
// resolved by Resolver. It dials the address as given: for tenant-chosen
// host names use DialFunc, which also roots the name and hides lookup
// outcomes.
func (g *Guard) Dialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if !g.AllowsPrivate() {
		d.Control = g.Control
	}
	if g != nil && g.pinned != nil {
		d.Resolver = g.pinned.resolver
	}
	return d
}

// Proxy returns the proxy function for an HTTP transport built on this guard:
// http.ProxyFromEnvironment when permissive (previous behaviour), nil when
// strict, because a proxy would make the guarded dial go to the proxy instead
// of to the destination.
func (g *Guard) Proxy() func(*http.Request) (*url.URL, error) {
	if g.AllowsPrivate() {
		return http.ProxyFromEnvironment
	}
	return nil
}

// CheckHost gives request-time feedback for a host taken from a target (no
// port, IPv6 with or without brackets). A strict guard refuses a host that is
// a literal blocked IP, an IP in a non-standard numeric notation, or a name
// that can only resolve on a private network (see IsInternalHostname). Other
// hostnames are accepted: the dial-time check is the real enforcement. A
// permissive guard accepts everything.
func (g *Guard) CheckHost(host string) error {
	if g.AllowsPrivate() {
		return nil
	}
	h := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	if h == "" {
		return nil
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if !g.AllowAddr(ip) {
			return ErrBlockedDestination
		}
		return nil
	}
	if looksNumeric(h) || IsInternalHostname(h) {
		return ErrBlockedDestination
	}
	return nil
}

// CheckDNSName is CheckHost for the name a DNS monitor queries. It also
// accepts single-label names such as "com" (to query the NS or TXT records
// of a top-level domain), because the DNS checker queries the name fully
// qualified and server search domains cannot be appended; single labels that
// are themselves internal suffixes ("localhost", "local", "internal", ...)
// are still refused, as are literal non-public IPs and numeric notations.
func (g *Guard) CheckDNSName(name string) error {
	if g.AllowsPrivate() {
		return nil
	}
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n != "" && !strings.ContainsAny(n, ".:[]") && !looksNumeric(n) {
		if slices.Contains(internalSuffixes, n) {
			return ErrBlockedDestination
		}
		return nil
	}
	return g.CheckHost(name)
}

// looksNumeric reports whether h is made only of characters used by numeric
// IPv4 notations (decimal, octal, hex, shortened forms like "127.1"). Such a
// host is not a valid DNS name (top-level domains are alphabetic) but some
// resolvers interpret it as an IP address.
func looksNumeric(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" {
		return false
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if last == "" {
		return false
	}
	for _, c := range last {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == 'x') {
			return false
		}
	}
	// The last label is hex-ish; it is numeric if it starts with a digit
	// (e.g. "1", "0x7f") rather than being a word such as "cafe".
	return last[0] >= '0' && last[0] <= '9'
}

// internalSuffixes are DNS suffixes that are not delegated in the public DNS
// and are used for private networks.
var internalSuffixes = []string{
	"localhost", "localdomain", "local", "internal", "home.arpa", "lan", "home", "corp", "intranet", "private",
}

// IsInternalHostname reports whether name can only refer to a private
// network: a single label (resolved through the server's search domains),
// "localhost", or a name under a suffix that is reserved for or commonly used
// on private networks (.localhost, .localdomain, .local, .internal, .home.arpa,
// .lan, .home, .corp, .intranet, .private).
func IsInternalHostname(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" {
		return false
	}
	if !strings.Contains(n, ".") {
		return true
	}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	return false
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var blockedV4 = mustPrefixes(
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	// Azure platform address (WireServer: VM agent, health probes, and
	// Azure's internal DNS). It is in public space but only reachable from
	// inside Azure, where it serves VM and tenant metadata.
	"168.63.129.16/32",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
)

var blockedV6 = mustPrefixes(
	"::/96", // unspecified, loopback and deprecated IPv4-compatible
	"::ffff:0:0:0/96",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/23",
	"2001:db8::/32",
	"3fff::/20",
	"5f00::/16",
	"fc00::/7",
	"fe80::/10",
	"fec0::/10",
	"ff00::/8",
)

var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour      = netip.MustParsePrefix("2002::/16")
)

// IsBlockedAddr reports whether ip belongs to a range a strict guard refuses
// (listed in the package documentation). It ignores the policy and any
// exceptions. An invalid address is blocked.
func IsBlockedAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.WithZone("")
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is4() {
		for _, p := range blockedV4 {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, p := range blockedV6 {
		if p.Contains(ip) {
			return true
		}
	}
	b := ip.As16()
	switch {
	case nat64WellKnown.Contains(ip):
		return IsBlockedAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	case sixToFour.Contains(ip):
		return IsBlockedAddr(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
	}
	return false
}
