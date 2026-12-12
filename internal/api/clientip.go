package api

import (
	"net/http"
	"net/netip"
	"strings"
)

// ClientIPResolver determines the client address used as a rate-limit key.
//
// By default only the direct peer (r.RemoteAddr) is used and forwarding
// headers are ignored, because any client can set them. Operators running
// behind a reverse proxy opt in to exactly one of:
//   - header: the name of a single-value header that their proxy always
//     overwrites with the client address (e.g. CF-Connecting-IP, X-Real-IP);
//   - hops: the number of trusted proxies in front of the service. The client
//     is the hops-th entry from the right of X-Forwarded-For, i.e. the address
//     recorded by the outermost trusted proxy. Entries further left are
//     client-controlled and never used.
//
// If both are set the header wins. A missing, repeated or malformed value
// falls back to the peer address rather than to anything client-controlled.
// IPv6 clients are bucketed by their /64 since a single host typically
// controls a whole /64.
type ClientIPResolver struct {
	header string
	hops   int
}

// NewClientIPResolver returns a resolver. An empty header and hops <= 0 mean
// "use the direct peer address only".
func NewClientIPResolver(header string, hops int) *ClientIPResolver {
	if hops < 0 {
		hops = 0
	}
	return &ClientIPResolver{header: http.CanonicalHeaderKey(strings.TrimSpace(header)), hops: hops}
}

// ClientIP returns the normalised client address for bucketing: an IPv4
// address, or an IPv6 /64 prefix in CIDR notation.
func (c *ClientIPResolver) ClientIP(r *http.Request) string {
	if c != nil {
		if c.header != "" {
			if vals := r.Header.Values(c.header); len(vals) == 1 {
				if a, ok := parseClientAddr(vals[0]); ok {
					return bucketAddr(a)
				}
			}
			return peerAddr(r)
		}
		if c.hops > 0 {
			if a, ok := forwardedForHop(r.Header.Values("X-Forwarded-For"), c.hops); ok {
				return bucketAddr(a)
			}
			return peerAddr(r)
		}
	}
	return peerAddr(r)
}

// forwardedForHop returns the hops-th entry from the right of the combined
// X-Forwarded-For list.
func forwardedForHop(values []string, hops int) (netip.Addr, bool) {
	// Walk right to left over all header lines without allocating a full split.
	seen := 0
	for i := len(values) - 1; i >= 0; i-- {
		v := values[i]
		for {
			j := strings.LastIndexByte(v, ',')
			entry := v[j+1:]
			seen++
			if seen == hops {
				return parseClientAddr(entry)
			}
			if j < 0 {
				break
			}
			v = v[:j]
		}
	}
	return netip.Addr{}, false
}

// parseClientAddr parses an address that may carry a port, brackets or an
// IPv6 zone. Anything else is rejected.
func parseClientAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().WithZone(""), true
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		if a, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil {
			return a.WithZone(""), true
		}
	}
	return netip.Addr{}, false
}

// bucketAddr normalises an address: IPv4-mapped IPv6 becomes IPv4, and IPv6
// is reduced to its /64.
func bucketAddr(a netip.Addr) string {
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

func peerAddr(r *http.Request) string {
	if a, ok := parseClientAddr(r.RemoteAddr); ok {
		return bucketAddr(a)
	}
	// Non-IP transports (e.g. a unix socket) share one bucket.
	return r.RemoteAddr
}
