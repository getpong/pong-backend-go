package checker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
)

// errorMsg returns a message for a failed connection or request that is safe
// to store in a check result (shown to the tenant): timeouts mention the
// effective timeout, other errors are described by netguard.DescribeError,
// which drops resolved and resolver addresses.
func errorMsg(err error, timeout time.Duration) string {
	if !netguard.IsRefused(err) && netguard.IsTimeout(err) {
		return fmt.Sprintf("timed out after %ds", int(timeout/time.Second))
	}
	return netguard.DescribeError(err)
}

// refusedResult marks result as refused by the destination guard, err being
// netguard.ErrBlockedDestination or an error for which netguard.IsRefused is
// true. The message is fixed (netguard.BlockedMessage, or
// netguard.HostUnavailableMessage for a host name that does not exist or
// resolves only to refused addresses) and latency and status code are
// zeroed, so a refused destination looks the same whatever is (or is not)
// listening there, and an internal name looks the same as a missing one.
func refusedResult(result model.CheckResult, err error) model.CheckResult {
	result.Status = "down"
	result.Message = netguard.DescribeError(err)
	result.LatencyMs = 0
	result.StatusCode = 0
	return result
}

const (
	// DefaultCheckTimeout is used when a monitor has no usable timeout stored.
	DefaultCheckTimeout = 10 * time.Second
	// MaxCheckTimeout is the hard upper bound for any single check, whatever
	// value is stored in the database. It must match the API-side limit
	// (maxTimeoutSecs in internal/api/monitors.go).
	MaxCheckTimeout = 60 * time.Second
)

// effectiveTimeout converts a monitor's stored timeout_secs into the duration
// actually used by a checker. Rows created before the API validated this
// field may hold 0, negative or huge values; those must never let a single
// check hold a worker for longer than MaxCheckTimeout.
func effectiveTimeout(timeoutSecs int) time.Duration {
	if timeoutSecs <= 0 {
		return DefaultCheckTimeout
	}
	if timeoutSecs >= int(MaxCheckTimeout/time.Second) {
		return MaxCheckTimeout
	}
	return time.Duration(timeoutSecs) * time.Second
}

// Checker defines the interface for performing health checks on monitors.
type Checker interface {
	Check(ctx context.Context, m model.Monitor) model.CheckResult
}

// AuthDecryptor decrypts the HttpAuth blob for a monitor.
type AuthDecryptor func(m *model.Monitor) (string, error)

// HTTPChecker performs HTTP-based health checks.
type HTTPChecker struct {
	client      *http.Client
	guard       *netguard.Guard
	decryptAuth AuthDecryptor
}

// maxHTTPRedirects caps how many redirects an HTTP or keyword check follows.
const maxHTTPRedirects = 10

// authHeaderKey is the request context key holding the name of the tenant's
// custom auth header, so checkRedirect can strip it (see credentialsAllowed).
type authHeaderKey struct{}

// NewHTTPChecker returns an HTTPChecker whose connections are all checked by
// guard (a nil guard is strict). The per-request timeout is set from the
// monitor config at check time.
//
// The client has its own transport (never http.DefaultTransport): every dial,
// including each redirect hop, goes through the guard's Control hook. When
// the guard is strict no proxy is used, since the dial would then go to the
// proxy rather than the destination; a permissive guard keeps the proxy from
// the environment (previous behaviour). Dials use guard.DialFunc: with a
// strict guard host names are resolved fully qualified (and through the
// pinned tenant resolvers when configured), and a missing name and a name
// resolving only to refused addresses give the same error. Idle connections are keyed by
// scheme, host and port, and Go's HTTP/2 client does not coalesce
// connections across hosts, so a pooled connection is only reused for the
// destination whose address was checked when it was dialled.
func NewHTTPChecker(guard *netguard.Guard, decryptAuth AuthDecryptor) *HTTPChecker {
	transport := &http.Transport{
		Proxy:                 guard.Proxy(),
		DialContext:           guard.DialFunc(30 * time.Second),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &HTTPChecker{
		client: &http.Client{
			Transport: transport,
			// Redirects are followed (up to maxHTTPRedirects) and the status
			// of the final response is checked. Each hop is dialled through
			// the guard.
			CheckRedirect: checkRedirect,
		},
		guard:       guard,
		decryptAuth: decryptAuth,
	}
}

// checkRedirect caps the redirect chain and decides, for each hop, whether
// the tenant's credentials (Authorization, i.e. Basic Auth, and the custom
// auth header) are sent. net/http rebuilds every hop's headers from the
// original request (it would forward the custom header to any host, and
// Authorization to subdomains), so the decision is re-made on every hop: the
// credentials are kept only while every hop of the chain so far, including
// this one, is allowed by credentialsAllowed against the monitor's target.
// Once the chain has left that set, they are not sent again, even if a later
// hop comes back to the target's origin (A -> B -> A): the hop back is chosen
// by B, which must not be able to make the checker send authenticated
// requests to arbitrary URLs of A.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxHTTPRedirects {
		return fmt.Errorf("stopped after %d redirects", maxHTTPRedirects)
	}
	keep := credentialsAllowed(via[0].URL, req.URL)
	for _, prev := range via[1:] {
		keep = keep && credentialsAllowed(via[0].URL, prev.URL)
	}
	if !keep {
		req.Header.Del("Authorization")
		if name, _ := req.Context().Value(authHeaderKey{}).(string); name != "" {
			req.Header.Del(name)
		}
	}
	return nil
}

// credentialsAllowed reports whether a redirect hop to dest may carry the
// credentials configured for the monitor's target orig. The host name must
// be the same (case-insensitive; a subdomain or parent domain is a different
// host, possibly a different service), and either
//   - the scheme and the effective port are the same (http://h and
//     http://h:80 are the same origin), or
//   - it is an upgrade from http on port 80 to https on port 443
//     (http://h/x -> https://h/x, the most common redirect).
//
// Everything else drops them: another host, a downgrade from https to http,
// an upgrade involving a non-default port, and the same host and scheme on
// a different port (another port can be another service).
func credentialsAllowed(orig, dest *url.URL) bool {
	if !strings.EqualFold(orig.Hostname(), dest.Hostname()) {
		return false
	}
	oScheme, dScheme := strings.ToLower(orig.Scheme), strings.ToLower(dest.Scheme)
	op, dp := portOrDefault(orig), portOrDefault(dest)
	if oScheme == dScheme {
		return op == dp
	}
	return oScheme == "http" && op == "80" && dScheme == "https" && dp == "443"
}

func portOrDefault(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// Check performs an HTTP check against the monitor's target and returns the result.
func (h *HTTPChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	now := time.Now()
	result := model.CheckResult{
		MonitorID: m.ID,
		CheckedAt: now,
	}

	timeout := effectiveTimeout(m.TimeoutSecs)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if u, err := url.Parse(m.Target); err == nil && h.guard.CheckHost(u.Hostname()) != nil {
		return refusedResult(result, netguard.ErrBlockedDestination)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.Target, nil)
	if err != nil {
		result.Status = "down"
		result.Message = fmt.Sprintf("failed to create request: %v", err)
		return result
	}
	req.Header.Set("User-Agent", "pong-backend-go/1.0")

	// Apply HTTP authentication if configured.
	if (m.HttpAuthType == "basic" || m.HttpAuthType == "header") && h.decryptAuth != nil {
		authJSON, err := h.decryptAuth(&m)
		if err != nil {
			result.Status = "down"
			result.Message = fmt.Sprintf("failed to decrypt auth: %v", err)
			return result
		}
		if authJSON != "" {
			var raw map[string]string
			if err := json.Unmarshal([]byte(authJSON), &raw); err == nil {
				switch raw["type"] {
				case "basic":
					req.SetBasicAuth(raw["username"], raw["password"])
				case "header":
					req.Header.Set(raw["header"], raw["value"])
					req = req.WithContext(context.WithValue(req.Context(), authHeaderKey{}, raw["header"]))
				}
			}
		}
	}

	start := time.Now()
	resp, err := h.client.Do(req)
	latency := time.Since(start)
	result.LatencyMs = int(latency.Milliseconds())

	if err != nil {
		if netguard.IsRefused(err) {
			return refusedResult(result, err)
		}
		result.Status = "down"
		result.Message = fmt.Sprintf("request failed: %s", errorMsg(err, timeout))
		return result
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode

	expectedStatus := m.ExpectedStatus
	if expectedStatus == 0 {
		expectedStatus = http.StatusOK
	}

	if resp.StatusCode != expectedStatus {
		result.Status = "down"
		result.Message = fmt.Sprintf("unexpected status code: got %d, want %d", resp.StatusCode, expectedStatus)
		return result
	}

	// Keyword checking for keyword-type monitors.
	if m.Keyword != "" && m.KeywordType != "" {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1 MB limit
		if err != nil {
			result.Status = "down"
			result.Message = fmt.Sprintf("failed to read response body: %v", err)
			return result
		}

		bodyStr := string(body)
		var matches bool

		if m.KeywordMatch == "regex" {
			re, err := regexp.Compile(m.Keyword)
			if err != nil {
				result.Status = "down"
				result.Message = fmt.Sprintf("invalid regex pattern: %v", err)
				return result
			}
			matches = re.MatchString(bodyStr)
		} else {
			matches = strings.Contains(bodyStr, m.Keyword)
		}

		switch m.KeywordType {
		case "contains":
			if !matches {
				result.Status = "down"
				result.Message = fmt.Sprintf("keyword %q not found in response body", m.Keyword)
				return result
			}
		case "not_contains":
			if matches {
				result.Status = "down"
				result.Message = fmt.Sprintf("keyword %q found in response body (expected absent)", m.Keyword)
				return result
			}
		}
	}

	result.Status = "up"
	result.Message = "OK"
	return result
}

// SSLChecker checks the TLS certificate expiry of a target host. Its dial is
// checked by Guard (nil is strict).
type SSLChecker struct {
	Guard *netguard.Guard
}

// Check performs a TLS handshake against the monitor's target and checks the
// certificate expiry date. If the certificate expires within SSLWarnDays days
// the result status is "down", otherwise "up".
func (c *SSLChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	now := time.Now()
	result := model.CheckResult{
		MonitorID: m.ID,
		CheckedAt: now,
	}

	host := m.Target
	// Strip protocol prefix if present.
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	// Strip path.
	if idx := strings.Index(host, "/"); idx != -1 {
		host = host[:idx]
	}

	// Add default port if not specified.
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(strings.Trim(host, "[]"), "443")
	}
	serverName, _, err := net.SplitHostPort(host)
	if err == nil && c.Guard.CheckHost(serverName) != nil {
		return refusedResult(result, netguard.ErrBlockedDestination)
	}

	timeout := effectiveTimeout(m.TimeoutSecs)

	// Bound the whole check (TCP connect + TLS handshake) by the effective
	// timeout, and honour scheduler shutdown via ctx.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// The TCP connection goes through the guard's DialFunc (rooted name,
	// pinned resolvers, hidden lookup outcome); the TLS handshake verifies
	// the certificate against the target host, as tls.Dialer would.
	start := time.Now()
	conn, err := c.dialTLS(ctx, timeout, host, serverName)
	latency := time.Since(start)
	result.LatencyMs = int(latency.Milliseconds())

	if err != nil {
		if netguard.IsRefused(err) {
			return refusedResult(result, err)
		}
		result.Status = "down"
		result.Message = fmt.Sprintf("TLS connection failed: %s", errorMsg(err, timeout))
		return result
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		result.Status = "down"
		result.Message = "no peer certificates received"
		return result
	}

	leaf := certs[0]
	expiresAt := leaf.NotAfter
	daysUntilExpiry := int(time.Until(expiresAt).Hours() / 24)

	warnDays := m.SSLWarnDays
	if warnDays == 0 {
		warnDays = 30
	}

	// Use a parseable message format: "SSL_EXPIRY:<RFC3339> ..." so the
	// scheduler can extract the expiry date without extra struct fields.
	expiryStr := expiresAt.UTC().Format(time.RFC3339)

	if daysUntilExpiry <= warnDays {
		result.Status = "down"
		result.Message = fmt.Sprintf("SSL_EXPIRY:%s SSL certificate expires on %s (%d days)",
			expiryStr, expiresAt.Format("2006-01-02"), daysUntilExpiry)
	} else {
		result.Status = "up"
		result.Message = fmt.Sprintf("SSL_EXPIRY:%s SSL certificate expires in %d days",
			expiryStr, daysUntilExpiry)
	}

	return result
}

// dialTLS connects to addr through the guard and completes a verified TLS
// handshake for serverName.
func (c *SSLChecker) dialTLS(ctx context.Context, timeout time.Duration, addr, serverName string) (*tls.Conn, error) {
	raw, err := c.Guard.DialFunc(timeout)(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, &tls.Config{ServerName: serverName})
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// HeartbeatChecker is a passive checker for heartbeat monitors. It determines
// status based on whether a ping has been received within the expected interval.
type HeartbeatChecker struct{}

// Check evaluates whether the monitor has received a heartbeat ping within the
// configured interval. If HeartbeatLastPing is nil or older than IntervalSecs,
// the result status is "down"; otherwise "up".
func (c *HeartbeatChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	now := time.Now()
	result := model.CheckResult{
		MonitorID: m.ID,
		CheckedAt: now,
	}

	if m.HeartbeatLastPing == nil {
		result.Status = "down"
		result.Message = "No ping received"
		return result
	}

	elapsed := now.Sub(*m.HeartbeatLastPing)
	interval := time.Duration(m.IntervalSecs) * time.Second
	if interval == 0 {
		interval = 60 * time.Second
	}

	if elapsed > interval {
		result.Status = "down"
		result.Message = fmt.Sprintf("Last ping: %s (overdue by %s)",
			m.HeartbeatLastPing.Format(time.RFC3339), (elapsed - interval).Truncate(time.Second))
	} else {
		result.Status = "up"
		result.Message = fmt.Sprintf("Last ping: %s", m.HeartbeatLastPing.Format(time.RFC3339))
	}

	return result
}

// DNSChecker resolves a DNS record and optionally validates the response.
// Guard (nil is strict) checks the dial to a custom resolver, provides the
// default resolver (the pinned tenant resolvers when configured, see
// netguard.Options.Resolvers) and, when strict, restricts what the result may
// reveal (see Check).
type DNSChecker struct {
	Guard *netguard.Guard

	// resolver, if set, replaces the default resolver (tests only).
	resolver *net.Resolver
}

// StrictDNSFailureMessage is the result message of a DNS check, with a strict
// guard, whose lookup failed (no such name, no records, server failure) or
// whose answer points to, or belongs to a name with, a non-public address, or
// points to an internal name (see DNSChecker.Check). The cases
// share one message so that a check cannot tell names that exist only in the
// server's DNS from names that do not exist. Timeouts of the main lookup
// are reported separately.
const StrictDNSFailureMessage = "no public answer (no such host, no records, or non-public answer)"

// Check performs a DNS lookup for the configured record type. If
// DnsExpectedValue is set, at least one result must contain it (case-insensitive
// substring match). If DnsResolver is set, the query is sent to that resolver
// instead of the default one (the guard's: pinned tenant resolvers, or the
// system resolver).
//
// With a strict guard, to limit what a tenant can learn about the server's
// internal DNS:
//   - a target that can only be an internal name (localhost, .local,
//     .internal, ...) or a literal non-public IP is refused. Single-label
//     names such as "com" are allowed (NS/TXT of a top-level domain): every
//     name is queried fully qualified, so the server's search domains are
//     never appended. A literal IP target is checked as an address and, for
//     A/AAAA, returned as is (no query);
//   - a custom resolver must be a public address (checked at dial time);
//   - the result is "down" with the fixed StrictDNSFailureMessage and no
//     latency, whatever the expected value (so the expected-value match
//     cannot probe these cases either), when: the lookup fails (except on
//     timeout) or the answer is empty; an A/AAAA answer contains any
//     non-public IP; a CNAME/MX/NS answer names an internal-only host
//     (suffix check); for CNAME, the canonical name (which Go returns as the
//     queried name itself when it has addresses but no CNAME) has any
//     non-public address; for TXT/MX/NS, the queried name has any non-public
//     address. These follow-up lookups (A and AAAA, through the same
//     resolver, rooted) are made only when strict and the main lookup
//     succeeded. A name without address records (no such name or no A/AAAA,
//     e.g. _dmarc.example.com, or a CNAME to a TXT-only DKIM or
//     _acme-challenge target) is fine; any other failure of a follow-up
//     lookup, including a timeout, gives the fixed message too, so that it
//     cannot tell apart names whose main lookup succeeded. Only a timeout of
//     the main lookup is reported as a timeout.
//
// Residual: answers of names that do not resolve to non-public addresses are
// echoed, including TXT records, MX/NS targets outside the internal suffixes
// and CNAME targets without address records (e.g. an internal-only alias to
// a name that has no A/AAAA, or a dangling alias), whatever those targets
// resolve to (they are not resolved further: the tenant can query them
// directly, with the same masking). If the default
// resolver is the server's internal (split-horizon) resolver, that includes
// records of names that only it can resolve; pinning public resolvers
// (TENANT_DNS_RESOLVERS) closes this.
func (c *DNSChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	now := time.Now()
	result := model.CheckResult{
		MonitorID: m.ID,
		CheckedAt: now,
	}

	timeout := effectiveTimeout(m.TimeoutSecs)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	recordType := strings.ToUpper(m.DnsRecordType)
	if recordType == "" {
		recordType = "A"
	}

	strict := !c.Guard.AllowsPrivate()
	name := m.Target
	if strict {
		if c.Guard.CheckDNSName(name) != nil {
			return refusedResult(result, netguard.ErrBlockedDestination)
		}
		// A literal IP is answered by LookupIP without a query and must
		// not get a trailing dot; any other name, and an IP queried for
		// another record type, is queried fully qualified (no search
		// domains).
		_, ipErr := netip.ParseAddr(strings.Trim(name, "[]"))
		if ipErr != nil || (recordType != "A" && recordType != "AAAA") {
			name = netguard.RootName(name)
		}
	}

	resolver := c.Guard.Resolver()
	if c.resolver != nil {
		resolver = c.resolver
	}
	var (
		resolverMu  sync.Mutex
		resolverErr error // a refused dial to the custom resolver
	)
	if m.DnsResolver != "" {
		addr := m.DnsResolver
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
		}
		if h, _, err := net.SplitHostPort(addr); err == nil && c.Guard.CheckHost(h) != nil {
			return refusedResult(result, netguard.ErrBlockedDestination)
		}
		dial := c.Guard.DialFunc(timeout)
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				// network is "udp", or "tcp" when the resolver retries a
				// truncated answer over TCP.
				conn, err := dial(ctx, network, addr)
				if netguard.IsRefused(err) {
					resolverMu.Lock()
					resolverErr = err
					resolverMu.Unlock()
				}
				return conn, err
			},
		}
	}

	start := time.Now()
	var records []string
	var err error

	// nonPublic is set when, with a strict guard, an answer must not be
	// echoed (see Check).
	nonPublic := false
	checkIP := func(ip net.IP) {
		if a, ok := netip.AddrFromSlice(ip); strict && (!ok || !c.Guard.AllowAddr(a.Unmap())) {
			nonPublic = true
		}
	}
	checkName := func(host string) {
		if strict && c.Guard.CheckHost(strings.TrimSuffix(host, ".")) != nil {
			nonPublic = true
		}
	}
	// checkAddrs resolves host (rooted, through the same resolver) and
	// passes its addresses to checkIP. "Not found" (no such name, no
	// address records) is accepted, so that names with TXT/MX/NS but no
	// A/AAAA, and CNAMEs to them, keep working. Any other failure, a
	// timeout included, counts as non-public: this lookup only runs after
	// the main one succeeded, so reporting its timeout would tell such
	// names apart from missing ones.
	checkAddrs := func(host string) {
		ips, lerr := resolver.LookupIP(ctx, "ip", netguard.RootName(host))
		var dnsErr *net.DNSError
		if lerr != nil && (!errors.As(lerr, &dnsErr) || !dnsErr.IsNotFound) {
			nonPublic = true
		}
		for _, ip := range ips {
			checkIP(ip)
		}
	}

	switch recordType {
	case "A":
		ips, lerr := resolver.LookupIP(ctx, "ip4", name)
		err = lerr
		for _, ip := range ips {
			checkIP(ip)
			records = append(records, ip.String())
		}
	case "AAAA":
		ips, lerr := resolver.LookupIP(ctx, "ip6", name)
		err = lerr
		for _, ip := range ips {
			checkIP(ip)
			records = append(records, ip.String())
		}
	case "MX":
		mxs, lerr := resolver.LookupMX(ctx, name)
		err = lerr
		for _, mx := range mxs {
			checkName(mx.Host)
			records = append(records, fmt.Sprintf("%d %s", mx.Pref, mx.Host))
		}
	case "TXT":
		txts, lerr := resolver.LookupTXT(ctx, name)
		err = lerr
		records = txts
	case "CNAME":
		cname, lerr := resolver.LookupCNAME(ctx, name)
		err = lerr
		if cname != "" {
			checkName(cname)
			records = append(records, cname)
		}
	case "NS":
		nss, lerr := resolver.LookupNS(ctx, name)
		err = lerr
		for _, ns := range nss {
			checkName(ns.Host)
			records = append(records, ns.Host)
		}
	default:
		result.Status = "down"
		result.Message = fmt.Sprintf("unsupported DNS record type: %s", recordType)
		return result
	}

	// With a strict guard, the name an answer belongs to must not resolve to
	// a non-public address (see Check). LookupCNAME also returns the queried
	// name itself when it has address records but no CNAME, and discards
	// those addresses, so the canonical name is resolved and must have
	// public addresses only. For TXT/MX/NS the queried name is resolved.
	// Either may have no address records at all (e.g. a DKIM CNAME to a
	// TXT-only name).
	if strict && err == nil && len(records) > 0 && !nonPublic {
		switch recordType {
		case "CNAME":
			checkAddrs(records[0])
		case "TXT", "MX", "NS":
			checkAddrs(name)
		}
	}

	latency := time.Since(start)
	result.LatencyMs = int(latency.Milliseconds())

	resolverMu.Lock()
	rerr := resolverErr
	resolverMu.Unlock()
	if rerr != nil {
		return refusedResult(result, rerr)
	}
	if netguard.IsRefused(err) {
		return refusedResult(result, err)
	}
	timedOut := err != nil && netguard.IsTimeout(err)
	if strict && !timedOut && (nonPublic || len(records) == 0 || err != nil) {
		result.Status = "down"
		result.Message = StrictDNSFailureMessage
		result.LatencyMs = 0
		return result
	}

	if err != nil {
		result.Status = "down"
		result.Message = dnsErrorMsg(err, timeout)
		return result
	}

	if len(records) == 0 {
		result.Status = "down"
		result.Message = fmt.Sprintf("no %s records found for %s", recordType, m.Target)
		return result
	}

	if m.DnsExpectedValue != "" {
		expected := strings.ToLower(m.DnsExpectedValue)
		matched := false
		for _, r := range records {
			if strings.Contains(strings.ToLower(r), expected) {
				matched = true
				break
			}
		}
		if !matched {
			result.Status = "down"
			result.Message = fmt.Sprintf("expected %q not found in %s records: %s",
				m.DnsExpectedValue, recordType, strings.Join(records, ", "))
			return result
		}
	}

	result.Status = "up"
	result.Message = fmt.Sprintf("%s records: %s", recordType, strings.Join(records, ", "))
	return result
}

// dnsErrorMsg describes a failed lookup without the resolver's address.
func dnsErrorMsg(err error, timeout time.Duration) string {
	msg := errorMsg(err, timeout)
	if strings.HasPrefix(msg, "DNS lookup failed") {
		return msg
	}
	return "DNS lookup failed: " + msg
}

// PortChecker checks if a TCP or UDP port is open. Its dials are checked by
// Guard (nil is strict).
type PortChecker struct {
	Guard *netguard.Guard
}

// Check performs a TCP or UDP probe to the monitor's target (host:port) and
// reports whether the connection succeeds within the configured timeout.
// For UDP, a small probe packet is sent; if no ICMP rejection is received
// within the timeout the port is considered open.
func (c *PortChecker) Check(ctx context.Context, m model.Monitor) model.CheckResult {
	now := time.Now()
	result := model.CheckResult{
		MonitorID: m.ID,
		CheckedAt: now,
	}

	target := m.Target
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		result.Status = "down"
		result.Message = fmt.Sprintf("invalid target %q: must be host:port", target)
		return result
	}
	if c.Guard.CheckHost(host) != nil {
		return refusedResult(result, netguard.ErrBlockedDestination)
	}

	timeout := effectiveTimeout(m.TimeoutSecs)

	protocol := m.Protocol
	if protocol == "" {
		protocol = "tcp"
	}

	// Bound the whole check by the effective timeout as well as per-op deadlines.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dial := c.Guard.DialFunc(timeout)
	start := time.Now()

	if protocol == "udp" {
		conn, err := dial(ctx, "udp", target)
		latency := time.Since(start)
		result.LatencyMs = int(latency.Milliseconds())

		if err != nil {
			if netguard.IsRefused(err) {
				return refusedResult(result, err)
			}
			result.Status = "down"
			result.Message = fmt.Sprintf("connection failed: %s", errorMsg(err, timeout))
			return result
		}
		defer conn.Close()

		// Send a small probe and wait for a response or timeout. The
		// connection shares the check's overall deadline (set above from the
		// effective timeout, including the dial time), so the whole check
		// takes at most timeout. Read ignores ctx, so cancellation (shutdown)
		// is propagated by moving the deadline to now; the resulting timeout
		// error is classified like any other read timeout below.
		if deadline, ok := ctx.Deadline(); ok {
			conn.SetDeadline(deadline)
		}
		stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
		defer stop()
		if _, err := conn.Write([]byte{0}); err != nil {
			result.Status = "down"
			result.Message = fmt.Sprintf("write failed: %s", errorMsg(err, timeout))
			return result
		}

		buf := make([]byte, 1)
		_, err = conn.Read(buf)
		if err != nil {
			// Timeout means no ICMP rejection — port is likely open (or filtered).
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				result.Status = "up"
				result.Message = fmt.Sprintf("udp port open (no rejection), latency %dms", result.LatencyMs)
				return result
			}
			// Any other error (e.g. ICMP port unreachable) means closed.
			result.Status = "down"
			result.Message = fmt.Sprintf("port closed: %s", errorMsg(err, timeout))
			return result
		}

		result.Status = "up"
		result.Message = fmt.Sprintf("udp port open (responded), latency %dms", result.LatencyMs)
		return result
	}

	// TCP
	conn, err := dial(ctx, "tcp", target)
	latency := time.Since(start)
	result.LatencyMs = int(latency.Milliseconds())

	if err != nil {
		if netguard.IsRefused(err) {
			return refusedResult(result, err)
		}
		result.Status = "down"
		result.Message = fmt.Sprintf("connection failed: %s", errorMsg(err, timeout))
		return result
	}
	conn.Close()

	result.Status = "up"
	result.Message = fmt.Sprintf("port open, latency %dms", result.LatencyMs)
	return result
}
