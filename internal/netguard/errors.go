package netguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"syscall"
)

// HostUnavailableMessage is the fixed text shown to tenants, with a strict
// guard, when a host name cannot be used: it does not exist, its lookup
// failed, or it resolves only to refused addresses. These cases share one
// message so that tenants cannot tell names that exist only in the server's
// DNS from names that do not exist.
const HostUnavailableMessage = "host not found or not allowed"

// ErrHostUnavailable is matched (errors.Is) by the errors DialFunc returns
// for an unavailable host name (see HostUnavailableMessage).
var ErrHostUnavailable = errors.New(HostUnavailableMessage)

// IsBlocked reports whether err was caused by the guard refusing a destination.
func IsBlocked(err error) bool {
	return errors.Is(err, ErrBlockedDestination)
}

// IsHostUnavailable reports whether err is a strict guard's "host name
// unavailable" error (see HostUnavailableMessage).
func IsHostUnavailable(err error) bool {
	return errors.Is(err, ErrHostUnavailable)
}

// IsRefused reports whether err must be shown to the tenant as a fixed,
// detail-free message (BlockedMessage or HostUnavailableMessage, given by
// DescribeError) with no latency or status code.
func IsRefused(err error) bool {
	return IsHostUnavailable(err) || IsBlocked(err)
}

// IsTimeout reports whether err is a timeout (context deadline or net timeout).
func IsTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// DescribeError turns an outbound connection or HTTP error into a short
// message that is safe to show to a tenant: it keeps what a legitimate user
// needs (timeout, refused, DNS failure, TLS or certificate problem) and drops
// resolved addresses, resolver addresses and dial details. A refused
// destination is always reported as BlockedMessage, and an unavailable host
// name (strict guard, see DialFunc) as HostUnavailableMessage, with no
// detail.
func DescribeError(err error) string {
	if err == nil {
		return ""
	}
	if IsHostUnavailable(err) {
		return HostUnavailableMessage
	}
	if IsBlocked(err) {
		return BlockedMessage
	}
	if IsTimeout(err) {
		return "timed out"
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		switch {
		case dnsErr.IsNotFound:
			return "DNS lookup failed: no such host"
		case dnsErr.IsTimeout:
			return "timed out"
		case dnsErr.Err != "" && !strings.ContainsAny(dnsErr.Err, ":[]"):
			// Plain resolver errors such as "server misbehaving"; anything
			// with a colon may embed addresses.
			return "DNS lookup failed: " + dnsErr.Err
		default:
			return "DNS lookup failed"
		}
	}

	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset by peer"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host unreachable"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network unreachable"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed by server"
	}

	var verifyErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	var recordErr tls.RecordHeaderError
	var alertErr tls.AlertError
	switch {
	case errors.As(err, &unknownAuth):
		return "TLS certificate error: " + unknownAuth.Error()
	case errors.As(err, &hostErr):
		return "TLS certificate error: " + hostErr.Error()
	case errors.As(err, &invalidErr):
		return "TLS certificate error: " + invalidErr.Error()
	case errors.As(err, &verifyErr):
		return "TLS certificate verification failed"
	case errors.As(err, &recordErr):
		return "TLS handshake failed: server did not answer with TLS"
	case errors.As(err, &alertErr):
		return "TLS handshake failed: " + alertErr.Error()
	}

	// Strip the layers that carry URLs and addresses and keep the cause
	// (e.g. "stopped after 10 redirects", "server gave HTTP response to
	// HTTPS client").
	for {
		var uerr *url.Error
		var oerr *net.OpError
		switch {
		case errors.As(err, &uerr) && uerr.Err != nil:
			err = uerr.Err
			continue
		case errors.As(err, &oerr) && oerr.Err != nil:
			err = oerr.Err
			var serr *net.AddrError
			if errors.As(err, &serr) {
				return "connection failed"
			}
			continue
		}
		break
	}
	var sysErr interface{ Unwrap() error }
	if errors.As(err, &sysErr) {
		// *os.SyscallError and similar: "connect: <errno text>".
		if inner := sysErr.Unwrap(); inner != nil {
			var errno syscall.Errno
			if errors.As(inner, &errno) {
				return "connection failed: " + errno.Error()
			}
		}
	}
	return err.Error()
}
