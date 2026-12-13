package alerter

import (
	"errors"
	"net/url"
	"regexp"
)

// RedactURL reduces a URL to its scheme and host (with port) so it can be
// logged. Webhook and Slack URLs carry their credential in the path, query or
// userinfo (a Slack incoming webhook URL is itself the secret), so nothing
// past the host is kept; "/..." marks that something was removed. A value
// that does not parse as an absolute URL is replaced entirely.
func RedactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted URL]"
	}
	out := u.Scheme + "://" + u.Host
	if u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		out += "/..."
	}
	return out
}

// redactURLError rewrites, in place, the URL of every *url.Error in err's
// chain with RedactURL. net/http wraps every client failure (and
// url.Parse wraps every parse failure) in a *url.Error whose message starts
// with the full URL, e.g. `Post "https://hooks.slack.com/services/T/B/SECRET":
// dial tcp: ...`. The error values are created by the call that returned err
// and shared with nobody else, so mutating them is safe; the chain itself
// (errors.Is/As, netguard.IsRefused) is unchanged.
func redactURLError(err error) error {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if ue, ok := e.(*url.Error); ok {
			ue.URL = RedactURL(ue.URL)
		}
	}
	return err
}

// RedactRecipient returns msg with every occurrence of the email address addr
// (any letter case) replaced by "[recipient]", so an SMTP error can be logged
// without the address: our own errors name the recipient ("send email to
// ..."), and SMTP servers often quote it in their replies. The rest of the
// message is kept, so the log still tells why the send failed.
func RedactRecipient(msg, addr string) string {
	if addr == "" {
		return msg
	}
	return regexp.MustCompile("(?i)"+regexp.QuoteMeta(addr)).ReplaceAllLiteralString(msg, "[recipient]")
}

// redactRecipientErr is RedactRecipient for an error to log: nil stays nil.
func redactRecipientErr(err error, addr string) any {
	if err == nil {
		return nil
	}
	return RedactRecipient(err.Error(), addr)
}
