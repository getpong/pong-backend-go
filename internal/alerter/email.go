package alerter

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
)

// SendEmail sends an alert email over SMTP (PlainAuth when credentials are set).
// The delivery is bounded by smtpSendTimeout.
func SendEmail(cfg *config.Config, to string, event model.StateChangeEvent) error {
	return sendEmail(context.Background(), cfg, to, event, "")
}

// RecipientRefusedError is returned by the email senders when the recipient
// address is refused before anything is sent: not one plain address
// (ParseRecipient) or not allowed by the destination policy
// (CheckRecipientPolicy).
type RecipientRefusedError struct{ Err error }

func (e *RecipientRefusedError) Error() string { return "send email: " + e.Err.Error() }
func (e *RecipientRefusedError) Unwrap() error { return e.Err }

// sendEmail is SendEmail with a context: cancelling ctx aborts an in-flight
// SMTP conversation (used by the alerter on shutdown). A non-empty note is
// added as a last paragraph of the body.
func sendEmail(ctx context.Context, cfg *config.Config, to string, event model.StateChangeEvent, note string) error {
	rcpt, err := ParseRecipient(to)
	if err != nil {
		return &RecipientRefusedError{Err: err}
	}
	// Defensive: a contact stored before the domain policy existed (or under
	// a permissive configuration) is not mailed at an internal-only domain
	// when the policy is strict.
	if err := CheckRecipientPolicy(cfg.AllowPrivateTargets(), rcpt); err != nil {
		return &RecipientRefusedError{Err: err}
	}
	from, msg, err := alertMessage(cfg, to, event, note)
	if err != nil {
		return fmt.Errorf("send email: %w", err)
	}
	addr := net.JoinHostPort(cfg.SMTPHost, cfg.SMTPPort)
	if err := sendMail(ctx, addr, cfg.SMTPHost, cfg.SMTPUser, cfg.SMTPPass, from, []string{rcpt}, msg); err != nil {
		return fmt.Errorf("send email to %s: %w", rcpt, err)
	}
	return nil
}

// Field bounds for alert emails. Tenant-controlled values are cut to these
// lengths (in runes) so that a huge name or check message cannot produce an
// oversized message.
const (
	maxSubjectRunes   = 200
	maxBodyFieldRunes = 2000
)

// alertMessage builds the alert email for event: the envelope sender and the
// complete message. note (operator text, may be empty) ends the body.
func alertMessage(cfg *config.Config, to string, event model.StateChangeEvent, note string) (string, []byte, error) {
	subject := fmt.Sprintf("[Pong Monitor] %s is %s", OneLine(event.Monitor.Name), strings.ToUpper(OneLine(event.NewStatus)))
	body := fmt.Sprintf(
		"Monitor: %s\nTarget: %s\nStatus: %s -> %s\nMessage: %s\nChecked at: %s\n",
		truncateRunes(OneLine(event.Monitor.Name), maxBodyFieldRunes),
		truncateRunes(OneLine(event.Monitor.Target), maxBodyFieldRunes),
		OneLine(event.OldStatus),
		OneLine(event.NewStatus),
		truncateRunes(OneLine(event.Result.Message), maxBodyFieldRunes),
		event.Result.CheckedAt.UTC().Format("2006-01-02 15:04:05 UTC"),
	)
	if note != "" {
		body += "\n" + note + "\n"
	}
	return ComposeMail(cfg.SMTPFrom, to, subject, body)
}

// ComposeMail builds a complete plain-text message from the configured sender
// from (a bare address, or "Name <address>"; the display name defaults to
// "Pong") to the single recipient to. It returns the envelope sender address
// and the message.
//
// Every value that may come from a tenant is made safe here, where the
// message is built:
//   - to must be one bare address (ParseRecipient); From and To are
//     formatted by net/mail, never concatenated.
//   - The subject is reduced to one line (OneLine: CR, LF, other control
//     characters, Unicode line separators and bidi controls become spaces or
//     are dropped), cut to maxSubjectRunes runes, and RFC 2047 encoded
//     (mime.QEncoding) when it is not plain ASCII; long encoded subjects are
//     folded.
//   - The body is plain text with CR and CRLF normalised to LF, control
//     characters other than LF and TAB removed, and quoted-printable
//     transfer encoding, so lines stay short, no bare CR reaches the SMTP
//     data stream (net/smtp's dot writer stuffs leading dots and turns LF
//     into CRLF but passes a bare CR through, which some servers treat as a
//     line end) and nothing in the body can be read as a header or a MIME
//     part (the message is a single text/plain part).
func ComposeMail(from, to, subject, body string) (envelopeFrom string, msg []byte, err error) {
	sender, err := parseSender(from)
	if err != nil {
		return "", nil, err
	}
	rcpt, err := ParseRecipient(to)
	if err != nil {
		return "", nil, err
	}

	var b bytes.Buffer
	writeHeader := func(name, value string) {
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(value)
		b.WriteString("\r\n")
	}
	writeHeader("From", sender.String())
	writeHeader("To", (&mail.Address{Address: rcpt}).String())
	writeHeader("Subject", encodeSubject(subject))
	writeHeader("Date", time.Now().UTC().Format(time.RFC1123Z))
	writeHeader("Message-ID", messageID(sender.Address))
	writeHeader("Auto-Submitted", "auto-generated")
	writeHeader("MIME-Version", "1.0")
	writeHeader("Content-Type", "text/plain; charset=UTF-8")
	writeHeader("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")

	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(cleanBody(body))); err != nil {
		return "", nil, err
	}
	if err := qp.Close(); err != nil {
		return "", nil, err
	}
	b.WriteString("\r\n")
	return sender.Address, b.Bytes(), nil
}

// maxAddressLen bounds an email address (RFC 5321 path limit).
const maxAddressLen = 254

// ParseRecipient checks that s is exactly one bare email address (no display
// name, comment, angle brackets, group or list, no control characters, at
// most 254 bytes) and returns it. It is a syntax check only, independent of
// the destination policy (see CheckRecipientPolicy), and also refuses:
//   - a domain literal (user@[192.0.2.1], user@[IPv6:...]) or an IP address
//     as the domain: never needed for an alert contact, and a way to make the
//     operator's mail server deliver to an arbitrary host;
//   - non-ASCII addresses (internationalised local parts or domains): they
//     need SMTPUTF8 on every server on the way, which net/smtp only uses
//     when the operator's server offers it, so such a contact could silently
//     never receive mail. Internationalised domains can be entered in their
//     ASCII (xn--) form.
func ParseRecipient(s string) (string, error) {
	if s == "" {
		return "", errors.New("email address is empty")
	}
	if len(s) > maxAddressLen {
		return "", fmt.Errorf("email address is longer than %d characters", maxAddressLen)
	}
	if HasControl(s) || strings.ContainsAny(s, " \t") {
		return "", errors.New("email address must not contain spaces or control characters")
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return "", errors.New("email address must contain only ASCII characters (enter an internationalised domain in its xn-- form)")
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return "", errors.New("must be a single email address such as name@example.com, without a display name")
	}
	domain := recipientDomain(a.Address)
	if strings.HasPrefix(domain, "[") {
		return "", errors.New("email address must use a domain name, not an address literal in brackets")
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return "", errors.New("email address must use a domain name, not an IP address")
	}
	return a.Address, nil
}

// recipientDomain returns the part of addr after the last "@".
func recipientDomain(addr string) string {
	return addr[strings.LastIndexByte(addr, '@')+1:]
}

// CheckRecipientPolicy applies the outbound destination policy to the domain
// of addr (a value accepted by ParseRecipient). When private targets are not
// allowed (multi-tenant), domains that can only exist on a private network
// are refused: single labels (user@mailhost), localhost, internal-only
// suffixes (.local, .internal, .lan, ...) and numeric forms, so a tenant
// cannot make the operator's mail server deliver to an internal host or a
// local mailbox. When private targets are allowed (self-hosted), internal
// mail domains are accepted.
func CheckRecipientPolicy(allowPrivate bool, addr string) error {
	if allowPrivate {
		return nil
	}
	if netguard.Strict().CheckHost(recipientDomain(addr)) != nil {
		return errors.New("email domain not allowed: it must be a public domain name (internal names such as localhost, single labels or .local are not accepted)")
	}
	return nil
}

// parseSender parses the operator's sender (SMTP_FROM or SMTP_FROM_NOREPLY):
// a bare address or "Name <address>". The display name defaults to "Pong".
func parseSender(from string) (*mail.Address, error) {
	if HasControl(from) {
		return nil, errors.New("sender address contains control characters")
	}
	a, err := mail.ParseAddress(from)
	if err != nil {
		return nil, fmt.Errorf("invalid sender address %q: %w", from, err)
	}
	if a.Name == "" {
		a.Name = "Pong"
	}
	return a, nil
}

// encodeSubject makes s a safe Subject header value: one line, at most
// maxSubjectRunes runes, RFC 2047 encoded when not plain ASCII, folded so
// that no header line gets long. Text containing "=?" is always encoded:
// left as is, a tenant could write an encoded word in plain ASCII (such as
// "=?utf-8?q?=0A?=") that mail clients would decode, bypassing the
// filtering above; encoded, the characters are shown literally.
func encodeSubject(s string) string {
	s = truncateRunes(OneLine(s), maxSubjectRunes)
	var enc string
	if strings.Contains(s, "=?") {
		enc = forceQEncode(s)
	} else {
		enc = mime.QEncoding.Encode("utf-8", s)
	}
	if enc == s {
		return s // printable ASCII: at most maxSubjectRunes bytes
	}
	// Encoded words never contain spaces (Q encoding writes them as "_")
	// and whitespace between adjacent encoded words is ignored when
	// decoding, so folding between them changes nothing.
	return strings.ReplaceAll(enc, "?= =?", "?=\r\n =?")
}

// maxEncodedWordLen is the RFC 2047 limit on one encoded word.
const maxEncodedWordLen = 75

// forceQEncode encodes s as RFC 2047 "Q" encoded words (UTF-8), whatever its
// content, separated by single spaces. Only letters and digits are left as
// is, so "=", "?" and "_" are always encoded; a space is written "_". Words
// end on rune boundaries and stay within maxEncodedWordLen.
func forceQEncode(s string) string {
	const prefix, suffix = "=?utf-8?q?", "?="
	limit := maxEncodedWordLen - len(prefix) - len(suffix)
	var words []string
	var cur strings.Builder
	for _, r := range s {
		var enc strings.Builder
		var buf [utf8.UTFMax]byte
		n := utf8.EncodeRune(buf[:], r)
		for _, c := range buf[:n] {
			switch {
			case c == ' ':
				enc.WriteByte('_')
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
				enc.WriteByte(c)
			default:
				fmt.Fprintf(&enc, "=%02X", c)
			}
		}
		if cur.Len()+enc.Len() > limit {
			words = append(words, prefix+cur.String()+suffix)
			cur.Reset()
		}
		cur.WriteString(enc.String())
	}
	if cur.Len() > 0 || len(words) == 0 {
		words = append(words, prefix+cur.String()+suffix)
	}
	return strings.Join(words, " ")
}

// messageID returns a random Message-ID in the sender's domain.
func messageID(sender string) string {
	domain := "localhost"
	if i := strings.LastIndexByte(sender, '@'); i >= 0 && i+1 < len(sender) {
		domain = sender[i+1:]
	}
	var r [16]byte
	_, _ = rand.Read(r[:])
	return fmt.Sprintf("<%x@%s>", r, domain)
}

// IsUnsafeRune reports whether r must not appear in a single-line value
// (header, name): control characters (C0 including TAB, CR and LF, DEL, C1),
// Unicode line and paragraph separators, and bidirectional formatting
// characters, which can make displayed text differ from what it is.
func IsUnsafeRune(r rune) bool {
	switch {
	case unicode.IsControl(r):
		return true
	case r == '\u2028' || r == '\u2029': // line, paragraph separator
		return true
	case r == '\u061c' || r == '\u200e' || r == '\u200f': // bidi marks
		return true
	case r >= '\u202a' && r <= '\u202e': // bidi embeddings and overrides
		return true
	case r >= '\u2066' && r <= '\u2069': // bidi isolates
		return true
	}
	return false
}

// HasControl reports whether s contains a rune that IsUnsafeRune rejects
// (or invalid UTF-8).
func HasControl(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	return strings.IndexFunc(s, IsUnsafeRune) >= 0
}

// OneLine returns s as a single line: CR, LF, TAB and other unsafe runes
// (IsUnsafeRune) become a space, then runs of spaces collapse and the result
// is trimmed. Invalid UTF-8 is replaced.
func OneLine(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if IsUnsafeRune(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// cleanBody normalises line ends to LF and drops control and other unsafe
// runes except LF and TAB.
func cleanBody(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r == '\u2028' || r == '\u2029' {
			return '\n'
		}
		if IsUnsafeRune(r) {
			return -1
		}
		return r
	}, s)
}

// truncateRunes cuts s to at most n runes, marking a cut with an ellipsis.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "\u2026"
}

// SendRawMail sends a complete, already formatted message (headers and body)
// from the envelope sender from to the single recipient to, using the SMTP
// settings in cfg. Build msg with ComposeMail. It shares the alert path's
// SMTP logic: the conversation is bounded by the alert SMTP send timeout and
// aborted when ctx is done, and AUTH follows the same rules as alert emails.
func SendRawMail(ctx context.Context, cfg *config.Config, from, to string, msg []byte) error {
	addr := net.JoinHostPort(cfg.SMTPHost, cfg.SMTPPort)
	if err := sendMail(ctx, addr, cfg.SMTPHost, cfg.SMTPUser, cfg.SMTPPass, from, []string{to}, msg); err != nil {
		return fmt.Errorf("send email to %s: %w", to, err)
	}
	return nil
}

// sendMail is equivalent to smtp.SendMail, but the whole conversation (dial,
// EHLO, STARTTLS, AUTH, MAIL/RCPT/DATA, QUIT) is bounded by smtpSendTimeout
// and aborted when ctx is cancelled.
//
// Behaviour kept from smtp.SendMail: STARTTLS is used when the server offers
// it (verifying the certificate against host). When credentials are configured
// and the server speaks ESMTP (accepted EHLO), PlainAuth is used and it is an
// error if the server does not advertise AUTH; when EHLO was rejected and the
// client fell back to HELO, AUTH is skipped, as smtp.SendMail does (it checks
// that its extension map is non-nil). smtp.PlainAuth itself still refuses to
// send credentials over an unencrypted connection to a non-localhost server.
// Unlike smtp.SendMail, AUTH is never attempted without credentials.
func sendMail(ctx context.Context, addr, host, user, pass, from string, to []string, msg []byte) error {
	if err := validateLine(from); err != nil {
		return err
	}
	for _, recp := range to {
		if err := validateLine(recp); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(ctx, smtpSendTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	// Close the connection as soon as ctx is done (deadline or cancellation);
	// this unblocks any pending read/write. The deadline is a second guard.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			conn.Close()
			return err
		}
	}

	err = smtpConversation(&heloSpy{Conn: conn}, host, user, pass, from, to, msg)
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("smtp: %w (%w)", ctx.Err(), err)
	}
	return err
}

func smtpConversation(conn net.Conn, host, user, pass, from string, to []string, msg []byte) error {
	spy, _ := conn.(*heloSpy)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()

	if err := c.Hello("localhost"); err != nil {
		return err
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return err
		}
	}
	// smtp.Client does not expose whether EHLO succeeded; the spy reports
	// whether it fell back to HELO (then it has no extension map, and
	// smtp.SendMail skips AUTH).
	esmtp := spy == nil || !spy.sawHELO
	if (user != "" || pass != "") && esmtp {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("smtp: server doesn't support AUTH")
		}
		if err := c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, addr := range to {
		if err := c.Rcpt(addr); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server accepted the message (250 after DATA): it is sent. A QUIT
	// that fails (timeout, connection dropped) changes nothing for the
	// recipient, so it must not turn a delivered email into a failure (a
	// retried Resend would replace the link the user already received).
	if err := c.Quit(); err != nil {
		slog.Debug("smtp: QUIT failed after the message was accepted", "error", err)
	}
	return nil
}

// heloSpy records whether the SMTP client sent HELO, which net/smtp does only
// when the server rejected EHLO. textproto writes each command with a single
// flushed Write, so the command is at the start of the buffer.
type heloSpy struct {
	net.Conn
	sawHELO bool
}

func (s *heloSpy) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("HELO ")) {
		s.sawHELO = true
	}
	return s.Conn.Write(p)
}

// validateLine mirrors net/smtp's check that an address contains no CR or LF.
func validateLine(line string) error {
	if strings.ContainsAny(line, "\n\r") {
		return errors.New("smtp: A line must not contain CR or LF")
	}
	return nil
}
