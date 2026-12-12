package alerter

import (
	"bufio"
	"bytes"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
)

// smtpCapture is what captureSMTP's server saw on one connection.
type smtpCapture struct {
	mailFrom []string
	rcptTo   []string
	datas    int
	// data is the message as received, with dot-stuffing undone.
	data []byte
	// rawLines are the DATA lines as sent on the wire (with CRLF).
	rawLines []string
}

// captureSMTP starts a fake SMTP server (same pattern as fakeSMTP) that
// records the envelope and the message of one connection.
func captureSMTP(t *testing.T) (host, port string, out <-chan smtpCapture) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan smtpCapture, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		var got smtpCapture
		defer func() { ch <- got }()
		write := func(s string) { c.Write([]byte(s + "\r\n")) }
		write("220 localhost ESMTP fake")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(line, "EHLO"):
				write("250 localhost")
			case strings.HasPrefix(line, "MAIL FROM:"):
				got.mailFrom = append(got.mailFrom, strings.TrimPrefix(line, "MAIL FROM:"))
				write("250 ok")
			case strings.HasPrefix(line, "RCPT TO:"):
				got.rcptTo = append(got.rcptTo, strings.TrimPrefix(line, "RCPT TO:"))
				write("250 ok")
			case line == "DATA":
				got.datas++
				write("354 go ahead")
				var buf bytes.Buffer
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					got.rawLines = append(got.rawLines, l)
					buf.WriteString(strings.TrimPrefix(l, "."))
				}
				got.data = buf.Bytes()
				write("250 ok")
			case strings.HasPrefix(line, "QUIT"):
				write("221 bye")
				return
			default:
				write("250 ok")
			}
		}
	}()
	host, port, _ = net.SplitHostPort(ln.Addr().String())
	return host, port, ch
}

func receive(t *testing.T, ch <-chan smtpCapture) smtpCapture {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("fake SMTP server got nothing")
		return smtpCapture{}
	}
}

// checkWellFormed parses the captured message and checks the envelope and
// the header set: one message, one recipient, exactly the expected headers.
func checkWellFormed(t *testing.T, got smtpCapture, wantFrom, wantRcpt string) *mail.Message {
	t.Helper()
	if len(got.mailFrom) != 1 || got.mailFrom[0] != "<"+wantFrom+">" {
		t.Fatalf("MAIL FROM = %q, want one <%s>", got.mailFrom, wantFrom)
	}
	if len(got.rcptTo) != 1 || got.rcptTo[0] != "<"+wantRcpt+">" {
		t.Fatalf("RCPT TO = %q, want exactly <%s>", got.rcptTo, wantRcpt)
	}
	if got.datas != 1 {
		t.Fatalf("DATA sent %d times", got.datas)
	}
	for _, l := range got.rawLines {
		if len(l) > 1000 {
			t.Fatalf("line of %d bytes on the wire", len(l))
		}
		if !strings.HasSuffix(l, "\r\n") || strings.Contains(strings.TrimSuffix(l, "\r\n"), "\r") || strings.Contains(strings.TrimSuffix(l, "\r\n"), "\n") {
			t.Fatalf("bare CR or LF on the wire: %q", l)
		}
	}
	msg, err := mail.ReadMessage(bytes.NewReader(got.data))
	if err != nil {
		t.Fatalf("message does not parse: %v\n%s", err, got.data)
	}
	var names []string
	for k := range msg.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	want := "Auto-Submitted Content-Transfer-Encoding Content-Type Date From Message-Id Mime-Version Subject To"
	if strings.Join(names, " ") != want {
		t.Fatalf("headers = %v, want %s", names, want)
	}
	for k, v := range msg.Header {
		if len(v) != 1 {
			t.Fatalf("header %s appears %d times", k, len(v))
		}
	}
	to, err := mail.ParseAddressList(msg.Header.Get("To"))
	if err != nil || len(to) != 1 || to[0].Address != wantRcpt {
		t.Fatalf("To = %q (%v)", msg.Header.Get("To"), err)
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil || from.Address != wantFrom {
		t.Fatalf("From = %q (%v)", msg.Header.Get("From"), err)
	}
	return msg
}

func decodedSubject(t *testing.T, msg *mail.Message) string {
	t.Helper()
	s, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil {
		t.Fatalf("subject: %v", err)
	}
	return s
}

func decodedBody(t *testing.T, msg *mail.Message) string {
	t.Helper()
	b, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	return string(b)
}

// Header injection through every tenant-controlled field of an alert yields
// one well-formed message to the intended recipient only.
func TestAlertEmailHeaderInjection(t *testing.T) {
	host, port, ch := captureSMTP(t)
	cfg := &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "pong@example.com"}
	ev := model.StateChangeEvent{
		Monitor: model.Monitor{
			Name:   "site\r\nBcc: victim@evil.example\r\nFrom: ceo@bank.example\r\n\r\nforged body",
			Target: "https://example.com/\nTo: other@evil.example",
		},
		OldStatus: "up",
		NewStatus: "down\r\nX-Injected: 1",
		Result: model.CheckResult{
			// SMTP smuggling attempts and a MIME boundary lookalike.
			Message:   "boom\r\n.\r\nMAIL FROM:<x@evil.example>\r\nRCPT TO:<y@evil.example>\r\n\r.\r\n--boundary\nContent-Type: text/html\n\n<b>x</b>",
			CheckedAt: time.Now(),
		},
	}
	if err := SendEmail(cfg, "user@example.com", ev); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}
	msg := checkWellFormed(t, receive(t, ch), "pong@example.com", "user@example.com")

	subj := decodedSubject(t, msg)
	if strings.ContainsAny(subj, "\r\n") || !strings.HasPrefix(subj, "[Pong Monitor] site Bcc: victim@evil.example From: ceo@bank.example forged body is DOWN") {
		t.Fatalf("subject = %q", subj)
	}
	if ct := msg.Header.Get("Content-Type"); ct != "text/plain; charset=UTF-8" {
		t.Fatalf("Content-Type = %q", ct)
	}
	body := decodedBody(t, msg)
	lines := strings.Split(strings.TrimRight(body, "\r\n"), "\r\n")
	if len(lines) != 5 {
		t.Fatalf("body has %d lines, want 5:\n%q", len(lines), body)
	}
	for i, prefix := range []string{"Monitor: site Bcc:", "Target: https://example.com/ To:", "Status: up -> down X-Injected: 1", "Message: boom . MAIL FROM:", "Checked at: "} {
		if !strings.HasPrefix(lines[i], prefix) {
			t.Fatalf("body line %d = %q, want prefix %q", i, lines[i], prefix)
		}
	}
}

// Non-ASCII subjects are RFC 2047 encoded; long ones are cut and folded.
func TestAlertEmailSubjectEncoding(t *testing.T) {
	host, port, ch := captureSMTP(t)
	cfg := &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "Ops Team <pong@example.com>"}
	name := strings.Repeat("Überwachung ✓ ", 60) // ~840 runes, multi-byte
	ev := testEvent(1)
	ev.Monitor.Name = name
	if err := SendEmail(cfg, "user@example.com", ev); err != nil {
		t.Fatalf("SendEmail: %v", err)
	}
	got := receive(t, ch)
	msg := checkWellFormed(t, got, "pong@example.com", "user@example.com")
	from, _ := mail.ParseAddress(msg.Header.Get("From"))
	if from.Name != "Ops Team" {
		t.Fatalf("From name = %q", from.Name)
	}
	raw := msg.Header.Get("Subject")
	if !strings.HasPrefix(raw, "=?utf-8?q?") {
		t.Fatalf("subject not encoded: %q", raw)
	}
	subj := decodedSubject(t, msg)
	if n := utf8.RuneCountInString(subj); n != maxSubjectRunes || !strings.HasSuffix(subj, "…") || !strings.HasPrefix(subj, "[Pong Monitor] Überwachung ✓ Überwachung") {
		t.Fatalf("subject (%d runes) = %q", n, subj)
	}
	for _, l := range got.rawLines {
		if len(l) > 100 && strings.Contains(l, "=?utf-8?") {
			t.Fatalf("subject line not folded (%d bytes): %q", len(l), l)
		}
	}
}

func TestParseRecipient(t *testing.T) {
	good := []string{"user@example.com", "first.last+tag@sub.example.co.uk", "root@localhost"}
	for _, s := range good {
		if got, err := ParseRecipient(s); err != nil || got != s {
			t.Errorf("ParseRecipient(%q) = %q, %v", s, got, err)
		}
	}
	bad := []string{
		"",
		"user@example.com\r\nBcc: x@evil.example",
		"user@example.com\nBcc: x@evil.example",
		"Name <user@example.com>",
		"<user@example.com>",
		"user@example.com (comment)",
		"a@example.com, b@example.com",
		"group: a@example.com, b@example.com;",
		"undisclosed-recipients:;",
		"user@example.com\x00",
		"us er@example.com",
		"not-an-address",
		"\"a b\"@example.com",
		strings.Repeat("a", 250) + "@example.com",
		// Domain literals and IP domains, always.
		"a@[10.0.0.1]",
		"a@[127.0.0.1]",
		"a@[IPv6:::1]",
		"a@10.0.0.1",
		// Non-ASCII (would need SMTPUTF8 end to end).
		"jöhn@example.com",
		"a@exämple.com",
	}
	for _, s := range bad {
		if _, err := ParseRecipient(s); err == nil {
			t.Errorf("ParseRecipient(%q) accepted", s)
		}
	}
}

func TestCheckRecipientPolicy(t *testing.T) {
	internal := []string{"root@localhost", "a@x", "a@mail.internal", "a@host.local", "a@box.lan", "a@127.1", "a@sub.localhost", "root@localhost.localdomain"}
	for _, a := range internal {
		if CheckRecipientPolicy(false, a) == nil {
			t.Errorf("strict policy accepted %q", a)
		}
		if err := CheckRecipientPolicy(true, a); err != nil {
			t.Errorf("permissive policy refused %q: %v", a, err)
		}
	}
	for _, a := range []string{"a@example.com", "a@xn--exmple-cua.com", "a@sub.example.co.uk"} {
		if err := CheckRecipientPolicy(false, a); err != nil {
			t.Errorf("strict policy refused %q: %v", a, err)
		}
	}
}

// At send time, a stored contact at an internal-only domain is not mailed
// when the policy is strict (defence in depth for contacts stored earlier).
func TestSendEmailRefusesInternalDomainWhenStrict(t *testing.T) {
	strict := false
	cfg := &config.Config{SMTPHost: "127.0.0.1", SMTPPort: "1", SMTPFrom: "pong@example.com", AllowPrivateTargetsOverride: &strict}
	err := SendEmail(cfg, "root@localhost", testEvent(1))
	if err == nil || !strings.Contains(err.Error(), "domain not allowed") {
		t.Fatalf("SendEmail to root@localhost (strict) = %v", err)
	}
}

// An all-ASCII monitor name cannot smuggle an RFC 2047 encoded word into the
// Subject: text containing "=?" is encoded, so the decoded Subject shows the
// literal characters.
func TestAlertEmailSubjectEncodedWordSmuggling(t *testing.T) {
	for _, name := range []string{
		"=?utf-8?q?Your_account_is_suspended?=",
		"x =?utf-8?b?4oCu?= y", // would decode to a bidi override
		"=?",
		strings.Repeat("=?utf-8?q?a?= ", 30),
	} {
		host, port, ch := captureSMTP(t)
		cfg := &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "pong@example.com"}
		ev := testEvent(1)
		ev.Monitor.Name = name
		if err := SendEmail(cfg, "user@example.com", ev); err != nil {
			t.Fatalf("SendEmail: %v", err)
		}
		got := receive(t, ch)
		msg := checkWellFormed(t, got, "pong@example.com", "user@example.com")
		want := truncateRunes(OneLine("[Pong Monitor] "+name+" is "+strings.ToUpper(ev.NewStatus)), maxSubjectRunes)
		if subj := decodedSubject(t, msg); subj != want {
			t.Fatalf("decoded subject = %q, want %q (raw %q)", subj, want, msg.Header.Get("Subject"))
		}
		for _, l := range got.rawLines {
			if len(l) > 100 {
				t.Fatalf("long header line (%d bytes): %q", len(l), l)
			}
		}
	}
	// Without "=?" plain ASCII subjects stay unencoded.
	if got := encodeSubject("site is DOWN"); got != "site is DOWN" {
		t.Fatalf("encodeSubject = %q", got)
	}
}

// A recipient that is not a single bare address is refused before any
// connection is made.
func TestSendEmailRefusesBadRecipient(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	cfg := &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "pong@example.com"}
	for _, to := range []string{"user@example.com\r\nBcc: x@evil.example", "a@example.com, b@example.com", "Boss <user@example.com>"} {
		if err := SendEmail(cfg, to, testEvent(1)); err == nil {
			t.Fatalf("SendEmail(%q) succeeded", to)
		}
	}
	select {
	case <-accepted:
		t.Fatal("connected to SMTP for an invalid recipient")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestComposeMailSanitisesSubjectAndBody(t *testing.T) {
	from, msg, err := ComposeMail("noreply@example.com", "user@example.com", "a\r\nBcc: x@evil.example b‮", "line1\rline2\r\n.\r\nline3\x00\x1b[31m end")
	if err != nil {
		t.Fatal(err)
	}
	if from != "noreply@example.com" {
		t.Fatalf("envelope from = %q", from)
	}
	m, err := mail.ReadMessage(bytes.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Header.Get("Subject"); got != "a Bcc: x@evil.example b" {
		t.Fatalf("subject = %q", got)
	}
	if m.Header.Get("Bcc") != "" {
		t.Fatal("Bcc header present")
	}
	if got := decodedBody(t, m); got != "line1\r\nline2\r\n.\r\nline3[31m\r\nend\r\n" {
		t.Fatalf("body = %q", got)
	}
	if _, _, err := ComposeMail("bad\r\nBcc: x@evil.example", "user@example.com", "s", "b"); err == nil {
		t.Fatal("sender with CRLF accepted")
	}
}

func TestOneLineAndHasControl(t *testing.T) {
	if got := OneLine(" a\t\r\n b c‮ \x7f d "); got != "a b c d" {
		t.Fatalf("OneLine = %q", got)
	}
	for _, s := range []string{"a\nb", "a\rb", "a\tb", "a\x00", "a\x7f", "a\u0085", "a ", "a‮b", "a⁦b", "\xff"} {
		if !HasControl(s) {
			t.Errorf("HasControl(%q) = false", s)
		}
	}
	for _, s := range []string{"My site", "Überwachung ✓", "日本語", "a-b_c.d (prod)"} {
		if HasControl(s) {
			t.Errorf("HasControl(%q) = true", s)
		}
	}
}
