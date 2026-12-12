package alerter

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strings"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
)

// SendEmail sends an alert email over SMTP (PlainAuth when credentials are set).
// The delivery is bounded by smtpSendTimeout.
func SendEmail(cfg *config.Config, to string, event model.StateChangeEvent) error {
	return sendEmail(context.Background(), cfg, to, event)
}

// sendEmail is SendEmail with a context: cancelling ctx aborts an in-flight
// SMTP conversation (used by the alerter on shutdown).
func sendEmail(ctx context.Context, cfg *config.Config, to string, event model.StateChangeEvent) error {
	subject := fmt.Sprintf("[Pong Monitor] %s is %s", event.Monitor.Name, strings.ToUpper(event.NewStatus))

	body := fmt.Sprintf(
		"Monitor: %s\nTarget: %s\nStatus: %s -> %s\nMessage: %s\nChecked at: %s",
		event.Monitor.Name,
		event.Monitor.Target,
		event.OldStatus,
		event.NewStatus,
		event.Result.Message,
		event.Result.CheckedAt.Format("2006-01-02 15:04:05 UTC"),
	)

	msg := fmt.Sprintf(
		"From: Pong <%s>\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		cfg.SMTPFrom,
		to,
		subject,
		body,
	)

	addr := net.JoinHostPort(cfg.SMTPHost, cfg.SMTPPort)

	if err := sendMail(ctx, addr, cfg.SMTPHost, cfg.SMTPUser, cfg.SMTPPass, cfg.SMTPFrom, []string{to}, []byte(msg)); err != nil {
		return fmt.Errorf("send email to %s: %w", to, err)
	}

	return nil
}

// SendRawMail sends a complete, already formatted message (headers and body)
// from the envelope sender from to the single recipient to, using the SMTP
// settings in cfg. It shares the alert path's SMTP logic: the conversation is
// bounded by the alert SMTP send timeout and aborted when ctx is done, and
// AUTH follows the same rules as alert emails.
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
	return c.Quit()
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
