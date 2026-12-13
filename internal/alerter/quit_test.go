package alerter

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
)

// quitSMTP is a fake SMTP server answering the end of DATA with dataReply,
// then doing onQuit: "close" drops the connection without answering QUIT,
// "hang" never answers it.
func quitSMTP(t *testing.T, dataReply, onQuit string) *config.Config {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release); ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		write := func(s string) { c.Write([]byte(s + "\r\n")) }
		write("220 localhost ESMTP fake")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch line = strings.TrimRight(line, "\r\n"); {
			case strings.HasPrefix(line, "EHLO"):
				write("250 localhost")
			case line == "DATA":
				write("354 go ahead")
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
				}
				write(dataReply)
			case line == "QUIT":
				if onQuit == "hang" {
					<-release
				}
				return // close without answering
			default:
				write("250 ok")
			}
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	return &config.Config{SMTPHost: host, SMTPPort: port, SMTPFrom: "pong@example.com"}
}

// Once the server accepted the message, a failed QUIT is not a failure; a
// refused message still is.
func TestSendMailQuitFailureAfterAcceptIsSuccess(t *testing.T) {
	setTimeouts(t, 2*time.Second, 500*time.Millisecond)
	msg := []byte("Subject: hi\r\n\r\nbody\r\n")
	for _, onQuit := range []string{"close", "hang"} {
		cfg := quitSMTP(t, "250 2.0.0 queued", onQuit)
		if err := SendRawMail(context.Background(), cfg, "pong@example.com", "user@example.com", msg); err != nil {
			t.Fatalf("QUIT %s after 250: %v", onQuit, err)
		}
	}
	cfg := quitSMTP(t, "554 5.7.1 rejected", "close")
	if err := SendRawMail(context.Background(), cfg, "pong@example.com", "user@example.com", msg); err == nil {
		t.Fatal("message refused after DATA reported as sent")
	}
}
