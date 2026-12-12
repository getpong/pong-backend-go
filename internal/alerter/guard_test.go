package alerter

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/netguard/fakedns"
)

func TestSenderRefusesBlockedDestinations(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()

	for name, s := range map[string]*HTTPSender{"strict": NewHTTPSender(netguard.Strict()), "nil guard": NewHTTPSender(nil)} {
		for _, url := range []string{srv.URL, "http://169.254.169.254/latest", "http://[::1]:9/", "http://localhost:9/"} {
			if err := s.SendWebhook(context.Background(), url, testEvent(1)); !errors.Is(err, netguard.ErrBlockedDestination) {
				t.Fatalf("%s webhook to %s: err = %v, want ErrBlockedDestination", name, url, err)
			}
			if err := s.SendSlack(context.Background(), url, testEvent(1)); !errors.Is(err, netguard.ErrBlockedDestination) {
				t.Fatalf("%s slack to %s: err = %v, want ErrBlockedDestination", name, url, err)
			}
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("strict sender reached the server %d times", n)
	}

	if err := permissiveSender().SendWebhook(context.Background(), srv.URL, testEvent(1)); err != nil {
		t.Fatalf("permissive webhook: %v", err)
	}
}

func TestSenderRefusesRedirectToBlocked(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "http://169.254.169.254/computeMetadata/v1/", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	s := NewHTTPSender(netguard.Strict(netip.MustParsePrefix("127.0.0.1/32")))
	err := s.SendWebhook(context.Background(), srv.URL, testEvent(1))
	if !errors.Is(err, netguard.ErrBlockedDestination) {
		t.Fatalf("err = %v, want ErrBlockedDestination", err)
	}
	if netguard.DescribeError(err) != netguard.BlockedMessage {
		t.Fatalf("DescribeError = %q", netguard.DescribeError(err))
	}
	if hits.Load() != 1 {
		t.Fatalf("allowed server hit %d times, want 1", hits.Load())
	}
}

func TestSenderPinnedResolverAndHiddenLookupOutcome(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	dns := fakedns.Start(t, map[string]fakedns.Records{
		"hooks.example":    {A: []string{"127.0.0.1"}},
		"internal.example": {A: []string{"10.0.0.5"}},
	})
	s := NewHTTPSender(netguard.NewWithOptions(netguard.Options{
		Exceptions: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Resolvers:  []netip.AddrPort{dns.AddrPort()},
	}))

	// Resolved through the pinned resolver only (the name does not exist
	// anywhere else).
	if err := s.SendWebhook(context.Background(), "http://"+net.JoinHostPort("hooks.example", port)+"/hook", testEvent(1)); err != nil {
		t.Fatalf("webhook through pinned resolver: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d", hits.Load())
	}

	var msgs []string
	for _, host := range []string{"missing.example", "internal.example"} {
		for _, send := range []func(context.Context, string, model.StateChangeEvent) error{s.SendWebhook, s.SendSlack} {
			err := send(context.Background(), "http://"+host+"/hook", testEvent(1))
			if !netguard.IsRefused(err) {
				t.Fatalf("%s: err = %v", host, err)
			}
			msgs = append(msgs, netguard.DescribeError(err))
		}
	}
	for _, m := range msgs {
		if m != netguard.HostUnavailableMessage {
			t.Fatalf("messages = %q, want all %q", msgs, netguard.HostUnavailableMessage)
		}
	}
	for _, n := range dns.Names() {
		if !strings.HasSuffix(n, ".example.") || strings.Count(n, ".") != 2 {
			t.Fatalf("unexpected name queried: %q", n)
		}
	}
}
