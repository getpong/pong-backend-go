package alerter

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getpong/pong-backend-go/internal/netguard"
)

const secretMarker = "S3CRETxyz"

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://hooks.slack.com/services/T0/B0/" + secretMarker: "https://hooks.slack.com/...",
		"https://user:" + secretMarker + "@example.com:8443/":    "https://example.com:8443/...",
		"https://example.com/hook?token=" + secretMarker:         "https://example.com/...",
		"https://example.com":                                    "https://example.com",
		"https://example.com/":                                   "https://example.com",
		"not a url " + secretMarker:                              "[redacted URL]",
		"http://[::1" + secretMarker:                             "[redacted URL]",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// assertNoSecret fails if the delivery error (what the alerter logs) shows
// the webhook URL's secret parts.
func assertNoSecret(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), secretMarker) {
		t.Fatalf("error leaks the webhook secret: %v", err)
	}
}

func TestSendErrorsDoNotLeakWebhookURL(t *testing.T) {
	// A closed port: connection refused, wrapped by net/http in a *url.Error
	// carrying the full URL.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://u:" + secretMarker + "@" + ln.Addr().String() + "/services/T/B/" + secretMarker + "?k=" + secretMarker
	ln.Close()

	s := permissiveSender()
	err = s.SendWebhook(context.Background(), dead, testEvent(1))
	assertNoSecret(t, err)
	if !strings.Contains(err.Error(), ln.Addr().String()) {
		t.Fatalf("error should still name the host: %v", err)
	}
	assertNoSecret(t, s.SendSlack(context.Background(), dead, testEvent(1)))

	// Unparseable URL.
	assertNoSecret(t, s.SendWebhook(context.Background(), "http://[::1"+secretMarker, testEvent(1)))

	// A redirect to a secret URL on a dead port: the error names the hop.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dead, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	assertNoSecret(t, s.SendWebhook(context.Background(), srv.URL+"/hook/"+secretMarker, testEvent(1)))

	// A refused destination is still recognised after redaction.
	err = NewHTTPSender(netguard.Strict()).SendWebhook(context.Background(), "http://169.254.169.254/"+secretMarker, testEvent(1))
	assertNoSecret(t, err)
	if !errors.Is(err, netguard.ErrBlockedDestination) || netguard.DescribeError(err) != netguard.BlockedMessage {
		t.Fatalf("refused destination no longer recognised: %v", err)
	}
}

func TestRedactRecipient(t *testing.T) {
	err := errors.New("send email to ops@Example.com: 550 5.1.1 <OPS@example.com>: Recipient address rejected")
	got := RedactRecipient(err.Error(), "ops@example.com")
	if want := "send email to [recipient]: 550 5.1.1 <[recipient]>: Recipient address rejected"; got != want {
		t.Fatalf("RedactRecipient = %q, want %q", got, want)
	}
	if got := RedactRecipient("a.b@x.com axb@x.com", "a.b@x.com"); got != "[recipient] axb@x.com" {
		t.Fatalf("address must match literally: %q", got)
	}
	if redactRecipientErr(nil, "ops@example.com") != nil {
		t.Fatal("nil error must stay nil")
	}
}
