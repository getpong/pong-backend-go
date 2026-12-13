package alerter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
)

// Send timeouts. They are variables (not constants) so tests can shorten them.
var (
	// httpSendTimeout bounds a single webhook or Slack delivery end to end.
	httpSendTimeout = 10 * time.Second
	// smtpSendTimeout bounds a single email delivery, including dial,
	// STARTTLS, AUTH and DATA.
	smtpSendTimeout = 15 * time.Second
)

const (
	// maxRedirects caps how many redirects a webhook/Slack delivery follows.
	maxRedirects = 3
	// maxResponseDrain is how much of a response body is read (and discarded)
	// so the connection can be reused. Anything beyond that is ignored.
	maxResponseDrain = 64 << 10
)

// HTTPSender delivers webhook and Slack alerts. All outbound alert HTTP
// traffic goes through its single client, whose dials are checked by a
// netguard.Guard, so the destination policy applies to every delivery and
// every redirect hop.
type HTTPSender struct {
	client *http.Client
}

// NewHTTPSender returns a sender whose connections are checked by guard (nil
// is strict).
func NewHTTPSender(guard *netguard.Guard) *HTTPSender {
	return &HTTPSender{client: newHTTPClient(guard)}
}

// SendWebhook POSTs the event as JSON to url. The delivery is bounded by
// httpSendTimeout regardless of ctx. A refused destination yields an error
// for which netguard.IsRefused is true (netguard.DescribeError gives the
// tenant-safe text).
func (s *HTTPSender) SendWebhook(ctx context.Context, url string, event model.StateChangeEvent) error {
	return sendWebhook(ctx, s, url, event)
}

// SendSlack posts a formatted alert message to a Slack incoming webhook URL.
// The delivery is bounded by httpSendTimeout regardless of ctx. A refused
// destination yields an error for which netguard.IsRefused is true.
func (s *HTTPSender) SendSlack(ctx context.Context, webhookURL string, event model.StateChangeEvent) error {
	return sendSlack(ctx, s, webhookURL, event)
}

// newHTTPClient builds the outbound alert HTTP client. Every phase has its own
// bound and the client has an overall timeout as a backstop; callers also
// apply a per-send context deadline.
//
// Proxy is intentionally never taken from the environment, whatever the
// guard's policy: a proxy would make the guarded dial go to the proxy rather
// than to the webhook's address. Idle connections are keyed by scheme, host
// and port (and Go's HTTP/2 client does not coalesce across hosts), so a
// pooled connection is only reused for the destination checked when it was
// dialled. Dials use guard.DialFunc: with a strict guard, host names are
// resolved fully qualified (through the pinned tenant resolvers when
// configured), and a missing name and a name resolving only to refused
// addresses give the same error.
func newHTTPClient(guard *netguard.Guard) *http.Client {
	transport := &http.Transport{
		Proxy:                  nil, // no ProxyFromEnvironment on purpose, see above
		DialContext:            guard.DialFunc(5 * time.Second),
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		ExpectContinueTimeout:  1 * time.Second,
		MaxIdleConns:           32,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			return nil
		},
	}
}

// postJSON POSTs body to url using the sender's client with a per-send
// timeout. It returns the response status code. The response body is drained
// up to maxResponseDrain bytes and closed.
func (s *HTTPSender) postJSON(ctx context.Context, url string, body []byte, header http.Header) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, httpSendTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("create request: %w", redactURLError(err))
	}
	for k, v := range header {
		req.Header[k] = v
	}

	resp, err := s.client.Do(req)
	if err != nil {
		err = redactURLError(err)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 0, fmt.Errorf("timed out after %s: %w", httpSendTimeout, err)
		}
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))

	return resp.StatusCode, nil
}
