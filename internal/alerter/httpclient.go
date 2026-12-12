package alerter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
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

// httpClient is the single HTTP client used for all outbound webhook and Slack
// deliveries. Keep all outbound alert HTTP traffic going through it so the
// dialer (e.g. one that refuses private addresses) can be swapped in one place.
var httpClient = newHTTPClient()

// newHTTPClient builds the outbound alert HTTP client. Every phase has its own
// bound and the client has an overall timeout as a backstop; callers also
// apply a per-send context deadline.
//
// Proxy is intentionally not taken from the environment: deliveries go
// directly from this dialer so a future address filter cannot be bypassed.
func newHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                  nil, // no ProxyFromEnvironment on purpose: a proxy would bypass the private-address-blocking dialer planned here
		DialContext:            dialer.DialContext,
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

// postJSON POSTs body to url using the shared client with a per-send timeout.
// It returns the response status code. The response body is drained up to
// maxResponseDrain bytes and closed.
func postJSON(ctx context.Context, url string, body []byte, header http.Header) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, httpSendTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("create request: %w", err)
	}
	for k, v := range header {
		req.Header[k] = v
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 0, fmt.Errorf("timed out after %s: %w", httpSendTimeout, err)
		}
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))

	return resp.StatusCode, nil
}
