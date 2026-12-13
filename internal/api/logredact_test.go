package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestLogPath(t *testing.T) {
	for in, want := range map[string]string{
		"/api/v1/heartbeat/abc":        "/api/v1/heartbeat/{token}",
		"/status/abc":                  "/status/{token}",
		"/verify-email/abc":            "/verify-email/{token}",
		"/status/a/b/c":                "/status/{token}",
		"/x/../Status//abc":            "/x/../Status/{token}",
		"/status/":                     "/status/{token}",
		"/api/v1/monitors/12/uptime":   "/api/v1/monitors/12/uptime",
		"/api/v1/status-pages/3":       "/api/v1/status-pages/3",
		"/healthz":                     "/healthz",
		"/api/v1/monitors/heartbeat":   "/api/v1/monitors/heartbeat",
		"/" + strings.Repeat("a", 300): "/" + strings.Repeat("a", maxLoggedPathBytes-1) + "...",
	} {
		if got := logPath(in); got != want {
			t.Errorf("logPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// lockedBuffer collects log output written from several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLogs sends the default slog logger to a buffer for the test.
func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

// The access log must not contain the tokens of public URLs or query
// strings, through the real router, for routed and unrouted paths.
func TestAccessLogHidesTokens(t *testing.T) {
	h, _, _ := newTestRouter(t, nil)
	logs := captureLogs(t)

	const secret = "S3CRETtok"
	for _, target := range []string{
		"/api/v1/heartbeat/hb-token",
		"/api/v1/heartbeat/" + secret,
		"/api/v1/heartbeat/" + secret + "?x=" + secret,
		"/status/" + secret,
		"/status/" + secret + "/extra",
		"/verify-email/" + secret,
		"/api/v1/monitors?api_key=" + secret,
	} {
		do(h, http.MethodGet, target, "192.0.2.1:1", nil, nil)
		do(h, http.MethodPost, target, "192.0.2.1:1", nil, nil)
	}
	out := logs.String()
	if strings.Contains(out, secret) || strings.Contains(out, "hb-token") {
		t.Fatalf("access log leaks a token:\n%s", out)
	}
	for _, want := range []string{"path=/api/v1/heartbeat/{token}", "path=/status/{token}", "path=/verify-email/{token}", "path=/api/v1/monitors "} {
		if !strings.Contains(out, want) {
			t.Fatalf("access log lacks %q:\n%s", want, out)
		}
	}
}
