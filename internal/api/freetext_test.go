package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// The heartbeat secret rule cannot be bypassed by a type change: a secret
// sent with another type is dropped, and becoming a heartbeat monitor
// validates the secret.
func TestHeartbeatSecretTypeChange(t *testing.T) {
	// Create: a secret on an http monitor is ignored.
	fs := &fakeMonitorStore{}
	h := NewMonitorHandler(fs, &config.Config{})
	rec := httptest.NewRecorder()
	h.Create(rec, withUser(httptest.NewRequest(http.MethodPost, "/api/v1/monitors",
		strings.NewReader(`{"name":"a","type":"http","target":"https://example.com","heartbeat_secret":"x"}`))))
	if rec.Code != http.StatusCreated || fs.created.HeartbeatSecret != "" {
		t.Fatalf("create http with secret: status %d, stored secret %q", rec.Code, fs.created.HeartbeatSecret)
	}

	// A monitor that was a heartbeat once keeps its token, so it may become one again.
	httpWithSecret := model.Monitor{ID: 1, UserID: 42, Name: "h", Type: "http", Target: "https://example.com", HeartbeatToken: "tok", HeartbeatSecret: "x", IntervalSecs: 60, TimeoutSecs: 10}
	legacyHB := model.Monitor{ID: 1, UserID: 42, Name: "hb", Type: "heartbeat", HeartbeatToken: "tok", HeartbeatSecret: "weak", IntervalSecs: 60}
	strong := "0123456789abcdef0123456789abcdef"
	tests := []struct {
		name       string
		existing   model.Monitor
		body       string
		want       int
		wantSecret string
	}{
		{"http->heartbeat keeps short secret", httpWithSecret, `{"type":"heartbeat"}`, 400, ""},
		{"http->heartbeat with strong secret", httpWithSecret, `{"type":"heartbeat","heartbeat_secret":"` + strong + `"}`, 200, strong},
		{"http->heartbeat clearing secret", httpWithSecret, `{"type":"heartbeat","heartbeat_secret":""}`, 200, ""},
		{"http update ignores secret", httpWithSecret, `{"heartbeat_secret":"y"}`, 200, "x"},
		{"legacy heartbeat rename", legacyHB, `{"name":"renamed","heartbeat_secret":"weak"}`, 200, "weak"},
		{"legacy heartbeat -> http clears secret", legacyHB, `{"type":"http","target":"https://example.com","timeout_secs":10}`, 200, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ex := tt.existing
			fs := &fakeMonitorStore{existing: &ex}
			h := NewMonitorHandler(fs, &config.Config{})
			req := withUser(httptest.NewRequest(http.MethodPut, "/api/v1/monitors/1", strings.NewReader(tt.body)))
			req.SetPathValue("id", "1")
			rec := httptest.NewRecorder()
			h.Update(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.want, rec.Body.String())
			}
			if tt.want == 200 && fs.updated.HeartbeatSecret != tt.wantSecret {
				t.Fatalf("stored secret = %q, want %q", fs.updated.HeartbeatSecret, tt.wantSecret)
			}
		})
	}
}

// spCrudStore is a status page store for Create/Update.
type spCrudStore struct {
	store.APIStore
	existing *model.StatusPage
	saved    *model.StatusPage
}

func (f *spCrudStore) CreateStatusPage(_ context.Context, sp *model.StatusPage) (*model.StatusPage, error) {
	c := *sp
	f.saved = &c
	return &c, nil
}

func (f *spCrudStore) GetStatusPage(context.Context, int64, int64) (*model.StatusPage, error) {
	c := *f.existing
	return &c, nil
}

func (f *spCrudStore) UpdateStatusPage(_ context.Context, sp *model.StatusPage) error {
	c := *sp
	f.saved = &c
	return nil
}

func TestStatusPageFreeTextValidation(t *testing.T) {
	create := []struct {
		name, body string
		want       int
	}{
		{"ok", `{"name":"Acme status ✓","description":"Line one\nLine two\r\nthree"}`, 201},
		{"name LF", `{"name":"a\nb"}`, 400},
		{"name bidi", `{"name":"a‮b"}`, 400},
		{"name too long", `{"name":"` + strings.Repeat("n", maxStatusPageNameRunes+1) + `"}`, 400},
		{"description control", `{"name":"a","description":"x\u0007y"}`, 400},
		{"description bidi", `{"name":"a","description":"x⁦y"}`, 400},
		{"description too long", `{"name":"a","description":"` + strings.Repeat("d", maxStatusPageDescriptionRunes+1) + `"}`, 400},
	}
	for _, tt := range create {
		fs := &spCrudStore{}
		h := &StatusPageHandler{store: fs}
		rec := httptest.NewRecorder()
		h.Create(rec, withUser(httptest.NewRequest(http.MethodPost, "/api/v1/status-pages", strings.NewReader(tt.body))))
		if rec.Code != tt.want {
			t.Fatalf("create %s: status %d, want %d (%s)", tt.name, rec.Code, tt.want, rec.Body.String())
		}
	}

	legacy := model.StatusPage{ID: 1, UserID: 42, Name: "old\tname", Description: "old\x00desc"}
	update := []struct {
		name, body string
		want       int
	}{
		{"legacy unchanged", `{"name":"old\tname","description":"old\u0000desc","monitor_ids":[]}`, 200},
		{"name fixed", `{"name":"new"}`, 200},
		{"name emptied", `{"name":""}`, 400},
		{"name changed to control", `{"name":"x\ry"}`, 400},
		{"description changed to control", `{"description":"x\u001by"}`, 400},
		{"description multi-line", `{"description":"a\nb"}`, 200},
	}
	for _, tt := range update {
		ex := legacy
		fs := &spCrudStore{existing: &ex}
		h := &StatusPageHandler{store: fs}
		req := withUser(httptest.NewRequest(http.MethodPut, "/api/v1/status-pages/1", strings.NewReader(tt.body)))
		req.SetPathValue("id", "1")
		rec := httptest.NewRecorder()
		h.Update(rec, req)
		if rec.Code != tt.want {
			t.Fatalf("update %s: status %d, want %d (%s)", tt.name, rec.Code, tt.want, rec.Body.String())
		}
		if tt.want != 200 && fs.saved != nil {
			t.Fatalf("update %s: saved despite error", tt.name)
		}
	}
}
