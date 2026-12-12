package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// fakeMonitorStore implements only the APIStore methods used by the monitor
// create/update handlers. Any other method panics via the nil embedded
// interface, which makes unexpected calls obvious.
type fakeMonitorStore struct {
	store.APIStore
	plan     string
	existing *model.Monitor
	created  *model.Monitor
	updated  *model.Monitor
}

func (f *fakeMonitorStore) GetUserPlan(ctx context.Context, userID int64) (string, error) {
	return f.plan, nil
}

func (f *fakeMonitorStore) CountMonitors(ctx context.Context, userID int64) (int, error) {
	return 0, nil
}

func (f *fakeMonitorStore) CreateMonitor(ctx context.Context, m *model.Monitor) (*model.Monitor, error) {
	c := *m
	c.ID = 1
	f.created = &c
	return &c, nil
}

func (f *fakeMonitorStore) GetMonitor(ctx context.Context, id, userID int64) (*model.Monitor, error) {
	c := *f.existing
	return &c, nil
}

func (f *fakeMonitorStore) UpdateMonitor(ctx context.Context, m *model.Monitor) error {
	c := *m
	f.updated = &c
	return nil
}

func withUser(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), userIDKey, int64(42)))
}

func TestCreateMonitorTimingValidation(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		enforce     bool
		plan        string
		wantStatus  int
		wantTimeout int
		wantMsg     string
	}{
		{name: "defaults", body: `{"name":"a","type":"http","target":"https://x"}`, wantStatus: 201, wantTimeout: 5},
		{name: "valid explicit", body: `{"name":"a","type":"http","target":"https://x","interval_secs":60,"timeout_secs":60}`, wantStatus: 201, wantTimeout: 60},
		{name: "short interval lowers default timeout", body: `{"name":"a","type":"http","target":"https://x","interval_secs":3}`, wantStatus: 201, wantTimeout: 3},
		{name: "interval zero", body: `{"name":"a","type":"http","target":"https://x","interval_secs":0}`, wantStatus: 400, wantMsg: "interval_secs"},
		{name: "interval negative", body: `{"name":"a","type":"http","target":"https://x","interval_secs":-10}`, wantStatus: 400, wantMsg: "interval_secs"},
		{name: "interval too large", body: `{"name":"a","type":"http","target":"https://x","interval_secs":31536001}`, wantStatus: 400, wantMsg: "interval_secs"},
		{name: "one year interval", body: `{"name":"a","type":"http","target":"https://x","interval_secs":31536000}`, wantStatus: 201, wantTimeout: 5},
		{name: "weekly heartbeat", body: `{"name":"a","type":"heartbeat","interval_secs":604800}`, wantStatus: 201},
		{name: "timeout zero", body: `{"name":"a","type":"http","target":"https://x","timeout_secs":0}`, wantStatus: 400, wantMsg: "timeout_secs"},
		{name: "timeout negative", body: `{"name":"a","type":"port","target":"h:1","timeout_secs":-1}`, wantStatus: 400, wantMsg: "timeout_secs"},
		{name: "timeout too large", body: `{"name":"a","type":"ssl","target":"h","timeout_secs":3600}`, wantStatus: 400, wantMsg: "timeout_secs"},
		{name: "timeout exceeds interval", body: `{"name":"a","type":"dns","target":"h","interval_secs":10,"timeout_secs":30}`, wantStatus: 400, wantMsg: "must not exceed"},
		{name: "heartbeat ignores timeout", body: `{"name":"a","type":"heartbeat","interval_secs":60,"timeout_secs":0}`, wantStatus: 201},
		{name: "heartbeat ignores huge timeout", body: `{"name":"a","type":"heartbeat","interval_secs":10,"timeout_secs":99999}`, wantStatus: 201},
		{name: "heartbeat interval still validated", body: `{"name":"a","type":"heartbeat","interval_secs":0}`, wantStatus: 400, wantMsg: "interval_secs"},
		{name: "plan minimum enforced", body: `{"name":"a","type":"http","target":"https://x","interval_secs":60}`, enforce: true, plan: "free", wantStatus: 403},
		{name: "plan minimum satisfied", body: `{"name":"a","type":"http","target":"https://x","interval_secs":300}`, enforce: true, plan: "free", wantStatus: 201, wantTimeout: 5},
		{name: "bounds apply with plan limits", body: `{"name":"a","type":"http","target":"https://x","timeout_secs":600}`, enforce: true, plan: "selfhosted", wantStatus: 400, wantMsg: "timeout_secs"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &fakeMonitorStore{plan: tt.plan}
			h := NewMonitorHandler(fs, &config.Config{EnforcePlanLimits: tt.enforce})

			req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/monitors", strings.NewReader(tt.body)))
			rec := httptest.NewRecorder()
			h.Create(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantMsg != "" && !strings.Contains(rec.Body.String(), tt.wantMsg) {
				t.Errorf("body %q does not mention %q", rec.Body.String(), tt.wantMsg)
			}
			if tt.wantStatus == 201 && tt.wantTimeout != 0 && fs.created.TimeoutSecs != tt.wantTimeout {
				t.Errorf("stored timeout = %d, want %d", fs.created.TimeoutSecs, tt.wantTimeout)
			}
			if tt.wantStatus != 201 && fs.created != nil {
				t.Errorf("monitor was created despite status %d", rec.Code)
			}
		})
	}
}

func TestUpdateMonitorValidation(t *testing.T) {
	baseHTTP := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "http", Target: "https://x", IntervalSecs: 300, TimeoutSecs: 5}
	baseHeartbeat := model.Monitor{ID: 1, UserID: 42, Name: "hb", Type: "heartbeat", HeartbeatToken: "tok", IntervalSecs: 60, TimeoutSecs: 0}
	legacyBad := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "http", Target: "https://x", IntervalSecs: 300, TimeoutSecs: 100000}
	legacyZero := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "port", Target: "h:1", IntervalSecs: 300, TimeoutSecs: 0}
	legacyAboveInterval := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "dns", Target: "h", IntervalSecs: 10, TimeoutSecs: 30}
	weeklyHeartbeat := model.Monitor{ID: 1, UserID: 42, Name: "hb", Type: "heartbeat", HeartbeatToken: "tok", IntervalSecs: 604800}

	tests := []struct {
		name        string
		existing    model.Monitor
		body        string
		enforce     bool
		plan        string
		wantStatus  int
		wantMsg     string
		wantTimeout int // checked when non-zero and the update succeeds
	}{
		{name: "valid change", existing: baseHTTP, body: `{"interval_secs":120,"timeout_secs":30}`, wantStatus: 200},
		{name: "timeout too large", existing: baseHTTP, body: `{"timeout_secs":61}`, wantStatus: 400, wantMsg: "timeout_secs"},
		{name: "timeout zero", existing: baseHTTP, body: `{"timeout_secs":0}`, wantStatus: 400, wantMsg: "timeout_secs"},
		{name: "interval zero", existing: baseHTTP, body: `{"interval_secs":0}`, wantStatus: 400, wantMsg: "interval_secs"},
		{name: "interval negative", existing: baseHTTP, body: `{"interval_secs":-1}`, wantStatus: 400, wantMsg: "interval_secs"},
		{name: "interval too large", existing: baseHTTP, body: `{"interval_secs":31536001}`, wantStatus: 400, wantMsg: "interval_secs"},
		{name: "daily to weekly interval", existing: baseHTTP, body: `{"interval_secs":604800}`, wantStatus: 200},
		{name: "weekly heartbeat interval", existing: baseHeartbeat, body: `{"interval_secs":604800}`, wantStatus: 200},
		{name: "existing weekly heartbeat renamed", existing: weeklyHeartbeat, body: `{"name":"backup"}`, wantStatus: 200},
		{name: "interval below stored timeout", existing: baseHTTP, body: `{"interval_secs":3}`, wantStatus: 400, wantMsg: "must not exceed"},
		{name: "invalid type", existing: baseHTTP, body: `{"type":"bogus"}`, wantStatus: 400, wantMsg: "invalid monitor type"},
		{name: "valid type change", existing: baseHTTP, body: `{"type":"keyword"}`, wantStatus: 200},
		{name: "to heartbeat without token", existing: baseHTTP, body: `{"type":"heartbeat"}`, wantStatus: 400, wantMsg: "heartbeat"},
		{name: "heartbeat to http needs target", existing: baseHeartbeat, body: `{"type":"http"}`, wantStatus: 400, wantMsg: "target"},
		{name: "heartbeat to http validates timeout", existing: baseHeartbeat, body: `{"type":"http","target":"https://x"}`, wantStatus: 400, wantMsg: "timeout_secs"},
		{name: "heartbeat rename ignores timeout", existing: baseHeartbeat, body: `{"name":"renamed"}`, wantStatus: 200},
		{name: "legacy bad row partial rename", existing: legacyBad, body: `{"name":"renamed"}`, wantStatus: 200, wantTimeout: 100000},
		{name: "legacy zero timeout partial rename", existing: legacyZero, body: `{"name":"renamed"}`, wantStatus: 200},
		{name: "legacy timeout above interval partial rename", existing: legacyAboveInterval, body: `{"name":"renamed"}`, wantStatus: 200},
		{name: "legacy bad row full PUT with unchanged timing", existing: legacyBad, body: `{"name":"renamed","type":"http","interval_secs":300,"timeout_secs":100000}`, wantStatus: 200},
		{name: "legacy bad row interval change validated", existing: legacyBad, body: `{"interval_secs":600}`, wantStatus: 400, wantMsg: "timeout_secs"},
		{name: "legacy bad row type change validated", existing: legacyBad, body: `{"type":"keyword"}`, wantStatus: 400, wantMsg: "timeout_secs"},
		{name: "legacy row timeout above interval, interval change validated", existing: legacyAboveInterval, body: `{"interval_secs":20}`, wantStatus: 400, wantMsg: "must not exceed"},
		{name: "legacy bad row fixed", existing: legacyBad, body: `{"timeout_secs":10}`, wantStatus: 200},
		{name: "plan minimum enforced", existing: baseHTTP, body: `{"interval_secs":60}`, enforce: true, plan: "free", wantStatus: 403},
		{name: "bounds before plan", existing: baseHTTP, body: `{"interval_secs":0}`, enforce: true, plan: "selfhosted", wantStatus: 400},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ex := tt.existing
			fs := &fakeMonitorStore{plan: tt.plan, existing: &ex}
			h := NewMonitorHandler(fs, &config.Config{EnforcePlanLimits: tt.enforce})

			req := withUser(httptest.NewRequest(http.MethodPut, "/api/v1/monitors/1", strings.NewReader(tt.body)))
			req.SetPathValue("id", "1")
			rec := httptest.NewRecorder()
			h.Update(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantMsg != "" && !strings.Contains(rec.Body.String(), tt.wantMsg) {
				t.Errorf("body %q does not mention %q", rec.Body.String(), tt.wantMsg)
			}
			if tt.wantStatus != 200 && fs.updated != nil {
				t.Errorf("monitor was updated despite status %d", rec.Code)
			}
			if tt.wantStatus == 200 && tt.wantTimeout != 0 && fs.updated.TimeoutSecs != tt.wantTimeout {
				t.Errorf("stored timeout = %d, want %d (stored value must be left alone)", fs.updated.TimeoutSecs, tt.wantTimeout)
			}
			if tt.wantStatus == 200 {
				var got model.Monitor
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
					t.Fatalf("decode response: %v", err)
				}
			}
		})
	}
}

func TestValidateMonitorTiming(t *testing.T) {
	tests := []struct {
		typ               string
		interval, timeout int
		ok                bool
	}{
		{"http", 1, 1, true},
		{"http", 86400, 60, true},
		{"http", 604800, 60, true},
		{"http", 31536000, 60, true},
		{"heartbeat", 31536000, 0, true},
		{"http", 0, 1, false},
		{"http", 31536001, 5, false},
		{"heartbeat", 31536001, 0, false},
		{"http", 300, 0, false},
		{"http", 300, 61, false},
		{"http", 30, 31, false},
		{"heartbeat", 30, 0, true},
		{"heartbeat", 30, 1000, true},
		{"heartbeat", -1, 5, false},
	}
	for _, tt := range tests {
		err := validateMonitorTiming(tt.typ, tt.interval, tt.timeout)
		if (err == nil) != tt.ok {
			t.Errorf("validateMonitorTiming(%q, %d, %d) = %v, want ok=%v", tt.typ, tt.interval, tt.timeout, err, tt.ok)
		}
	}
}
