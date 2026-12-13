package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/getpong/pong-backend-go/internal/alerter"
	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/netguard/fakedns"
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

func (f *fakeMonitorStore) CreateMonitorWithinLimit(ctx context.Context, m *model.Monitor, _ int) (*model.Monitor, error) {
	return f.CreateMonitor(ctx, m)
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

// strictCfg is a multi-tenant (Auth0) configuration: private targets are
// blocked by default.
func strictCfg() *config.Config {
	return &config.Config{Auth0Domain: "tenant.example.com", Auth0Audience: "aud"}
}

func boolPtr(b bool) *bool { return &b }

func TestCreateMonitorTargetValidation(t *testing.T) {
	permissive := &config.Config{}
	overrideStrict := &config.Config{AllowPrivateTargetsOverride: boolPtr(false)}
	overridePermissive := strictCfg()
	overridePermissive.AllowPrivateTargetsOverride = boolPtr(true)
	// Partial Auth0 configuration: Auth0 is not enabled, but the default
	// policy is strict.
	partialDomain := &config.Config{Auth0Domain: "tenant.example.com", AdminAPIKey: "pong_x"}
	partialAudience := &config.Config{Auth0Audience: "aud", AdminAPIKey: "pong_x"}
	extraBlocked := strictCfg()
	extraBlocked.BlockedTargetCIDRs = []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}

	tests := []struct {
		name       string
		cfg        *config.Config
		body       string
		wantStatus int
		wantMsg    string
	}{
		// URL format, in every mode.
		{"http url", permissive, `{"name":"a","type":"http","target":"https://example.com/health"}`, 201, ""},
		{"http no scheme", permissive, `{"name":"a","type":"http","target":"example.com"}`, 400, "absolute http or https URL"},
		{"http ftp scheme", permissive, `{"name":"a","type":"http","target":"ftp://example.com"}`, 400, "absolute http or https URL"},
		{"http file scheme", strictCfg(), `{"name":"a","type":"http","target":"file:///etc/passwd"}`, 400, "absolute http or https URL"},
		{"http no host", permissive, `{"name":"a","type":"http","target":"http:///path"}`, 400, "absolute http or https URL"},
		{"keyword gopher", permissive, `{"name":"a","type":"keyword","target":"gopher://x:70/"}`, 400, "absolute http or https URL"},
		{"keyword opaque", permissive, `{"name":"a","type":"keyword","target":"http:example.com"}`, 400, "absolute http or https URL"},
		// Private targets allowed when permissive (API-key-only default or override).
		{"permissive loopback", permissive, `{"name":"a","type":"http","target":"http://127.0.0.1:8080/"}`, 201, ""},
		{"permissive localhost port", permissive, `{"name":"a","type":"port","target":"localhost:5432"}`, 201, ""},
		{"override permissive private", overridePermissive, `{"name":"a","type":"http","target":"http://10.0.0.5/"}`, 201, ""},
		// Strict: literal blocked IPs and internal names refused.
		{"strict loopback", strictCfg(), `{"name":"a","type":"http","target":"http://127.0.0.1/"}`, 400, "not allowed"},
		{"strict metadata", strictCfg(), `{"name":"a","type":"keyword","target":"http://169.254.169.254/latest/meta-data/"}`, 400, "not allowed"},
		{"strict mapped metadata", strictCfg(), `{"name":"a","type":"http","target":"http://[::ffff:169.254.169.254]/"}`, 400, "not allowed"},
		{"strict localhost", strictCfg(), `{"name":"a","type":"http","target":"http://localhost:8080/"}`, 400, "not allowed"},
		{"strict decimal ip", strictCfg(), `{"name":"a","type":"http","target":"http://2130706433/"}`, 400, "not allowed"},
		{"strict ssl private", strictCfg(), `{"name":"a","type":"ssl","target":"10.1.2.3:8443"}`, 400, "not allowed"},
		{"strict ssl url private", strictCfg(), `{"name":"a","type":"ssl","target":"https://192.168.1.1/x"}`, 400, "not allowed"},
		{"strict port private", strictCfg(), `{"name":"a","type":"port","target":"[::1]:22"}`, 400, "not allowed"},
		{"strict dns internal", strictCfg(), `{"name":"a","type":"dns","target":"metadata.google.internal"}`, 400, "not allowed"},
		{"strict dns resolver private", strictCfg(), `{"name":"a","type":"dns","target":"example.com","dns_resolver":"10.0.0.2"}`, 400, "dns_resolver not allowed"},
		{"strict dns resolver loopback port", strictCfg(), `{"name":"a","type":"dns","target":"example.com","dns_resolver":"127.0.0.1:5353"}`, 400, "dns_resolver not allowed"},
		{"override strict", overrideStrict, `{"name":"a","type":"http","target":"http://127.0.0.1/"}`, 400, "not allowed"},
		// Strict: public targets in every accepted format still work.
		{"strict public url", strictCfg(), `{"name":"a","type":"http","target":"https://example.com"}`, 201, ""},
		{"strict public ip", strictCfg(), `{"name":"a","type":"http","target":"http://8.8.8.8/"}`, 201, ""},
		{"strict ssl host", strictCfg(), `{"name":"a","type":"ssl","target":"example.com"}`, 201, ""},
		{"strict ssl host port", strictCfg(), `{"name":"a","type":"ssl","target":"example.com:8443"}`, 201, ""},
		{"strict ssl url", strictCfg(), `{"name":"a","type":"ssl","target":"https://example.com/path"}`, 201, ""},
		{"strict port", strictCfg(), `{"name":"a","type":"port","target":"example.com:443"}`, 201, ""},
		{"strict dns public resolver", strictCfg(), `{"name":"a","type":"dns","target":"example.com","dns_resolver":"1.1.1.1"}`, 201, ""},
		{"strict heartbeat", strictCfg(), `{"name":"a","type":"heartbeat"}`, 201, ""},
		// DNS monitors: IP literals and single-label public names.
		{"strict dns public ip", strictCfg(), `{"name":"a","type":"dns","target":"1.1.1.1"}`, 201, ""},
		{"strict dns private ip", strictCfg(), `{"name":"a","type":"dns","target":"10.0.0.1"}`, 400, "not allowed"},
		{"strict dns tld", strictCfg(), `{"name":"a","type":"dns","target":"com","dns_record_type":"NS"}`, 201, ""},
		{"strict dns localhost", strictCfg(), `{"name":"a","type":"dns","target":"localhost"}`, 400, "not allowed"},
		{"strict dns local label", strictCfg(), `{"name":"a","type":"dns","target":"local"}`, 400, "not allowed"},
		{"strict http single label", strictCfg(), `{"name":"a","type":"http","target":"http://com/"}`, 400, "not allowed"},
		// Partial Auth0 configuration defaults to strict.
		{"partial auth0 domain", partialDomain, `{"name":"a","type":"http","target":"http://127.0.0.1/"}`, 400, "not allowed"},
		{"partial auth0 audience", partialAudience, `{"name":"a","type":"port","target":"10.0.0.1:22"}`, 400, "not allowed"},
		// Azure platform address and operator blocklist.
		{"strict azure wireserver", strictCfg(), `{"name":"a","type":"http","target":"http://168.63.129.16/"}`, 400, "not allowed"},
		{"extra blocked", extraBlocked, `{"name":"a","type":"http","target":"http://93.184.216.34/"}`, 400, "not allowed"},
		{"extra blocked other", extraBlocked, `{"name":"a","type":"http","target":"http://93.184.217.34/"}`, 201, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &fakeMonitorStore{}
			h := NewMonitorHandler(fs, tt.cfg)
			req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/monitors", strings.NewReader(tt.body)))
			rec := httptest.NewRecorder()
			h.Create(rec, req)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantMsg != "" && !strings.Contains(rec.Body.String(), tt.wantMsg) {
				t.Errorf("body %q does not mention %q", rec.Body.String(), tt.wantMsg)
			}
			if tt.wantStatus != 201 && fs.created != nil {
				t.Errorf("monitor was created despite status %d", rec.Code)
			}
		})
	}
}

func TestUpdateMonitorTargetValidation(t *testing.T) {
	legacyPrivate := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "http", Target: "http://10.0.0.5/", IntervalSecs: 300, TimeoutSecs: 5}
	legacyNoScheme := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "http", Target: "example.com", IntervalSecs: 300, TimeoutSecs: 5}
	legacyResolver := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "dns", Target: "example.com", DnsResolver: "10.0.0.2", IntervalSecs: 300, TimeoutSecs: 5}
	publicHTTP := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "http", Target: "https://example.com", IntervalSecs: 300, TimeoutSecs: 5}
	publicSSL := model.Monitor{ID: 1, UserID: 42, Name: "a", Type: "ssl", Target: "example.com", IntervalSecs: 300, TimeoutSecs: 5}

	tests := []struct {
		name       string
		cfg        *config.Config
		existing   model.Monitor
		body       string
		wantStatus int
		wantMsg    string
	}{
		{"legacy private rename", strictCfg(), legacyPrivate, `{"name":"renamed"}`, 200, ""},
		{"legacy private full PUT unchanged target", strictCfg(), legacyPrivate, `{"name":"renamed","type":"http","target":"http://10.0.0.5/"}`, 200, ""},
		{"legacy private timing change", strictCfg(), legacyPrivate, `{"interval_secs":600}`, 200, ""},
		{"legacy no scheme rename", strictCfg(), legacyNoScheme, `{"name":"renamed"}`, 200, ""},
		{"legacy no scheme fixed", strictCfg(), legacyNoScheme, `{"target":"https://example.com"}`, 200, ""},
		{"legacy resolver rename", strictCfg(), legacyResolver, `{"name":"renamed"}`, 200, ""},
		{"legacy resolver changed to public", strictCfg(), legacyResolver, `{"dns_resolver":"9.9.9.9"}`, 200, ""},
		{"legacy resolver cleared", strictCfg(), legacyResolver, `{"dns_resolver":""}`, 200, ""},
		{"target changed to private", strictCfg(), publicHTTP, `{"target":"http://192.168.0.1/"}`, 400, "not allowed"},
		{"target changed to metadata", strictCfg(), publicHTTP, `{"target":"http://169.254.169.254/"}`, 400, "not allowed"},
		{"target changed to bad scheme", strictCfg(), publicHTTP, `{"target":"ftp://example.com/"}`, 400, "absolute http or https URL"},
		{"resolver changed to private", strictCfg(), legacyResolver, `{"dns_resolver":"192.168.1.1:53"}`, 400, "dns_resolver not allowed"},
		{"type change revalidates target", strictCfg(), publicSSL, `{"type":"http"}`, 400, "absolute http or https URL"},
		{"permissive private", &config.Config{}, publicHTTP, `{"target":"http://192.168.0.1/"}`, 200, ""},
		{"permissive still checks scheme", &config.Config{}, publicHTTP, `{"target":"192.168.0.1"}`, 400, "absolute http or https URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ex := tt.existing
			fs := &fakeMonitorStore{existing: &ex}
			h := NewMonitorHandler(fs, tt.cfg)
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
		})
	}
}

// Alert contact tests live here too (alerts.go has no test file of its own).

type fakeContactStore struct {
	store.APIStore
	existing *model.AlertContact
	created  *model.AlertContact
	updated  *model.AlertContact
}

func (f *fakeContactStore) CreateAlertContact(ctx context.Context, ac *model.AlertContact, verifyToken string, _ int) (*model.AlertContact, error) {
	c := *ac
	f.created = &c
	return &c, nil
}

func (f *fakeContactStore) GetAlertContact(ctx context.Context, id, userID int64) (*model.AlertContact, error) {
	c := *f.existing
	return &c, nil
}

func (f *fakeContactStore) ListAlertContacts(ctx context.Context, userID int64) ([]model.AlertContact, error) {
	return []model.AlertContact{*f.existing}, nil
}

func (f *fakeContactStore) UpdateAlertContact(ctx context.Context, ac *model.AlertContact, verified int, verifyToken string, _ int) error {
	c := *ac
	f.updated = &c
	return nil
}

func TestAlertContactURLValidation(t *testing.T) {
	legacyPrivate := model.AlertContact{ID: 1, UserID: 42, Type: "webhook", Value: "http://10.0.0.5/hook"}
	publicSlack := model.AlertContact{ID: 1, UserID: 42, Type: "slack", Value: "https://hooks.slack.com/services/x"}
	email := model.AlertContact{ID: 1, UserID: 42, Type: "email", Value: "a@example.com"}

	createTests := []struct {
		name       string
		cfg        *config.Config
		body       string
		wantStatus int
		wantMsg    string
	}{
		{"webhook https", strictCfg(), `{"type":"webhook","value":"https://example.com/hook"}`, 201, ""},
		{"slack https", strictCfg(), `{"type":"slack","value":"https://hooks.slack.com/services/x"}`, 201, ""},
		{"email untouched", strictCfg(), `{"type":"email","value":"a@example.com"}`, 201, ""},
		{"webhook no scheme", &config.Config{}, `{"type":"webhook","value":"example.com/hook"}`, 400, "absolute http or https URL"},
		{"webhook file", &config.Config{}, `{"type":"webhook","value":"file:///etc/passwd"}`, 400, "absolute http or https URL"},
		{"slack javascript", &config.Config{}, `{"type":"slack","value":"javascript:alert(1)"}`, 400, "absolute http or https URL"},
		{"webhook private strict", strictCfg(), `{"type":"webhook","value":"http://192.168.1.10:8080/hook"}`, 400, "not allowed"},
		{"webhook metadata strict", strictCfg(), `{"type":"webhook","value":"http://169.254.169.254/"}`, 400, "not allowed"},
		{"slack localhost strict", strictCfg(), `{"type":"slack","value":"http://localhost/"}`, 400, "not allowed"},
		{"webhook private permissive", &config.Config{}, `{"type":"webhook","value":"http://192.168.1.10:8080/hook"}`, 201, ""},
	}
	for _, tt := range createTests {
		t.Run("create "+tt.name, func(t *testing.T) {
			fs := &fakeContactStore{}
			h := &AlertHandler{store: fs, cfg: tt.cfg}
			req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/alert-contacts", strings.NewReader(tt.body)))
			rec := httptest.NewRecorder()
			h.CreateContact(rec, req)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantMsg != "" && !strings.Contains(rec.Body.String(), tt.wantMsg) {
				t.Errorf("body %q does not mention %q", rec.Body.String(), tt.wantMsg)
			}
			if tt.wantStatus != 201 && fs.created != nil {
				t.Error("contact created despite error")
			}
		})
	}

	updateTests := []struct {
		name       string
		existing   model.AlertContact
		body       string
		wantStatus int
	}{
		{"legacy private rename", legacyPrivate, `{"name":"renamed"}`, 200},
		{"legacy private same value", legacyPrivate, `{"value":"http://10.0.0.5/hook"}`, 200},
		{"value changed to private", publicSlack, `{"value":"http://10.0.0.6/"}`, 400},
		{"value changed to bad scheme", publicSlack, `{"value":"ftp://example.com/"}`, 400},
		{"email to webhook private", email, `{"type":"webhook","value":"http://127.0.0.1/"}`, 400},
		{"email to webhook keeps email value", email, `{"type":"webhook"}`, 400},
		{"value changed to public", legacyPrivate, `{"value":"https://example.com/hook"}`, 200},
	}
	for _, tt := range updateTests {
		t.Run("update "+tt.name, func(t *testing.T) {
			ex := tt.existing
			fs := &fakeContactStore{existing: &ex}
			h := &AlertHandler{store: fs, cfg: strictCfg()}
			req := withUser(httptest.NewRequest(http.MethodPut, "/api/v1/alert-contacts/1", strings.NewReader(tt.body)))
			req.SetPathValue("id", "1")
			rec := httptest.NewRecorder()
			h.UpdateContact(rec, req)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantStatus != 200 && fs.updated != nil {
				t.Error("contact updated despite error")
			}
		})
	}
}

func TestTestContactBlockedDestinationMessage(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()

	// A legacy contact pointing at a private address (here the test server).
	fs := &fakeContactStore{existing: &model.AlertContact{ID: 1, UserID: 42, Type: "webhook", Value: srv.URL}}
	h := &AlertHandler{store: fs, cfg: strictCfg(), sender: alerter.NewHTTPSender(netguard.New(strictCfg().AllowPrivateTargets()))}
	req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/alert-contacts/1/test", nil))
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	h.TestContact(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d (body %s)", rec.Code, rec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if got := body["error"]; got != "test alert failed: "+netguard.BlockedMessage {
		t.Fatalf("error = %q", got)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("blocked destination reached %d times", n)
	}

	// Permissive: delivered.
	h.sender = alerter.NewHTTPSender(netguard.Permissive())
	rec = httptest.NewRecorder()
	h.TestContact(rec, req)
	if rec.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("permissive: status %d, hits %d (body %s)", rec.Code, hits.Load(), rec.Body.String())
	}
}

func TestTestContactHidesNameExistence(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	dns := fakedns.Start(t, map[string]fakedns.Records{
		"hooks.example":    {A: []string{"127.0.0.1"}},
		"internal.example": {A: []string{"10.0.0.5"}},
	})
	sender := alerter.NewHTTPSender(netguard.NewWithOptions(netguard.Options{
		Exceptions: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Resolvers:  []netip.AddrPort{dns.AddrPort()},
	}))

	respond := func(contactType, value string) (int, string) {
		fs := &fakeContactStore{existing: &model.AlertContact{ID: 1, UserID: 42, Type: contactType, Value: value}}
		h := &AlertHandler{store: fs, cfg: strictCfg(), sender: sender}
		req := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/alert-contacts/1/test", nil))
		req.SetPathValue("id", "1")
		rec := httptest.NewRecorder()
		h.TestContact(rec, req)
		return rec.Code, rec.Body.String()
	}

	var bodies []string
	for _, typ := range []string{"webhook", "slack"} {
		for _, host := range []string{"missing.example", "internal.example"} {
			code, body := respond(typ, "http://"+host+"/hook")
			if code != http.StatusBadGateway {
				t.Fatalf("%s %s: status %d (%s)", typ, host, code, body)
			}
			bodies = append(bodies, body)
		}
	}
	want := `"test alert failed: ` + netguard.HostUnavailableMessage + `"`
	for _, b := range bodies {
		if b != bodies[0] || !strings.Contains(b, want) {
			t.Fatalf("responses differ or are not fixed: %q", bodies)
		}
	}

	// A name resolved by the pinned resolver to an allowed address works.
	if code, body := respond("webhook", "http://"+net.JoinHostPort("hooks.example", port)+"/hook"); code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("pinned webhook: status %d, hits %d (%s)", code, hits.Load(), body)
	}
}
