package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// planEnv is a real SQLite store with one user on the free plan (25
// monitors, 300 s minimum interval, 3 alert contacts).
type planEnv struct {
	s   *store.SQLiteStore
	uid int64
	cfg *config.Config
}

func newPlanEnv(t *testing.T, enforce bool) *planEnv {
	t.Helper()
	t.Chdir(repoRoot) // templates for NewAlertHandler
	s, err := store.NewSQLite(filepath.Join(t.TempDir(), "plan.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate("migrations"); err != nil {
		t.Fatal(err)
	}
	uid, err := s.EnsureUser(context.Background(), "auth0|plan", "p@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserPlan(context.Background(), uid, "free"); err != nil {
		t.Fatal(err)
	}
	return &planEnv{s: s, uid: uid, cfg: &config.Config{AdminAPIKey: "unused", EnforcePlanLimits: enforce}}
}

func (e *planEnv) req(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	return r.WithContext(context.WithValue(r.Context(), userIDKey, e.uid))
}

// monitor creates a monitor directly in the store (no plan checks).
func (e *planEnv) monitor(t *testing.T, interval int, enabled bool) int64 {
	t.Helper()
	ctx := context.Background()
	m, err := e.s.CreateMonitor(ctx, &model.Monitor{UserID: e.uid, Name: "m", Type: "http", Target: "https://example.com/",
		IntervalSecs: interval, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !enabled {
		if err := e.s.SetMonitorEnabled(ctx, m.ID, e.uid, false); err != nil {
			t.Fatal(err)
		}
	}
	return m.ID
}

func (e *planEnv) enabledCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.s.DB().QueryRow("SELECT COUNT(*) FROM monitors WHERE user_id = ? AND enabled = 1", e.uid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// concurrent runs n requests at once and returns their status codes.
func concurrent(n int, do func(i int) int) map[int]int {
	codes := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			c := do(i)
			mu.Lock()
			codes[c]++
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	return codes
}

// Concurrent creations stop exactly at the plan's monitor count. Before the
// fix the handler counted and then inserted, so requests racing past the
// count all succeeded.
func TestPlanLimitMonitorCreateRace(t *testing.T) {
	e := newPlanEnv(t, true)
	for range 20 {
		e.monitor(t, 300, true)
	}
	h := NewMonitorHandler(e.s, e.cfg)
	codes := concurrent(30, func(i int) int {
		rec := httptest.NewRecorder()
		h.Create(rec, e.req(http.MethodPost, "/api/v1/monitors", fmt.Sprintf(`{"name":"n%d","type":"http","target":"https://example.com/","interval_secs":300}`, i)))
		return rec.Code
	})
	if codes[201] != 5 || codes[403] != 25 {
		t.Fatalf("codes %v, want 5 created and 25 refused", codes)
	}
	if n, _ := e.s.CountMonitors(context.Background(), e.uid); n != 25 {
		t.Fatalf("user has %d monitors, plan allows 25", n)
	}
}

func TestPlanLimitContactCreateRace(t *testing.T) {
	e := newPlanEnv(t, true)
	h := NewAlertHandler(e.s, e.cfg)
	codes := concurrent(20, func(i int) int {
		rec := httptest.NewRecorder()
		h.CreateContact(rec, e.req(http.MethodPost, "/api/v1/alert-contacts", fmt.Sprintf(`{"type":"webhook","value":"https://example.com/h%d","name":"w"}`, i)))
		return rec.Code
	})
	if codes[201] != 3 || codes[403] != 17 {
		t.Fatalf("codes %v, want 3 created and 17 refused", codes)
	}
}

// Resume: at most MaxMonitors enabled (only reachable over the count after a
// downgrade), and not below the plan's minimum interval. Before the fix
// Resume ignored plan limits.
func TestPlanLimitResume(t *testing.T) {
	e := newPlanEnv(t, true)
	h := NewMonitorHandler(e.s, e.cfg)
	resume := func(id int64) *httptest.ResponseRecorder {
		r := e.req(http.MethodPost, "/", "")
		r.SetPathValue("id", fmt.Sprint(id))
		rec := httptest.NewRecorder()
		h.Resume(rec, r)
		return rec
	}
	var enabled []int64
	for range 25 {
		enabled = append(enabled, e.monitor(t, 300, true))
	}
	paused := e.monitor(t, 300, false)
	fast := e.monitor(t, 60, false)

	if rec := resume(paused); rec.Code != 403 || !strings.Contains(rec.Body.String(), "active monitor limit") {
		t.Fatalf("resume at 25 enabled: %d %s", rec.Code, rec.Body)
	}
	// Resuming an enabled monitor is a no-op, always allowed.
	if rec := resume(enabled[0]); rec.Code != 200 {
		t.Fatalf("resume enabled: %d %s", rec.Code, rec.Body)
	}
	if err := e.s.SetMonitorEnabled(context.Background(), enabled[0], e.uid, false); err != nil {
		t.Fatal(err)
	}
	if rec := resume(fast); rec.Code != 403 || !strings.Contains(rec.Body.String(), "minimum interval") {
		t.Fatalf("resume below min interval: %d %s", rec.Code, rec.Body)
	}
	if rec := resume(paused); rec.Code != 200 {
		t.Fatalf("resume under the limit: %d %s", rec.Code, rec.Body)
	}
	if n := e.enabledCount(t); n != 25 {
		t.Fatalf("%d enabled", n)
	}
	if rec := resume(99999); rec.Code != 404 {
		t.Fatalf("unknown monitor: %d", rec.Code)
	}
}

// Without enforcement nothing changes: resume, create and interval edits
// ignore the plan.
func TestPlanLimitsOff(t *testing.T) {
	e := newPlanEnv(t, false)
	h := NewMonitorHandler(e.s, e.cfg)
	for range 25 {
		e.monitor(t, 300, true)
	}
	fast := e.monitor(t, 10, false)
	r := e.req(http.MethodPost, "/", "")
	r.SetPathValue("id", fmt.Sprint(fast))
	rec := httptest.NewRecorder()
	h.Resume(rec, r)
	if rec.Code != 200 || e.enabledCount(t) != 26 {
		t.Fatalf("resume: %d, %d enabled", rec.Code, e.enabledCount(t))
	}
	rec = httptest.NewRecorder()
	h.Create(rec, e.req(http.MethodPost, "/api/v1/monitors", `{"name":"x","type":"http","target":"https://example.com/","interval_secs":5}`))
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}

	a := NewAdminHandler(e.s)
	r = e.req(http.MethodPut, "/", `{"plan":"free"}`)
	r.SetPathValue("id", fmt.Sprint(e.uid))
	rec = httptest.NewRecorder()
	a.SetPlan(rec, r)
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"plan":"free"}` {
		t.Fatalf("set plan: %d %s", rec.Code, rec.Body)
	}
	if m, _ := e.s.GetMonitor(context.Background(), fast, e.uid); m.IntervalSecs != 10 {
		t.Fatalf("interval changed to %d with enforcement off", m.IntervalSecs)
	}
}

// Update: a new interval must meet the plan's minimum, whatever the stored
// one; an unchanged one (set before a downgrade or before enforcement) is
// left alone so the monitor stays editable.
func TestPlanLimitUpdateInterval(t *testing.T) {
	e := newPlanEnv(t, true)
	h := NewMonitorHandler(e.s, e.cfg)
	legacy := e.monitor(t, 10, true)
	update := func(body string) *httptest.ResponseRecorder {
		r := e.req(http.MethodPut, "/", body)
		r.SetPathValue("id", fmt.Sprint(legacy))
		rec := httptest.NewRecorder()
		h.Update(rec, r)
		return rec
	}
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"name":"renamed"}`, 200},
		{`{"name":"again","interval_secs":10}`, 200}, // unchanged (full PUT)
		{`{"type":"keyword"}`, 200},
		{`{"interval_secs":5}`, 403},
		{`{"interval_secs":20}`, 403}, // still below the minimum
		{`{"interval_secs":300}`, 200},
		{`{"interval_secs":299}`, 403},
	} {
		if rec := update(tc.body); rec.Code != tc.want {
			t.Errorf("%s: %d, want %d (%s)", tc.body, rec.Code, tc.want, rec.Body)
		}
	}
	if m, _ := e.s.GetMonitor(context.Background(), legacy, e.uid); m.IntervalSecs != 300 {
		t.Fatalf("interval %d", m.IntervalSecs)
	}
}

// A downgrade with enforcement raises intervals below the new minimum and
// reports where the user stands; nothing is deleted or paused.
func TestPlanLimitAdminDowngrade(t *testing.T) {
	e := newPlanEnv(t, true)
	ctx := context.Background()
	if err := e.s.SetUserPlan(ctx, e.uid, "business"); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		e.monitor(t, 30, true)
	}
	slow := e.monitor(t, 3600, true)
	a := NewAdminHandler(e.s)
	a.enforcePlanLimits = true
	r := e.req(http.MethodPut, "/", `{"plan":"free"}`)
	r.SetPathValue("id", fmt.Sprint(e.uid))
	rec := httptest.NewRecorder()
	a.SetPlan(rec, r)
	if rec.Code != 200 {
		t.Fatalf("set plan: %d %s", rec.Code, rec.Body)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["plan"] != "free" || got["intervals_raised"] != float64(30) || got["monitors"] != float64(31) ||
		got["max_monitors"] != float64(25) || got["over_limit"] != true {
		t.Fatalf("response %v", got)
	}
	ms, _ := e.s.ListMonitors(ctx, e.uid)
	for _, m := range ms {
		want := 300
		if m.ID == slow {
			want = 3600
		}
		if m.IntervalSecs != want || !m.Enabled {
			t.Fatalf("monitor %d: interval %d enabled %v", m.ID, m.IntervalSecs, m.Enabled)
		}
	}
	// Over the count: no new monitor.
	rec = httptest.NewRecorder()
	NewMonitorHandler(e.s, e.cfg).Create(rec, e.req(http.MethodPost, "/api/v1/monitors", `{"name":"x","type":"http","target":"https://example.com/","interval_secs":300}`))
	if rec.Code != 403 {
		t.Fatalf("create over the limit: %d", rec.Code)
	}
	// Unknown user.
	r = e.req(http.MethodPut, "/", `{"plan":"free"}`)
	r.SetPathValue("id", "99999")
	rec = httptest.NewRecorder()
	a.SetPlan(rec, r)
	if rec.Code != 404 {
		t.Fatalf("unknown user: %d", rec.Code)
	}
}

// keyAsUser authenticates any bearer token as uid.
type keyAsUser struct {
	*store.SQLiteStore
	uid int64
}

func (k keyAsUser) GetUserIDByAPIKey(context.Context, string) (int64, error) { return k.uid, nil }

// The router passes ENFORCE_PLAN_LIMITS to the admin handler: a downgrade
// through the real route raises intervals only with enforcement on.
func TestPlanLimitAdminRouteWired(t *testing.T) {
	for _, enforce := range []bool{true, false} {
		e := newPlanEnv(t, enforce)
		if _, err := e.s.DB().Exec("UPDATE users SET is_admin = 1, plan = 'business' WHERE id = ?", e.uid); err != nil {
			t.Fatal(err)
		}
		id := e.monitor(t, 30, true)
		h := NewRouter(keyAsUser{e.s, e.uid}, e.cfg)
		r := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/plan", e.uid), strings.NewReader(`{"plan":"free"}`))
		r.Header.Set("Authorization", "Bearer pong_anything")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 200 {
			t.Fatalf("enforce=%v: %d %s", enforce, rec.Code, rec.Body)
		}
		m, err := e.s.GetMonitor(context.Background(), id, e.uid)
		if err != nil {
			t.Fatal(err)
		}
		want := 30
		if enforce {
			want = 300
		}
		if m.IntervalSecs != want || strings.Contains(rec.Body.String(), "over_limit") != enforce {
			t.Fatalf("enforce=%v: interval %d, body %s", enforce, m.IntervalSecs, rec.Body)
		}
	}
}
