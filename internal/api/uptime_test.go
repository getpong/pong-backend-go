package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

// uptimeEnv is a real SQLite store with two users (API keys), monitors and
// check results, and the real router in API-key-only mode.
type uptimeEnv struct {
	s          *store.SQLiteStore
	h          http.Handler
	uid, other int64
	key, okey  string
	mons       []int64 // uid's, ascending; the last has no results
	otherMon   int64
	seededAt   time.Time
}

// seedMargin keeps every seeded check result at least this far from the
// edge of the rolling 24-hour window GetUptimePercentage uses: the window
// moves with the clock in whole seconds, so a row seeded at exactly
// now-24h counted in a rendering made in the seeding second and not in one
// made a second later, and two renderings of the same data differed. With the
// margin, every rendering made within seedMargin of the seeding sees the same
// rows (checkSeedMargin enforces that; go test's default timeout is 10 min).
const seedMargin = 30 * time.Minute

// checkSeedMargin fails the test if the data may have crossed the window
// edge since seeding, so a comparison can never pass or fail by timing.
func (e *uptimeEnv) checkSeedMargin(t *testing.T) {
	t.Helper()
	if time.Since(e.seededAt) >= seedMargin-time.Minute {
		t.Fatalf("test ran %v since seeding, past the %v margin", time.Since(e.seededAt), seedMargin)
	}
}

func newUptimeEnv(t *testing.T) *uptimeEnv {
	t.Helper()
	t.Chdir(repoRoot)
	s, err := store.NewSQLite(filepath.Join(t.TempDir(), "uptime.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate("migrations"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	e := &uptimeEnv{s: s}
	newUser := func(sub, key string) int64 {
		uid, err := s.EnsureUser(ctx, sub, sub+"@example.com")
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(key))
		if _, err := s.CreateAPIKey(ctx, uid, "k", key[:8], hex.EncodeToString(sum[:])); err != nil {
			t.Fatal(err)
		}
		return uid
	}
	e.key = "pong_" + strings.Repeat("a1b2c3d4", 5)
	e.okey = "pong_" + strings.Repeat("e5f6a7b8", 5)
	e.uid = newUser("auth0|uptime", e.key)
	e.other = newUser("auth0|other", e.okey)
	for i := 0; i < 4; i++ {
		e.mons = append(e.mons, e.newMonitor(t, e.uid, fmt.Sprint("mon-", i)))
	}
	e.otherMon = e.newMonitor(t, e.other, "theirs")
	now := time.Now().UTC()
	e.seededAt = now
	for d := 0; d < 100; d++ {
		for i, mid := range append(e.mons[:3:3], e.otherMon) {
			if (d+i)%5 == 0 {
				continue
			}
			for j := 0; j < 4; j++ {
				status := "up"
				if (d*7+i*3+j)%9 == 0 {
					status = "down"
				}
				e.insert(t, mid, status, now.AddDate(0, 0, -d).Add(-time.Duration(j)*time.Hour-seedMargin))
			}
		}
	}
	e.h = NewRouter(s, &config.Config{AdminAPIKey: "unused-admin-key"})
	return e
}

func (e *uptimeEnv) newMonitor(t *testing.T, uid int64, name string) int64 {
	t.Helper()
	m, err := e.s.CreateMonitor(context.Background(), &model.Monitor{UserID: uid, Name: name, Type: "http",
		Target: "https://example.com/", IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return m.ID
}

func (e *uptimeEnv) insert(t *testing.T, mid int64, status string, at time.Time) {
	t.Helper()
	if err := e.s.InsertCheckResult(context.Background(), &model.CheckResult{MonitorID: mid, Status: status, Region: "default", CheckedAt: at}); err != nil {
		t.Fatal(err)
	}
}

func (e *uptimeEnv) get(t *testing.T, key, path string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

type batchResponse struct {
	Days     int `json:"days"`
	Monitors []struct {
		MonitorID int64               `json:"monitor_id"`
		Daily     []model.DailyUptime `json:"daily"`
	} `json:"monitors"`
}

func (e *uptimeEnv) batch(t *testing.T, query string) batchResponse {
	t.Helper()
	code, body := e.get(t, e.key, "/api/v1/uptime/daily"+query)
	if code != http.StatusOK {
		t.Fatalf("%s: %d %s", query, code, body)
	}
	var out batchResponse
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("%s: %v (%s)", query, err, body)
	}
	return out
}

// sameDay runs f until it completes within one UTC day.
func sameDay(t *testing.T, f func()) {
	t.Helper()
	for i := 0; i < 3; i++ {
		day := time.Now().UTC().Format("2006-01-02")
		f()
		if time.Now().UTC().Format("2006-01-02") == day {
			return
		}
	}
	t.Fatal("crossed UTC midnight three times")
}

// GET /api/v1/uptime/daily: the caller's monitors (all, or the listed ones)
// in id order, each with the same timeline as /monitors/{id}/uptime/daily,
// the same days default and clamps, and 404 for anybody else's monitor.
func TestDailyUptimeBatchEndpoint(t *testing.T) {
	e := newUptimeEnv(t)

	single := func(id int64, query string) map[string]any {
		t.Helper()
		code, body := e.get(t, e.key, fmt.Sprintf("/api/v1/monitors/%d/uptime/daily%s", id, query))
		if code != http.StatusOK {
			t.Fatalf("single %d: %d %s", id, code, body)
		}
		var out map[string]any
		json.Unmarshal(body, &out)
		return out
	}

	for _, tc := range []struct {
		query string
		days  int
	}{{"", 90}, {"?days=30", 30}, {"?days=1", 1}, {"?days=0", 1}, {"?days=-4", 1}, {"?days=365", 365}, {"?days=9999", 365}, {"?days=abc", 90}} {
		sameDay(t, func() {
			got := e.batch(t, tc.query)
			if got.Days != tc.days {
				t.Fatalf("%q: days %d, want %d", tc.query, got.Days, tc.days)
			}
			if len(got.Monitors) != len(e.mons) {
				t.Fatalf("%q: %d monitors, want %d", tc.query, len(got.Monitors), len(e.mons))
			}
			for i, m := range got.Monitors {
				if m.MonitorID != e.mons[i] {
					t.Fatalf("%q: monitor %d at %d, want %d (id order)", tc.query, m.MonitorID, i, e.mons[i])
				}
				if len(m.Daily) != tc.days {
					t.Fatalf("%q: %d entries", tc.query, len(m.Daily))
				}
				// Same per-day shape and values as the existing endpoint.
				one := single(m.MonitorID, tc.query)
				if int(one["days"].(float64)) != tc.days {
					t.Fatalf("%q: single endpoint days %v", tc.query, one["days"])
				}
				b, _ := json.Marshal(m.Daily)
				var mine []any
				json.Unmarshal(b, &mine)
				if !reflect.DeepEqual(mine, one["daily"]) {
					t.Fatalf("%q monitor %d: batch and single timelines differ", tc.query, m.MonitorID)
				}
			}
			last := got.Monitors[len(got.Monitors)-1].Daily
			if d := last[len(last)-1]; d.TotalChecks != 0 || d.Percentage != 100 || d.Date != time.Now().UTC().Format("2006-01-02") {
				t.Fatalf("monitor without results: %+v", d)
			}
		})
	}

	// The streamed body is byte for byte what encoding the whole answer
	// with respondJSON gives.
	sameDay(t, func() {
		for _, q := range []string{"?days=30", fmt.Sprintf("?ids=%d&days=5", e.mons[1]), "?ids="} {
			code, body := e.get(t, e.key, "/api/v1/uptime/daily"+q)
			var ids []int64
			days := 30
			switch q {
			case "?ids=":
				ids = []int64{}
				days = 90
			case "?days=30":
			default:
				ids, days = []int64{e.mons[1]}, 5
			}
			data, err := e.s.GetDailyUptimeForUser(context.Background(), e.uid, ids, days, 0)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			respondJSON(rec, http.StatusOK, map[string]any{"days": days, "monitors": data})
			if code != http.StatusOK || string(body) != rec.Body.String() {
				t.Fatalf("%s: streamed body differs from respondJSON:\n%.300s\n%.300s", q, body, rec.Body.String())
			}
		}
	})

	// Listed ids: comma-separated and/or repeated, duplicates ignored, id order.
	for _, q := range []string{
		fmt.Sprintf("?ids=%d,%d&days=7", e.mons[2], e.mons[0]),
		fmt.Sprintf("?ids=%d&ids=%d,%d&days=7", e.mons[2], e.mons[0], e.mons[2]),
		fmt.Sprintf("?ids=%%20%d%%20,%d,&days=7", e.mons[2], e.mons[0]),
	} {
		got := e.batch(t, q)
		if len(got.Monitors) != 2 || got.Monitors[0].MonitorID != e.mons[0] || got.Monitors[1].MonitorID != e.mons[2] || got.Days != 7 {
			t.Fatalf("%s: %+v", q, got)
		}
	}
	if got := e.batch(t, "?ids="); got.Monitors == nil || len(got.Monitors) != 0 {
		t.Fatalf("empty ids: %+v", got)
	}

	// The other user sees only their monitor.
	code, body := e.get(t, e.okey, "/api/v1/uptime/daily?days=3")
	if code != http.StatusOK || !strings.Contains(string(body), fmt.Sprintf(`"monitor_id":%d`, e.otherMon)) ||
		strings.Contains(string(body), fmt.Sprintf(`"monitor_id":%d,`, e.mons[0])) {
		t.Fatalf("other user: %d %s", code, body)
	}

	many := make([]string, maxDailyUptimeIDs+1)
	for i := range many {
		many[i] = fmt.Sprint(i + 1)
	}
	for _, tc := range []struct {
		key, query string
		code       int
	}{
		{"", "", http.StatusUnauthorized},
		{"pong_wrongwrongwrongwrongwrongwrong", "", http.StatusUnauthorized},
		{e.key, fmt.Sprintf("?ids=%d", e.otherMon), http.StatusNotFound},
		{e.key, fmt.Sprintf("?ids=%d,%d", e.mons[0], e.otherMon), http.StatusNotFound},
		{e.key, "?ids=999999", http.StatusNotFound},
		{e.okey, fmt.Sprintf("?ids=%d", e.mons[0]), http.StatusNotFound},
		{e.key, "?ids=abc", http.StatusBadRequest},
		{e.key, "?ids=0", http.StatusBadRequest},
		{e.key, "?ids=-1", http.StatusBadRequest},
		{e.key, "?ids=1.5", http.StatusBadRequest},
		{e.key, "?ids=" + strings.Join(many, ","), http.StatusBadRequest},
	} {
		code, body := e.get(t, tc.key, "/api/v1/uptime/daily"+tc.query)
		if code != tc.code {
			t.Errorf("key %q %s: %d %s, want %d", tc.key, tc.query[:min(len(tc.query), 40)], code, body, tc.code)
		}
		if code == http.StatusNotFound && !strings.Contains(string(body), "monitor not found") {
			t.Errorf("%s: body %s", tc.query, body)
		}
	}

	// The existing per-monitor routes are unaffected; "uptime" is not an id.
	if code, _ := e.get(t, e.key, fmt.Sprintf("/api/v1/monitors/%d/uptime/daily", e.otherMon)); code != http.StatusNotFound {
		t.Fatalf("another user's monitor: %d", code)
	}
	if code, body := e.get(t, e.key, fmt.Sprintf("/api/v1/monitors/%d/uptime", e.mons[0])); code != http.StatusOK ||
		!strings.Contains(string(body), `"hours":24`) {
		t.Fatalf("uptime: %d %s", code, body)
	}
	if code, _ := e.get(t, e.key, "/api/v1/monitors/uptime/daily"); code == http.StatusOK {
		t.Fatal("/api/v1/monitors/uptime/daily answered 200")
	}
}

// legacyStatusPageHTML renders a status page the way PublicView did before
// the rollup and the cache: every figure computed from the raw rows.
func legacyStatusPageHTML(t *testing.T, e *uptimeEnv, h *StatusPageHandler, token string) string {
	t.Helper()
	e.checkSeedMargin(t)
	ctx := context.Background()
	page, err := e.s.GetStatusPageByToken(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	mons, err := e.s.GetStatusPageMonitors(ctx, page.ID)
	if err != nil {
		t.Fatal(err)
	}
	data := statusPageData{Page: *page}
	for _, m := range mons {
		up, err := e.s.GetUptimePercentage(ctx, m.ID, page.UserID, 24)
		if err != nil {
			t.Fatal(err)
		}
		data.Monitors = append(data.Monitors, statusPageMonitor{Monitor: m, UptimePercent: up, DailyUptime: legacyDaily(t, e.s, m.ID, 90)})
	}
	var b bytes.Buffer
	if err := h.tmpl.Execute(&b, data); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// legacyDaily is the raw aggregation GetDailyUptime ran before the rollup.
func legacyDaily(t *testing.T, s *store.SQLiteStore, monitorID int64, days int) []model.DailyUptime {
	t.Helper()
	rows, err := s.DB().Query(`SELECT substr(checked_at, 1, 10), COUNT(*), SUM(CASE WHEN status = 'up' THEN 1 ELSE 0 END)
		FROM check_results WHERE monitor_id = ? AND checked_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ? || ' days')
		GROUP BY substr(checked_at, 1, 10)`, monitorID, fmt.Sprintf("-%d", days))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	by := map[string]model.DailyUptime{}
	for rows.Next() {
		var d string
		var total, up int
		rows.Scan(&d, &total, &up)
		by[d] = model.DailyUptime{Date: d, Percentage: float64(up) / float64(total) * 100, TotalChecks: total}
	}
	now := time.Now().UTC()
	var out []model.DailyUptime
	for d := now.AddDate(0, 0, -days+1); !d.After(now); d = d.AddDate(0, 0, 1) {
		ds := d.Format("2006-01-02")
		if v, ok := by[ds]; ok {
			out = append(out, v)
		} else {
			out = append(out, model.DailyUptime{Date: ds, Percentage: 100, TotalChecks: 0})
		}
	}
	return out
}

func viewStatusPage(h *StatusPageHandler, token string, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/status/"+token, nil)
	req.SetPathValue("token", token)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.PublicView(rec, req)
	return rec
}

// The public page shows the same HTML as before for the same data; cached
// figures are refreshed after the TTL (or a new UTC day), a history reset
// shows at once, and page and monitor edits are never cached.
func TestStatusPageFiguresCache(t *testing.T) {
	e := newUptimeEnv(t)
	ctx := context.Background()
	page, err := e.s.CreateStatusPage(ctx, &model.StatusPage{UserID: e.uid, Name: "Public", MonitorIDs: e.mons})
	if err != nil {
		t.Fatal(err)
	}
	h := NewStatusPageHandler(e.s)
	mh := NewMonitorHandler(e.s, &config.Config{})
	// A fresh cache on a fake clock set to the real time, at the start of
	// every sameDay attempt: the data is real time, so a cache left over
	// from an attempt before UTC midnight would hold the previous day.
	clk := newFakeClock()
	resetCache := func() {
		clk.mu.Lock()
		clk.t = time.Now()
		clk.mu.Unlock()
		h.figures = newStatusFiguresCache(statusFiguresTTL, maxStatusFiguresEntries, clk.Now)
		mh.onHistoryReset = h.figures.forget
	}

	view := func() string {
		t.Helper()
		rec := viewStatusPage(h, page.Token, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("view: %d", rec.Code)
		}
		return rec.Body.String()
	}
	sameDay(t, func() {
		resetCache()
		first := view()
		if leg := legacyStatusPageHTML(t, e, h, page.Token); first != leg {
			t.Fatalf("status page differs from the pre-rollup rendering:%s", htmlDiff(first, leg))
		}
		if !strings.Contains(first, "mon-0") || h.figures.len() != len(e.mons) {
			t.Fatalf("cache holds %d entries", h.figures.len())
		}

		// New results: cached figures until the TTL passes.
		for i := 0; i < 20; i++ {
			e.insert(t, e.mons[0], "down", time.Now().UTC())
		}
		fresh := legacyStatusPageHTML(t, e, h, page.Token)
		if fresh == first {
			t.Fatal("new results did not change the page")
		}
		if view() != first {
			t.Fatal("figures not cached")
		}
		clk.Advance(statusFiguresTTL)
		if v := view(); v != fresh {
			t.Fatalf("figures not refreshed after the TTL:%s", htmlDiff(v, fresh))
		}
	})

	// Page and monitor edits show at once (never cached).
	page.Name = "Renamed page"
	page.MonitorIDs = e.mons[1:]
	if err := e.s.UpdateStatusPage(ctx, page); err != nil {
		t.Fatal(err)
	}
	m, err := e.s.GetMonitor(ctx, e.mons[1], e.uid)
	if err != nil {
		t.Fatal(err)
	}
	m.Name = "renamed-monitor"
	if err := e.s.UpdateMonitor(ctx, m); err != nil {
		t.Fatal(err)
	}
	got := view()
	if !strings.Contains(got, "Renamed page") || !strings.Contains(got, "renamed-monitor") || strings.Contains(got, "mon-0") {
		t.Fatal("page or monitor edit not shown at once")
	}

	// A history reset through the API drops the monitor's cached figures.
	sameDay(t, func() {
		resetCache()
		view()
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.SetPathValue("id", fmt.Sprint(e.mons[1]))
		req = req.WithContext(context.WithValue(req.Context(), userIDKey, e.uid))
		rec := httptest.NewRecorder()
		mh.ResetHistory(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("reset: %d", rec.Code)
		}
		if v, l := view(), legacyStatusPageHTML(t, e, h, page.Token); v != l {
			t.Fatalf("reset not shown at once:%s", htmlDiff(v, l))
		}
	})

	// Entries from an earlier UTC day are not used.
	key := statusFiguresKey{monitorID: e.mons[2], ownerID: e.uid}
	if _, _, ok := h.figures.get(key); !ok {
		t.Fatal("no entry")
	}
	h.figures.mu.Lock()
	ent := h.figures.entries[key]
	ent.day = "2000-01-01"
	h.figures.entries[key] = ent
	h.figures.mu.Unlock()
	if _, _, ok := h.figures.get(key); ok {
		t.Fatal("entry from an earlier day used")
	}
}

// The cache holds at most its bound, evicting expired entries first, then
// the oldest; figures computed while a reset happened are not stored.
func TestStatusFiguresCacheBounded(t *testing.T) {
	clk := newFakeClock()
	c := newStatusFiguresCache(30*time.Second, 3, clk.Now)
	key := func(i int64) statusFiguresKey { return statusFiguresKey{monitorID: i, ownerID: 1} }
	put := func(i int64) {
		_, ticket, _ := c.get(key(i))
		c.put(key(i), statusFigures{uptime24h: float64(i)}, ticket)
	}
	put(1)
	clk.Advance(time.Second)
	put(2)
	put(3)
	put(4) // full: 1, the oldest, goes
	if c.len() != 3 {
		t.Fatalf("%d entries", c.len())
	}
	if _, _, ok := c.get(key(1)); ok {
		t.Fatal("oldest entry kept")
	}
	for i := int64(2); i <= 4; i++ {
		if f, _, ok := c.get(key(i)); !ok || f.uptime24h != float64(i) {
			t.Fatalf("entry %d: %+v %v", i, f, ok)
		}
	}
	for i := int64(10); i < 1000; i++ {
		put(i)
		if c.len() > 3 {
			t.Fatalf("%d entries", c.len())
		}
	}
	clk.Advance(31 * time.Second)
	if _, _, ok := c.get(key(999)); ok {
		t.Fatal("expired entry served")
	}

	// forget during a computation: the stale result is not stored.
	_, ticket, _ := c.get(key(5))
	c.forget(5)
	c.put(key(5), statusFigures{}, ticket)
	if _, _, ok := c.get(key(5)); ok {
		t.Fatal("figures computed before a reset were stored")
	}
	var nilCache *statusFiguresCache
	nilCache.put(key(1), statusFigures{}, statusFiguresTicket{})
	nilCache.forget(1)
	if _, _, ok := nilCache.get(key(1)); ok {
		t.Fatal("nil cache hit")
	}
}

// The cache does not change who sees a protected page: without a valid
// session the password form is served even when the figures are cached, a
// password change invalidates sessions as before, and protecting a page
// whose figures are cached hides them at once.
func TestStatusPageCacheKeepsPasswordProtection(t *testing.T) {
	e := newUptimeEnv(t)
	ctx := context.Background()
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	page, err := e.s.CreateStatusPage(ctx, &model.StatusPage{UserID: e.uid, Name: "Private", PasswordHash: string(hash), MonitorIDs: e.mons})
	if err != nil {
		t.Fatal(err)
	}
	open, err := e.s.CreateStatusPage(ctx, &model.StatusPage{UserID: e.uid, Name: "Open", MonitorIDs: e.mons})
	if err != nil {
		t.Fatal(err)
	}
	h := NewStatusPageHandler(e.s)
	isForm := func(rec *httptest.ResponseRecorder) bool {
		return rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `type="password"`) &&
			!strings.Contains(rec.Body.String(), "mon-0")
	}

	if !isForm(viewStatusPage(h, page.Token, nil)) {
		t.Fatal("no password form without a session")
	}
	stored, err := e.s.GetStatusPageByToken(ctx, page.Token)
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: sessionCookieName(stored.ID), Value: mintSessionCookieValue(stored, time.Now().Add(time.Hour))}
	rec := viewStatusPage(h, page.Token, cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "mon-0") {
		t.Fatalf("valid session: %d", rec.Code)
	}
	if h.figures.len() == 0 {
		t.Fatal("figures not cached")
	}
	// Warm cache: still the form without a session or with a forged one.
	if !isForm(viewStatusPage(h, page.Token, nil)) {
		t.Fatal("cached figures served without a session")
	}
	if !isForm(viewStatusPage(h, page.Token, &http.Cookie{Name: cookie.Name, Value: "1.deadbeef"})) {
		t.Fatal("cached figures served with a forged session")
	}
	// A password change invalidates the old session at once.
	hash2, _ := bcrypt.GenerateFromPassword([]byte("other"), bcrypt.MinCost)
	stored.PasswordHash = string(hash2)
	stored.MonitorIDs = e.mons
	if err := e.s.UpdateStatusPage(ctx, stored); err != nil {
		t.Fatal(err)
	}
	if !isForm(viewStatusPage(h, page.Token, cookie)) {
		t.Fatal("old session accepted after a password change")
	}
	// Protecting an open page with cached figures hides them at once.
	if rec := viewStatusPage(h, open.Token, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "mon-0") {
		t.Fatalf("open page: %d", rec.Code)
	}
	openStored, _ := e.s.GetStatusPageByToken(ctx, open.Token)
	openStored.PasswordHash = string(hash)
	openStored.MonitorIDs = e.mons
	if err := e.s.UpdateStatusPage(ctx, openStored); err != nil {
		t.Fatal(err)
	}
	if !isForm(viewStatusPage(h, open.Token, nil)) {
		t.Fatal("newly protected page still served")
	}
}

// htmlDiff lists the lines that differ between two renderings (at most 10).
func htmlDiff(got, want string) string {
	a, b := strings.Split(got, "\n"), strings.Split(want, "\n")
	var out strings.Builder
	n := 0
	for i := 0; i < max(len(a), len(b)) && n < 10; i++ {
		var x, y string
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			fmt.Fprintf(&out, "\nline %d:\n  got  %s\n  want %s", i+1, strings.TrimSpace(x), strings.TrimSpace(y))
			n++
		}
	}
	return out.String()
}

// The entry bound of GET /api/v1/uptime/daily (monitors x days, listed or
// not): within it the answer is unchanged, over it 400 with its own message.
// Checked with the real bound through the router (274 monitors x 365 days is
// one monitor too many; 30 days is served) and with a small bound.
func TestDailyUptimeBatchBound(t *testing.T) {
	e := newUptimeEnv(t)
	for len(e.mons) < maxDailyUptimeEntries/maxDailyUptimeDays+1 { // 274
		e.mons = append(e.mons, e.newMonitor(t, e.uid, fmt.Sprint("extra-", len(e.mons))))
	}
	const tooMuch = "too much data: monitors x days exceeds 100000 daily entries; request fewer days or list monitors with ids"
	for _, tc := range []struct {
		query string
		code  int
	}{
		{"?days=365", http.StatusBadRequest},
		{"?days=364", http.StatusOK}, // 274 x 364 = 99,736
		{"?days=30", http.StatusOK},
		{"", http.StatusOK}, // 90 days
		{fmt.Sprintf("?days=365&ids=%d,%d", e.mons[0], e.mons[1]), http.StatusOK},
	} {
		code, body := e.get(t, e.key, "/api/v1/uptime/daily"+tc.query)
		if code != tc.code {
			t.Fatalf("%q: %d %.200s", tc.query, code, body)
		}
		if code == http.StatusBadRequest && !strings.Contains(string(body), tooMuch) {
			t.Fatalf("%q: body %s", tc.query, body)
		}
		if code == http.StatusOK {
			got := e.batch(t, tc.query)
			want := len(e.mons)
			if strings.Contains(tc.query, "ids") {
				want = 2
			}
			if len(got.Monitors) != want {
				t.Fatalf("%q: %d monitors", tc.query, len(got.Monitors))
			}
		}
	}

	// A small bound, listed ids included (checked before ownership).
	h := NewMonitorHandler(e.s, &config.Config{})
	h.maxDailyEntries = 60
	call := func(query string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/uptime/daily"+query, nil)
		req = req.WithContext(context.WithValue(req.Context(), userIDKey, e.uid))
		rec := httptest.NewRecorder()
		h.DailyUptimeBatch(rec, req)
		return rec.Code, rec.Body.String()
	}
	for _, tc := range []struct {
		query string
		code  int
	}{
		{fmt.Sprintf("?days=30&ids=%d,%d", e.mons[0], e.mons[1]), http.StatusOK},
		{fmt.Sprintf("?days=30&ids=%d,%d,%d", e.mons[0], e.mons[1], e.mons[2]), http.StatusBadRequest},
		{fmt.Sprintf("?days=30&ids=%d,%d,%d", e.mons[0], e.mons[1], e.otherMon), http.StatusBadRequest},
		{fmt.Sprintf("?days=31&ids=%d,%d", e.mons[0], e.mons[1]), http.StatusBadRequest},
		{"?days=1", http.StatusBadRequest}, // 274 monitors
		{"?ids=", http.StatusOK},
	} {
		code, body := call(tc.query)
		if code != tc.code {
			t.Fatalf("%q: %d %.200s", tc.query, code, body)
		}
		if code == http.StatusBadRequest && !strings.Contains(body, "exceeds 60 daily entries; request fewer days or list monitors with ids") {
			t.Fatalf("%q: body %s", tc.query, body)
		}
	}
}

// A miss just before UTC midnight computes a timeline that ends that day;
// stored just after midnight, it must not be served on the new day (it
// would show a timeline ending yesterday, without today). An entry computed
// and stored on the new day is served as usual.
func TestStatusFiguresCacheDayOfComputation(t *testing.T) {
	clk := newFakeClock()
	clk.t = time.Date(2026, 12, 12, 23, 59, 59, 900_000_000, time.UTC)
	c := newStatusFiguresCache(30*time.Second, 16, clk.Now)
	k := statusFiguresKey{monitorID: 1, ownerID: 1}

	_, ticket, ok := c.get(k) // the view starts computing on 12-12
	if ok {
		t.Fatal("hit on an empty cache")
	}
	clk.Advance(200 * time.Millisecond) // the figures are ready on 12-13
	c.put(k, statusFigures{daily: []model.DailyUptime{{Date: "2026-12-12"}}}, ticket)
	if f, _, ok := c.get(k); ok {
		t.Fatalf("timeline ending %s served on 2026-12-13", f.daily[0].Date)
	}

	_, ticket, _ = c.get(k)
	c.put(k, statusFigures{daily: []model.DailyUptime{{Date: "2026-12-13"}}}, ticket)
	if f, _, ok := c.get(k); !ok || f.daily[0].Date != "2026-12-13" {
		t.Fatalf("entry of the new day not served: %+v %v", f, ok)
	}
}

// GET /monitors/{id}/uptime: an unknown id and another user's monitor get the
// same 404 (the answer does not tell which ids exist); a storage error on
// the ownership lookup is a 500.
func TestUptimeEndpointOwnership(t *testing.T) {
	e := newUptimeEnv(t)
	code, body := e.get(t, e.key, fmt.Sprintf("/api/v1/monitors/%d/uptime", e.mons[0]))
	if code != http.StatusOK {
		t.Fatalf("own monitor: %d %s", code, body)
	}
	var unknown, foreign []byte
	code, unknown = e.get(t, e.key, "/api/v1/monitors/999999/uptime")
	if code != http.StatusNotFound {
		t.Fatalf("unknown id: %d %s", code, unknown)
	}
	code, foreign = e.get(t, e.key, fmt.Sprintf("/api/v1/monitors/%d/uptime", e.otherMon))
	if code != http.StatusNotFound {
		t.Fatalf("other user's monitor: %d %s", code, foreign)
	}
	if !bytes.Equal(unknown, foreign) || !strings.Contains(string(unknown), "monitor not found") {
		t.Fatalf("unknown and foreign answers differ or are not 'monitor not found': %s / %s", unknown, foreign)
	}

	h := NewMonitorHandler(&uptimeLookupErrStore{}, &config.Config{})
	rec := httptest.NewRecorder()
	h.Uptime(rec, userReq(http.MethodGet, "/api/v1/monitors/1/uptime", 42, "", "id", "1"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("storage error: %d %s", rec.Code, rec.Body.String())
	}
}

// uptimeLookupErrStore fails the monitor lookup with a storage error.
type uptimeLookupErrStore struct{ store.APIStore }

func (uptimeLookupErrStore) GetMonitor(context.Context, int64, int64) (*model.Monitor, error) {
	return nil, errors.New("disk I/O error")
}
