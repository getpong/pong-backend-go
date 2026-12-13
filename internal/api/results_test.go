package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

type resultsResponse struct {
	Results []model.CheckResult `json:"results"`
	Total   int                 `json:"total"`
	Limit   int                 `json:"limit"`
	Offset  int                 `json:"offset"`
	Day     *string             `json:"day"`
}

// GET /monitors/{id}/results?day=YYYY-MM-DD: only that UTC day's results,
// newest first, total counting the day, the day echoed; without day the
// answer is as before (no day key); an invalid day is a 400; an unknown id
// and another user's monitor get the same 404, with or without a day.
func TestResultsDayFilter(t *testing.T) {
	e := newUptimeEnv(t)
	mon := e.mons[3] // no seeded results
	day := func(s string) time.Time {
		d, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, at := range []string{
		"2026-02-02T23:59:59Z",
		"2026-02-03T00:00:00Z",
		"2026-02-03T06:00:00Z",
		"2026-02-03T12:00:00Z",
		"2026-02-03T18:00:00Z",
		"2026-02-03T23:59:59Z",
		"2026-02-04T00:00:00Z",
	} {
		e.insert(t, mon, "up", day(at))
	}
	path := fmt.Sprintf("/api/v1/monitors/%d/results", mon)

	get := func(query string) (resultsResponse, map[string]any) {
		t.Helper()
		code, body := e.get(t, e.key, path+query)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", query, code, body)
		}
		var out resultsResponse
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&out); err != nil {
			t.Fatalf("%s: %v (%s)", query, err, body)
		}
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatal(err)
		}
		return out, raw
	}
	times := func(rs []model.CheckResult) []string {
		out := []string{}
		for _, r := range rs {
			out = append(out, r.CheckedAt.UTC().Format(time.RFC3339))
		}
		return out
	}

	all, raw := get("")
	if _, ok := raw["day"]; ok || all.Total != 7 || len(all.Results) != 7 {
		t.Fatalf("without day: %+v", raw)
	}

	got, _ := get("?day=2026-02-03")
	wantDay := []string{"2026-02-03T23:59:59Z", "2026-02-03T18:00:00Z", "2026-02-03T12:00:00Z", "2026-02-03T06:00:00Z", "2026-02-03T00:00:00Z"}
	if got.Day == nil || *got.Day != "2026-02-03" || got.Total != 5 || got.Limit != 50 || got.Offset != 0 ||
		!reflect.DeepEqual(times(got.Results), wantDay) {
		t.Fatalf("day: %+v %v", got, times(got.Results))
	}
	for _, edge := range []struct {
		day, at string
	}{{"2026-02-02", "2026-02-02T23:59:59Z"}, {"2026-02-04", "2026-02-04T00:00:00Z"}} {
		got, _ := get("?day=" + edge.day)
		if got.Total != 1 || !reflect.DeepEqual(times(got.Results), []string{edge.at}) || *got.Day != edge.day {
			t.Fatalf("%s: %+v", edge.day, got)
		}
	}

	// limit and offset page within the day, keeping their bounds.
	got, _ = get("?day=2026-02-03&limit=2&offset=2")
	if got.Total != 5 || got.Limit != 2 || got.Offset != 2 || !reflect.DeepEqual(times(got.Results), wantDay[2:4]) {
		t.Fatalf("page: %+v %v", got, times(got.Results))
	}
	got, _ = get("?limit=2&offset=4&day=2026-02-03")
	if got.Total != 5 || !reflect.DeepEqual(times(got.Results), wantDay[4:]) {
		t.Fatalf("last page: %+v", got)
	}
	got, _ = get("?day=2026-02-03&limit=0&offset=-3")
	if got.Limit != 1 || got.Offset != 0 || got.Total != 5 || len(got.Results) != 1 {
		t.Fatalf("clamped: %+v", got)
	}

	// A day without results (never checked, or pruned): an empty list.
	got, raw = get("?day=2026-02-05")
	if got.Total != 0 || got.Results == nil || len(got.Results) != 0 || *got.Day != "2026-02-05" {
		t.Fatalf("empty day: %+v %v", got, raw)
	}
	if list, ok := raw["results"].([]any); !ok || len(list) != 0 {
		t.Fatalf("empty day results: %#v", raw["results"])
	}

	got, _ = get("?day=9999-12-31")
	if got.Total != 0 || *got.Day != "9999-12-31" {
		t.Fatalf("last day: %+v", got)
	}

	// Invalid days, also on a monitor that is not the caller's (the day is
	// checked first; the answer tells nothing about the monitor).
	for _, q := range []string{
		"day=2026-02-30", "day=2025-02-29", "day=2026-13-01", "day=2026-00-10", "day=2026-02-00",
		"day=2026-2-3", "day=2026-02-3", "day=26-02-03", "day=02026-02-03", "day=20260203",
		"day=2026%2F02%2F03", "day=2026-02-03T00:00:00Z", "day=2026-02-03+", "day=+2026-02-03",
		"day=" + url.QueryEscape(" 2026-02-03"), "day=today", "day=10000-01-01", "day=", "day", "day=&day=2026-02-03",
	} {
		for _, p := range []string{path, fmt.Sprintf("/api/v1/monitors/%d/results", e.otherMon)} {
			code, body := e.get(t, e.key, p+"?"+q)
			if code != http.StatusBadRequest || strings.TrimSpace(string(body)) != `{"error":"invalid day: use YYYY-MM-DD"}` {
				t.Fatalf("%s?%s: %d %s", p, q, code, body)
			}
		}
	}

	// Unknown and foreign monitors: the same 404, with or without day.
	for _, q := range []string{"", "?day=2026-02-03"} {
		code, unknown := e.get(t, e.key, "/api/v1/monitors/999999/results"+q)
		if code != http.StatusNotFound {
			t.Fatalf("unknown%s: %d %s", q, code, unknown)
		}
		code, foreign := e.get(t, e.key, fmt.Sprintf("/api/v1/monitors/%d/results%s", e.otherMon, q))
		if code != http.StatusNotFound {
			t.Fatalf("foreign%s: %d %s", q, code, foreign)
		}
		if !bytes.Equal(unknown, foreign) || strings.TrimSpace(string(unknown)) != `{"error":"monitor not found"}` {
			t.Fatalf("unknown and foreign differ%s: %s / %s", q, unknown, foreign)
		}
	}
	// The owner still sees the other user's data only through their key.
	code, body := e.get(t, e.okey, fmt.Sprintf("/api/v1/monitors/%d/results", e.otherMon))
	if code != http.StatusOK {
		t.Fatalf("owner: %d %s", code, body)
	}

	// A storage error on the ownership lookup is a 500.
	h := NewMonitorHandler(&uptimeLookupErrStore{}, &config.Config{})
	rec := httptest.NewRecorder()
	h.Results(rec, userReq(http.MethodGet, "/api/v1/monitors/1/results?day=2026-02-03", 42, "", "id", "1"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("storage error: %d %s", rec.Code, rec.Body.String())
	}

	// The monitor deleted between the ownership lookup and the listing: 404.
	h = NewMonitorHandler(&resultsGoneStore{}, &config.Config{})
	for _, q := range []string{"", "?day=2026-02-03"} {
		rec = httptest.NewRecorder()
		h.Results(rec, userReq(http.MethodGet, "/api/v1/monitors/1/results"+q, 42, "", "id", "1"))
		if rec.Code != http.StatusNotFound || strings.TrimSpace(rec.Body.String()) != `{"error":"monitor not found"}` {
			t.Fatalf("deleted meanwhile%s: %d %s", q, rec.Code, rec.Body.String())
		}
	}
}

// resultsGoneStore finds the monitor, then lists nothing: it was deleted.
type resultsGoneStore struct{ store.APIStore }

func (resultsGoneStore) GetMonitor(context.Context, int64, int64) (*model.Monitor, error) {
	return &model.Monitor{ID: 1, UserID: 42}, nil
}

func (resultsGoneStore) ListCheckResults(context.Context, int64, int64, *time.Time, int, int) ([]model.CheckResult, int, error) {
	return nil, 0, store.ErrMonitorNotFound
}
