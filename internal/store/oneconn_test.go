package store

import (
	"context"
	"errors"

	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// TestEveryStoreMethodWorksWithOneConnection calls every exported method of
// SQLiteStore on a pool of a single connection, with data that makes every
// loop iterate at least twice. A method that holds a connection (an open
// cursor, a transaction, a Conn) while asking the pool for another one
// deadlocks a bounded pool under concurrency; with one connection it blocks
// at once. Each call gets its own deadline, so such a method fails here
// within seconds, naming the method, instead of hanging the test.
//
// The test also fails when an exported method has no step below: add one
// when adding a method. It covers only the code paths its data exercises,
// not every branch: a method whose queries depend on the data (a status, a
// match or no match, an error path) needs data or extra steps here that
// take each of those paths.
func TestEveryStoreMethodWorksWithOneConnection(t *testing.T) {
	const callTimeout = 3 * time.Second
	s, err := NewSQLiteWithOptions(filepath.Join(t.TempDir(), "one.db"), "", Options{MaxOpenConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	hung := false
	t.Cleanup(func() {
		if !hung { // Close waits for in-flight queries: skip it after a hang.
			s.Close()
		}
	})
	s.pruneWindow = 50 // several prune windows
	s.pruneMinPause = time.Microsecond
	migrations := filepath.Join("..", "..", "migrations")

	var (
		uid, uid2      int64
		mons           []int64
		contacts       []int64
		pendingContact int64
		pages          []int64
		pageToken      string
		keys           []int64
		hbToken        = "hb-one-conn"
		apiKey         = "pong_onecon" + strings.Repeat("b", 32)
		bootstrapKey   = "pong_" + strings.Repeat("0123456789abcdef", 3)
		monitor        *model.Monitor
		statusPage     *model.StatusPage
		now            = time.Now().UTC()
		oldEnough      = now.AddDate(0, 0, -100)
	)

	type step struct {
		method string
		call   func(ctx context.Context) error
	}
	// expectErr turns an expected failure (not found, refused) into success.
	// A call that hit its deadline is still reported as blocked below.
	expectErr := func(err error) error {
		if err == nil {
			return fmt.Errorf("expected an error")
		}
		return nil
	}
	expect := func(cond bool, format string, args ...any) error {
		if !cond {
			return fmt.Errorf(format, args...)
		}
		return nil
	}
	steps := []step{
		{"Migrate", func(context.Context) error { return s.Migrate(migrations) }},
		{"EnsureUser", func(ctx context.Context) (err error) {
			if uid, err = s.EnsureUser(ctx, "auth0|one", "one@example.com"); err != nil {
				return err
			}
			uid2, err = s.EnsureUser(ctx, "auth0|two", "two@example.com")
			return err
		}},
		{"ApplyBootstrapAdminKey", func(ctx context.Context) error {
			_, err := s.ApplyBootstrapAdminKey(ctx, bootstrapKey, true)
			return err
		}},
		{"BootstrapAdminKey", func(ctx context.Context) error { return s.BootstrapAdminKey(ctx, bootstrapKey, true) }},
		{"CreateAlertContact", func(ctx context.Context) error {
			for i := 0; i < 2; i++ {
				ac, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: uid, Type: "webhook", Value: fmt.Sprintf("https://example.com/%d", i), Name: "w"}, "", 10)
				if err != nil {
					return err
				}
				contacts = append(contacts, ac.ID)
			}
			ac, err := s.CreateAlertContact(ctx, &model.AlertContact{UserID: uid, Type: "email", Value: "pending@example.com", Name: "e"}, "tok-1", 10)
			if err != nil {
				return err
			}
			pendingContact = ac.ID
			return nil
		}},
		{"CreateMonitor", func(ctx context.Context) error {
			for i := 0; i < 3; i++ {
				m := &model.Monitor{UserID: uid, Name: fmt.Sprint("m", i), Type: "http", Target: "https://example.com/",
					IntervalSecs: 60, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true, AlertContactIDs: contacts}
				if i == 2 {
					m.Type, m.Target, m.HeartbeatToken = "heartbeat", "", hbToken
				}
				created, err := s.CreateMonitor(ctx, m)
				if err != nil {
					return err
				}
				mons = append(mons, created.ID)
			}
			return nil
		}},
		{"GetMonitor", func(ctx context.Context) (err error) {
			monitor, err = s.GetMonitor(ctx, mons[0], uid)
			return err
		}},
		{"UpdateMonitor", func(ctx context.Context) error {
			monitor.Name = "renamed"
			monitor.AlertContactIDs = contacts
			return s.UpdateMonitor(ctx, monitor)
		}},
		{"ListMonitors", func(ctx context.Context) error {
			ms, err := s.ListMonitors(ctx, uid)
			if err != nil {
				return err
			}
			return expect(len(ms) == 3 && len(ms[0].AlertContactIDs) == 2, "monitors %+v", ms)
		}},
		{"GetDueMonitors", func(ctx context.Context) error {
			ms, err := s.GetDueMonitors(ctx, 0)
			if err != nil {
				return err
			}
			return expect(len(ms) >= 2, "%d due", len(ms))
		}},
		{"CountMonitors", func(ctx context.Context) error { _, err := s.CountMonitors(ctx, uid); return err }},
		{"CountAlertContacts", func(ctx context.Context) error { _, err := s.CountAlertContacts(ctx, uid); return err }},
		{"GetUserPlan", func(ctx context.Context) error { _, err := s.GetUserPlan(ctx, uid); return err }},
		{"SetUserPlan", func(ctx context.Context) error { return s.SetUserPlan(ctx, uid2, "pro") }},
		// Plan limits, on uid2 so uid's data stays as the steps below expect.
		{"CreateMonitorWithinLimit", func(ctx context.Context) error {
			m := &model.Monitor{UserID: uid2, Name: "lim", Type: "http", Target: "https://example.com/",
				IntervalSecs: 10, TimeoutSecs: 5, ConfirmationCount: 1, Enabled: true}
			if _, err := s.CreateMonitorWithinLimit(ctx, m, 1); err != nil {
				return err
			}
			_, err := s.CreateMonitorWithinLimit(ctx, m, 1)
			return expect(errors.Is(err, ErrPlanLimit), "second create: %v", err)
		}},
		{"ResumeMonitorWithinLimit", func(ctx context.Context) error {
			ms, err := s.ListMonitors(ctx, uid2)
			if err != nil || len(ms) != 1 {
				return fmt.Errorf("list: %v %d", err, len(ms))
			}
			if err := s.SetMonitorEnabled(ctx, ms[0].ID, uid2, false); err != nil {
				return err
			}
			if err := s.ResumeMonitorWithinLimit(ctx, ms[0].ID, uid2, 0); !errors.Is(err, ErrPlanLimit) {
				return fmt.Errorf("resume over limit: %v", err)
			}
			if err := s.ResumeMonitorWithinLimit(ctx, ms[0].ID, uid, 1); err == nil {
				return fmt.Errorf("resumed another user's monitor")
			}
			return s.ResumeMonitorWithinLimit(ctx, ms[0].ID, uid2, 1)
		}},
		{"CreateAlertContactWithinLimit", func(ctx context.Context) error {
			ac := &model.AlertContact{UserID: uid2, Type: "webhook", Value: "https://example.com/lim", Name: "w"}
			if _, err := s.CreateAlertContactWithinLimit(ctx, ac, "", 10, 1); err != nil {
				return err
			}
			_, err := s.CreateAlertContactWithinLimit(ctx, &model.AlertContact{UserID: uid2, Type: "email", Value: "lim@example.com"}, "tok-lim", 10, 1)
			return expect(errors.Is(err, ErrPlanLimit), "second contact: %v", err)
		}},
		{"SetUserPlanMinInterval", func(ctx context.Context) error {
			n, err := s.SetUserPlanMinInterval(ctx, uid2, "free", 300)
			return expect(err == nil && n == 1, "raised %d: %v", n, err)
		}},
		{"GetUserByID", func(ctx context.Context) error { _, err := s.GetUserByID(ctx, uid); return err }},
		{"IsAdmin", func(ctx context.Context) error { _, err := s.IsAdmin(ctx, uid); return err }},
		{"ListUsers", func(ctx context.Context) error {
			us, err := s.ListUsers(ctx)
			if err != nil {
				return err
			}
			return expect(len(us) >= 2, "%d users", len(us))
		}},
		{"UserStats", func(ctx context.Context) error { _, err := s.UserStats(ctx); return err }},
		{"AddToWaitlist", func(ctx context.Context) error {
			if err := s.AddToWaitlist(ctx, "w1@example.com"); err != nil {
				return err
			}
			return s.AddToWaitlist(ctx, "w2@example.com")
		}},
		{"ListWaitlist", func(ctx context.Context) error {
			w, err := s.ListWaitlist(ctx)
			if err != nil {
				return err
			}
			return expect(len(w) == 2, "waitlist %v", w)
		}},
		{"VerifyAlertContactOwnership", func(ctx context.Context) error {
			ok, err := s.VerifyAlertContactOwnership(ctx, uid, contacts)
			if err != nil {
				return err
			}
			return expect(ok, "not owned")
		}},
		{"VerifyMonitorOwnership", func(ctx context.Context) error {
			ok, err := s.VerifyMonitorOwnership(ctx, uid, mons)
			if err != nil {
				return err
			}
			return expect(ok, "not owned")
		}},
		{"CreateStatusPage", func(ctx context.Context) error {
			for i := 0; i < 2; i++ {
				sp, err := s.CreateStatusPage(ctx, &model.StatusPage{UserID: uid, Name: fmt.Sprint("p", i), MonitorIDs: mons})
				if err != nil {
					return err
				}
				pages = append(pages, sp.ID)
				pageToken = sp.Token
			}
			return nil
		}},
		{"GetStatusPage", func(ctx context.Context) (err error) {
			statusPage, err = s.GetStatusPage(ctx, pages[0], uid)
			return err
		}},
		{"GetStatusPageByToken", func(ctx context.Context) error { _, err := s.GetStatusPageByToken(ctx, pageToken); return err }},
		{"GetStatusPageByToken", func(ctx context.Context) error {
			_, err := s.GetStatusPageByToken(ctx, "unknown")
			return expectErr(err)
		}},
		{"UpdateStatusPage", func(ctx context.Context) error {
			statusPage.Name = "renamed"
			statusPage.MonitorIDs = mons[:2]
			return s.UpdateStatusPage(ctx, statusPage)
		}},
		{"ListStatusPages", func(ctx context.Context) error {
			ps, err := s.ListStatusPages(ctx, uid)
			if err != nil {
				return err
			}
			return expect(len(ps) == 2 && len(ps[1].MonitorIDs) == 3, "pages %+v", ps)
		}},
		{"GetStatusPageMonitors", func(ctx context.Context) error {
			ms, err := s.GetStatusPageMonitors(ctx, pages[1])
			if err != nil {
				return err
			}
			return expect(len(ms) == 3, "%d monitors", len(ms))
		}},
		{"MarkMonitorChecked", func(ctx context.Context) error { return s.MarkMonitorChecked(ctx, mons[0], now) }},
		{"UpdateMonitorStatus", func(ctx context.Context) error { return s.UpdateMonitorStatus(ctx, mons[0], "up", now) }},
		{"IncrementConsecutiveFails", func(ctx context.Context) error { _, err := s.IncrementConsecutiveFails(ctx, mons[0]); return err }},
		{"ResetConsecutiveFails", func(ctx context.Context) error { return s.ResetConsecutiveFails(ctx, mons[0]) }},
		{"UpdateSSLExpiry", func(ctx context.Context) error { return s.UpdateSSLExpiry(ctx, mons[0], now.Add(time.Hour)) }},
		{"DecryptMonitorAuth", func(context.Context) error { _, err := s.DecryptMonitorAuth(monitor); return err }},
		{"UpdateHeartbeatPing", func(ctx context.Context) error { _, err := s.UpdateHeartbeatPing(ctx, hbToken); return err }},
		{"GetMonitorByHeartbeatToken", func(ctx context.Context) error { _, err := s.GetMonitorByHeartbeatToken(ctx, hbToken); return err }},
		{"InsertCheckResult", func(ctx context.Context) error {
			for i := 0; i < 120; i++ {
				at := now.Add(-time.Duration(i) * time.Minute)
				if i%2 == 0 {
					at = oldEnough.Add(-time.Duration(i) * time.Minute)
				}
				status, code := "up", 200
				if i%3 == 1 {
					status, code = "down", 503
				}
				if err := s.InsertCheckResult(ctx, &model.CheckResult{MonitorID: mons[i%2], Status: status, StatusCode: code,
					Message: "m", Region: "default", CheckedAt: at}); err != nil {
					return err
				}
			}
			return nil
		}},
		{"SaveCheckResult", func(ctx context.Context) error {
			_, _, err := s.SaveCheckResult(ctx, mons[0], &model.CheckResult{MonitorID: mons[0], Status: "up", Region: "default", CheckedAt: now},
				func(cur MonitorCheckState) CheckStateUpdate { return CheckStateUpdate{Status: "up"} })
			return err
		}},
		{"ListCheckResults", func(ctx context.Context) error {
			rs, _, err := s.ListCheckResults(ctx, mons[0], uid, nil, 10, 0)
			if err != nil {
				return err
			}
			return expect(len(rs) == 10, "%d results", len(rs))
		}},
		{"ListCheckResults", func(ctx context.Context) error { // second page, then another user's monitor
			if _, _, err := s.ListCheckResults(ctx, mons[1], uid, nil, 5, 5); err != nil {
				return err
			}
			_, _, err := s.ListCheckResults(ctx, mons[0], uid2, nil, 10, 0)
			return expectErr(err)
		}},
		{"ListCheckResults", func(ctx context.Context) error { // one day, then a day without results
			day := now.UTC()
			rs, total, err := s.ListCheckResults(ctx, mons[1], uid, &day, 5, 0)
			if err != nil {
				return err
			}
			if err := expect(total > 0 && len(rs) > 0, "day %s: %d of %d", day.Format(DayFormat), len(rs), total); err != nil {
				return err
			}
			empty := time.Date(2001, 2, 3, 0, 0, 0, 0, time.UTC)
			rs, total, err = s.ListCheckResults(ctx, mons[1], uid, &empty, 5, 0)
			if err != nil {
				return err
			}
			return expect(total == 0 && len(rs) == 0, "empty day: %d of %d", len(rs), total)
		}},
		{"SaveCheckResult", func(ctx context.Context) error { // a failure, then a discarded result
			down := &model.CheckResult{MonitorID: mons[1], Status: "down", StatusCode: 500, Message: "x", Region: "default", CheckedAt: now}
			if _, _, err := s.SaveCheckResult(ctx, mons[1], down,
				func(cur MonitorCheckState) CheckStateUpdate {
					return CheckStateUpdate{Status: "down", ConsecutiveFails: 1}
				}); err != nil {
				return err
			}
			_, _, err := s.SaveCheckResult(ctx, mons[1], down,
				func(cur MonitorCheckState) CheckStateUpdate { return CheckStateUpdate{Discard: true} })
			return err
		}},
		{"GetMonitor", func(ctx context.Context) error { _, err := s.GetMonitor(ctx, mons[0], uid2); return expectErr(err) }},
		{"GetUptimePercentage", func(ctx context.Context) error { _, err := s.GetUptimePercentage(ctx, mons[0], uid, 24); return err }},
		{"GetUptimePercentage", func(ctx context.Context) error { _, err := s.GetUptimePercentage(ctx, mons[2], uid, 24); return err }}, // no results
		// 90 days: raw rows of the first day + rollup rows.
		{"GetUptimePercentage", func(ctx context.Context) error { _, err := s.GetUptimePercentage(ctx, mons[0], uid, 24*90); return err }},
		{"GetDailyUptime", func(ctx context.Context) error { _, err := s.GetDailyUptime(ctx, mons[0], 7); return err }},
		{"GetDailyUptimeForUser", func(ctx context.Context) error { // all monitors: with and without rollup rows
			all, err := s.GetDailyUptimeForUser(ctx, uid, nil, 7, 0)
			if err != nil {
				return err
			}
			checks := func(m MonitorDailyUptime) (n int) {
				for _, d := range m.Daily {
					n += d.TotalChecks
				}
				return n
			}
			return expect(len(all) == 3 && len(all[0].Daily) == 7 && checks(all[0]) > 0 && checks(all[2]) == 0,
				"timelines %+v", all)
		}},
		{"GetDailyUptimeForUser", func(ctx context.Context) error { // listed, then another user's
			some, err := s.GetDailyUptimeForUser(ctx, uid, mons[:2], 120, 0)
			if err != nil {
				return err
			}
			if err := expect(len(some) == 2 && len(some[1].Daily) == 120, "timelines %+v", some); err != nil {
				return err
			}
			_, err = s.GetDailyUptimeForUser(ctx, uid2, mons[:1], 7, 0)
			if err := expect(errors.Is(err, ErrMonitorNotFound), "another user's monitor: %v", err); err != nil {
				return err
			}
			// Over the entry bound: listed (no query), then all (stops mid-read).
			_, err = s.GetDailyUptimeForUser(ctx, uid, mons, 7, 20)
			if err := expect(errors.Is(err, ErrTooManyDailyEntries), "listed over the bound: %v", err); err != nil {
				return err
			}
			_, err = s.GetDailyUptimeForUser(ctx, uid, nil, 7, 20)
			return expect(errors.Is(err, ErrTooManyDailyEntries), "all over the bound: %v", err)
		}},
		{"RecordHeartbeatPing", func(ctx context.Context) error {
			if _, err := s.RecordHeartbeatPing(ctx, hbToken); err != nil {
				return err
			}
			_, err := s.RecordHeartbeatPing(ctx, "unknown")
			return expect(errors.Is(err, ErrMonitorNotFound), "unknown token: %v", err)
		}},
		{"GetAlertContactsForMonitor", func(ctx context.Context) error {
			acs, err := s.GetAlertContactsForMonitor(ctx, mons[0])
			if err != nil {
				return err
			}
			return expect(len(acs) == 2, "%d contacts", len(acs))
		}},
		{"InsertAlertLog", func(ctx context.Context) error {
			for i := 0; i < 4; i++ {
				at := now
				if i%2 == 0 {
					at = oldEnough
				}
				if err := s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: mons[i%2], AlertContactID: contacts[0], Type: "down", SentAt: at}); err != nil {
					return err
				}
			}
			return nil
		}},
		{"CountAlertEmailsSentSince", func(ctx context.Context) error {
			if err := s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: mons[0], AlertContactID: contacts[0], Type: "up", Status: model.AlertStatusSent, Channel: "email", SentAt: now}); err != nil {
				return err
			}
			n, _, err := s.CountAlertEmailsSentSince(ctx, contacts[0], now.Add(-time.Hour))
			if err != nil {
				return err
			}
			return expect(n == 1, "%d sent", n)
		}},
		{"HasDeferredAlerts", func(ctx context.Context) error {
			if has, err := s.HasDeferredAlerts(ctx, contacts[0]); err != nil || has {
				return expect(false, "before: %v %v", has, err)
			}
			for i := 0; i < 4; i++ { // two monitors, two alerts each
				if err := s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: mons[i%2], AlertContactID: contacts[0], Type: "down", Status: model.AlertStatusDeferred, Channel: "email", SentAt: now}); err != nil {
					return err
				}
			}
			has, err := s.HasDeferredAlerts(ctx, contacts[0])
			if err != nil {
				return err
			}
			return expect(has, "no deferred alerts")
		}},
		{"ListDeferredAlertContacts", func(ctx context.Context) error {
			dcs, err := s.ListDeferredAlertContacts(ctx)
			if err != nil {
				return err
			}
			return expect(len(dcs) == 1 && dcs[0].ContactID == contacts[0], "contacts %+v", dcs)
		}},
		{"GetDeferredAlerts", func(ctx context.Context) error {
			b, err := s.GetDeferredAlerts(ctx, contacts[0], 1)
			if err != nil {
				return err
			}
			if err := expect(b.Contact != nil && len(b.Monitors) == 1 && b.Monitors[0].Count == 2 && b.More == 1, "batch %+v", b); err != nil {
				return err
			}
			b, err = s.GetDeferredAlerts(ctx, contacts[0]+1000, 10) // no such contact
			if err != nil {
				return err
			}
			return expect(b.Contact == nil && len(b.Monitors) == 0, "batch %+v", b)
		}},
		{"ResolveDeferredAlerts", func(ctx context.Context) error {
			n, err := s.ResolveDeferredAlerts(ctx, contacts[0], mons[:2], 1<<62, model.AlertStatusSummarized, "test")
			if err != nil {
				return err
			}
			return expect(n == 4, "resolved %d", n)
		}},
		{"ExpireDeferredAlerts", func(ctx context.Context) error {
			if err := s.InsertAlertLog(ctx, &model.AlertLog{MonitorID: mons[0], AlertContactID: contacts[0], Type: "down", Status: model.AlertStatusDeferred, Channel: "email", SentAt: now.Add(-48 * time.Hour)}); err != nil {
				return err
			}
			n, err := s.ExpireDeferredAlerts(ctx, now.Add(-24*time.Hour), "given up")
			if err != nil {
				return err
			}
			return expect(n == 1, "expired %d", n)
		}},
		{"PruneCheckResults", func(ctx context.Context) error {
			n, err := s.PruneCheckResults(ctx, 90)
			if err != nil {
				return err
			}
			return expect(n == 60, "pruned %d", n)
		}},
		{"InsertCheckResult", func(ctx context.Context) error { // rollup rows past DailyUptimeMinKeepDays
			for _, mid := range mons[:2] {
				if err := s.InsertCheckResult(ctx, &model.CheckResult{MonitorID: mid, Status: "up", Region: "default",
					CheckedAt: now.AddDate(0, 0, -DailyUptimeMinKeepDays-10)}); err != nil {
					return err
				}
			}
			return nil
		}},
		{"PruneDailyUptime", func(ctx context.Context) error {
			n, err := s.PruneDailyUptime(ctx, 90)
			if err != nil {
				return err
			}
			return expect(n == 2, "pruned %d", n)
		}},
		{"PruneAlertLogs", func(ctx context.Context) error {
			n, err := s.PruneAlertLogs(ctx, 90)
			if err != nil {
				return err
			}
			return expect(n == 2, "pruned %d", n)
		}},
		{"Checkpoint", func(ctx context.Context) error { _, _, err := s.Checkpoint(ctx); return err }},
		{"RunCheckpoints", func(ctx context.Context) error {
			short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
			defer cancel()
			s.RunCheckpoints(short, 5*time.Millisecond)
			return nil
		}},
		{"ListAlertContacts", func(ctx context.Context) error {
			acs, err := s.ListAlertContacts(ctx, uid)
			if err != nil {
				return err
			}
			return expect(len(acs) == 3, "%d contacts", len(acs))
		}},
		{"GetAlertContact", func(ctx context.Context) error { _, err := s.GetAlertContact(ctx, contacts[0], uid); return err }},
		{"UpdateAlertContact", func(ctx context.Context) error {
			return s.UpdateAlertContact(ctx, &model.AlertContact{ID: contacts[1], UserID: uid, Type: "webhook", Value: "https://example.com/x", Name: "w"}, 1, "", 10)
		}},
		{"ResendVerification", func(ctx context.Context) error {
			_, err := s.ResendVerification(ctx, pendingContact, uid, "tok-2")
			return err
		}},
		{"VerifyAlertContact", func(ctx context.Context) error { return s.VerifyAlertContact(ctx, "tok-2") }},
		{"VerifyAlertContact", func(ctx context.Context) error { return expectErr(s.VerifyAlertContact(ctx, "unknown")) }},
		{"CreateAPIKey", func(ctx context.Context) error {
			// Same prefix twice, the matching one second: the lookup loop
			// iterates over both.
			for _, raw := range []string{apiKey[:8] + "other", apiKey} {
				k, err := s.CreateAPIKey(ctx, uid, "k", apiKey[:8], sha256Hex(raw))
				if err != nil {
					return err
				}
				keys = append(keys, k.ID)
			}
			return nil
		}},
		{"GetUserIDByAPIKey", func(ctx context.Context) error {
			got, err := s.GetUserIDByAPIKey(ctx, apiKey)
			if err != nil {
				return err
			}
			return expect(got == uid, "user %d", got)
		}},
		{"GetUserIDByAPIKey", func(ctx context.Context) error { // known prefix, wrong key; unknown prefix; too short
			for _, k := range []string{apiKey[:8] + "wrong", "pong_zzzzzzzzzzzz", "short"} {
				if _, err := s.GetUserIDByAPIKey(ctx, k); expectErr(err) != nil {
					return fmt.Errorf("%q: accepted", k)
				}
			}
			return nil
		}},
		{"ListAPIKeys", func(ctx context.Context) error {
			ks, err := s.ListAPIKeys(ctx, uid)
			if err != nil {
				return err
			}
			return expect(len(ks) == 2, "%d keys", len(ks))
		}},
		{"CountAdminNonBootstrapKeys", func(ctx context.Context) error {
			if _, err := s.db.ExecContext(ctx, "UPDATE users SET is_admin = 1"); err != nil {
				return err
			}
			_, err := s.CountAdminNonBootstrapKeys(ctx)
			return err
		}},
		{"ListOtherAdmins", func(ctx context.Context) error {
			as, err := s.ListOtherAdmins(ctx)
			if err != nil {
				return err
			}
			return expect(len(as) == 2, "admins %+v", as)
		}},
		{"PurgePublishedAPIKeys", func(ctx context.Context) error { _, err := s.PurgePublishedAPIKeys(ctx); return err }},
		{"RevokeBootstrapAdminKey", func(ctx context.Context) error { _, err := s.RevokeBootstrapAdminKey(ctx); return err }},
		{"DeleteAPIKey", func(ctx context.Context) error { return s.DeleteAPIKey(ctx, keys[0], uid) }},
		{"SetMonitorEnabled", func(ctx context.Context) error { return s.SetMonitorEnabled(ctx, mons[1], uid, false) }},
		{"ResetLastChecked", func(ctx context.Context) error { return s.ResetLastChecked(ctx, mons[1], uid) }},
		{"ResetMonitorHistory", func(ctx context.Context) error { return s.ResetMonitorHistory(ctx, mons[1], uid) }},
		{"DeleteStatusPage", func(ctx context.Context) error { return s.DeleteStatusPage(ctx, pages[0], uid) }},
		{"DeleteAlertContact", func(ctx context.Context) error { return s.DeleteAlertContact(ctx, contacts[1], uid) }},
		{"DeleteMonitor", func(ctx context.Context) error { return s.DeleteMonitor(ctx, mons[0], uid) }},
	}

	covered := map[string]bool{"Close": true, "DB": true} // not database work
	for _, st := range steps {
		covered[st.method] = true
	}
	var missing []string
	typ := reflect.TypeOf(s)
	for i := 0; i < typ.NumMethod(); i++ {
		if name := typ.Method(i).Name; !covered[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("no step for %v: add one to this test", missing)
	}

	for _, st := range steps {
		ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
		done := make(chan error, 1)
		go func() { done <- st.call(ctx) }()
		select {
		case err := <-done:
			deadlined := ctx.Err() != nil
			cancel()
			if deadlined {
				t.Fatalf("%s: still waiting when its %v deadline passed (err %v): it needs a second pooled connection while holding one",
					st.method, callTimeout, err)
			}
			if err != nil {
				t.Fatalf("%s: %v", st.method, err)
			}
		case <-time.After(callTimeout + 2*time.Second):
			cancel()
			hung = true
			t.Fatalf("%s: blocked past its deadline (ignores ctx while waiting for a second pooled connection?)", st.method)
		}
	}
}
