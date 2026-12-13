package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// Alert log queries for the per-contact email cap (MAX_ALERT_EMAILS_PER_HOUR):
// counting the alert emails sent to a contact, and the deferred alerts that
// wait for a summary email. Migration 009 adds the columns and indexes.

// DeferredContact is a contact with deferred alerts, and when the oldest of
// them was deferred.
type DeferredContact struct {
	ContactID int64
	Oldest    time.Time
}

// DeferredMonitor is what a summary email says about one monitor: its
// state now, read from the monitor itself when the summary is built, and
// how many alerts were deferred and when. The state never comes from the
// deferred rows: their order (ids, times) is the order they were written,
// which is not always the order of the events (a row queued for the log
// writer can be written after a later event was emailed).
type DeferredMonitor struct {
	MonitorID int64
	Count     int       // deferred alerts for this monitor
	First     time.Time // when the first of them was deferred
	Last      time.Time // when the latest was deferred
	Exists    bool      // false: the monitor was deleted (fields below empty)
	Name      string
	Target    string
	Enabled   bool   // false: paused, Status is the state when it was paused
	Status    string // monitors.status now ("up", "down", "unknown", ...)
	Message   string // message of its latest check result ("" if none)
}

// DeferredBatch is the content of one summary email for a contact.
type DeferredBatch struct {
	// Contact is the contact as it is now; nil if it no longer exists.
	Contact *model.AlertContact
	// Monitors are at most the requested number of monitors with deferred
	// alerts, the one deferred first first.
	Monitors []DeferredMonitor
	// MaxID is the highest alert_log id covered by Monitors: alerts deferred
	// after the batch was read have higher ids and stay pending.
	MaxID int64
	// More is the number of other monitors with deferred alerts, left for a
	// later summary.
	More int
}

// CountAlertEmailsSentSince returns how many alert emails (channel 'email',
// status 'sent') the alert log records for the contact after since
// (exclusive), and when the oldest of them was sent (zero when none). Rows
// of the contact while it was a webhook or Slack contact do not count. It
// reads the (alert_contact_id, sent_at) index.
func (s *SQLiteStore) CountAlertEmailsSentSince(ctx context.Context, contactID int64, since time.Time) (int, time.Time, error) {
	var n int
	var oldest sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), MIN(sent_at) FROM alert_log
		WHERE alert_contact_id = ? AND sent_at > ? AND status = ? AND channel = 'email'`,
		contactID, since.UTC().Format(timeFormat), model.AlertStatusSent,
	).Scan(&n, &oldest)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("count alert emails sent: %w", err)
	}
	var t time.Time
	if oldest.Valid {
		t, _ = time.Parse(timeFormat, oldest.String)
	}
	return n, t, nil
}

// HasDeferredAlerts reports whether the contact has deferred alerts (read
// from the partial index idx_alert_log_deferred).
func (s *SQLiteStore) HasDeferredAlerts(ctx context.Context, contactID int64) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM alert_log WHERE alert_contact_id = ? AND status = 'deferred' LIMIT 1`, contactID,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check deferred alerts: %w", err)
	}
	return true, nil
}

// ListDeferredAlertContacts returns the contacts with deferred alerts and
// when each one's oldest deferred alert was recorded, by contact id.
func (s *SQLiteStore) ListDeferredAlertContacts(ctx context.Context) ([]DeferredContact, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT alert_contact_id, MIN(sent_at) FROM alert_log
		WHERE status = 'deferred' GROUP BY alert_contact_id ORDER BY alert_contact_id`)
	if err != nil {
		return nil, fmt.Errorf("list deferred alert contacts: %w", err)
	}
	defer rows.Close()
	var out []DeferredContact
	for rows.Next() {
		var dc DeferredContact
		var oldest string
		if err := rows.Scan(&dc.ContactID, &oldest); err != nil {
			return nil, fmt.Errorf("list deferred alert contacts: %w", err)
		}
		dc.Oldest, _ = time.Parse(timeFormat, oldest)
		out = append(out, dc)
	}
	return out, rows.Err()
}

// GetDeferredAlerts reads the next summary for a contact: the contact, and
// at most maxMonitors monitors with deferred alerts (one entry per monitor,
// however many alerts it has, the monitor deferred first first, so one noisy
// monitor takes one entry and cannot push others out), with the count, time
// span and latest state of each.
func (s *SQLiteStore) GetDeferredAlerts(ctx context.Context, contactID int64, maxMonitors int) (*DeferredBatch, error) {
	b := &DeferredBatch{}
	var c model.AlertContact
	var verified int
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, type, value, name, verified, created_at FROM alert_contacts WHERE id = ?`, contactID,
	).Scan(&c.ID, &c.UserID, &c.Type, &c.Value, &c.Name, &verified, &created)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, fmt.Errorf("read contact: %w", err)
	default:
		c.Verified = verified == 1
		c.CreatedAt, _ = time.Parse(timeFormat, created)
		b.Contact = &c
	}

	var total int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT monitor_id) FROM alert_log WHERE alert_contact_id = ? AND status = 'deferred'`, contactID,
	).Scan(&total); err != nil {
		return nil, fmt.Errorf("count deferred monitors: %w", err)
	}

	// One statement: the monitor's row and its latest check result (index
	// idx_check_results_checked_at) are read with the deferred rows. Only
	// the contact owner's monitors are joined: an alert_log row linking a
	// contact to another account's monitor would show as a deleted monitor,
	// never with that monitor's name or state.
	owner := int64(-1)
	if b.Contact != nil {
		owner = b.Contact.UserID
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT g.monitor_id, g.n, g.first, g.last, g.max_id,
			m.id IS NOT NULL, COALESCE(m.name, ''), COALESCE(m.target, ''),
			COALESCE(m.enabled, 0), COALESCE(m.status, ''),
			COALESCE((SELECT c.message FROM check_results c WHERE c.monitor_id = g.monitor_id
				ORDER BY c.checked_at DESC LIMIT 1), '')
		FROM (SELECT monitor_id, COUNT(*) AS n, MIN(sent_at) AS first, MAX(sent_at) AS last,
				MIN(id) AS min_id, MAX(id) AS max_id
			FROM alert_log WHERE alert_contact_id = ? AND status = 'deferred'
			GROUP BY monitor_id) g
		LEFT JOIN monitors m ON m.id = g.monitor_id AND m.user_id = ?
		ORDER BY g.min_id
		LIMIT ?`, contactID, owner, maxMonitors)
	if err != nil {
		return nil, fmt.Errorf("read deferred alerts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var m DeferredMonitor
		var first, last string
		var maxID int64
		if err := rows.Scan(&m.MonitorID, &m.Count, &first, &last, &maxID,
			&m.Exists, &m.Name, &m.Target, &m.Enabled, &m.Status, &m.Message); err != nil {
			return nil, fmt.Errorf("read deferred alerts: %w", err)
		}
		m.First, _ = time.Parse(timeFormat, first)
		m.Last, _ = time.Parse(timeFormat, last)
		b.MaxID = max(b.MaxID, maxID)
		b.Monitors = append(b.Monitors, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read deferred alerts: %w", err)
	}
	b.More = total - len(b.Monitors)
	return b, nil
}

// ResolveDeferredAlerts gives the contact's deferred alerts with id <= maxID
// a final status and detail: those of the listed monitors, or of every
// monitor when monitorIDs is nil. Alerts deferred later (higher ids) stay
// pending. It returns the number of alerts updated.
func (s *SQLiteStore) ResolveDeferredAlerts(ctx context.Context, contactID int64, monitorIDs []int64, maxID int64, status, detail string) (int64, error) {
	if status == model.AlertStatusDeferred {
		return 0, errors.New("resolve deferred alerts: status must be final")
	}
	q := `UPDATE alert_log SET status = ?, detail = ?
		WHERE alert_contact_id = ? AND status = 'deferred' AND id <= ?`
	args := []any{status, detail, contactID, maxID}
	if monitorIDs != nil {
		if len(monitorIDs) == 0 {
			return 0, nil
		}
		q += " AND monitor_id IN (?" + strings.Repeat(", ?", len(monitorIDs)-1) + ")"
		for _, id := range monitorIDs {
			args = append(args, id)
		}
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, fmt.Errorf("resolve deferred alerts: %w", err)
	}
	return res.RowsAffected()
}

// ExpireDeferredAlerts gives every deferred alert recorded before the given
// time the status failed with the given detail (delivery given up), for all
// contacts, and returns how many it updated. It reads the partial index
// idx_alert_log_deferred.
func (s *SQLiteStore) ExpireDeferredAlerts(ctx context.Context, before time.Time, detail string) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE alert_log SET status = ?, detail = ? WHERE status = 'deferred' AND sent_at < ?`,
		model.AlertStatusFailed, detail, before.UTC().Format(timeFormat))
	if err != nil {
		return 0, fmt.Errorf("expire deferred alerts: %w", err)
	}
	return res.RowsAffected()
}
