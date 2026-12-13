package store

import (
	"context"
	"errors"
	"time"

	"github.com/getpong/pong-backend-go/internal/model"
)

// ErrTooManyUnverified is returned by CreateAlertContact and
// UpdateAlertContact when the user already holds the maximum number of
// unverified email contacts.
var ErrTooManyUnverified = errors.New("too many unverified email contacts")

// CheckerStore is consumed by the scheduler and checker to read due monitors
// and persist check results. Extracting this interface allows swapping the
// storage backend (e.g. PostgreSQL) without changing the checker package.
type CheckerStore interface {
	// GetDueMonitors returns enabled monitors whose next check is due, the
	// longest-waiting first (never checked, then oldest last_checked_at).
	// limit <= 0 means no limit. AlertContactIDs is not populated.
	GetDueMonitors(ctx context.Context, limit int) ([]model.Monitor, error)
	// MarkMonitorChecked sets only last_checked_at (never moving it
	// backwards). The scheduler calls it when it hands a monitor to a worker,
	// so the monitor is not due again while the check runs. It must not touch
	// status or consecutive_fails, which may be written concurrently by the
	// heartbeat ping handler or a finishing check.
	MarkMonitorChecked(ctx context.Context, id int64, at time.Time) error
	InsertCheckResult(ctx context.Context, cr *model.CheckResult) error
	IncrementConsecutiveFails(ctx context.Context, monitorID int64) (int, error)
	ResetConsecutiveFails(ctx context.Context, monitorID int64) error
	UpdateSSLExpiry(ctx context.Context, monitorID int64, expiryAt time.Time) error
	DecryptMonitorAuth(m *model.Monitor) (string, error)
	// SaveCheckResult persists a check result and updates the monitor's
	// status, consecutive_fails and last_checked_at atomically. decide is
	// called inside the transaction with the monitor's current state (not the
	// snapshot the check was dispatched from) and returns the state to write.
	// If decide returns Discard, nothing is written and SaveCheckResult
	// returns nil. The returned values are those decide was called with and
	// returned; they are only meaningful when err is nil. decide must not
	// call the store: it runs while the transaction holds a pooled
	// connection (and the write lock), so a store call from it could wait
	// for a second connection forever.
	SaveCheckResult(ctx context.Context, monitorID int64, result *model.CheckResult, decide func(cur MonitorCheckState) CheckStateUpdate) (MonitorCheckState, CheckStateUpdate, error)
}

// MonitorCheckState is the part of a monitor's row that changes as checks
// and heartbeat pings are recorded.
type MonitorCheckState struct {
	Status            string
	ConsecutiveFails  int
	HeartbeatLastPing *time.Time
}

// CheckStateUpdate is the monitor state to write together with a check
// result.
type CheckStateUpdate struct {
	Status           string
	ConsecutiveFails int
	// Discard drops the check result entirely (e.g. a heartbeat "down" that
	// a newer ping has already superseded).
	Discard bool
}

// AlerterStore is consumed by the alerter to fetch contacts and log alerts.
type AlerterStore interface {
	GetAlertContactsForMonitor(ctx context.Context, monitorID int64) ([]model.AlertContact, error)
	InsertAlertLog(ctx context.Context, al *model.AlertLog) error
	// Email cap (see alertlog.go): alert emails sent to a contact in a
	// window, and the deferred alerts that wait for a summary email.
	CountAlertEmailsSentSince(ctx context.Context, contactID int64, since time.Time) (int, time.Time, error)
	HasDeferredAlerts(ctx context.Context, contactID int64) (bool, error)
	ListDeferredAlertContacts(ctx context.Context) ([]DeferredContact, error)
	GetDeferredAlerts(ctx context.Context, contactID int64, maxMonitors int) (*DeferredBatch, error)
	ResolveDeferredAlerts(ctx context.Context, contactID int64, monitorIDs []int64, maxID int64, status, detail string) (int64, error)
	ExpireDeferredAlerts(ctx context.Context, before time.Time, detail string) (int64, error)
}

// PrunerStore is consumed by the pruner to delete old data. The methods
// delete rows older than retentionDays in short batches so that concurrent
// writers are not blocked, stop when ctx is done (returning ctx's error), and
// return the number of rows deleted, also when they stop early; a later call
// finishes the job.
type PrunerStore interface {
	PruneCheckResults(ctx context.Context, retentionDays int) (int64, error)
	PruneAlertLogs(ctx context.Context, retentionDays int) (int64, error)
	// PruneDailyUptime deletes daily uptime rows older than
	// max(retentionDays, DailyUptimeMinKeepDays) days: the rollup outlives
	// the raw check results it was built from, up to the longest timeline
	// the API serves.
	PruneDailyUptime(ctx context.Context, retentionDays int) (int64, error)
}

// DailyUptimeMinKeepDays is the shortest time daily uptime rows are kept,
// whatever RETENTION_DAYS says: the longest timeline the API serves is 365
// days (today and the 364 before), plus a spare day.
const DailyUptimeMinKeepDays = 366

// MonitorDailyUptime is the daily uptime timeline of one monitor.
type MonitorDailyUptime struct {
	MonitorID int64               `json:"monitor_id"`
	Daily     []model.DailyUptime `json:"daily"`
}

// ErrMonitorNotFound is returned by GetDailyUptimeForUser when a requested
// monitor does not exist or belongs to another user, and by the heartbeat
// lookups when no heartbeat monitor holds the token.
var ErrMonitorNotFound = errors.New("monitor not found")

// ErrPlanLimit is returned by the *WithinLimit methods when the write would
// take the user past a plan limit (checked in the same statement).
var ErrPlanLimit = errors.New("plan limit reached")

// ErrTooManyDailyEntries is returned by GetDailyUptimeForUser when the
// answer would hold more day entries (monitors x days) than allowed.
var ErrTooManyDailyEntries = errors.New("too many daily uptime entries")

// APIStore is consumed by the API handlers and middleware. It covers all
// CRUD operations exposed through the REST API.
type APIStore interface {
	// Users
	EnsureUser(ctx context.Context, oauthSub string, email string) (int64, error)
	GetUserByID(ctx context.Context, id int64) (*model.User, error)
	GetUserIDByAPIKey(ctx context.Context, key string) (int64, error)
	IsAdmin(ctx context.Context, userID int64) (bool, error)
	GetUserPlan(ctx context.Context, userID int64) (string, error)

	// Admin
	ListUsers(ctx context.Context) ([]model.User, error)
	SetUserPlan(ctx context.Context, userID int64, plan string) error
	// SetUserPlanMinInterval is SetUserPlan that, in the same transaction,
	// raises to minInterval the interval of the user's monitors below it,
	// and returns how many were raised.
	SetUserPlanMinInterval(ctx context.Context, userID int64, plan string, minInterval int) (int64, error)
	UserStats(ctx context.Context) (map[string]int64, error)
	ListWaitlist(ctx context.Context) ([]map[string]string, error)

	// Monitors
	ListMonitors(ctx context.Context, userID int64) ([]model.Monitor, error)
	GetMonitor(ctx context.Context, id, userID int64) (*model.Monitor, error)
	CreateMonitor(ctx context.Context, m *model.Monitor) (*model.Monitor, error)
	UpdateMonitor(ctx context.Context, m *model.Monitor) error
	DeleteMonitor(ctx context.Context, id, userID int64) error
	SetMonitorEnabled(ctx context.Context, id, userID int64, enabled bool) error
	ResetLastChecked(ctx context.Context, id, userID int64) error
	ResetMonitorHistory(ctx context.Context, id, userID int64) error
	CountMonitors(ctx context.Context, userID int64) (int, error)
	// CreateMonitorWithinLimit is CreateMonitor refused with ErrPlanLimit
	// when the user already has maxMonitors monitors (paused ones included;
	// maxMonitors < 0: no limit), checked by the insert itself.
	CreateMonitorWithinLimit(ctx context.Context, m *model.Monitor, maxMonitors int) (*model.Monitor, error)
	// ResumeMonitorWithinLimit enables a monitor, refused with ErrPlanLimit
	// when it is paused and the user already has maxEnabled enabled monitors
	// (maxEnabled < 0: no limit), checked by the update itself.
	// sql.ErrNoRows when the monitor is not the user's.
	ResumeMonitorWithinLimit(ctx context.Context, id, userID int64, maxEnabled int) error

	// Check results & uptime
	// ListCheckResults returns a page of the monitor's check results, the
	// newest first, and the number of results matched; with a non-nil day,
	// only those of its UTC date (the daily_uptime day). It returns
	// ErrMonitorNotFound when the monitor is not the user's.
	ListCheckResults(ctx context.Context, monitorID, userID int64, day *time.Time, limit, offset int) ([]model.CheckResult, int, error)
	GetUptimePercentage(ctx context.Context, monitorID, userID int64, hours int) (float64, error)
	// GetDailyUptime returns one entry per UTC day, the oldest first, from
	// days-1 days ago to today, read from the daily_uptime rollup. It does
	// not check ownership.
	GetDailyUptime(ctx context.Context, monitorID int64, days int) ([]model.DailyUptime, error)
	// GetDailyUptimeForUser returns the timelines (as GetDailyUptime) of the
	// user's monitors, ordered by monitor id, in one query: all of them when
	// monitorIDs is nil, otherwise exactly those (duplicates ignored), or
	// ErrMonitorNotFound if any of them is not the user's. With maxEntries >
	// 0 it returns ErrTooManyDailyEntries, without building the answer, when
	// monitors x days would exceed maxEntries.
	GetDailyUptimeForUser(ctx context.Context, userID int64, monitorIDs []int64, days, maxEntries int) ([]MonitorDailyUptime, error)

	// Heartbeat. Both return ErrMonitorNotFound when no heartbeat monitor
	// holds token; any other error is a storage failure (e.g. busy database).
	GetMonitorByHeartbeatToken(ctx context.Context, token string) (*model.Monitor, error)
	// RecordHeartbeatPing writes a ping (last ping time, status up, fails
	// reset, an "up" check result) in one transaction and returns the
	// monitor id.
	RecordHeartbeatPing(ctx context.Context, token string) (int64, error)

	// Alert contacts
	ListAlertContacts(ctx context.Context, userID int64) ([]model.AlertContact, error)
	GetAlertContact(ctx context.Context, id, userID int64) (*model.AlertContact, error)
	// CreateAlertContact inserts ac. A non-empty verifyToken (the stored
	// form of the token) makes an email contact unverified, with the token
	// bound to ac.Value; it is then refused with ErrTooManyUnverified when
	// maxUnverified > 0 and the user already has that many unverified email
	// contacts (checked in the same statement as the insert).
	CreateAlertContact(ctx context.Context, ac *model.AlertContact, verifyToken string, maxUnverified int) (*model.AlertContact, error)
	// UpdateAlertContact writes ac. A non-empty verifyToken replaces the
	// pending token, bound to ac.Value, under the same cap as
	// CreateAlertContact (not counting ac itself); verified=1 clears any
	// pending token; verified=0 without a token keeps the pending token
	// (e.g. a rename), which still verifies only the address it was issued
	// for.
	UpdateAlertContact(ctx context.Context, ac *model.AlertContact, verified int, verifyToken string, maxUnverified int) error
	DeleteAlertContact(ctx context.Context, id, userID int64) error
	// VerifyAlertContact marks verified the unverified email contact holding
	// token, only if its current address is the one the token was issued
	// for, and clears the token (single use).
	VerifyAlertContact(ctx context.Context, token string) error
	// ResendVerification stores a new token for an unverified email contact,
	// bound to its current address, and returns that address, in one
	// statement.
	ResendVerification(ctx context.Context, id, userID int64, token string) (string, error)
	CountAlertContacts(ctx context.Context, userID int64) (int, error)
	// CreateAlertContactWithinLimit is CreateAlertContact also refused, with
	// ErrPlanLimit, when the user already has maxContacts contacts
	// (maxContacts < 0: no limit), checked by the insert itself.
	CreateAlertContactWithinLimit(ctx context.Context, ac *model.AlertContact, verifyToken string, maxUnverified, maxContacts int) (*model.AlertContact, error)
	VerifyAlertContactOwnership(ctx context.Context, userID int64, contactIDs []int64) (bool, error)

	// Status pages
	ListStatusPages(ctx context.Context, userID int64) ([]model.StatusPage, error)
	GetStatusPage(ctx context.Context, id, userID int64) (*model.StatusPage, error)
	CreateStatusPage(ctx context.Context, sp *model.StatusPage) (*model.StatusPage, error)
	UpdateStatusPage(ctx context.Context, sp *model.StatusPage) error
	DeleteStatusPage(ctx context.Context, id, userID int64) error
	GetStatusPageByToken(ctx context.Context, token string) (*model.StatusPage, error)
	GetStatusPageMonitors(ctx context.Context, statusPageID int64) ([]model.Monitor, error)
	VerifyMonitorOwnership(ctx context.Context, userID int64, monitorIDs []int64) (bool, error)

	// API keys
	ListAPIKeys(ctx context.Context, userID int64) ([]model.APIKey, error)
	CreateAPIKey(ctx context.Context, userID int64, name, prefix, keyHash string) (*model.APIKey, error)
	DeleteAPIKey(ctx context.Context, id, userID int64) error

	// Waitlist
	AddToWaitlist(ctx context.Context, email string) error
}
