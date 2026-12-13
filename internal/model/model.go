package model

import "time"

type User struct {
	ID             int64     `json:"id"`
	OAuthSub       string    `json:"oauth_sub"`
	Email          string    `json:"email"`
	IsAdmin        bool      `json:"is_admin"`
	Plan           string    `json:"plan"`
	TotalMonitors  int       `json:"total_monitors,omitempty"`
	ActiveMonitors int       `json:"active_monitors,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type Monitor struct {
	ID                 int64      `json:"id"`
	UserID             int64      `json:"user_id"`
	Name               string     `json:"name"`
	Type               string     `json:"type"`
	Target             string     `json:"target"`
	IntervalSecs       int        `json:"interval_secs"`
	TimeoutSecs        int        `json:"timeout_secs"`
	Keyword            string     `json:"keyword,omitempty"`
	KeywordType        string     `json:"keyword_type,omitempty"`
	KeywordMatch       string     `json:"keyword_match,omitempty"`
	ExpectedStatus     int        `json:"expected_status,omitempty"`
	LatencyWarnMs      int        `json:"latency_warn_ms,omitempty"`
	ConfirmationCount  int        `json:"confirmation_count"`
	ConsecutiveFails   int        `json:"consecutive_fails"`
	HeartbeatToken     string     `json:"heartbeat_token,omitempty"`
	HeartbeatSecret    string     `json:"heartbeat_secret,omitempty"`
	HeartbeatLastPing  *time.Time `json:"heartbeat_last_ping,omitempty"`
	SSLWarnDays        int        `json:"ssl_warn_days,omitempty"`
	SSLExpiryAt        *time.Time `json:"ssl_expiry_at,omitempty"`
	Protocol           string     `json:"protocol,omitempty"`
	HttpAuthType       string     `json:"http_auth_type,omitempty"`
	HttpAuth           string     `json:"-"`
	HttpAuthConfigured bool       `json:"http_auth_configured,omitempty"`
	DnsRecordType      string     `json:"dns_record_type,omitempty"`
	DnsExpectedValue   string     `json:"dns_expected_value,omitempty"`
	DnsResolver        string     `json:"dns_resolver,omitempty"`
	Enabled            bool       `json:"enabled"`
	Status             string     `json:"status"`
	LastCheckedAt      *time.Time `json:"last_checked_at,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	AlertContactIDs    []int64    `json:"alert_contact_ids,omitempty"`
}

type StatusPage struct {
	ID           int64     `json:"id"`
	UserID       int64     `json:"user_id"`
	Name         string    `json:"name"`
	Token        string    `json:"token"`
	Description  string    `json:"description"`
	HasPassword  bool      `json:"has_password"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	MonitorIDs   []int64   `json:"monitor_ids,omitempty"`
}

type CheckResult struct {
	ID         int64     `json:"id"`
	MonitorID  int64     `json:"monitor_id"`
	Status     string    `json:"status"`
	LatencyMs  int       `json:"latency_ms"`
	StatusCode int       `json:"status_code,omitempty"`
	Message    string    `json:"message,omitempty"`
	Region     string    `json:"region"`
	CheckedAt  time.Time `json:"checked_at"`
}

type AlertContact struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	Type      string    `json:"type"`
	Value     string    `json:"value"`
	Name      string    `json:"name"`
	Verified  bool      `json:"verified"`
	CreatedAt time.Time `json:"created_at"`
}

// AlertLog is one alert delivery to one contact. Type is the monitor's new
// status ("up"/"down"); Status is the outcome of the delivery (AlertStatus*);
// SentAt is when the alert was recorded (for a deferred alert, when it was
// deferred, not when its summary went out); Detail explains an outcome
// other than sent (no resolved addresses); Channel is the contact type used
// ("email", "slack", "webhook").
type AlertLog struct {
	ID             int64     `json:"id"`
	MonitorID      int64     `json:"monitor_id"`
	AlertContactID int64     `json:"alert_contact_id"`
	Type           string    `json:"type"`
	Message        string    `json:"message"`
	SentAt         time.Time `json:"sent_at"`
	Status         string    `json:"status"`
	Detail         string    `json:"detail,omitempty"`
	Channel        string    `json:"channel,omitempty"`
}

// Alert delivery outcomes (alert_log.status, migration 009).
const (
	// AlertStatusSent: the SMTP server, webhook or Slack accepted the alert.
	AlertStatusSent = "sent"
	// AlertStatusFailed: the delivery was attempted and failed (SMTP error,
	// webhook error or non-2xx answer, SMTP not configured).
	AlertStatusFailed = "failed"
	// AlertStatusRefused: not attempted because of a policy: unverified
	// email contact, address or destination not allowed.
	AlertStatusRefused = "refused"
	// AlertStatusDeferred: an alert email over the contact's hourly cap
	// (MAX_ALERT_EMAILS_PER_HOUR), waiting to be delivered in the next
	// summary email. Pending until that summary is accepted.
	AlertStatusDeferred = "deferred"
	// AlertStatusSummarized: a deferred alert delivered in a summary email
	// that the SMTP server accepted.
	AlertStatusSummarized = "summarized"
	// AlertStatusUnknown: rows written before migration 009 (and by older
	// binaries), which recorded failed deliveries too.
	AlertStatusUnknown = "unknown"
)

type StateChangeEvent struct {
	Monitor   Monitor
	OldStatus string
	NewStatus string
	Result    CheckResult
}

type DailyUptime struct {
	Date        string  `json:"date"` // "2026-03-29"
	Percentage  float64 `json:"percentage"`
	TotalChecks int     `json:"total_checks"`
}

type APIKey struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"user_id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// HttpAuthBasic holds Basic Auth credentials for JSON marshalling.
type HttpAuthBasic struct {
	Type     string `json:"type"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// HttpAuthHeader holds custom header credentials for JSON marshalling.
type HttpAuthHeader struct {
	Type   string `json:"type"`
	Header string `json:"header"`
	Value  string `json:"value"`
}

// APIKeyCreated is returned only once when creating a key — includes the raw key.
type APIKeyCreated struct {
	APIKey
	Key string `json:"key"`
}
