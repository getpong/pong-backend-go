package api

import (
	"bufio"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/getpong/pong-backend-go/internal/alerter"
	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/store"
)

var validMonitorTypes = map[string]bool{
	"http": true, "keyword": true, "ssl": true, "heartbeat": true,
	"port": true, "dns": true,
}

// Bounds for monitor timing, enforced on create and update regardless of plan
// limits. maxTimeoutSecs must match checker.MaxCheckTimeout, which clamps the
// timeout again at check time for rows stored before this validation existed.
const (
	minIntervalSecs     = 1
	maxIntervalSecs     = 365 * 24 * 60 * 60 // 31536000: one year, e.g. yearly heartbeats
	minTimeoutSecs      = 1
	maxTimeoutSecs      = 60
	defaultIntervalSecs = 300
	defaultTimeoutSecs  = 5
)

// validateMonitorTiming checks interval_secs and timeout_secs. Heartbeat
// monitors do not use the timeout, so it is not validated for them.
func validateMonitorTiming(monitorType string, intervalSecs, timeoutSecs int) error {
	if intervalSecs < minIntervalSecs || intervalSecs > maxIntervalSecs {
		return fmt.Errorf("interval_secs must be between %d and %d", minIntervalSecs, maxIntervalSecs)
	}
	if monitorType == "heartbeat" {
		return nil
	}
	if timeoutSecs < minTimeoutSecs || timeoutSecs > maxTimeoutSecs {
		return fmt.Errorf("timeout_secs must be between %d and %d", minTimeoutSecs, maxTimeoutSecs)
	}
	if timeoutSecs > intervalSecs {
		return fmt.Errorf("timeout_secs (%d) must not exceed interval_secs (%d)", timeoutSecs, intervalSecs)
	}
	return nil
}

// Bounds for free-text fields that reach alert emails, status pages and logs.
const (
	maxMonitorNameRunes = 200
	maxTargetBytes      = 2048
)

// validateFreeText checks a name-like field: valid UTF-8, no control
// characters (CR, LF, TAB, ...), Unicode line separators or bidi controls
// (alerter.IsUnsafeRune), and at most maxRunes runes.
func validateFreeText(field, value string, maxRunes int) error {
	if alerter.HasControl(value) {
		return fmt.Errorf("%s must not contain control characters or line breaks", field)
	}
	if utf8.RuneCountInString(value) > maxRunes {
		return fmt.Errorf("%s must be at most %d characters", field, maxRunes)
	}
	return nil
}

// validateMultilineText is validateFreeText for a field entered in a text
// area (a status page description): line breaks (LF, CRLF) are allowed, any
// other control character, line separator or bidi control is not.
func validateMultilineText(field, value string, maxRunes int) error {
	if alerter.HasControl(strings.NewReplacer("\r\n", "", "\n", "").Replace(value)) {
		return fmt.Errorf("%s must not contain control characters other than line breaks", field)
	}
	if utf8.RuneCountInString(value) > maxRunes {
		return fmt.Errorf("%s must be at most %d characters", field, maxRunes)
	}
	return nil
}

// validateTargetText checks a target or DNS resolver as text (before any
// type-specific parsing): no control characters, at most maxTargetBytes.
func validateTargetText(field, value string) error {
	if alerter.HasControl(value) {
		return fmt.Errorf("%s must not contain control characters or line breaks", field)
	}
	if len(value) > maxTargetBytes {
		return fmt.Errorf("%s must be at most %d characters", field, maxTargetBytes)
	}
	return nil
}

// Heartbeat secret bounds. The UI's generate button produces 32 hex
// characters. Enforced when a secret is set or changed; an existing shorter
// secret stays valid until changed.
const (
	minHeartbeatSecretLen = 16
	maxHeartbeatSecretLen = 256
)

// validateHeartbeatSecret checks a new heartbeat secret; "" (no secret) is
// allowed.
func validateHeartbeatSecret(secret string) error {
	if secret == "" {
		return nil
	}
	if len(secret) < minHeartbeatSecretLen || len(secret) > maxHeartbeatSecretLen {
		return fmt.Errorf("heartbeat_secret must be between %d and %d characters", minHeartbeatSecretLen, maxHeartbeatSecretLen)
	}
	if alerter.HasControl(secret) || strings.IndexFunc(secret, unicode.IsSpace) >= 0 {
		return fmt.Errorf("heartbeat_secret must not contain spaces or control characters")
	}
	return nil
}

// parseHTTPURL parses raw as an absolute http or https URL with a host.
func parseHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Hostname() == "" {
		return nil, fmt.Errorf("must be an absolute http or https URL")
	}
	return u, nil
}

// targetNotAllowedMsg is returned when a target's host is refused by a strict
// destination guard at request time.
const targetNotAllowedMsg = "private, loopback, link-local and other non-public addresses are not allowed on this server"

// targetHost returns the host a monitor of the given type connects to (or,
// for dns, looks up), or "" if it cannot be determined; in that case the
// check itself fails or is refused at connection time. It mirrors how each
// checker reads the target: URL (http, keyword), host, host:port or URL
// (ssl), host:port (port), name (dns).
func targetHost(monitorType, target string) string {
	switch monitorType {
	case "http", "keyword":
		if u, err := url.Parse(target); err == nil {
			return u.Hostname()
		}
	case "ssl":
		h := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
		if i := strings.Index(h, "/"); i != -1 {
			h = h[:i]
		}
		if host, _, err := net.SplitHostPort(h); err == nil {
			return host
		}
		return h
	case "port":
		if host, _, err := net.SplitHostPort(target); err == nil {
			return host
		}
	case "dns":
		return target
	}
	return ""
}

// resolverHost returns the host part of a custom DNS resolver ("ip",
// "ip:port", "[ipv6]:port" or a hostname).
func resolverHost(resolver string) string {
	if host, _, err := net.SplitHostPort(resolver); err == nil {
		return host
	}
	return resolver
}

// validateMonitorTarget checks the target (and, for dns, the custom
// resolver) of a monitor: http and keyword targets must be absolute http or
// https URLs, and when guard is strict a target or resolver that is a literal
// non-public IP, localhost or another internal-only name is refused. This is
// early feedback only; the checkers enforce the policy at connection time.
func validateMonitorTarget(guard *netguard.Guard, monitorType, target string, checkTarget bool, resolver string, checkResolver bool) error {
	if checkTarget {
		if monitorType == "http" || monitorType == "keyword" {
			if _, err := parseHTTPURL(target); err != nil {
				return fmt.Errorf("target %v", err)
			}
		}
		h := targetHost(monitorType, target)
		check := guard.CheckHost
		if monitorType == "dns" {
			// Single-label names (e.g. "com") are allowed for DNS monitors:
			// the checker queries them fully qualified.
			check = guard.CheckDNSName
		}
		if h != "" && check(h) != nil {
			return fmt.Errorf("target not allowed: %s", targetNotAllowedMsg)
		}
	}
	if checkResolver && resolver != "" && guard.CheckHost(resolverHost(resolver)) != nil {
		return fmt.Errorf("dns_resolver not allowed: %s", targetNotAllowedMsg)
	}
	return nil
}

// guard returns the destination guard for request-time validation, from the
// same configuration the checkers use.
func (h *MonitorHandler) guard() *netguard.Guard {
	return h.cfg.Guard()
}

var validDnsRecordTypes = map[string]bool{
	"A": true, "AAAA": true, "MX": true, "TXT": true, "CNAME": true, "NS": true,
}

// MonitorHandler handles monitor CRUD and related endpoints.
type MonitorHandler struct {
	store store.APIStore
	cfg   *config.Config
	// onHistoryReset, when set, is called after a monitor's history was
	// reset (the router drops the status page figures cached for it).
	onHistoryReset func(monitorID int64)
	// maxDailyEntries overrides maxDailyUptimeEntries when > 0 (tests).
	maxDailyEntries int
}

// NewMonitorHandler creates a new MonitorHandler.
func NewMonitorHandler(s store.APIStore, cfg *config.Config) *MonitorHandler {
	return &MonitorHandler{store: s, cfg: cfg}
}

type createMonitorRequest struct {
	Name              string  `json:"name"`
	Type              string  `json:"type"`
	Target            string  `json:"target"`
	IntervalSecs      *int    `json:"interval_secs"`
	TimeoutSecs       *int    `json:"timeout_secs"`
	Keyword           string  `json:"keyword,omitempty"`
	KeywordType       string  `json:"keyword_type,omitempty"`
	KeywordMatch      string  `json:"keyword_match,omitempty"`
	ExpectedStatus    *int    `json:"expected_status"`
	LatencyWarnMs     int     `json:"latency_warn_ms,omitempty"`
	ConfirmationCount *int    `json:"confirmation_count"`
	HeartbeatSecret   string  `json:"heartbeat_secret,omitempty"`
	SSLWarnDays       *int    `json:"ssl_warn_days"`
	Protocol          string  `json:"protocol,omitempty"`
	AlertContactIDs   []int64 `json:"alert_contact_ids,omitempty"`
	HttpAuthType      string  `json:"http_auth_type,omitempty"`
	HttpAuthUsername  string  `json:"http_auth_username,omitempty"`
	HttpAuthPassword  string  `json:"http_auth_password,omitempty"`
	HttpAuthHeader    string  `json:"http_auth_header,omitempty"`
	HttpAuthValue     string  `json:"http_auth_value,omitempty"`
	DnsRecordType     string  `json:"dns_record_type,omitempty"`
	DnsExpectedValue  string  `json:"dns_expected_value,omitempty"`
	DnsResolver       string  `json:"dns_resolver,omitempty"`
}

type updateMonitorRequest struct {
	Name              *string `json:"name,omitempty"`
	Type              *string `json:"type,omitempty"`
	Target            *string `json:"target,omitempty"`
	IntervalSecs      *int    `json:"interval_secs,omitempty"`
	TimeoutSecs       *int    `json:"timeout_secs,omitempty"`
	Keyword           *string `json:"keyword,omitempty"`
	KeywordType       *string `json:"keyword_type,omitempty"`
	KeywordMatch      *string `json:"keyword_match,omitempty"`
	ExpectedStatus    *int    `json:"expected_status,omitempty"`
	LatencyWarnMs     *int    `json:"latency_warn_ms,omitempty"`
	ConfirmationCount *int    `json:"confirmation_count,omitempty"`
	HeartbeatSecret   *string `json:"heartbeat_secret,omitempty"`
	SSLWarnDays       *int    `json:"ssl_warn_days,omitempty"`
	Protocol          *string `json:"protocol,omitempty"`
	AlertContactIDs   []int64 `json:"alert_contact_ids,omitempty"`
	HttpAuthType      *string `json:"http_auth_type,omitempty"`
	HttpAuthUsername  *string `json:"http_auth_username,omitempty"`
	HttpAuthPassword  *string `json:"http_auth_password,omitempty"`
	HttpAuthHeader    *string `json:"http_auth_header,omitempty"`
	HttpAuthValue     *string `json:"http_auth_value,omitempty"`
	DnsRecordType     *string `json:"dns_record_type,omitempty"`
	DnsExpectedValue  *string `json:"dns_expected_value,omitempty"`
	DnsResolver       *string `json:"dns_resolver,omitempty"`
}

var validHttpAuthTypes = map[string]bool{
	"none": true, "basic": true, "header": true,
}

// List returns all monitors for the authenticated user.
func (h *MonitorHandler) List(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	monitors, err := h.store.ListMonitors(r.Context(), userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list monitors")
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{"monitors": monitors})
}

// Create adds a new monitor for the authenticated user.
func (h *MonitorHandler) Create(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	var req createMonitorRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name == "" || req.Type == "" {
		respondError(w, http.StatusBadRequest, "name and type are required")
		return
	}
	if !validMonitorTypes[req.Type] {
		respondError(w, http.StatusBadRequest, "invalid monitor type")
		return
	}
	if err := validateFreeText("name", req.Name, maxMonitorNameRunes); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateTargetText("target", req.Target); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateTargetText("dns_resolver", req.DnsResolver); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Type == "heartbeat" {
		if err := validateHeartbeatSecret(req.HeartbeatSecret); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		// Only heartbeat monitors use a secret: a secret sent with another
		// type is ignored, so it cannot be stored unchecked and become a
		// heartbeat secret on a later type change.
		req.HeartbeatSecret = ""
	}
	if req.Type != "heartbeat" && req.Target == "" {
		respondError(w, http.StatusBadRequest, "target is required for this monitor type")
		return
	}
	if req.Type != "heartbeat" {
		if err := validateMonitorTarget(h.guard(), req.Type, req.Target, true, req.DnsResolver, req.Type == "dns"); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	intervalSecs := defaultIntervalSecs
	if req.IntervalSecs != nil {
		intervalSecs = *req.IntervalSecs
	}
	timeoutSecs := defaultTimeoutSecs
	if req.TimeoutSecs != nil {
		timeoutSecs = *req.TimeoutSecs
	} else if intervalSecs >= minIntervalSecs && intervalSecs < timeoutSecs {
		// Keep the default compatible with very short intervals.
		timeoutSecs = intervalSecs
	}
	if err := validateMonitorTiming(req.Type, intervalSecs, timeoutSecs); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Plan limit checks. The count checked here gives an early answer; the
	// insert checks it again atomically (CreateMonitorWithinLimit), so
	// concurrent creations cannot exceed it.
	var plan string
	var limits config.PlanLimits
	if h.cfg.EnforcePlanLimits {
		var ok bool
		if plan, limits, ok = h.planLimits(w, r, userID); !ok {
			return
		}

		if limits.MaxMonitors >= 0 {
			count, err := h.store.CountMonitors(r.Context(), userID)
			if err != nil {
				respondError(w, http.StatusInternalServerError, "failed to count monitors")
				return
			}
			if count >= limits.MaxMonitors {
				respondMonitorLimit(w, count, limits.MaxMonitors, plan)
				return
			}
		}

		if intervalSecs < limits.MinInterval {
			respondError(w, http.StatusForbidden, fmt.Sprintf("minimum interval is %ds on %s plan", limits.MinInterval, plan))
			return
		}
	}
	expectedStatus := 200
	if req.ExpectedStatus != nil {
		expectedStatus = *req.ExpectedStatus
	}
	confirmationCount := 1
	if req.ConfirmationCount != nil && *req.ConfirmationCount > 0 {
		confirmationCount = *req.ConfirmationCount
	}
	sslWarnDays := 30
	if req.SSLWarnDays != nil && *req.SSLWarnDays > 0 {
		sslWarnDays = *req.SSLWarnDays
	}

	protocol := "tcp"
	if req.Protocol != "" {
		if req.Protocol != "tcp" && req.Protocol != "udp" {
			respondError(w, http.StatusBadRequest, "protocol must be tcp or udp")
			return
		}
		if req.Type != "port" {
			respondError(w, http.StatusBadRequest, "protocol is only supported for port monitors")
			return
		}
		protocol = req.Protocol
	}

	dnsRecordType := ""
	if req.Type == "dns" {
		dnsRecordType = "A"
		if req.DnsRecordType != "" {
			rt := strings.ToUpper(req.DnsRecordType)
			if !validDnsRecordTypes[rt] {
				respondError(w, http.StatusBadRequest, "dns_record_type must be A, AAAA, MX, TXT, CNAME, or NS")
				return
			}
			dnsRecordType = rt
		}
	} else if req.DnsRecordType != "" || req.DnsExpectedValue != "" || req.DnsResolver != "" {
		respondError(w, http.StatusBadRequest, "DNS fields are only supported for dns monitors")
		return
	}

	var heartbeatToken string
	if req.Type == "heartbeat" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			respondError(w, http.StatusInternalServerError, "failed to generate heartbeat token")
			return
		}
		heartbeatToken = hex.EncodeToString(b)
	}

	// Build HTTP auth blob if configured.
	httpAuthType := "none"
	httpAuth := ""
	if req.HttpAuthType != "" && req.HttpAuthType != "none" {
		if !validHttpAuthTypes[req.HttpAuthType] {
			respondError(w, http.StatusBadRequest, "http_auth_type must be none, basic, or header")
			return
		}
		if req.Type != "http" && req.Type != "keyword" {
			respondError(w, http.StatusBadRequest, "HTTP authentication is only supported for http and keyword monitors")
			return
		}
		if !h.cfg.EncryptionEnabled() {
			respondError(w, http.StatusBadRequest, "encryption not configured; cannot use HTTP authentication")
			return
		}
		switch req.HttpAuthType {
		case "basic":
			if req.HttpAuthUsername == "" || req.HttpAuthPassword == "" {
				respondError(w, http.StatusBadRequest, "username and password are required for basic auth")
				return
			}
			blob, _ := json.Marshal(model.HttpAuthBasic{Type: "basic", Username: req.HttpAuthUsername, Password: req.HttpAuthPassword})
			httpAuth = string(blob)
		case "header":
			if req.HttpAuthHeader == "" || req.HttpAuthValue == "" {
				respondError(w, http.StatusBadRequest, "header name and value are required for header auth")
				return
			}
			blob, _ := json.Marshal(model.HttpAuthHeader{Type: "header", Header: req.HttpAuthHeader, Value: req.HttpAuthValue})
			httpAuth = string(blob)
		}
		httpAuthType = req.HttpAuthType
	}

	mon := &model.Monitor{
		UserID:            userID,
		Name:              req.Name,
		Type:              req.Type,
		Target:            req.Target,
		IntervalSecs:      intervalSecs,
		TimeoutSecs:       timeoutSecs,
		Keyword:           req.Keyword,
		KeywordType:       req.KeywordType,
		KeywordMatch:      req.KeywordMatch,
		ExpectedStatus:    expectedStatus,
		LatencyWarnMs:     req.LatencyWarnMs,
		ConfirmationCount: confirmationCount,
		SSLWarnDays:       sslWarnDays,
		HeartbeatToken:    heartbeatToken,
		HeartbeatSecret:   req.HeartbeatSecret,
		Protocol:          protocol,
		HttpAuthType:      httpAuthType,
		HttpAuth:          httpAuth,
		DnsRecordType:     dnsRecordType,
		DnsExpectedValue:  req.DnsExpectedValue,
		DnsResolver:       req.DnsResolver,
		Enabled:           true,
		Status:            "unknown",
		AlertContactIDs:   req.AlertContactIDs,
	}

	if len(req.AlertContactIDs) > 0 {
		owned, err := h.store.VerifyAlertContactOwnership(r.Context(), userID, req.AlertContactIDs)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to verify alert contacts")
			return
		}
		if !owned {
			respondError(w, http.StatusNotFound, "one or more alert contacts not found")
			return
		}
	}

	var created *model.Monitor
	var err error
	if h.cfg.EnforcePlanLimits {
		created, err = h.store.CreateMonitorWithinLimit(r.Context(), mon, limits.MaxMonitors)
	} else {
		created, err = h.store.CreateMonitor(r.Context(), mon)
	}
	if errors.Is(err, store.ErrPlanLimit) {
		// Lost a race with a concurrent creation.
		count, _ := h.store.CountMonitors(r.Context(), userID)
		respondMonitorLimit(w, count, limits.MaxMonitors, plan)
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to create monitor")
		return
	}

	respondJSON(w, http.StatusCreated, created)
}

// planLimits returns the user's plan and its limits, or writes a 500 and
// returns false when the plan cannot be read (refusing is safer than
// guessing, and the default "free" would show a misleading message).
func (h *MonitorHandler) planLimits(w http.ResponseWriter, r *http.Request, userID int64) (string, config.PlanLimits, bool) {
	plan, err := h.store.GetUserPlan(r.Context(), userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to read plan")
		return "", config.PlanLimits{}, false
	}
	return plan, config.GetPlanLimits(plan), true
}

func respondMonitorLimit(w http.ResponseWriter, count, max int, plan string) {
	respondError(w, http.StatusForbidden, fmt.Sprintf("monitor limit reached (%d/%d on %s plan)", count, max, plan))
}

// Get returns a single monitor by ID for the authenticated user.
func (h *MonitorHandler) Get(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	mon, err := h.store.GetMonitor(r.Context(), id, userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}

	respondJSON(w, http.StatusOK, mon)
}

// Update modifies an existing monitor for the authenticated user.
func (h *MonitorHandler) Update(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := h.store.GetMonitor(r.Context(), id, userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}

	var req updateMonitorRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Remember the stored timing so that it is only re-validated when the
	// request actually changes it (see below).
	storedType, storedInterval, storedTimeout := existing.Type, existing.IntervalSecs, existing.TimeoutSecs
	storedTarget, storedResolver := existing.Target, existing.DnsResolver
	storedName, storedSecret := existing.Name, existing.HeartbeatSecret

	if req.Name != nil {
		existing.Name = *req.Name
	}
	if req.Type != nil {
		if !validMonitorTypes[*req.Type] {
			respondError(w, http.StatusBadRequest, "invalid monitor type")
			return
		}
		// A heartbeat monitor needs a token, which is only generated on create
		// (UpdateMonitor does not write heartbeat_token).
		if *req.Type == "heartbeat" && existing.HeartbeatToken == "" {
			respondError(w, http.StatusBadRequest, "cannot change a monitor to heartbeat type; create a new heartbeat monitor instead")
			return
		}
		existing.Type = *req.Type
	}
	if req.Target != nil {
		existing.Target = *req.Target
	}
	if req.IntervalSecs != nil {
		existing.IntervalSecs = *req.IntervalSecs
	}
	if req.TimeoutSecs != nil {
		existing.TimeoutSecs = *req.TimeoutSecs
	}
	if req.Keyword != nil {
		existing.Keyword = *req.Keyword
	}
	if req.KeywordType != nil {
		existing.KeywordType = *req.KeywordType
	}
	if req.KeywordMatch != nil {
		existing.KeywordMatch = *req.KeywordMatch
	}
	if req.ExpectedStatus != nil {
		existing.ExpectedStatus = *req.ExpectedStatus
	}
	if req.LatencyWarnMs != nil {
		existing.LatencyWarnMs = *req.LatencyWarnMs
	}
	if req.ConfirmationCount != nil {
		existing.ConfirmationCount = *req.ConfirmationCount
	}
	if req.HeartbeatSecret != nil {
		existing.HeartbeatSecret = *req.HeartbeatSecret
	}
	if req.SSLWarnDays != nil {
		existing.SSLWarnDays = *req.SSLWarnDays
	}
	if req.Protocol != nil {
		p := *req.Protocol
		if p != "tcp" && p != "udp" {
			respondError(w, http.StatusBadRequest, "protocol must be tcp or udp")
			return
		}
		existing.Protocol = p
	}
	if req.DnsRecordType != nil {
		if existing.Type != "dns" {
			respondError(w, http.StatusBadRequest, "DNS fields are only supported for dns monitors")
			return
		}
		rt := strings.ToUpper(*req.DnsRecordType)
		if !validDnsRecordTypes[rt] {
			respondError(w, http.StatusBadRequest, "dns_record_type must be A, AAAA, MX, TXT, CNAME, or NS")
			return
		}
		existing.DnsRecordType = rt
	}
	if req.DnsExpectedValue != nil {
		if existing.Type != "dns" {
			respondError(w, http.StatusBadRequest, "DNS fields are only supported for dns monitors")
			return
		}
		existing.DnsExpectedValue = *req.DnsExpectedValue
	}
	if req.DnsResolver != nil {
		if existing.Type != "dns" {
			respondError(w, http.StatusBadRequest, "DNS fields are only supported for dns monitors")
			return
		}
		existing.DnsResolver = *req.DnsResolver
	}
	if req.HttpAuthType != nil {
		authType := *req.HttpAuthType
		if !validHttpAuthTypes[authType] {
			respondError(w, http.StatusBadRequest, "http_auth_type must be none, basic, or header")
			return
		}
		if authType == "none" {
			existing.HttpAuthType = "none"
			existing.HttpAuth = ""
			existing.HttpAuthConfigured = false
		} else {
			if existing.Type != "http" && existing.Type != "keyword" {
				respondError(w, http.StatusBadRequest, "HTTP authentication is only supported for http and keyword monitors")
				return
			}
			if !h.cfg.EncryptionEnabled() {
				respondError(w, http.StatusBadRequest, "encryption not configured; cannot use HTTP authentication")
				return
			}
			switch authType {
			case "basic":
				username := ""
				password := ""
				if req.HttpAuthUsername != nil {
					username = *req.HttpAuthUsername
				}
				if req.HttpAuthPassword != nil {
					password = *req.HttpAuthPassword
				}
				if username == "" || password == "" {
					respondError(w, http.StatusBadRequest, "username and password are required for basic auth")
					return
				}
				blob, _ := json.Marshal(model.HttpAuthBasic{Type: "basic", Username: username, Password: password})
				existing.HttpAuth = string(blob)
			case "header":
				header := ""
				value := ""
				if req.HttpAuthHeader != nil {
					header = *req.HttpAuthHeader
				}
				if req.HttpAuthValue != nil {
					value = *req.HttpAuthValue
				}
				if header == "" || value == "" {
					respondError(w, http.StatusBadRequest, "header name and value are required for header auth")
					return
				}
				blob, _ := json.Marshal(model.HttpAuthHeader{Type: "header", Header: header, Value: value})
				existing.HttpAuth = string(blob)
			}
			existing.HttpAuthType = authType
			existing.HttpAuthConfigured = true
		}
	}

	if req.AlertContactIDs != nil {
		if len(req.AlertContactIDs) > 0 {
			owned, err := h.store.VerifyAlertContactOwnership(r.Context(), userID, req.AlertContactIDs)
			if err != nil {
				respondError(w, http.StatusInternalServerError, "failed to verify alert contacts")
				return
			}
			if !owned {
				respondError(w, http.StatusNotFound, "one or more alert contacts not found")
				return
			}
		}
		existing.AlertContactIDs = req.AlertContactIDs
	}

	if existing.Type != "heartbeat" && existing.Target == "" {
		respondError(w, http.StatusBadRequest, "target is required for this monitor type")
		return
	}
	// Free-text fields are checked only when the request changes them, so a
	// legacy row stays editable.
	if existing.Name != storedName {
		if existing.Name == "" {
			respondError(w, http.StatusBadRequest, "name is required")
			return
		}
		if err := validateFreeText("name", existing.Name, maxMonitorNameRunes); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if existing.Target != storedTarget {
		if err := validateTargetText("target", existing.Target); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if existing.DnsResolver != storedResolver {
		if err := validateTargetText("dns_resolver", existing.DnsResolver); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	// The heartbeat secret is checked whenever the monitor is (or becomes) a
	// heartbeat monitor and its secret or type changes, so a secret stored
	// on another type cannot bypass the rule through a type change; a legacy
	// heartbeat monitor with a short secret stays editable while neither
	// changes. Other types have no secret: a supplied one is ignored, and a
	// type change away from heartbeat clears it.
	if existing.Type == "heartbeat" {
		if existing.HeartbeatSecret != storedSecret || storedType != "heartbeat" {
			if err := validateHeartbeatSecret(existing.HeartbeatSecret); err != nil {
				respondError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
	} else if storedType == "heartbeat" {
		existing.HeartbeatSecret = ""
	} else {
		existing.HeartbeatSecret = storedSecret
	}
	// Like timing below, the target and resolver are only validated when
	// the request changes them (or the type), so a legacy row that would no
	// longer pass can still be renamed, paused, etc. The checkers enforce the
	// destination policy at connection time anyway.
	if existing.Type != "heartbeat" {
		targetChanged := existing.Type != storedType || existing.Target != storedTarget
		resolverChanged := existing.Type == "dns" && (existing.Type != storedType || existing.DnsResolver != storedResolver)
		if err := validateMonitorTarget(h.guard(), existing.Type, existing.Target, targetChanged, existing.DnsResolver, resolverChanged); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	// When the request changes type, interval or timeout, validate the
	// resulting values, not only the fields present in the request (e.g.
	// lowering interval_secs below the stored timeout_secs). Otherwise leave
	// the stored values alone: a legacy row whose stored timing is now out of
	// bounds can still be renamed, paused, etc. The checker clamps such
	// values at run time.
	timingChanged := existing.Type != storedType ||
		existing.IntervalSecs != storedInterval ||
		existing.TimeoutSecs != storedTimeout
	if timingChanged {
		if err := validateMonitorTiming(existing.Type, existing.IntervalSecs, existing.TimeoutSecs); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// Plan limit check on interval: any new interval must satisfy the plan.
	// An unchanged one is left alone (like timing above), so a monitor whose
	// stored interval predates the plan can still be renamed or edited.
	if h.cfg.EnforcePlanLimits && existing.IntervalSecs != storedInterval {
		plan, limits, ok := h.planLimits(w, r, userID)
		if !ok {
			return
		}
		if existing.IntervalSecs < limits.MinInterval {
			respondError(w, http.StatusForbidden, fmt.Sprintf("minimum interval is %ds on %s plan", limits.MinInterval, plan))
			return
		}
	}

	if err := h.store.UpdateMonitor(r.Context(), existing); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to update monitor")
		return
	}

	respondJSON(w, http.StatusOK, existing)
}

// Delete removes a monitor by ID for the authenticated user.
func (h *MonitorHandler) Delete(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.store.DeleteMonitor(r.Context(), id, userID); err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Pause disables a monitor.
func (h *MonitorHandler) Pause(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.store.SetMonitorEnabled(r.Context(), id, userID, false); err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

// Resume enables a monitor.
func (h *MonitorHandler) Resume(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	if !h.cfg.EnforcePlanLimits {
		if err := h.store.SetMonitorEnabled(r.Context(), id, userID, true); err != nil {
			respondError(w, http.StatusNotFound, "monitor not found")
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"enabled": true})
		return
	}

	// With plan limits, a paused monitor resumes only if its interval meets
	// the plan's minimum and fewer than MaxMonitors of the user's monitors
	// are enabled. A user is normally within the count (paused monitors count
	// when creating), so this only bites after a plan downgrade: the user can
	// keep at most MaxMonitors running.
	mon, err := h.store.GetMonitor(r.Context(), id, userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}
	plan, limits, ok := h.planLimits(w, r, userID)
	if !ok {
		return
	}
	if !mon.Enabled && mon.IntervalSecs < limits.MinInterval {
		respondError(w, http.StatusForbidden, fmt.Sprintf("minimum interval is %ds on %s plan: raise interval_secs before resuming", limits.MinInterval, plan))
		return
	}
	err = h.store.ResumeMonitorWithinLimit(r.Context(), id, userID, limits.MaxMonitors)
	if errors.Is(err, store.ErrPlanLimit) {
		respondError(w, http.StatusForbidden, fmt.Sprintf("active monitor limit reached (at most %d on %s plan): pause or delete another monitor first", limits.MaxMonitors, plan))
		return
	}
	if err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"enabled": true})
}

// Results returns paginated check results for a monitor, optionally only
// those of one UTC day (?day=YYYY-MM-DD, echoed as "day"; total then counts
// that day's results).
func (h *MonitorHandler) Results(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	limit := queryIntClamped(r, "limit", defaultResultsLimit, 1, maxResultsLimit)
	offset := queryIntClamped(r, "offset", 0, 0, maxResultsOffset)

	// day present (also empty, "day=" or "day") must be a real date in
	// exactly this form; repeated, the first one counts, as for limit.
	var day *time.Time
	if v, ok := r.URL.Query()["day"]; ok {
		d, err := parseDay(v[0])
		if err != nil {
			respondError(w, http.StatusBadRequest, "invalid day: use YYYY-MM-DD")
			return
		}
		day = &d
	}

	// Ownership first, as Uptime: an unknown id and another user's monitor
	// get the same 404. Only a storage error is a 500.
	if _, err := h.store.GetMonitor(r.Context(), id, userID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			respondError(w, http.StatusNotFound, "monitor not found")
		} else {
			respondError(w, http.StatusInternalServerError, "failed to list check results")
		}
		return
	}

	results, total, err := h.store.ListCheckResults(r.Context(), id, userID, day, limit, offset)
	if errors.Is(err, store.ErrMonitorNotFound) { // deleted meanwhile
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list check results")
		return
	}

	resp := map[string]any{
		"results": results,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
	}
	if day != nil {
		if results == nil {
			resp["results"] = []model.CheckResult{} // a day without results: []
		}
		resp["day"] = day.Format(store.DayFormat)
	}
	respondJSON(w, http.StatusOK, resp)
}

// parseDay parses a UTC calendar day written exactly as YYYY-MM-DD:
// time.Parse requires the exact digit widths, a real date and no other text.
func parseDay(s string) (time.Time, error) {
	return time.Parse(store.DayFormat, s)
}

// Uptime returns the uptime percentage for a monitor.
func (h *MonitorHandler) Uptime(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	hours := queryIntClamped(r, "hours", defaultUptimeHours, 1, maxUptimeHours)

	// Ownership first, as DailyUptime: an unknown id and another user's
	// monitor get the same 404, so the answer does not reveal which ids
	// exist. Only a storage error is a 500.
	if _, err := h.store.GetMonitor(r.Context(), id, userID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			respondError(w, http.StatusNotFound, "monitor not found")
		} else {
			respondError(w, http.StatusInternalServerError, "failed to calculate uptime")
		}
		return
	}

	pct, err := h.store.GetUptimePercentage(r.Context(), id, userID, hours)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to calculate uptime")
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"monitor_id": id,
		"hours":      hours,
		"percentage": pct,
	})
}

// DailyUptime returns per-day uptime percentages for a monitor.
func (h *MonitorHandler) DailyUptime(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Verify ownership.
	_, err = h.store.GetMonitor(r.Context(), id, userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}

	days := queryIntClamped(r, "days", defaultDailyUptimeDays, 1, maxDailyUptimeDays)

	data, err := h.store.GetDailyUptime(r.Context(), id, days)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to get daily uptime")
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{"monitor_id": id, "days": days, "daily": data})
}

// Bounds of DailyUptimeBatch: at most maxDailyUptimeIDs listed ids, and at
// most maxDailyUptimeEntries day entries (monitors x days) in one answer,
// listed or not: 3,333 monitors at 30 days, 1,111 at 90, 273 at 365. A full
// answer is under 8 MB of JSON.
const (
	maxDailyUptimeIDs     = 500
	maxDailyUptimeEntries = 100_000
)

// DailyUptimeBatch returns the daily uptime timelines of several of the
// caller's monitors in one response (GET /api/v1/uptime/daily): all of them,
// or those in the ids parameter (comma-separated, may be repeated; present
// but empty means none). Same days parameter, clamp and per-day entries as
// DailyUptime; monitors are ordered by id. 404 if any listed monitor is
// missing or another user's (as DailyUptime), 400 for a malformed or too
// long ids list, or when monitors x days exceeds the entry bound.
func (h *MonitorHandler) DailyUptimeBatch(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	var ids []int64 // nil: all monitors
	if raw, ok := r.URL.Query()["ids"]; ok {
		ids = []int64{}
		seen := map[int64]bool{}
		for _, v := range raw {
			for _, part := range strings.Split(v, ",") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				id, err := strconv.ParseInt(part, 10, 64)
				if err != nil || id < 1 {
					respondError(w, http.StatusBadRequest, "invalid ids: expected comma-separated monitor ids")
					return
				}
				if !seen[id] {
					seen[id] = true
					ids = append(ids, id)
				}
			}
		}
		if len(ids) > maxDailyUptimeIDs {
			respondError(w, http.StatusBadRequest, fmt.Sprintf("too many ids (at most %d)", maxDailyUptimeIDs))
			return
		}
	}

	days := queryIntClamped(r, "days", defaultDailyUptimeDays, 1, maxDailyUptimeDays)

	maxEntries := h.maxDailyEntries
	if maxEntries <= 0 {
		maxEntries = maxDailyUptimeEntries
	}
	data, err := h.store.GetDailyUptimeForUser(r.Context(), userID, ids, days, maxEntries)
	if errors.Is(err, store.ErrMonitorNotFound) {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}
	if errors.Is(err, store.ErrTooManyDailyEntries) {
		respondError(w, http.StatusBadRequest, fmt.Sprintf(
			"too much data: monitors x days exceeds %d daily entries; request fewer days or list monitors with ids", maxEntries))
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to get daily uptime")
		return
	}

	writeDailyUptimeBatch(w, days, data)
}

// writeDailyUptimeBatch writes {"days":N,"monitors":[...]} one monitor at a
// time through a small buffer, byte for byte what respondJSON would write,
// without first encoding the whole answer (under 8 MB) in memory.
func writeDailyUptimeBatch(w http.ResponseWriter, days int, data []store.MonitorDailyUptime) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(w, 32<<10)
	fmt.Fprintf(bw, `{"days":%d,"monitors":[`, days)
	for i := range data {
		if i > 0 {
			bw.WriteByte(',')
		}
		b, err := json.Marshal(&data[i])
		if err != nil {
			return
		}
		if _, err := bw.Write(b); err != nil {
			return // client gone
		}
	}
	bw.WriteString("]}\n")
	bw.Flush()
}

// ResetHistory wipes all check results, alert logs, and resets monitor state
// (status=unknown, consecutive_fails=0, last_checked_at=NULL, ssl_expiry_at=NULL).
// Destructive — caller should confirm with the user before calling.
func (h *MonitorHandler) ResetHistory(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.store.ResetMonitorHistory(r.Context(), id, userID); err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}
	if h.onHistoryReset != nil {
		h.onHistoryReset(id)
	}

	respondJSON(w, http.StatusOK, map[string]string{"status": "reset"})
}

// CheckNow resets the monitor's last_checked_at so the scheduler picks it up
// on the next tick. Returns 202 Accepted.
func (h *MonitorHandler) CheckNow(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	if _, err := h.store.GetMonitor(r.Context(), id, userID); err != nil {
		respondError(w, http.StatusNotFound, "monitor not found")
		return
	}

	if err := h.store.ResetLastChecked(r.Context(), id, userID); err != nil {
		respondError(w, http.StatusInternalServerError, "failed to schedule check")
		return
	}

	respondJSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

// Ranges for list and uptime query parameters. Out-of-range values are
// clamped; missing or non-numeric values use the default. The responses echo
// the effective values.
const (
	defaultResultsLimit    = 50
	maxResultsLimit        = 500
	maxResultsOffset       = 10_000_000
	defaultUptimeHours     = 24
	maxUptimeHours         = 24 * 366 // a year
	defaultDailyUptimeDays = 90
	maxDailyUptimeDays     = 365
)

// queryIntClamped reads an integer query parameter: def when missing or not
// an integer, otherwise clamped to [lo, hi].
func queryIntClamped(r *http.Request, key string, def, lo, hi int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return min(max(n, lo), hi)
}
