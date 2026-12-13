package config

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/getpong/pong-backend-go/internal/netguard"
)

type Config struct {
	Port             string
	DatabasePath     string
	Auth0Domain      string
	Auth0Audience    string
	AdminAPIKey      string
	BaseURL          string
	SMTPHost         string
	SMTPPort         string
	SMTPUser         string
	SMTPPass         string
	SMTPFrom         string
	SMTPFromNoreply  string
	WorkerCount      int
	CheckTickSeconds int
	// RetentionDays is RETENTION_DAYS; 0 (also for negative values) means
	// pruning is disabled.
	RetentionDays     int
	EnforcePlanLimits bool
	// SQLiteSynchronous is SQLITE_SYNCHRONOUS ("NORMAL" or "FULL"; empty
	// means the store's default, NORMAL).
	SQLiteSynchronous string
	// RequireEmailVerificationOverride is REQUIRE_EMAIL_VERIFICATION when
	// set (nil otherwise); use RequireEmailVerification for the effective
	// policy.
	RequireEmailVerificationOverride *bool
	EncryptionKey                    string
	// AllowPrivateTargetsOverride is ALLOW_PRIVATE_TARGETS when set (nil
	// otherwise); use AllowPrivateTargets for the effective policy.
	AllowPrivateTargetsOverride *bool
	// TenantDNSResolvers is TENANT_DNS_RESOLVERS: when not empty, every
	// tenant-driven name resolution (checks, webhook/Slack alerts) uses
	// these resolvers instead of the system resolver.
	TenantDNSResolvers []netip.AddrPort
	// BlockedTargetCIDRs is BLOCKED_TARGET_CIDRS: prefixes refused, when
	// private targets are not allowed, in addition to the built-in list.
	BlockedTargetCIDRs []netip.Prefix
	// TrustedProxyHeader names a single-value header set by the operator's
	// reverse proxy with the client address (e.g. CF-Connecting-IP, X-Real-IP).
	TrustedProxyHeader string
	// TrustedProxyHops is the number of trusted proxies appending to
	// X-Forwarded-For. 0 (default) ignores forwarding headers.
	TrustedProxyHops int
	// SMTPFromDefaulted is true when SMTP_HOST is set without SMTP_FROM and
	// SMTPFrom holds the fallback sender (see resolveSMTPSenders).
	SMTPFromDefaulted bool
	// TenantDNSResolversSource says where TenantDNSResolvers comes from:
	// TenantDNSFromEnv, TenantDNSDefault or TenantDNSSystem.
	TenantDNSResolversSource string
	// CORSAllowedOrigins is CORS_ALLOWED_ORIGINS, normalised
	// ("scheme://host[:port]"). Nil when the variable is unset or "*": every
	// origin is allowed (CORSAnyOrigin).
	CORSAllowedOrigins []string
	// CORSOriginsSet is true when CORS_ALLOWED_ORIGINS is set (also to "*").
	CORSOriginsSet bool
	// UserRateLimit, UserRateBurst and UserMaxConcurrent bound the
	// authenticated API per user (USER_RATE_LIMIT requests per minute,
	// USER_RATE_BURST, USER_MAX_CONCURRENT in-flight requests); 0 disables
	// the corresponding limit. See loadUserLimits for the defaults.
	UserRateLimit     int
	UserRateBurst     int
	UserMaxConcurrent int

	// MaxAlertEmailsPerHour is MAX_ALERT_EMAILS_PER_HOUR: the most alert
	// emails one contact is sent one by one in any rolling hour; further
	// alerts are deferred to summary emails (none is dropped). 0 means no
	// cap (also the zero value of a Config not built by Load).
	MaxAlertEmailsPerHour int
}

// Where the effective tenant DNS resolvers come from.
const (
	TenantDNSFromEnv = "set by TENANT_DNS_RESOLVERS"
	TenantDNSDefault = "default when private targets are not allowed"
	TenantDNSSystem  = "system resolver"
)

// DefaultTenantDNSResolvers are used for tenant lookups when private targets
// are not allowed and TENANT_DNS_RESOLVERS is unset.
var DefaultTenantDNSResolvers = []netip.AddrPort{
	netip.MustParseAddrPort("8.8.8.8:53"),
	netip.MustParseAddrPort("1.1.1.1:53"),
}

// DefaultMaxAlertEmailsPerHour is MAX_ALERT_EMAILS_PER_HOUR when unset.
const DefaultMaxAlertEmailsPerHour = 20

func Load() (*Config, error) {
	cfg := &Config{
		Port:              envOrDefault("PORT", "8080"),
		DatabasePath:      envOrDefault("DATABASE_PATH", "data/ghm.db"),
		Auth0Domain:       os.Getenv("AUTH0_DOMAIN"),
		Auth0Audience:     os.Getenv("AUTH0_AUDIENCE"),
		AdminAPIKey:       os.Getenv("ADMIN_API_KEY"),
		BaseURL:           envOrDefault("BASE_URL", "http://localhost:8080"),
		SMTPHost:          os.Getenv("SMTP_HOST"),
		SMTPPort:          os.Getenv("SMTP_PORT"),
		SMTPUser:          os.Getenv("SMTP_USER"),
		SMTPPass:          os.Getenv("SMTP_PASS"),
		SMTPFrom:          os.Getenv("SMTP_FROM"),
		SMTPFromNoreply:   os.Getenv("SMTP_FROM_NOREPLY"),
		WorkerCount:       20,
		CheckTickSeconds:  1,
		RetentionDays:     90,
		EnforcePlanLimits: os.Getenv("ENFORCE_PLAN_LIMITS") == "true",
	}

	if v := os.Getenv("REQUIRE_EMAIL_VERIFICATION"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid REQUIRE_EMAIL_VERIFICATION %q: must be true or false", v)
		}
		cfg.RequireEmailVerificationOverride = &b
	}

	cfg.MaxAlertEmailsPerHour = DefaultMaxAlertEmailsPerHour
	if v := os.Getenv("MAX_ALERT_EMAILS_PER_HOUR"); v != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid MAX_ALERT_EMAILS_PER_HOUR %q: must be a non-negative integer (0 = no cap)", v)
		}
		cfg.MaxAlertEmailsPerHour = n
	}

	if v := os.Getenv("ENCRYPTION_KEY"); v != "" {
		if len(v) != 64 {
			return nil, fmt.Errorf("ENCRYPTION_KEY must be exactly 64 hex characters (32 bytes)")
		}
		cfg.EncryptionKey = v
	}

	// Auth0 is optional if ADMIN_API_KEY is set (API-key-only mode).
	if cfg.Auth0Domain == "" && cfg.AdminAPIKey == "" {
		return nil, fmt.Errorf("either AUTH0_DOMAIN or ADMIN_API_KEY must be set")
	}

	if err := cfg.resolveSMTPSenders(); err != nil {
		return nil, err
	}

	if v := os.Getenv("WORKER_COUNT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid WORKER_COUNT %q: %w", v, err)
		}
		cfg.WorkerCount = n
	}

	if v := os.Getenv("CHECK_TICK_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid CHECK_TICK_SECONDS %q: %w", v, err)
		}
		cfg.CheckTickSeconds = n
	}

	if v := os.Getenv("SQLITE_SYNCHRONOUS"); v != "" {
		switch u := strings.ToUpper(strings.TrimSpace(v)); u {
		case "NORMAL", "FULL":
			cfg.SQLiteSynchronous = u
		default:
			return nil, fmt.Errorf("invalid SQLITE_SYNCHRONOUS %q: must be NORMAL or FULL", v)
		}
	}

	if v := os.Getenv("RETENTION_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid RETENTION_DAYS %q: %w", v, err)
		}
		// 0 or less disables pruning (keep forever). Earlier versions
		// deleted everything with 0 and, by accident, nothing with a
		// negative value; neither may wipe recent data.
		if n < 0 {
			n = 0
		}
		cfg.RetentionDays = n
	}

	cfg.TrustedProxyHeader = os.Getenv("TRUSTED_PROXY_HEADER")
	if v := os.Getenv("TRUSTED_PROXY_HOPS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid TRUSTED_PROXY_HOPS %q: must be a non-negative integer", v)
		}
		cfg.TrustedProxyHops = n
	}

	if v := os.Getenv("ALLOW_PRIVATE_TARGETS"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ALLOW_PRIVATE_TARGETS %q: must be true or false", v)
		}
		cfg.AllowPrivateTargetsOverride = &b
	}

	if v := os.Getenv("BLOCKED_TARGET_CIDRS"); v != "" {
		prefixes, err := netguard.ParsePrefixes(v)
		if err != nil {
			return nil, fmt.Errorf("invalid BLOCKED_TARGET_CIDRS: %w", err)
		}
		cfg.BlockedTargetCIDRs = prefixes
	}

	if v := os.Getenv("TENANT_DNS_RESOLVERS"); strings.EqualFold(strings.TrimSpace(v), "system") {
		// Explicit opt-out: the server's own resolver (the behaviour of
		// earlier versions when the variable was unset).
		cfg.TenantDNSResolversSource = TenantDNSSystem
	} else if v != "" {
		resolvers, err := netguard.ParseResolvers(v)
		if err != nil {
			return nil, fmt.Errorf("invalid TENANT_DNS_RESOLVERS: %w", err)
		}
		if len(resolvers) == 0 {
			return nil, fmt.Errorf("invalid TENANT_DNS_RESOLVERS %q: no resolver address", v)
		}
		cfg.TenantDNSResolvers = resolvers
		cfg.TenantDNSResolversSource = TenantDNSFromEnv
	} else if !cfg.AllowPrivateTargets() {
		// Strict: public resolvers by default, so names only the server's
		// (possibly internal) resolver knows stay invisible to tenants.
		// Permissive (self-hosted) keeps the system resolver, which may be
		// the only one that knows the internal names being monitored.
		cfg.TenantDNSResolvers = slices.Clone(DefaultTenantDNSResolvers)
		cfg.TenantDNSResolversSource = TenantDNSDefault
	} else {
		cfg.TenantDNSResolversSource = TenantDNSSystem
	}
	if err := cfg.validateTenantDNSResolvers(); err != nil {
		return nil, err
	}

	if err := cfg.loadCORSOrigins(); err != nil {
		return nil, err
	}
	if err := cfg.loadUserLimits(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// loadCORSOrigins parses CORS_ALLOWED_ORIGINS: a comma-separated list of
// origins ("https://app.example.com", "http://localhost:4200"), or "*" for
// any origin. Unset keeps the behaviour of earlier versions (any origin).
// Each origin must be http or https with a host and nothing else (no path,
// query, fragment, user info or wildcard); a trailing "/" and a default port
// are dropped and scheme and host are lower-cased, matching the Origin header
// browsers send. Invalid values stop startup.
func (c *Config) loadCORSOrigins() error {
	v, set := os.LookupEnv("CORS_ALLOWED_ORIGINS")
	if !set || v == "" {
		return nil
	}
	c.CORSOriginsSet = true
	if strings.TrimSpace(v) == "*" {
		return nil
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		o, err := NormalizeOrigin(part)
		if err != nil {
			return fmt.Errorf("invalid CORS_ALLOWED_ORIGINS entry %q: %w", part, err)
		}
		if !seen[o] {
			seen[o] = true
			c.CORSAllowedOrigins = append(c.CORSAllowedOrigins, o)
		}
	}
	if len(c.CORSAllowedOrigins) == 0 {
		return fmt.Errorf("invalid CORS_ALLOWED_ORIGINS %q: no origin (use \"*\" to allow any origin)", v)
	}
	return nil
}

// NormalizeOrigin validates an origin from the configuration and returns it
// in the form browsers send in the Origin header.
func NormalizeOrigin(s string) (string, error) {
	if s == "*" {
		return "", errors.New(`"*" must be the only value`)
	}
	if strings.Contains(s, "*") {
		return "", errors.New("wildcards are not supported: list each origin")
	}
	u, err := url.Parse(strings.TrimSuffix(s, "/"))
	if err != nil {
		return "", errors.New("not a URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("must start with http:// or https://")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("missing host")
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(u.Host, ":") ||
		strings.ContainsAny(s, "?#") {
		return "", errors.New("must be scheme://host[:port] only, without path, query or user info")
	}
	host := strings.ToLower(u.Hostname())
	for _, r := range host {
		if r > 0x7e || r <= 0x20 {
			return "", errors.New("host must be ASCII (use the xn-- form of an internationalised domain)")
		}
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("invalid port")
		}
		if (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, nil
	}
	return scheme + "://" + host, nil
}

// CORSAnyOrigin reports whether every origin may call the authenticated API
// (CORS_ALLOWED_ORIGINS unset or "*").
func (c *Config) CORSAnyOrigin() bool {
	return len(c.CORSAllowedOrigins) == 0
}

// Per-user limits on the authenticated API, used when Auth0 is configured
// (also partially, as for AllowPrivateTargets) and the variables are unset.
// Pure API-key-only (self-hosted) mode has no per-user limit by default.
const (
	// DefaultUserRateLimit is the sustained rate, per minute (20/s).
	DefaultUserRateLimit = 1200
	// DefaultUserRateBurst covers a script creating or updating a thousand
	// monitors in a row at full speed.
	DefaultUserRateBurst = 1000
	// DefaultUserMaxConcurrent is the number of requests of one user being
	// served at the same time.
	DefaultUserMaxConcurrent = 10
)

// Upper bounds of the per-user limit variables. Far above any useful value,
// they keep the derived limiter parameters valid: the refill interval
// (time.Minute / USER_RATE_LIMIT) stays at least 60 microseconds and the idle
// time of a bucket (interval * burst) stays far below time.Duration's range.
const (
	MaxUserRateLimit     = 1_000_000 // per minute (about 16,700 per second)
	MaxUserRateBurst     = 1_000_000
	MaxUserMaxConcurrent = 100_000
)

// loadUserLimits reads USER_RATE_LIMIT, USER_RATE_BURST and
// USER_MAX_CONCURRENT (non-negative integers, 0 disables; invalid values stop
// startup).
func (c *Config) loadUserLimits() error {
	multiTenant := c.Auth0Domain != "" || c.Auth0Audience != ""
	if multiTenant {
		c.UserRateLimit = DefaultUserRateLimit
		c.UserRateBurst = DefaultUserRateBurst
		c.UserMaxConcurrent = DefaultUserMaxConcurrent
	}
	for _, e := range []struct {
		name string
		dst  *int
		max  int
	}{
		{"USER_RATE_LIMIT", &c.UserRateLimit, MaxUserRateLimit},
		{"USER_RATE_BURST", &c.UserRateBurst, MaxUserRateBurst},
		{"USER_MAX_CONCURRENT", &c.UserMaxConcurrent, MaxUserMaxConcurrent},
	} {
		v := strings.TrimSpace(os.Getenv(e.name))
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid %s %q: must be a non-negative integer (0 disables the limit)", e.name, v)
		}
		if n > e.max {
			return fmt.Errorf("invalid %s %q: at most %d (0 disables the limit)", e.name, v, e.max)
		}
		*e.dst = n
	}
	if c.UserRateLimit > 0 && c.UserRateBurst == 0 {
		// A rate needs a burst of at least one request; USER_RATE_BURST=0
		// alone does not disable the rate limit.
		if os.Getenv("USER_RATE_BURST") != "" {
			// The rate may be the default (Auth0 enabled, USER_RATE_LIMIT unset).
			src := "USER_RATE_LIMIT"
			if strings.TrimSpace(os.Getenv("USER_RATE_LIMIT")) == "" {
				src = "default USER_RATE_LIMIT"
			}
			return fmt.Errorf("invalid USER_RATE_BURST 0 while the per-user rate limit is on (%s %d per minute): use USER_RATE_LIMIT=0 to disable the rate limit", src, c.UserRateLimit)
		}
		c.UserRateBurst = DefaultUserRateBurst
	}
	return nil
}

// validateTenantDNSResolvers checks that, when private targets are not
// allowed, every TENANT_DNS_RESOLVERS address is itself allowed by the guard
// (public and not in BLOCKED_TARGET_CIDRS): tenant lookups are dialled
// through the guard and would otherwise all fail.
func (c *Config) validateTenantDNSResolvers() error {
	if c.AllowPrivateTargets() {
		return nil
	}
	g := c.Guard()
	for _, r := range c.TenantDNSResolvers {
		if !g.AllowAddr(r.Addr()) && c.TenantDNSResolversSource == TenantDNSDefault {
			return fmt.Errorf("the default TENANT_DNS_RESOLVERS (8.8.8.8,1.1.1.1) are refused by BLOCKED_TARGET_CIDRS: set TENANT_DNS_RESOLVERS to other public resolvers, or to \"system\" for the server's own resolver")
		}
		if !g.AllowAddr(r.Addr()) {
			return fmt.Errorf("invalid TENANT_DNS_RESOLVERS: %s is not a public address, which is required when private targets are not allowed (ALLOW_PRIVATE_TARGETS)", r.Addr())
		}
	}
	return nil
}

// Auth0Enabled returns true if Auth0 is configured.
func (c *Config) Auth0Enabled() bool {
	return c.Auth0Domain != "" && c.Auth0Audience != ""
}

// EncryptionEnabled returns true if an encryption key is configured.
func (c *Config) EncryptionEnabled() bool {
	return c.EncryptionKey != ""
}

// Auth0PartiallyConfigured reports whether only one of AUTH0_DOMAIN and
// AUTH0_AUDIENCE is set: Auth0 is then not enabled (Auth0Enabled is false).
func (c *Config) Auth0PartiallyConfigured() bool {
	return (c.Auth0Domain != "") != (c.Auth0Audience != "")
}

// AllowPrivateTargets reports whether monitors and webhook/Slack contacts may
// reach private and other non-public addresses. ALLOW_PRIVATE_TARGETS wins
// when set; otherwise they are blocked whenever AUTH0_DOMAIN or
// AUTH0_AUDIENCE is set (multi-tenant, including a partial Auth0
// configuration, where the server runs in API-key-only mode but tenants'
// API keys may still be in use) and allowed only when neither is set
// (self-hosted, API-key-only).
func (c *Config) AllowPrivateTargets() bool {
	if c.AllowPrivateTargetsOverride != nil {
		return *c.AllowPrivateTargetsOverride
	}
	return c.Auth0Domain == "" && c.Auth0Audience == ""
}

// PrivateTargetsReason explains, for the startup log, where the
// AllowPrivateTargets policy comes from.
func (c *Config) PrivateTargetsReason() string {
	switch {
	case c.AllowPrivateTargetsOverride != nil:
		return "set by ALLOW_PRIVATE_TARGETS"
	case c.Auth0Enabled():
		return "default for Auth0 (multi-tenant) mode"
	case c.Auth0PartiallyConfigured():
		return "default when AUTH0_DOMAIN or AUTH0_AUDIENCE is set (partial Auth0 configuration)"
	default:
		return "default for API-key-only (self-hosted) mode"
	}
}

// resolveSMTPSenders validates the sender addresses when SMTP is configured
// (SMTP_HOST set), so a bad value stops startup instead of making every email
// fail when it is composed. SMTP_FROM and SMTP_FROM_NOREPLY, when set, must
// each be one address with an optional display name ("Name <a@example.com>"
// or "a@example.com"). SMTP_FROM unset keeps existing deployments starting:
// before this check such a deployment sent its mail with an empty sender
// (MAIL FROM:<>, "From: Pong <>"); it now uses SMTP_USER when that is an
// email address, otherwise pong@ followed by the BASE_URL host name (or
// pong@localhost), and main logs a warning (SMTPFromDefaulted).
func (c *Config) resolveSMTPSenders() error {
	if !c.SMTPConfigured() {
		return nil
	}
	if c.SMTPFrom == "" {
		c.SMTPFrom = c.fallbackSMTPFrom()
		c.SMTPFromDefaulted = true
	} else if err := validateSender(c.SMTPFrom); err != nil {
		return fmt.Errorf("invalid SMTP_FROM %q: %w", c.SMTPFrom, err)
	}
	if c.SMTPFromNoreply != "" {
		if err := validateSender(c.SMTPFromNoreply); err != nil {
			return fmt.Errorf("invalid SMTP_FROM_NOREPLY %q: %w", c.SMTPFromNoreply, err)
		}
	}
	return nil
}

// validateSender checks an operator-configured sender: one address with an
// optional display name, no control characters.
func validateSender(s string) error {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return errors.New("must not contain control characters")
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil {
		return fmt.Errorf("must be one email address, optionally with a display name (e.g. \"Pong <alerts@example.com>\"): %v", err)
	}
	if !strings.Contains(a.Address, "@") {
		return errors.New("must be an email address")
	}
	return nil
}

// fallbackSMTPFrom is the sender used when SMTP_FROM is not set.
func (c *Config) fallbackSMTPFrom() string {
	if c.SMTPUser != "" {
		if a, err := mail.ParseAddress(c.SMTPUser); err == nil && a.Name == "" && a.Address == c.SMTPUser {
			return c.SMTPUser
		}
	}
	host := "localhost"
	if u, err := url.Parse(c.BaseURL); err == nil {
		if h := u.Hostname(); h != "" {
			if _, err := netip.ParseAddr(h); err != nil {
				host = h
			}
		}
	}
	addr := "pong@" + host
	if _, err := mail.ParseAddress(addr); err != nil {
		return "pong@localhost"
	}
	return addr
}

// SMTPConfigured reports whether an SMTP server is configured for email
// alerts and verification emails.
func (c *Config) SMTPConfigured() bool {
	return c.SMTPHost != ""
}

// RequireEmailVerification reports whether new or changed email alert
// contacts must confirm their address (by clicking the emailed link) before
// they receive alerts or test emails. REQUIRE_EMAIL_VERIFICATION wins when
// set; otherwise verification is required whenever AUTH0_DOMAIN or
// AUTH0_AUDIENCE is set (multi-tenant, including a partial Auth0
// configuration, as for AllowPrivateTargets) and SMTP is configured, so
// tenants cannot make the server mail addresses that never opted in. It is
// off by default in API-key-only (self-hosted) mode and when SMTP is not
// configured (no verification email could be sent).
func (c *Config) RequireEmailVerification() bool {
	if c.RequireEmailVerificationOverride != nil {
		return *c.RequireEmailVerificationOverride
	}
	return (c.Auth0Domain != "" || c.Auth0Audience != "") && c.SMTPConfigured()
}

// EmailVerificationReason explains, for the startup log, where the
// RequireEmailVerification policy comes from.
func (c *Config) EmailVerificationReason() string {
	switch {
	case c.RequireEmailVerificationOverride != nil:
		return "set by REQUIRE_EMAIL_VERIFICATION"
	case c.Auth0Domain == "" && c.Auth0Audience == "":
		return "default for API-key-only (self-hosted) mode"
	case !c.SMTPConfigured():
		return "default when SMTP is not configured"
	default:
		return "default for Auth0 (multi-tenant) mode with SMTP configured"
	}
}

// Guard returns the outbound destination guard for tenant-driven traffic:
// the AllowPrivateTargets policy, BLOCKED_TARGET_CIDRS and
// TENANT_DNS_RESOLVERS. Every component that connects on behalf of tenants
// (checkers, alerter, API validation and test button) builds its guard here.
func (c *Config) Guard() *netguard.Guard {
	return netguard.NewWithOptions(netguard.Options{
		AllowPrivate: c.AllowPrivateTargets(),
		Resolvers:    c.TenantDNSResolvers,
		ExtraBlocked: c.BlockedTargetCIDRs,
	})
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
