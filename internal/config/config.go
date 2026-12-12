package config

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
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
}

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

	if v := os.Getenv("TENANT_DNS_RESOLVERS"); v != "" {
		resolvers, err := netguard.ParseResolvers(v)
		if err != nil {
			return nil, fmt.Errorf("invalid TENANT_DNS_RESOLVERS: %w", err)
		}
		if len(resolvers) == 0 {
			return nil, fmt.Errorf("invalid TENANT_DNS_RESOLVERS %q: no resolver address", v)
		}
		cfg.TenantDNSResolvers = resolvers
	}
	if err := cfg.validateTenantDNSResolvers(); err != nil {
		return nil, err
	}

	return cfg, nil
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
