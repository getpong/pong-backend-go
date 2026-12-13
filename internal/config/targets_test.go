package config

import (
	"strings"
	"testing"
)

// setEnv clears the variables that affect the destination policy and sets
// the given ones.
func setEnv(t *testing.T, kv map[string]string) {
	t.Helper()
	for _, k := range []string{"AUTH0_DOMAIN", "AUTH0_AUDIENCE", "ADMIN_API_KEY", "ALLOW_PRIVATE_TARGETS",
		"TENANT_DNS_RESOLVERS", "BLOCKED_TARGET_CIDRS", "ENCRYPTION_KEY", "WORKER_COUNT", "CHECK_TICK_SECONDS",
		"RETENTION_DAYS", "TRUSTED_PROXY_HOPS", "SQLITE_SYNCHRONOUS",
		"CORS_ALLOWED_ORIGINS", "USER_RATE_LIMIT", "USER_RATE_BURST", "USER_MAX_CONCURRENT"} {
		t.Setenv(k, "")
	}
	for k, v := range kv {
		t.Setenv(k, v)
	}
}

func TestPrivateTargetsDefault(t *testing.T) {
	tests := []struct {
		name   string
		env    map[string]string
		allow  bool
		reason string
	}{
		{"api key only", map[string]string{"ADMIN_API_KEY": "pong_x"}, true, "self-hosted"},
		{"auth0", map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud"}, false, "Auth0 (multi-tenant)"},
		{"partial: domain only", map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com"}, false, "partial Auth0"},
		{"partial: audience only", map[string]string{"AUTH0_AUDIENCE": "aud", "ADMIN_API_KEY": "pong_x"}, false, "partial Auth0"},
		{"override true", map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "ALLOW_PRIVATE_TARGETS": "true"}, true, "ALLOW_PRIVATE_TARGETS"},
		{"override false", map[string]string{"ADMIN_API_KEY": "pong_x", "ALLOW_PRIVATE_TARGETS": "false"}, false, "ALLOW_PRIVATE_TARGETS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.AllowPrivateTargets(); got != tt.allow {
				t.Fatalf("AllowPrivateTargets = %v, want %v", got, tt.allow)
			}
			if got := cfg.Guard().AllowsPrivate(); got != tt.allow {
				t.Fatalf("Guard().AllowsPrivate = %v, want %v", got, tt.allow)
			}
			if r := cfg.PrivateTargetsReason(); !strings.Contains(r, tt.reason) {
				t.Fatalf("reason = %q, want it to mention %q", r, tt.reason)
			}
		})
	}

	// Authentication is unchanged: a partial configuration does not enable Auth0.
	setEnv(t, map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "ADMIN_API_KEY": "pong_x"})
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth0Enabled() || !cfg.Auth0PartiallyConfigured() {
		t.Fatalf("Auth0Enabled = %v, partial = %v", cfg.Auth0Enabled(), cfg.Auth0PartiallyConfigured())
	}
}

func TestTenantDNSResolversValidation(t *testing.T) {
	strict := map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud"}
	permissive := map[string]string{"ADMIN_API_KEY": "pong_x"}
	with := func(base map[string]string, kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
		want    []string
	}{
		{"unset", strict, "", []string{"8.8.8.8:53", "1.1.1.1:53"}},
		{"unset when permissive", permissive, "", nil},
		{"system in strict", with(strict, "TENANT_DNS_RESOLVERS", " System "), "", nil},
		{"system when permissive", with(permissive, "TENANT_DNS_RESOLVERS", "system"), "", nil},
		{"unset with override false", with(permissive, "ALLOW_PRIVATE_TARGETS", "false"), "", []string{"8.8.8.8:53", "1.1.1.1:53"}},
		{"unset with override true", with(strict, "ALLOW_PRIVATE_TARGETS", "true"), "", nil},
		{"default blocked by operator", with(strict, "BLOCKED_TARGET_CIDRS", "1.1.1.0/24"), "default TENANT_DNS_RESOLVERS", nil},
		{"system ignores blocked", with(strict, "TENANT_DNS_RESOLVERS", "system", "BLOCKED_TARGET_CIDRS", "1.1.1.0/24"), "", nil},
		{"public list", with(strict, "TENANT_DNS_RESOLVERS", "1.1.1.1, 8.8.8.8:53,[2606:4700:4700::1111]:53"), "", []string{"1.1.1.1:53", "8.8.8.8:53", "[2606:4700:4700::1111]:53"}},
		{"hostname", with(strict, "TENANT_DNS_RESOLVERS", "dns.google"), "invalid TENANT_DNS_RESOLVERS", nil},
		{"bad port", with(strict, "TENANT_DNS_RESOLVERS", "1.1.1.1:99999"), "invalid TENANT_DNS_RESOLVERS", nil},
		{"only commas", with(strict, "TENANT_DNS_RESOLVERS", " , "), "invalid TENANT_DNS_RESOLVERS", nil},
		{"private in strict", with(strict, "TENANT_DNS_RESOLVERS", "1.1.1.1,10.0.0.2"), "10.0.0.2 is not a public address", nil},
		{"azure dns in strict", with(strict, "TENANT_DNS_RESOLVERS", "168.63.129.16"), "not a public address", nil},
		{"extra blocked in strict", with(strict, "TENANT_DNS_RESOLVERS", "8.8.8.8", "BLOCKED_TARGET_CIDRS", "8.8.8.0/24"), "not a public address", nil},
		{"private when permissive", with(permissive, "TENANT_DNS_RESOLVERS", "10.0.0.2"), "", []string{"10.0.0.2:53"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			cfg, err := Load()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.TenantDNSResolvers) != len(tt.want) {
				t.Fatalf("resolvers = %v, want %v", cfg.TenantDNSResolvers, tt.want)
			}
			for i, w := range tt.want {
				if cfg.TenantDNSResolvers[i].String() != w {
					t.Fatalf("resolver %d = %s, want %s", i, cfg.TenantDNSResolvers[i], w)
				}
			}
			if cfg.Guard().HasPinnedResolvers() != (len(tt.want) > 0) {
				t.Fatal("guard pinning does not match the configuration")
			}
		})
	}
}

func TestBlockedTargetCIDRs(t *testing.T) {
	setEnv(t, map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud", "BLOCKED_TARGET_CIDRS": "93.184.216.0/24, 2001:4860::/32,203.0.114.7"})
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.BlockedTargetCIDRs) != 3 {
		t.Fatalf("prefixes = %v", cfg.BlockedTargetCIDRs)
	}
	g := cfg.Guard()
	for _, host := range []string{"93.184.216.34", "2001:4860::1", "203.0.114.7"} {
		if g.CheckHost(host) == nil {
			t.Errorf("%s allowed despite BLOCKED_TARGET_CIDRS", host)
		}
	}
	if g.CheckHost("8.8.8.8") != nil {
		t.Error("8.8.8.8 refused")
	}

	for _, bad := range []string{"example.com", "10.0.0.0/33", "1.2.3"} {
		setEnv(t, map[string]string{"ADMIN_API_KEY": "pong_x", "BLOCKED_TARGET_CIDRS": bad})
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "invalid BLOCKED_TARGET_CIDRS") {
			t.Errorf("BLOCKED_TARGET_CIDRS=%q: err = %v", bad, err)
		}
	}
}

func TestSQLiteSynchronous(t *testing.T) {
	for _, tt := range []struct {
		env, want string
		wantErr   bool
	}{
		{"", "", false}, // store default (NORMAL)
		{"normal", "NORMAL", false},
		{" FULL ", "FULL", false},
		{"OFF", "", true},
		{"1", "", true},
	} {
		setEnv(t, map[string]string{"ADMIN_API_KEY": "pong_x", "SQLITE_SYNCHRONOUS": tt.env})
		cfg, err := Load()
		if tt.wantErr {
			if err == nil || !strings.Contains(err.Error(), "SQLITE_SYNCHRONOUS") {
				t.Errorf("%q: err = %v, want an SQLITE_SYNCHRONOUS error", tt.env, err)
			}
			continue
		}
		if err != nil || cfg.SQLiteSynchronous != tt.want {
			t.Errorf("%q: got %q, %v; want %q", tt.env, cfg.SQLiteSynchronous, err, tt.want)
		}
	}
}

// RETENTION_DAYS below 1 means pruning is disabled (RetentionDays 0), never
// a cutoff at or after now.
func TestRetentionDays(t *testing.T) {
	for _, tt := range []struct {
		env     string
		want    int
		wantErr bool
	}{
		{"", 90, false},
		{"30", 30, false},
		{"0", 0, false},
		{"-1", 0, false},
		{"x", 0, true},
	} {
		setEnv(t, map[string]string{"ADMIN_API_KEY": "pong_x", "RETENTION_DAYS": tt.env})
		cfg, err := Load()
		if tt.wantErr {
			if err == nil {
				t.Errorf("%q: no error", tt.env)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tt.env, err)
		} else if cfg.RetentionDays != tt.want {
			t.Errorf("%q: got %d, want %d", tt.env, cfg.RetentionDays, tt.want)
		}
	}
}
