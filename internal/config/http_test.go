package config

import (
	"slices"
	"strings"
	"testing"
)

func TestTenantDNSResolversSource(t *testing.T) {
	strict := map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud"}
	for _, tt := range []struct {
		env  map[string]string
		want string
	}{
		{strict, TenantDNSDefault},
		{map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud", "TENANT_DNS_RESOLVERS": "9.9.9.9"}, TenantDNSFromEnv},
		{map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud", "TENANT_DNS_RESOLVERS": "system"}, TenantDNSSystem},
		{map[string]string{"ADMIN_API_KEY": "pong_x"}, TenantDNSSystem},
	} {
		setEnv(t, tt.env)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TenantDNSResolversSource != tt.want {
			t.Fatalf("%v: source = %q, want %q", tt.env, cfg.TenantDNSResolversSource, tt.want)
		}
	}
	// The default list is copied, not shared.
	setEnv(t, strict)
	cfg, _ := Load()
	cfg.TenantDNSResolvers[0] = cfg.TenantDNSResolvers[1]
	if DefaultTenantDNSResolvers[0].String() != "8.8.8.8:53" {
		t.Fatal("Load returned the shared default slice")
	}
}

func TestCORSAllowedOrigins(t *testing.T) {
	base := map[string]string{"ADMIN_API_KEY": "pong_x"}
	for _, tt := range []struct {
		value   string
		want    []string
		anyOrig bool
		set     bool
		wantErr string
	}{
		{"", nil, true, false, ""},
		{"*", nil, true, true, ""},
		{" * ", nil, true, true, ""},
		{"https://app.example.com", []string{"https://app.example.com"}, false, true, ""},
		{"HTTPS://App.Example.COM/, http://localhost:4200 ,https://app.example.com:443",
			[]string{"https://app.example.com", "http://localhost:4200"}, false, true, ""},
		{"http://example.com:80,http://[::1]:4200", []string{"http://example.com", "http://[::1]:4200"}, false, true, ""},
		{"https://app.example.com/path", nil, false, false, "without path"},
		{"https://app.example.com?x=1", nil, false, false, "without path"},
		{"https://u:p@app.example.com", nil, false, false, "user info"},
		{"app.example.com", nil, false, false, "http:// or https://"},
		{"ftp://app.example.com", nil, false, false, "http:// or https://"},
		{"null", nil, false, false, "http:// or https://"},
		{"https://*.example.com", nil, false, false, "wildcards"},
		{"*,https://app.example.com", nil, false, false, "only value"},
		{"https://app.example.com:99999", nil, false, false, "invalid port"},
		{"https://app.example.com:", nil, false, false, "scheme://host"},
		{"https://bücher.example", nil, false, false, "ASCII"},
		{" , ", nil, false, false, "no origin"},
	} {
		env := map[string]string{"CORS_ALLOWED_ORIGINS": tt.value}
		for k, v := range base {
			env[k] = v
		}
		setEnv(t, env)
		cfg, err := Load()
		if tt.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), "CORS_ALLOWED_ORIGINS") {
				t.Fatalf("%q: err = %v, want %q", tt.value, err, tt.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", tt.value, err)
		}
		if !slices.Equal(cfg.CORSAllowedOrigins, tt.want) || cfg.CORSAnyOrigin() != tt.anyOrig || cfg.CORSOriginsSet != tt.set {
			t.Fatalf("%q: origins = %v any = %v set = %v", tt.value, cfg.CORSAllowedOrigins, cfg.CORSAnyOrigin(), cfg.CORSOriginsSet)
		}
	}
}

func TestUserLimits(t *testing.T) {
	auth0 := map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud"}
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
	self := map[string]string{"ADMIN_API_KEY": "pong_x"}
	for _, tt := range []struct {
		name              string
		env               map[string]string
		rate, burst, conc int
		wantErr           string
	}{
		{"auth0 defaults", auth0, 1200, 1000, 10, ""},
		{"partial auth0 defaults", map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com"}, 1200, 1000, 10, ""},
		{"self-hosted: off", self, 0, 0, 0, ""},
		{"self-hosted opt in", with(self, "USER_MAX_CONCURRENT", "4", "USER_RATE_LIMIT", "60"), 60, 1000, 4, ""},
		{"disable all", with(auth0, "USER_RATE_LIMIT", "0", "USER_MAX_CONCURRENT", "0"), 0, 1000, 0, ""},
		{"custom", with(auth0, "USER_RATE_LIMIT", "600", "USER_RATE_BURST", "50", "USER_MAX_CONCURRENT", "3"), 600, 50, 3, ""},
		{"negative", with(auth0, "USER_RATE_LIMIT", "-1"), 0, 0, 0, "invalid USER_RATE_LIMIT"},
		{"not a number", with(auth0, "USER_MAX_CONCURRENT", "ten"), 0, 0, 0, "invalid USER_MAX_CONCURRENT"},
		{"zero burst, default rate", with(auth0, "USER_RATE_BURST", "0"), 0, 0, 0, "invalid USER_RATE_BURST 0 while the per-user rate limit is on (default USER_RATE_LIMIT 1200 per minute)"},
		{"zero burst, rate set", with(auth0, "USER_RATE_LIMIT", "600", "USER_RATE_BURST", "0"), 0, 0, 0, "invalid USER_RATE_BURST 0 while the per-user rate limit is on (USER_RATE_LIMIT 600 per minute)"},
		{"zero burst, rate off", with(auth0, "USER_RATE_LIMIT", "0", "USER_RATE_BURST", "0"), 0, 0, 10, ""},
		{"maxima", with(auth0, "USER_RATE_LIMIT", "1000000", "USER_RATE_BURST", "1000000", "USER_MAX_CONCURRENT", "100000"), 1000000, 1000000, 100000, ""},
		{"rate too large", with(auth0, "USER_RATE_LIMIT", "60000000001"), 0, 0, 0, "invalid USER_RATE_LIMIT"},
		{"rate just above max", with(auth0, "USER_RATE_LIMIT", "1000001"), 0, 0, 0, "at most 1000000"},
		{"burst too large", with(auth0, "USER_RATE_BURST", "9223372036854775807"), 0, 0, 0, "invalid USER_RATE_BURST"},
		{"concurrent too large", with(auth0, "USER_MAX_CONCURRENT", "100001"), 0, 0, 0, "invalid USER_MAX_CONCURRENT"},
	} {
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
			if cfg.UserRateLimit != tt.rate || cfg.UserRateBurst != tt.burst || cfg.UserMaxConcurrent != tt.conc {
				t.Fatalf("got rate %d burst %d concurrent %d", cfg.UserRateLimit, cfg.UserRateBurst, cfg.UserMaxConcurrent)
			}
		})
	}
}
