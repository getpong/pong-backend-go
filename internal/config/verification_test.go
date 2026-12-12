package config

import (
	"strings"
	"testing"
)

func TestEmailVerificationDefault(t *testing.T) {
	const smtp = "smtp.example.com"
	tests := []struct {
		name    string
		env     map[string]string
		require bool
		reason  string
	}{
		{"api key only, smtp", map[string]string{"ADMIN_API_KEY": "pong_x", "SMTP_HOST": smtp}, false, "self-hosted"},
		{"api key only, no smtp", map[string]string{"ADMIN_API_KEY": "pong_x"}, false, "self-hosted"},
		{"auth0, smtp", map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud", "SMTP_HOST": smtp}, true, "multi-tenant"},
		{"auth0, no smtp", map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud"}, false, "SMTP is not configured"},
		{"partial: domain only, smtp", map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "SMTP_HOST": smtp}, true, "multi-tenant"},
		{"partial: audience only, smtp", map[string]string{"AUTH0_AUDIENCE": "aud", "ADMIN_API_KEY": "pong_x", "SMTP_HOST": smtp}, true, "multi-tenant"},
		{"override false in multi-tenant", map[string]string{"AUTH0_DOMAIN": "t.eu.auth0.com", "AUTH0_AUDIENCE": "aud", "SMTP_HOST": smtp, "REQUIRE_EMAIL_VERIFICATION": "false"}, false, "REQUIRE_EMAIL_VERIFICATION"},
		{"override true in self-hosted", map[string]string{"ADMIN_API_KEY": "pong_x", "SMTP_HOST": smtp, "REQUIRE_EMAIL_VERIFICATION": "true"}, true, "REQUIRE_EMAIL_VERIFICATION"},
		{"override 1", map[string]string{"ADMIN_API_KEY": "pong_x", "REQUIRE_EMAIL_VERIFICATION": "1"}, true, "REQUIRE_EMAIL_VERIFICATION"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SMTP_HOST", "")
			t.Setenv("REQUIRE_EMAIL_VERIFICATION", "")
			setEnv(t, tt.env)
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.RequireEmailVerification(); got != tt.require {
				t.Fatalf("RequireEmailVerification = %v, want %v", got, tt.require)
			}
			if r := cfg.EmailVerificationReason(); !strings.Contains(r, tt.reason) {
				t.Fatalf("reason = %q, want it to mention %q", r, tt.reason)
			}
		})
	}
}

func TestEmailVerificationInvalidValue(t *testing.T) {
	setEnv(t, map[string]string{"ADMIN_API_KEY": "pong_x", "REQUIRE_EMAIL_VERIFICATION": "yes please"})
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "REQUIRE_EMAIL_VERIFICATION") {
		t.Fatalf("Load error = %v, want invalid REQUIRE_EMAIL_VERIFICATION", err)
	}
}

func TestSMTPFromValidation(t *testing.T) {
	tests := []struct {
		name      string
		env       map[string]string
		wantErr   string
		wantFrom  string
		defaulted bool
	}{
		{"no smtp: not checked", map[string]string{"SMTP_FROM": "not an address"}, "", "not an address", false},
		{"bare address", map[string]string{"SMTP_HOST": "smtp", "SMTP_FROM": "alerts@example.com"}, "", "alerts@example.com", false},
		{"display name", map[string]string{"SMTP_HOST": "smtp", "SMTP_FROM": "Pong Alerts <alerts@example.com>"}, "", "Pong Alerts <alerts@example.com>", false},
		{"invalid", map[string]string{"SMTP_HOST": "smtp", "SMTP_FROM": "Pong <alerts>"}, "SMTP_FROM", "", false},
		{"two addresses", map[string]string{"SMTP_HOST": "smtp", "SMTP_FROM": "a@example.com, b@example.com"}, "SMTP_FROM", "", false},
		{"invalid noreply", map[string]string{"SMTP_HOST": "smtp", "SMTP_FROM": "a@example.com", "SMTP_FROM_NOREPLY": "noreply"}, "SMTP_FROM_NOREPLY", "", false},
		{"unset: SMTP_USER address", map[string]string{"SMTP_HOST": "smtp", "SMTP_USER": "mailer@example.com"}, "", "mailer@example.com", true},
		{"unset: BASE_URL host", map[string]string{"SMTP_HOST": "smtp", "SMTP_USER": "apikey", "BASE_URL": "https://pong.example.com:8443"}, "", "pong@pong.example.com", true},
		{"unset: defaults", map[string]string{"SMTP_HOST": "smtp"}, "", "pong@localhost", true},
		{"unset: IP base URL", map[string]string{"SMTP_HOST": "smtp", "BASE_URL": "http://192.0.2.1:8080"}, "", "pong@localhost", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, k := range []string{"SMTP_HOST", "SMTP_FROM", "SMTP_FROM_NOREPLY", "SMTP_USER", "BASE_URL", "REQUIRE_EMAIL_VERIFICATION"} {
				t.Setenv(k, "")
			}
			env := map[string]string{"ADMIN_API_KEY": "pong_x"}
			for k, v := range tt.env {
				env[k] = v
			}
			setEnv(t, env)
			cfg, err := Load()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load error = %v, want one about %s", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.SMTPFrom != tt.wantFrom || cfg.SMTPFromDefaulted != tt.defaulted {
				t.Fatalf("SMTPFrom = %q (defaulted %v), want %q (%v)", cfg.SMTPFrom, cfg.SMTPFromDefaulted, tt.wantFrom, tt.defaulted)
			}
		})
	}
}
