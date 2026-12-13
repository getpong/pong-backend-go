package config

import (
	"strings"
	"testing"
)

func TestMaxAlertEmailsPerHour(t *testing.T) {
	for _, tt := range []struct {
		value   string
		want    int
		wantErr bool
	}{
		{"", DefaultMaxAlertEmailsPerHour, false},
		{"0", 0, false},
		{" 5 ", 5, false},
		{"-1", 0, true},
		{"many", 0, true},
	} {
		t.Run(tt.value, func(t *testing.T) {
			setEnv(t, map[string]string{"ADMIN_API_KEY": "pong_x", "MAX_ALERT_EMAILS_PER_HOUR": tt.value})
			cfg, err := Load()
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "MAX_ALERT_EMAILS_PER_HOUR") {
					t.Fatalf("Load error = %v, want invalid MAX_ALERT_EMAILS_PER_HOUR", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.MaxAlertEmailsPerHour != tt.want {
				t.Fatalf("MaxAlertEmailsPerHour = %d, want %d", cfg.MaxAlertEmailsPerHour, tt.want)
			}
		})
	}
}
