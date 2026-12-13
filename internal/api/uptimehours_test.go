package api

import (
	"testing"

	"github.com/getpong/pong-backend-go/internal/store"
)

// GetUptimePercentage takes the days after the window's first one from the
// daily rollup, which PruneDailyUptime keeps for at least
// DailyUptimeMinKeepDays: a longer window would miss days still in the raw
// rows.
func TestMaxUptimeHoursWithinRollupRetention(t *testing.T) {
	if maxUptimeHours > 24*store.DailyUptimeMinKeepDays {
		t.Fatalf("maxUptimeHours %d exceeds the rollup's %d days", maxUptimeHours, store.DailyUptimeMinKeepDays)
	}
}
