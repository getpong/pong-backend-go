package alerter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/getpong/pong-backend-go/internal/model"
)

type webhookPayload struct {
	MonitorName   string `json:"monitor_name"`
	MonitorTarget string `json:"monitor_target"`
	Status        string `json:"status"`
	OldStatus     string `json:"old_status"`
	Message       string `json:"message"`
	CheckedAt     string `json:"checked_at"`
}

// sendWebhook sends a JSON POST request to the given URL with event details.
// The delivery is bounded by httpSendTimeout regardless of ctx.
func sendWebhook(ctx context.Context, s *HTTPSender, url string, event model.StateChangeEvent) error {
	payload := webhookPayload{
		MonitorName:   event.Monitor.Name,
		MonitorTarget: event.Monitor.Target,
		Status:        event.NewStatus,
		OldStatus:     event.OldStatus,
		Message:       event.Result.Message,
		CheckedAt:     event.Result.CheckedAt.Format("2006-01-02T15:04:05Z07:00"),
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	header := http.Header{}
	header.Set("Content-Type", "application/json")
	header.Set("User-Agent", "pong-backend-go/1.0")

	status, err := s.postJSON(ctx, url, body, header)
	if err != nil {
		return fmt.Errorf("send webhook: %w", err)
	}

	if status >= 300 {
		return fmt.Errorf("webhook returned status %d", status)
	}

	return nil
}
