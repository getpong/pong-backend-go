package alerter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/getpong/pong-backend-go/internal/model"
)

type slackMessage struct {
	Text string `json:"text"`
}

// sendSlack posts a formatted alert message to a Slack incoming webhook URL.
// The delivery is bounded by httpSendTimeout regardless of ctx.
func sendSlack(ctx context.Context, s *HTTPSender, webhookURL string, event model.StateChangeEvent) error {
	statusEmoji := ":white_check_mark:"
	if event.NewStatus == "down" {
		statusEmoji = ":rotating_light:"
	}

	text := fmt.Sprintf(
		"%s *%s* is now *%s*\nTarget: %s\nPrevious status: %s\nMessage: %s\nChecked at: %s",
		statusEmoji,
		event.Monitor.Name,
		strings.ToUpper(event.NewStatus),
		event.Monitor.Target,
		event.OldStatus,
		event.Result.Message,
		event.Result.CheckedAt.Format("2006-01-02 15:04:05 UTC"),
	)

	payload := slackMessage{Text: text}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal slack payload: %w", err)
	}

	header := http.Header{}
	header.Set("Content-Type", "application/json")

	status, err := s.postJSON(ctx, webhookURL, body, header)
	if err != nil {
		return fmt.Errorf("send slack message: %w", err)
	}

	if status != http.StatusOK {
		return fmt.Errorf("slack webhook returned status %d", status)
	}

	return nil
}
