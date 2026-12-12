package notifier

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"tailwatch/internal/events"
)

type telegram struct {
	endpoint string
	chatID   string
	threadID int64
	client   *http.Client
}

var botToken = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

func newTelegram(chatID, threadID, token string) (*telegram, error) {
	if !botToken.MatchString(token) {
		return nil, errors.New("telegram requires a valid bot token")
	}
	sender := &telegram{
		endpoint: "https://api.telegram.org/bot" + token + "/sendMessage",
		chatID:   chatID, client: newHTTPClient(),
	}
	if threadID != "" {
		id, err := strconv.ParseInt(threadID, 10, 64)
		if err != nil || id <= 0 {
			return nil, errors.New("Telegram topic ID must be a positive integer")
		}
		sender.threadID = id
	}
	return sender, nil
}

func (t *telegram) Send(ctx context.Context, e events.Event) error {
	payload := map[string]any{
		"chat_id": t.chatID, "text": message(e),
		"link_preview_options": map[string]bool{"is_disabled": true},
	}
	if t.threadID > 0 {
		payload["message_thread_id"] = t.threadID
	}
	var response struct {
		OK bool `json:"ok"`
	}
	if err := postJSON(ctx, t.client, t.endpoint, nil, payload, &response); err != nil {
		return err
	}
	if !response.OK {
		return errors.New("Telegram did not accept the message")
	}
	return nil
}
