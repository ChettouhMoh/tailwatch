package notifier

import (
	"context"
	"errors"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"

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
		"chat_id": t.chatID, "text": telegramMessage(e), "parse_mode": "HTML",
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

func telegramMessage(e events.Event) string {
	d := details(e)
	if isUntrustedTailnet(e) {
		return telegramUntrustedMessage(e, d)
	}
	classification := fieldOr(d.classification, "UNKNOWN")
	severity := fieldOr(d.severity, "UNKNOWN")
	lines := []string{
		"🔐 <b>SSH LOGIN DETECTED</b>",
		"",
		"<b>CLASSIFICATION</b>",
		telegramCode(classification + " · " + severity),
	}
	account := make([]string, 0, 2)
	if d.username != "" {
		account = append(account, "Username: "+telegramCode(d.username))
	}
	if d.server != "" {
		account = append(account, "Server: "+telegramCode(d.server))
	}
	if len(account) > 0 {
		lines = append(lines, "", "<b>ACCOUNT</b>")
		lines = append(lines, account...)
	}
	connection := make([]string, 0, 3)
	if d.sourceIP != "" {
		connection = append(connection, "Source IP: "+telegramCode(d.sourceIP))
	}
	if d.accessMethod != "Unknown access method" {
		connection = append(connection, "Access method: "+telegramCode(d.accessMethod))
	}
	if d.authMethod != "" {
		connection = append(connection, "Authentication: "+telegramCode(d.authMethod))
	}
	if len(connection) > 0 {
		lines = append(lines, "", "<b>CONNECTION</b>")
		lines = append(lines, connection...)
	}
	if d.timestamp != "" {
		lines = append(lines, "", "<b>TIME</b>", telegramCode(d.timestamp))
	}
	tailscale := make([]string, 0, 3)
	if d.tailscaleUser != "" {
		tailscale = append(tailscale, "Tailscale identity: "+telegramCode(d.tailscaleUser))
	}
	if d.deviceHostname != "" {
		tailscale = append(tailscale, "Device: "+telegramCode(d.deviceHostname))
	}
	if d.peerLogin != "" {
		tailscale = append(tailscale, "Peer owner: "+telegramCode(d.peerLogin))
	}
	if len(tailscale) > 0 {
		lines = append(lines, "", "<b>TAILSCALE</b>")
		lines = append(lines, tailscale...)
	}
	lines = append(lines, "", "TAILWATCH")
	return strings.Join(lines, "\n")
}

func telegramUntrustedMessage(e events.Event, d loginDetails) string {
	lines := []string{
		"🔐 <b>TAILSCALE DEVICE ACCESS DETECTED</b>",
		"",
		"A device from your Tailscale network accessed this server through OpenSSH over Tailscale.",
		"",
		"<b>IDENTITY STATUS</b>",
		"<b>✓ RECOGNIZED BY TAILSCALE</b>",
		"<b>⚠ NOT TRUSTED BY TAILWATCH</b>",
		"",
		"The peer was successfully identified, but it does not match your Tailwatch trusted list.",
		"",
		"<b>ACCESS DETAILS</b>",
	}
	if d.deviceHostname != "" {
		lines = append(lines, "Device: "+telegramCode(d.deviceHostname))
	}
	if d.deviceID != "" {
		lines = append(lines, "", "<b>TAILSCALE DEVICE ID</b>", "<code>"+html.EscapeString(d.deviceID)+"</code>")
	}
	if d.peerLogin != "" {
		lines = append(lines, "Tailscale owner: "+telegramCode(d.peerLogin))
	}
	if d.tailscaleUser != "" {
		lines = append(lines, "Tailscale identity: "+telegramCode(d.tailscaleUser))
	}
	if d.sourceIP != "" {
		lines = append(lines, "Source IP: "+telegramCode(d.sourceIP))
	}
	if d.server != "" {
		lines = append(lines, "Server: "+telegramCode(d.server))
	}
	if d.username != "" {
		lines = append(lines, "Server account: "+telegramCode(d.username))
	}
	if d.authMethod != "" {
		lines = append(lines, "Authentication: "+telegramCode(d.authMethod))
	}
	if d.timestamp != "" {
		lines = append(lines, "Time: "+telegramCode(d.timestamp))
	}
	lines = append(lines, "", "<b>CRITICAL</b>")
	lines = append(lines, "", "<b>TAILWATCH</b>")
	if d.deviceID != "" {
		lines = append(lines, "", "P.S. If you trust this device, copy the Device ID above and add it under:")
		lines = append(lines, "<b>Tailwatch → Trust &amp; Allowlists → Tailscale identity → Trusted device IDs.</b>")
		lines = append(lines, "This trusts this specific device without automatically trusting all eligible devices belonging to its owner.")
	} else {
		lines = append(lines, "", "P.S. The peer has no Tailscale Device ID available, so no Device ID can be added to Trusted device IDs.")
	}
	message := strings.Join(lines, "\n")
	runes := []rune(message)
	if len(runes) > 4096 {
		message = string(runes[:4096])
	}
	return message
}

func telegramCode(value string) string {
	runes := []rune(field(value))
	if len(runes) > 64 {
		value = string(runes[:64])
	} else {
		value = string(runes)
	}
	return "<code>" + html.EscapeString(value) + "</code>"
}
