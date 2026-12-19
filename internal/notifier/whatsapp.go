package notifier

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode"

	"tailwatch/internal/config"
	"tailwatch/internal/events"
)

type whatsApp struct {
	config  config.WhatsAppConfig
	token   string
	client  *http.Client
	baseURL string
}

var graphVersionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+$`)

func newWhatsApp(cfg config.WhatsAppConfig, token string) (*whatsApp, error) {
	if token == "" || strings.IndexFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) != -1 {
		return nil, errors.New("whatsapp requires a valid access token")
	}
	if !graphVersionPattern.MatchString(cfg.APIVersion) {
		return nil, errors.New("whatsapp requires a valid Graph API version")
	}
	if cfg.MessageFormat != "" && cfg.MessageFormat != "single_message" && cfg.MessageFormat != "structured" {
		return nil, errors.New("whatsapp message format is invalid")
	}
	return &whatsApp{config: cfg, token: token, client: newHTTPClient(), baseURL: "https://graph.facebook.com"}, nil
}

func (w *whatsApp) Send(ctx context.Context, e events.Event) error {
	endpoint := w.baseURL + "/" + w.config.APIVersion + "/" + w.config.PhoneNumberID + "/messages"
	parameters := whatsappParameters(e, w.config.MessageFormat)
	body := map[string]any{
		"type": "body", "parameters": parameters,
	}
	payload := map[string]any{
		"messaging_product": "whatsapp", "type": "template", "to": w.config.Recipient,
		"template": map[string]any{
			"name": w.config.Template, "language": map[string]string{"code": w.config.Language},
			"components": []map[string]any{body},
		},
	}
	headers := http.Header{"Authorization": []string{"Bearer " + w.token}}
	var response struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	if err := postJSON(ctx, w.client, endpoint, headers, payload, &response); err != nil {
		return err
	}
	if len(response.Messages) == 0 || response.Messages[0].ID == "" {
		return errors.New("WhatsApp did not return a message ID")
	}
	return nil
}

func whatsappParameters(event events.Event, format string) []map[string]string {
	if format == "" || format == "single_message" {
		return []map[string]string{{"type": "text", "text": whatsappMessage(event)}}
	}
	d := details(event)
	values := []string{
		fieldOr(d.server, "Unknown server"),
		fieldOr(d.username, "Unknown account"),
		fieldOr(d.sourceIP, "Unknown address"),
		d.accessMethod,
		fieldOr(d.classification, "UNKNOWN") + " · " + fieldOr(d.severity, "UNKNOWN"),
		"Unknown time",
	}
	if d.timestamp != "" {
		values[5] = d.timestamp
	}
	parameters := make([]map[string]string, 0, len(values))
	for _, value := range values {
		parameters = append(parameters, map[string]string{"type": "text", "text": value})
	}
	return parameters
}

func whatsappMessage(event events.Event) string {
	d := details(event)
	lines := []string{"🔐 SSH LOGIN DETECTED"}
	classificationParts := make([]string, 0, 2)
	if d.classification != "" {
		classificationParts = append(classificationParts, d.classification)
	}
	if d.severity != "" {
		classificationParts = append(classificationParts, d.severity)
	}
	classification := strings.Join(classificationParts, " · ")
	if classification != "" {
		lines = append(lines, "", "CLASSIFICATION", classification)
	}
	account := make([]string, 0, 2)
	if d.username != "" {
		account = append(account, "Username: "+d.username)
	}
	if d.server != "" {
		account = append(account, "Server: "+d.server)
	}
	if len(account) > 0 {
		lines = append(lines, "", "ACCOUNT")
		lines = append(lines, account...)
	}
	connection := make([]string, 0, 3)
	if d.sourceIP != "" {
		connection = append(connection, "Source IP: "+d.sourceIP)
	}
	if d.accessMethod != "Unknown access method" {
		connection = append(connection, "Access method: "+d.accessMethod)
	}
	if d.authMethod != "" {
		connection = append(connection, "Authentication: "+d.authMethod)
	}
	if len(connection) > 0 {
		lines = append(lines, "", "CONNECTION")
		lines = append(lines, connection...)
	}
	if d.timestamp != "" {
		lines = append(lines, "", "TIME", d.timestamp)
	}
	tailscale := make([]string, 0, 3)
	if d.tailscaleUser != "" {
		tailscale = append(tailscale, "Tailscale identity: "+d.tailscaleUser)
	}
	if d.deviceHostname != "" {
		tailscale = append(tailscale, "Device: "+d.deviceHostname)
	}
	if d.peerLogin != "" {
		tailscale = append(tailscale, "Peer owner: "+d.peerLogin)
	}
	if len(tailscale) > 0 {
		lines = append(lines, "", "TAILSCALE")
		lines = append(lines, tailscale...)
	}
	lines = append(lines, "", "TAILWATCH")
	return strings.Join(lines, "\n")
}

func accessMethod(event events.Event) string {
	switch event.SSHServer {
	case events.OpenSSH:
		if event.TailscaleDeviceID != "" {
			return "OpenSSH (Tailscale peer)"
		}
		return "OpenSSH"
	case events.TailscaleSSH:
		return "Tailscale SSH"
	default:
		return "Unknown access method"
	}
}

func fieldOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return field(value)
}
