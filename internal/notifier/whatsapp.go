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
		return []map[string]string{{"type": "text", "text": message(event)}}
	}
	sourceIP := "Unknown address"
	if event.SourceIP.IsValid() {
		sourceIP = event.SourceIP.String()
	}
	values := []string{
		fieldOr(event.Server, "Unknown server"),
		fieldOr(event.SSHUsername, "Unknown account"),
		sourceIP,
		accessMethod(event),
		fieldOr(string(event.TrustClassification), "UNKNOWN") + " · " + fieldOr(string(event.Severity), "UNKNOWN"),
		"Unknown time",
	}
	if !event.Timestamp.IsZero() {
		values[5] = event.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	parameters := make([]map[string]string, 0, len(values))
	for _, value := range values {
		parameters = append(parameters, map[string]string{"type": "text", "text": value})
	}
	return parameters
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
