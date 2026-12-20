package dashboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"tailwatch/internal/crypto"
	"tailwatch/internal/events"
	"tailwatch/internal/store"
)

func parseInt(s string) (int, error) { return strconv.Atoi(s) }

// jsonRaw returns raw JSON for embedding, or nil.
func jsonRaw(s string) any {
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return nil
	}
	return v
}

func ipStrings(ips []netip.Addr) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func parseIPs(list []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

func validateTrust(t trustConfig) error {
	for _, u := range t.TrustedUsers {
		if strings.TrimSpace(u) != u || u == "" {
			return errors.New("trusted_users require nonempty values without surrounding whitespace")
		}
	}
	for _, d := range t.TrustedDeviceIDs {
		if strings.TrimSpace(d) != d || d == "" {
			return errors.New("trusted_device_ids require nonempty values without surrounding whitespace")
		}
	}
	ips := make(map[netip.Addr]struct{}, len(t.TrustedIPs))
	for _, s := range t.TrustedIPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("invalid trusted IP %q", s)
		}
		ip = ip.Unmap()
		if _, exists := ips[ip]; exists {
			return fmt.Errorf("duplicate trusted IP %q", s)
		}
		ips[ip] = struct{}{}
	}
	labels := make(map[string]struct{}, len(t.TrustedIPLabels))
	for rawIP, label := range t.TrustedIPLabels {
		ip, err := netip.ParseAddr(rawIP)
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("invalid trusted IP label key %q", rawIP)
		}
		ip = ip.Unmap()
		if _, ok := ips[ip]; !ok {
			return fmt.Errorf("trusted IP label %q has no matching trusted IP", rawIP)
		}
		if _, exists := labels[ip.String()]; exists {
			return fmt.Errorf("duplicate trusted IP label key %q", ip)
		}
		labels[ip.String()] = struct{}{}
		if strings.TrimSpace(label) != label || label == "" || utf8.RuneCountInString(label) > 80 {
			return fmt.Errorf("trusted IP label for %q must be 1-80 characters without surrounding whitespace", rawIP)
		}
	}
	return nil
}

var botTokenRe = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

func validBotToken(token string) bool { return botTokenRe.MatchString(token) }

func validateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("webhook requires an HTTPS URL without embedded credentials or a fragment")
	}
	return nil
}

func encryptCredential(master []byte, secret string) (string, error) {
	return crypto.Encrypt(master, secret)
}

func decryptCredential(master []byte, sealed string) (string, error) {
	return crypto.Decrypt(master, sealed)
}

// notificationConfig is the stored integration (credential and webhook URL sealed).
type notificationConfig struct {
	Provider   string            `json:"provider"`
	WebhookURL string            `json:"webhook_url,omitempty"` // encrypted
	Telegram   map[string]string `json:"telegram,omitempty"`
	WhatsApp   map[string]string `json:"whatsapp,omitempty"`
	Credential string            `json:"credential,omitempty"` // encrypted
}

type whatsAppInput struct {
	PhoneNumberID string `json:"phone_number_id"`
	Recipient     string `json:"recipient"`
	Template      string `json:"template"`
	Language      string `json:"language"`
	APIVersion    string `json:"api_version"`
	MessageFormat string `json:"message_format"`
}

var (
	whatsAppDigits  = regexp.MustCompile(`^[0-9]+$`)
	graphAPIVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+$`)
)

func validateWhatsAppInput(wa whatsAppInput) error {
	if !whatsAppDigits.MatchString(wa.PhoneNumberID) || !whatsAppDigits.MatchString(wa.Recipient) {
		return errors.New("WhatsApp requires a numeric phone number ID and recipient")
	}
	if strings.TrimSpace(wa.Template) == "" || strings.TrimSpace(wa.Language) == "" {
		return errors.New("WhatsApp requires a template name and language")
	}
	if !graphAPIVersion.MatchString(wa.APIVersion) {
		return errors.New("WhatsApp API version must use the format vN.N")
	}
	if wa.MessageFormat != "single_message" && wa.MessageFormat != "structured" && wa.MessageFormat != "structured_v2" {
		return errors.New("WhatsApp message format is invalid")
	}
	return nil
}

// buildNotificationConfig validates provider settings and seals the credential and webhook URL.
func (s *Server) buildNotificationConfig(provider, webhookURL, credential, chatID string, wa whatsAppInput) (string, error) {
	provider = strings.TrimSpace(provider)
	if provider == "" {
		provider = "stdout"
	}
	cfg := notificationConfig{Provider: provider}
	switch provider {
	case "stdout":
	case "webhook":
		if err := validateWebhookURL(webhookURL); err != nil {
			return "", err
		}
		sealed, err := encryptCredential(s.master, webhookURL)
		if err != nil {
			return "", err
		}
		cfg.WebhookURL = sealed
	case "telegram":
		if chatID == "" {
			return "", errors.New("telegram requires a chat_id")
		}
		if !validBotToken(credential) {
			return "", errors.New("telegram requires a valid bot token")
		}
		cfg.Telegram = map[string]string{"chat_id": chatID}
		sealed, err := encryptCredential(s.master, credential)
		if err != nil {
			return "", err
		}
		cfg.Credential = sealed
	case "whatsapp":
		if wa.PhoneNumberID == "" || wa.Recipient == "" || wa.Template == "" || wa.Language == "" || wa.APIVersion == "" {
			return "", errors.New("whatsapp requires phone_number_id, recipient, template, language and api_version")
		}
		if credential == "" {
			return "", errors.New("whatsapp requires an access token")
		}
		cfg.WhatsApp = map[string]string{
			"phone_number_id": wa.PhoneNumberID, "recipient": wa.Recipient,
			"template": wa.Template, "language": wa.Language, "api_version": wa.APIVersion,
		}
		sealed, err := encryptCredential(s.master, credential)
		if err != nil {
			return "", err
		}
		cfg.Credential = sealed
	default:
		return "", fmt.Errorf("unknown provider %q", provider)
	}
	data, err := json.Marshal(cfg)
	return string(data), err
}

func eventFromStore(e store.Event) events.Event {
	var ip netip.Addr
	if e.SourceIP != "" {
		ip, _ = netip.ParseAddr(e.SourceIP)
	}
	classification := events.TrustClassification(e.Classification)
	if classification == "UNRECOGNIZED_TAILNET" {
		classification = events.UntrustedTailnet
	}
	return events.Event{
		Session: events.Session{
			ID: e.ID, Timestamp: e.TS, Server: e.Server,
			SSHServer: events.SSHServer(e.SSHServer), SSHUsername: e.SSHUsername,
			SourceIP: ip, AuthMethod: e.AuthMethod,
			TailscaleUserIdentity: e.TailscaleLogin,
		},
		Decision: events.Decision{
			TrustClassification: classification,
			Severity:            events.Severity(e.Severity), Reason: e.Reason,
		},
		EventType:         "SSH_SESSION_STARTED",
		DeviceHostname:    e.DeviceHostname,
		TailscaleDeviceID: e.DeviceID,
		PeerLogin:         e.PeerLogin,
	}
}
