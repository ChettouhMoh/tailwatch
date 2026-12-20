package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"tailwatch/internal/config"
	"tailwatch/internal/events"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMessagingProviders(t *testing.T) {
	event := events.Event{Session: events.Session{ID: "sess-1", SSHServer: events.OpenSSH, Server: "vps", SSHUsername: "deploy"}, Decision: events.Decision{TrustClassification: events.Trusted, Severity: events.SeverityNormal}}
	t.Setenv("TAILWATCH_TELEGRAM_BOT_TOKEN", "123:local_test")
	t.Setenv("TAILWATCH_WHATSAPP_ACCESS_TOKEN", "test-token")
	telegramConfig := config.NotificationConfig{Provider: "telegram"}
	telegramConfig.Telegram.ChatID = "-123"
	waConfig := config.NotificationConfig{Provider: "whatsapp", WhatsApp: config.WhatsAppConfig{
		PhoneNumberID: "1234", Recipient: "15550100000", APIVersion: "v23.0", Template: "vps_login", Language: "en_US",
	}}
	for _, tc := range []struct {
		cfg                     config.NotificationConfig
		url, authorization, ack string
		payload                 map[string]any
	}{
		{telegramConfig, "https://api.telegram.org/bot123:local_test/sendMessage", "", "{\"ok\":true}", map[string]any{
			"chat_id": "-123", "text": telegramMessage(event), "parse_mode": "HTML",
			"link_preview_options": map[string]any{"is_disabled": true},
		}},
		{waConfig, "https://graph.facebook.com/v23.0/1234/messages", "Bearer test-token", `{"messages":[{"id":"wamid.test"}]}`, map[string]any{
			"messaging_product": "whatsapp", "type": "template", "to": "15550100000", "template": map[string]any{
				"name": "vps_login", "language": map[string]any{"code": "en_US"}, "components": []any{map[string]any{
					"type": "body", "parameters": []any{map[string]any{"type": "text", "text": whatsappMessage(event)}},
				}},
			},
		}},
	} {
		t.Run(tc.cfg.Provider, func(t *testing.T) {
			sender, err := Remote(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			ack := tc.ack
			status := http.StatusOK
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != "POST" || req.URL.String() != tc.url || req.Header.Get("Authorization") != tc.authorization || req.Header.Get("Content-Type") != "application/json" {
					t.Fatal("incorrect endpoint, headers or method")
				}
				var got map[string]any
				if err := json.NewDecoder(req.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, tc.payload) {
					t.Fatalf("payload=%+v err=%v", got, err)
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(ack)), Header: make(http.Header)}, nil
			})
			switch s := sender.(type) {
			case *telegram:
				s.client.Transport = transport
			case *whatsApp:
				s.client.Transport = transport
			default:
				t.Fatalf("unexpected sender %T", s)
			}
			if err := sender.Send(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			for _, bad := range []string{"{}", `{"ok":false,"messages":[]}`, "broken"} {
				ack = bad
				if err := sender.Send(context.Background(), event); err == nil {
					t.Fatal("accepted invalid acknowledgement")
				}
			}
			status = http.StatusTooManyRequests
			if err := sender.Send(context.Background(), event); err == nil || !strings.Contains(err.Error(), "429") {
				t.Fatalf("rate limit error: %v", err)
			}
		})
	}
}

func TestTelegramMessageFormattingEscapingAndBounds(t *testing.T) {
	event := events.Event{
		Session: events.Session{
			Timestamp: time.Date(2026, 12, 19, 16, 57, 0, 0, time.FixedZone("local", 3600)),
			Server:    "<edge&prod>", SSHServer: events.OpenSSH, SSHUsername: "haydar16",
			SourceIP: netip.MustParseAddr("10.124.80.68"), AuthMethod: "publickey",
			TailscaleUserIdentity: "ops@example.com",
		},
		Decision:       events.Decision{TrustClassification: events.Trusted, Severity: events.SeverityNormal},
		DeviceHostname: "laptop",
		PeerLogin:      "ops@example.com",
	}
	got := telegramMessage(event)
	for _, want := range []string{
		"🔐 <b>SSH LOGIN DETECTED</b>",
		"<b>CLASSIFICATION</b>\n<code>TRUSTED · NORMAL</code>",
		"Username: <code>haydar16</code>",
		"Server: <code>&lt;edge&amp;prod&gt;</code>",
		"Source IP: <code>10.124.80.68</code>",
		"Access method: <code>OpenSSH</code>",
		"Authentication: <code>publickey</code>",
		"<code>2026-12-19 15:57:00 UTC</code>",
		"Tailscale identity: <code>ops@example.com</code>",
		"Device: <code>laptop</code>",
		"Peer owner: <code>ops@example.com</code>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Telegram message missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "<edge&prod>") || len([]rune(got)) > 4096 {
		t.Fatalf("Telegram message is unsafe or too long (%d runes)", len([]rune(got)))
	}

	optional := telegramMessage(events.Event{Session: events.Session{SSHServer: events.TailscaleSSH}})
	for _, absent := range []string{"Username:", "Server:", "Source IP:", "Authentication:", "Tailscale identity:", "Device:", "Peer owner:", "Unknown"} {
		if strings.Contains(optional, absent) {
			t.Errorf("Telegram message included absent optional field %q: %s", absent, optional)
		}
	}
	if !strings.Contains(optional, "Access method: <code>Tailscale SSH</code>") {
		t.Fatalf("Tailscale SSH access method missing: %s", optional)
	}

	long := events.Event{Session: events.Session{
		SSHServer:   events.OpenSSH,
		Server:      strings.Repeat("<&", 96),
		SSHUsername: strings.Repeat("x", 96),
		AuthMethod:  strings.Repeat("y", 96),
	}}
	if size := len([]rune(telegramMessage(long))); size > 4096 {
		t.Fatalf("long Telegram message has %d runes; maximum is 4096", size)
	}
}

func TestMissingChatCredentials(t *testing.T) {
	t.Setenv("TAILWATCH_TELEGRAM_BOT_TOKEN", "")
	t.Setenv("TAILWATCH_WHATSAPP_ACCESS_TOKEN", "")
	for _, name := range []string{"telegram", "whatsapp"} {
		if _, err := Remote(config.NotificationConfig{Provider: name}); err == nil {
			t.Fatalf("%s accepted missing credentials", name)
		}
	}
}

func TestTelegramTopicPayload(t *testing.T) {
	t.Setenv("TAILWATCH_TELEGRAM_BOT_TOKEN", "123456:local_test")
	event := events.Event{Session: events.Session{ID: "topic-event", SSHServer: events.OpenSSH}}
	for _, test := range []struct {
		name        string
		topic       string
		wantPresent bool
		wantValue   float64
	}{
		{name: "without topic"},
		{name: "with topic", topic: "98765", wantPresent: true, wantValue: 98765},
	} {
		t.Run(test.name, func(t *testing.T) {
			sender, err := newTelegram("-10042", test.topic, "123456:local_test")
			if err != nil {
				t.Fatal(err)
			}
			sender.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				var payload map[string]any
				if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
					t.Fatal(err)
				}
				value, exists := payload["message_thread_id"]
				if exists != test.wantPresent {
					t.Fatalf("message_thread_id present=%v, want %v", exists, test.wantPresent)
				}
				if exists && value != test.wantValue {
					t.Fatalf("message_thread_id=%v, want %v", value, test.wantValue)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Header: make(http.Header)}, nil
			})
			if err := sender.Send(context.Background(), event); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, topic := range []string{"0", "-1", "abc", "9223372036854775808"} {
		if _, err := newTelegram("-10042", topic, "123456:local_test"); err == nil {
			t.Errorf("accepted invalid Telegram topic ID %q", topic)
		}
	}
}

func TestWhatsAppSingleAndLegacyMessageFormats(t *testing.T) {
	event := events.Event{
		Session: events.Session{
			ID: "single-event", Timestamp: time.Date(2026, 12, 14, 14, 37, 0, 0, time.UTC),
			Server: "edge", SSHServer: events.OpenSSH, SSHUsername: "deploy",
		},
		Decision: events.Decision{TrustClassification: events.Trusted, Severity: events.SeverityNormal},
	}
	for _, format := range []string{"single_message", ""} {
		t.Run("format_"+format, func(t *testing.T) {
			sender, err := newWhatsApp(config.WhatsAppConfig{
				PhoneNumberID: "1234", Recipient: "15550100000", Template: "login_alert",
				Language: "en_US", APIVersion: "v27.0", MessageFormat: format,
			}, "WHATSAPP_ACCESS_SECRET")
			if err != nil {
				t.Fatal(err)
			}
			sender.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				var payload struct {
					Template struct {
						Components []struct {
							Parameters []struct {
								Type string `json:"type"`
								Text string `json:"text"`
							} `json:"parameters"`
						} `json:"components"`
					} `json:"template"`
				}
				if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
					t.Fatal(err)
				}
				if len(payload.Template.Components) != 1 || len(payload.Template.Components[0].Parameters) != 1 {
					t.Fatalf("single-message parameters=%+v", payload.Template.Components)
				}
				parameter := payload.Template.Components[0].Parameters[0]
				if parameter.Type != "text" || parameter.Text != whatsappMessage(event) {
					t.Fatalf("single-message parameter=%+v", parameter)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"messages":[{"id":"wamid.test"}]}`)), Header: make(http.Header)}, nil
			})
			if err := sender.Send(context.Background(), event); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWhatsAppSingleMessageFormattingAndOptionalFields(t *testing.T) {
	event := events.Event{
		Session: events.Session{
			Timestamp: time.Date(2026, 12, 19, 16, 57, 0, 0, time.UTC),
			Server:    "edge", SSHServer: events.TailscaleSSH, SSHUsername: "deploy",
			SourceIP: netip.MustParseAddr("192.0.2.9"), AuthMethod: "password",
			TailscaleUserIdentity: "ops@example.com",
		},
		Decision:       events.Decision{TrustClassification: events.External, Severity: events.SeverityCritical},
		DeviceHostname: "laptop",
		PeerLogin:      "peer@example.com",
	}
	got := whatsappMessage(event)
	for _, want := range []string{
		"🔐 SSH LOGIN DETECTED",
		"CLASSIFICATION\nEXTERNAL · CRITICAL",
		"ACCOUNT\nUsername: deploy\nServer: edge",
		"CONNECTION\nSource IP: 192.0.2.9\nAccess method: Tailscale SSH\nAuthentication: password",
		"TIME\n2026-12-19 16:57:00 UTC",
		"TAILSCALE\nTailscale identity: ops@example.com\nDevice: laptop\nPeer owner: peer@example.com",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("WhatsApp message missing %q:\n%s", want, got)
		}
	}

	optional := whatsappMessage(events.Event{})
	for _, absent := range []string{"Username:", "Server:", "Source IP:", "Access method:", "Authentication:", "Tailscale identity:", "Device:", "Peer owner:", "Unknown"} {
		if strings.Contains(optional, absent) {
			t.Errorf("WhatsApp message included absent optional field %q: %s", absent, optional)
		}
	}
	if strings.Contains(optional, "\n\n\n") {
		t.Fatalf("WhatsApp message contains excessive blank lines: %q", optional)
	}
}

func TestUntrustedTailscaleSpecialNotifications(t *testing.T) {
	event := events.Event{
		Session: events.Session{
			Timestamp: time.Date(2026, 12, 20, 20, 16, 0, 0, time.FixedZone("local", 3600)),
			Server:    "<edge&prod>", SSHServer: events.OpenSSH, SSHUsername: "deploy",
			SourceIP: netip.MustParseAddr("100.64.0.25"), AuthMethod: "publickey",
			TailscaleUserIdentity: "ops@example.com",
		},
		Decision: events.Decision{
			TrustClassification: events.UntrustedTailnet,
			Severity:            events.SeverityCritical,
		},
		DeviceHostname:    "laptop",
		TailscaleDeviceID: "n1234567890abcdefghijkl",
		PeerLogin:         "peer@example.com",
	}

	telegramText := telegramMessage(event)
	for _, want := range []string{
		"TAILSCALE DEVICE ACCESS DETECTED",
		"RECOGNIZED BY TAILSCALE",
		"NOT TRUSTED BY TAILWATCH",
		"OpenSSH over Tailscale",
		"n1234567890abcdefghijkl",
		"Trusted device IDs",
		"&lt;edge&amp;prod&gt;",
	} {
		if !strings.Contains(telegramText, want) {
			t.Errorf("Telegram special message missing %q:\n%s", want, telegramText)
		}
	}
	if len([]rune(telegramText)) > 4096 {
		t.Fatalf("Telegram special message exceeded limit: %d", len([]rune(telegramText)))
	}

	whatsappText := whatsappMessage(event)
	for _, want := range []string{
		"TAILSCALE DEVICE ACCESS DETECTED",
		"Recognized by Tailscale",
		"Not trusted by Tailwatch",
		"OpenSSH over Tailscale",
		"n1234567890abcdefghijkl",
		"Trusted device IDs",
	} {
		if !strings.Contains(whatsappText, want) {
			t.Errorf("WhatsApp special message missing %q:\n%s", want, whatsappText)
		}
	}

	parameters := whatsappParameters(event, "structured_v2")
	if len(parameters) != 7 {
		t.Fatalf("structured_v2 parameters=%d", len(parameters))
	}
	wantV2 := []string{"<edge&prod>", "deploy", "100.64.0.25", "OpenSSH over Tailscale",
		"Recognized · Not trusted · CRITICAL", "2026-12-20 19:16:00 UTC", "n1234567890abcdefghijkl"}
	for i, want := range wantV2 {
		if parameters[i]["text"] != want {
			t.Errorf("structured_v2 parameter[%d]=%q, want %q", i, parameters[i]["text"], want)
		}
	}

	legacyParameters := whatsappParameters(event, "structured")
	if len(legacyParameters) != 6 {
		t.Fatalf("structured parameters=%d, want 6", len(legacyParameters))
	}
	if got, want := legacyParameters[4]["text"], "Recognized · Not trusted · CRITICAL"; got != want {
		t.Errorf("structured parameter[4]=%q, want %q", got, want)
	}
}

func TestWhatsAppStructuredPayloadAndSafeFallbacks(t *testing.T) {
	token := "WHATSAPP_ACCESS_SECRET"
	cfg := config.WhatsAppConfig{
		PhoneNumberID: "1234", Recipient: "15550100000", Template: "login_alert",
		Language: "en_US", APIVersion: "v27.0", MessageFormat: "structured",
	}
	tests := []struct {
		name  string
		event events.Event
		want  []string
	}{
		{
			name: "ordered event fields",
			event: events.Event{
				Session: events.Session{
					Timestamp: time.Date(2026, 12, 14, 14, 37, 0, 0, time.FixedZone("test", 3600)),
					Server:    "edge", SSHServer: events.OpenSSH, SSHUsername: "deploy",
					SourceIP: netip.MustParseAddr("192.0.2.9"),
				},
				Decision: events.Decision{TrustClassification: events.External, Severity: events.SeverityCritical},
			},
			want: []string{"edge", "deploy", "192.0.2.9", "OpenSSH", "External · CRITICAL", "2026-12-14 13:37:00 UTC"},
		},
		{
			name:  "missing fields",
			event: events.Event{},
			want:  []string{"Unknown server", "Unknown account", "Unknown address", "Unknown access method", "Unknown · UNKNOWN", "Unknown time"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sender, err := newWhatsApp(cfg, token)
			if err != nil {
				t.Fatal(err)
			}
			sender.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() != "https://graph.facebook.com/v27.0/1234/messages" {
					t.Fatalf("request URL=%q", req.URL)
				}
				if got := req.Header.Get("Authorization"); got != "Bearer "+token {
					t.Fatalf("authorization header=%q", got)
				}
				data, err := io.ReadAll(req.Body)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(data), token) {
					t.Fatal("request body exposed the access token")
				}
				var payload struct {
					Template struct {
						Components []struct {
							Parameters []struct {
								Type string `json:"type"`
								Text string `json:"text"`
							} `json:"parameters"`
						} `json:"components"`
					} `json:"template"`
				}
				if err := json.Unmarshal(data, &payload); err != nil {
					t.Fatal(err)
				}
				if len(payload.Template.Components) != 1 || len(payload.Template.Components[0].Parameters) != 6 {
					t.Fatalf("structured parameters=%+v", payload.Template.Components)
				}
				for i, parameter := range payload.Template.Components[0].Parameters {
					if parameter.Type != "text" || parameter.Text != test.want[i] {
						t.Errorf("parameter[%d]=%+v, want text %q", i, parameter, test.want[i])
					}
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"messages":[{"id":"wamid.test"}]}`)), Header: make(http.Header)}, nil
			})
			if err := sender.Send(context.Background(), test.event); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWhatsAppProviderErrorsDoNotExposeAccessToken(t *testing.T) {
	token := "WHATSAPP_ACCESS_SECRET"
	sender, err := newWhatsApp(config.WhatsAppConfig{
		PhoneNumberID: "1234", Recipient: "15550100000", Template: "login_alert",
		Language: "en_US", APIVersion: "v27.0",
	}, token)
	if err != nil {
		t.Fatal(err)
	}
	for _, transportErr := range []error{
		nil,
		errors.New("provider transport failure: " + token),
	} {
		sender.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			if transportErr != nil {
				return nil, transportErr
			}
			return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"error":"` + token + `"}`)), Header: make(http.Header)}, nil
		})
		err := sender.Send(context.Background(), events.Event{})
		if err == nil || strings.Contains(err.Error(), token) {
			t.Fatalf("provider error exposed token: %v", err)
		}
	}
}
