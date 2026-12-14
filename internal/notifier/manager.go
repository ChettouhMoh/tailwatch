package notifier

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/events"
	"tailwatch/internal/store"
)

type SenderManager struct {
	mu      sync.RWMutex
	senders map[string]Sender
	db      *sql.DB
	master  []byte
	cfg     *config.Config
}

func NewSenderManager(db *sql.DB, master []byte, cfg *config.Config) *SenderManager {
	return &SenderManager{
		db: db, master: append([]byte(nil), master...), cfg: cfg,
		senders: make(map[string]Sender),
	}
}

// SendDestination routes one delivery attempt to exactly one configured provider.
func (m *SenderManager) SendDestination(ctx context.Context, id string, event events.Event) error {
	m.mu.RLock()
	sender := m.senders[id]
	m.mu.RUnlock()
	if sender == nil {
		return errors.New("notification destination is not enabled")
	}
	return sender.Send(ctx, event)
}

// Send is retained for single-provider callers. Fan-out is owned by the
// destination-aware delivery worker so each destination has independent state.
func (m *SenderManager) Send(ctx context.Context, event events.Event) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.senders) == 0 {
		return ErrNoSenderConfigured
	}
	if len(m.senders) != 1 {
		return errors.New("select a notification destination")
	}
	for _, sender := range m.senders {
		return sender.Send(ctx, event)
	}
	return ErrNoSenderConfigured
}

func (m *SenderManager) Reload(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloadLocked(ctx)
}

func (m *SenderManager) SaveDestination(ctx context.Context, destination store.NotificationDestination) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.migrateLegacy(ctx); err != nil {
		return fmt.Errorf("migrate notification configuration: %w", err)
	}
	destinations, err := store.ListNotificationDestinations(ctx, m.db, false)
	if err != nil {
		return fmt.Errorf("load notification destinations: %w", err)
	}
	replaced := false
	for i := range destinations {
		if destinations[i].ID == destination.ID {
			destinations[i] = destination
			replaced = true
			break
		}
	}
	if !replaced {
		destinations = append(destinations, destination)
	}
	candidate, err := m.buildSenders(destinations)
	if err != nil {
		return err
	}
	if err := store.SaveNotificationDestination(ctx, m.db, destination); err != nil {
		return err
	}
	m.senders = candidate
	return nil
}

func (m *SenderManager) RemoveDestination(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.migrateLegacy(ctx); err != nil {
		return fmt.Errorf("migrate notification configuration: %w", err)
	}
	destinations, err := store.ListNotificationDestinations(ctx, m.db, false)
	if err != nil {
		return fmt.Errorf("load notification destinations: %w", err)
	}
	remaining := make([]store.NotificationDestination, 0, len(destinations))
	for _, destination := range destinations {
		if destination.ID != id {
			remaining = append(remaining, destination)
		}
	}
	candidate, err := m.buildSenders(remaining)
	if err != nil {
		return err
	}
	if err := store.RemoveNotificationDestination(ctx, m.db, id); err != nil {
		return err
	}
	m.senders = candidate
	return nil
}

func (m *SenderManager) reloadLocked(ctx context.Context) error {
	if err := m.migrateLegacy(ctx); err != nil {
		return fmt.Errorf("migrate notification configuration: %w", err)
	}
	destinations, err := store.ListNotificationDestinations(ctx, m.db, false)
	if err != nil {
		return fmt.Errorf("load notification destinations: %w", err)
	}
	candidate, err := m.buildSenders(destinations)
	if err != nil {
		return err
	}
	m.senders = candidate
	return nil
}

func (m *SenderManager) buildSenders(destinations []store.NotificationDestination) (map[string]Sender, error) {
	candidate := make(map[string]Sender, len(destinations))
	for _, destination := range destinations {
		if !destination.Enabled {
			continue
		}
		sender, err := m.senderFor(destination)
		if err != nil {
			return nil, fmt.Errorf("configure %s notification destination: %w", destination.Provider, err)
		}
		candidate[destination.ID] = sender
	}
	return candidate, nil
}

type storedDestination struct {
	WebhookURL  string `json:"webhook_url,omitempty"`
	WebhookHost string `json:"webhook_host,omitempty"`
	Credential  string `json:"credential,omitempty"`
	Telegram    struct {
		ChatID          string `json:"chat_id"`
		MessageThreadID string `json:"message_thread_id,omitempty"`
	} `json:"telegram,omitempty"`
	WhatsApp config.WhatsAppConfig `json:"whatsapp,omitempty"`
}

func (m *SenderManager) senderFor(destination store.NotificationDestination) (Sender, error) {
	var stored storedDestination
	if err := json.Unmarshal([]byte(destination.Config), &stored); err != nil {
		return nil, errors.New("invalid stored notification configuration")
	}
	switch destination.Provider {
	case "webhook":
		endpoint, err := crypto.Decrypt(m.master, stored.WebhookURL)
		if err != nil {
			return nil, errors.New("invalid stored webhook credential")
		}
		return &webhook{url: endpoint, client: newHTTPClient()}, nil
	case "telegram":
		token, err := crypto.Decrypt(m.master, stored.Credential)
		if err != nil {
			return nil, errors.New("invalid stored Telegram credential")
		}
		return newTelegram(stored.Telegram.ChatID, stored.Telegram.MessageThreadID, token)
	case "whatsapp":
		token, err := crypto.Decrypt(m.master, stored.Credential)
		if err != nil {
			return nil, errors.New("invalid stored WhatsApp credential")
		}
		return newWhatsApp(stored.WhatsApp, token)
	default:
		return nil, fmt.Errorf("unknown provider %q", destination.Provider)
	}
}

func (m *SenderManager) migrateLegacy(ctx context.Context) error {
	if _, ok, err := store.GetSetting(ctx, m.db, "notification_destinations_migrated"); err != nil {
		return err
	} else if ok {
		return nil
	}
	raw, exists, err := store.GetSetting(ctx, m.db, "notification_config")
	if err != nil {
		return err
	}
	var destination *store.NotificationDestination
	encryptedLegacyConfig := ""
	if exists {
		var legacy struct {
			Provider   string                `json:"provider"`
			WebhookURL string                `json:"webhook_url"`
			Credential string                `json:"credential"`
			Telegram   map[string]string     `json:"telegram"`
			WhatsApp   config.WhatsAppConfig `json:"whatsapp"`
		}
		if err := json.Unmarshal([]byte(raw), &legacy); err != nil {
			return errors.New("invalid legacy notification settings")
		}
		if legacy.Provider != "" && legacy.Provider != "stdout" {
			converted, err := m.legacyDestination(legacy.Provider, legacy.WebhookURL, legacy.Credential, legacy.Telegram, legacy.WhatsApp)
			if err != nil {
				return err
			}
			destination = converted
			var safe storedDestination
			if err := json.Unmarshal([]byte(converted.Config), &safe); err != nil {
				return errors.New("invalid migrated notification configuration")
			}
			if legacy.Provider == "webhook" {
				legacy.WebhookURL = safe.WebhookURL
			} else {
				legacy.Credential = safe.Credential
			}
			encoded, err := json.Marshal(legacy)
			if err != nil {
				return err
			}
			encryptedLegacyConfig = string(encoded)
		}
	} else if m.cfg != nil && m.cfg.Notification.Provider != "" && m.cfg.Notification.Provider != "stdout" {
		var legacyTelegram map[string]string
		legacyTelegram = map[string]string{"chat_id": m.cfg.Notification.Telegram.ChatID}
		credential := ""
		if m.cfg.Notification.Provider == "telegram" {
			credential = m.cfg.Notification.Credential("TAILWATCH_TELEGRAM_BOT_TOKEN")
		}
		if m.cfg.Notification.Provider == "whatsapp" {
			credential = m.cfg.Notification.Credential("TAILWATCH_WHATSAPP_ACCESS_TOKEN")
		}
		converted, err := m.legacyDestination(m.cfg.Notification.Provider, m.cfg.Notification.WebhookURL,
			credential, legacyTelegram, m.cfg.Notification.WhatsApp)
		if err != nil {
			return err
		}
		destination = converted
	}
	return store.MigrateLegacyNotifications(ctx, m.db, destination, string(encryptedLegacyConfig))
}

func (m *SenderManager) legacyDestination(provider, webhookURL, credential string,
	telegram map[string]string, whatsApp config.WhatsAppConfig) (*store.NotificationDestination, error) {
	stored := storedDestination{}
	switch provider {
	case "webhook":
		if webhookURL == "" && m.cfg != nil {
			webhookURL = m.cfg.Notification.WebhookURL
		}
		ciphertext, plaintext, err := preserveOrEncrypt(m.master, webhookURL)
		if err != nil {
			return nil, errors.New("cannot migrate legacy webhook configuration")
		}
		u, err := url.Parse(plaintext)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, errors.New("invalid legacy webhook configuration")
		}
		stored.WebhookURL, stored.WebhookHost = ciphertext, u.Hostname()
	case "telegram":
		if credential == "" && m.cfg != nil {
			credential = m.cfg.Notification.Credential("TAILWATCH_TELEGRAM_BOT_TOKEN")
		}
		ciphertext, _, err := preserveOrEncrypt(m.master, credential)
		if err != nil {
			return nil, errors.New("cannot migrate legacy Telegram configuration")
		}
		stored.Credential = ciphertext
		stored.Telegram.ChatID = telegram["chat_id"]
		stored.Telegram.MessageThreadID = telegram["message_thread_id"]
	case "whatsapp":
		if credential == "" && m.cfg != nil {
			credential = m.cfg.Notification.Credential("TAILWATCH_WHATSAPP_ACCESS_TOKEN")
		}
		ciphertext, _, err := preserveOrEncrypt(m.master, credential)
		if err != nil {
			return nil, errors.New("cannot migrate legacy WhatsApp configuration")
		}
		stored.Credential = ciphertext
		stored.WhatsApp = whatsApp
	default:
		return nil, fmt.Errorf("unknown legacy notification provider %q", provider)
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	return &store.NotificationDestination{
		ID: provider, Provider: provider, Enabled: true,
		Name: providerDisplayName(provider), Config: string(data),
	}, nil
}

func preserveOrEncrypt(master []byte, value string) (ciphertext, plaintext string, err error) {
	if value == "" {
		return "", "", errors.New("missing credential")
	}
	if plaintext, err = crypto.Decrypt(master, value); err == nil {
		return value, plaintext, nil
	}
	ciphertext, err = crypto.Encrypt(master, value)
	return ciphertext, value, err
}

func providerDisplayName(provider string) string {
	switch provider {
	case "webhook":
		return "Webhook"
	case "telegram":
		return "Telegram"
	case "whatsapp":
		return "WhatsApp"
	default:
		return strings.ToUpper(provider[:1]) + provider[1:]
	}
}
