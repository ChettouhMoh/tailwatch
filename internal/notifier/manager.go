package notifier

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/events"
	"tailwatch/internal/store"
)

// SenderManager manages the active notification sender and allows
// atomic replacement when configuration changes.
type SenderManager struct {
	mu     sync.RWMutex
	sender Sender
	db     *sql.DB
	master []byte
	cfg    *config.Config
}

// NewSenderManager creates a new sender manager.
func NewSenderManager(db *sql.DB, master []byte, cfg *config.Config) *SenderManager {
	return &SenderManager{
		db:     db,
		master: master,
		cfg:    cfg,
	}
}

// Send forwards the event to the current sender.
func (m *SenderManager) Send(ctx context.Context, event events.Event) error {
	m.mu.RLock()
	sender := m.sender
	m.mu.RUnlock()
	if sender == nil {
		return ErrNoSenderConfigured
	}
	return sender.Send(ctx, event)
}

// Replace atomically replaces the active sender.
func (m *SenderManager) Replace(sender Sender) {
	m.mu.Lock()
	m.sender = sender
	m.mu.Unlock()
}

// Reload rebuilds the sender from the current database configuration.
// It validates the new configuration before replacing the active sender.
func (m *SenderManager) Reload(ctx context.Context) error {
	raw, ok, err := store.GetSetting(ctx, m.db, "notification_config")
	if err != nil {
		return fmt.Errorf("load notification configuration: %w", err)
	}
	if !ok {
		cfg := config.NotificationConfig{}
		if m.cfg != nil {
			cfg = m.cfg.Notification
		}
		sender, err := Remote(cfg)
		if err != nil {
			return fmt.Errorf("build fallback notification sender: %w", err)
		}
		m.Replace(sender)
		return nil
	}

	var stored struct {
		Provider   string `json:"provider"`
		WebhookURL string `json:"webhook_url"`
		Credential string `json:"credential"`
		Telegram   struct {
			ChatID string `json:"chat_id"`
		} `json:"telegram"`
		WhatsApp config.WhatsAppConfig `json:"whatsapp"`
	}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return fmt.Errorf("decode notification configuration: %w", err)
	}

	// Build candidate sender
	sender, err := buildSenderFromStored(m.master, stored)
	if err != nil {
		return fmt.Errorf("build notification sender: %w", err)
	}

	// Atomically replace
	m.Replace(sender)
	return nil
}

// buildSenderFromStored constructs a Sender from the stored encrypted configuration.
func buildSenderFromStored(master []byte, stored struct {
	Provider   string `json:"provider"`
	WebhookURL string `json:"webhook_url"`
	Credential string `json:"credential"`
	Telegram   struct {
		ChatID string `json:"chat_id"`
	} `json:"telegram"`
	WhatsApp config.WhatsAppConfig `json:"whatsapp"`
}) (Sender, error) {
	provider := stored.Provider
	if provider == "" {
		provider = "stdout"
	}

	nc := config.NotificationConfig{Provider: provider, WebhookURL: stored.WebhookURL}
	nc.Telegram.ChatID = stored.Telegram.ChatID
	nc.WhatsApp = stored.WhatsApp

	if stored.Credential != "" {
		secret, err := crypto.Decrypt(master, stored.Credential)
		if err != nil {
			return nil, err
		}
		if stored.Provider == "webhook" {
			nc.WebhookURL = secret
		} else {
			nc = nc.WithCredential(secret)
		}
	} else if stored.Provider == "webhook" && stored.WebhookURL != "" {
		secret, err := crypto.Decrypt(master, stored.WebhookURL)
		if err == nil {
			nc.WebhookURL = secret
		} else if len(stored.WebhookURL) > 8 && stored.WebhookURL[:8] == "https://" {
			nc.WebhookURL = stored.WebhookURL
		} else {
			return nil, err
		}
	}

	return Remote(nc)
}
