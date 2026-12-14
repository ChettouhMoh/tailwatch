package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/store"
)

// maybeMigrateNotification imports a legacy channel/environment notification
// configuration into the encrypted store on first run. It never prints secrets
// and is a no-op once the store already holds an integration.
func maybeMigrateNotification(ctx context.Context, db *sql.DB, master []byte, cfg *config.Config) error {
	if _, ok, err := store.GetSetting(ctx, db, "notification_config"); err != nil {
		return err
	} else if ok {
		return nil
	}
	provider := cfg.Notification.Provider
	if provider == "" || provider == "stdout" {
		return nil
	}
	stored := map[string]any{"provider": provider}
	var secret string
	switch provider {
	case "webhook":
		if cfg.Notification.WebhookURL == "" {
			return nil
		}
		sealed, err := crypto.Encrypt(master, cfg.Notification.WebhookURL)
		if err != nil {
			return err
		}
		stored["webhook_url"] = sealed
	case "telegram":
		secret = cfg.Notification.Credential("TAILWATCH_TELEGRAM_BOT_TOKEN")
		stored["telegram"] = map[string]string{
			"chat_id":           cfg.Notification.Telegram.ChatID,
			"message_thread_id": cfg.Notification.Telegram.MessageThreadID,
		}
	case "whatsapp":
		secret = cfg.Notification.Credential("TAILWATCH_WHATSAPP_ACCESS_TOKEN")
		w := cfg.Notification.WhatsApp
		stored["whatsapp"] = map[string]string{
			"phone_number_id": w.PhoneNumberID, "recipient": w.Recipient,
			"template": w.Template, "language": w.Language, "api_version": w.APIVersion,
			"message_format": w.MessageFormat,
		}
	default:
		return fmt.Errorf("unknown notification provider %q", provider)
	}
	if secret != "" {
		sealed, err := crypto.Encrypt(master, secret)
		if err != nil {
			return err
		}
		stored["credential"] = sealed
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	return store.PutSetting(ctx, db, "notification_config", string(data))
}
