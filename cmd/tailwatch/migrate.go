package main

import (
	"context"
	"database/sql"
	"encoding/json"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/store"
)

// maybeMigrateNotification imports a legacy channel/environment notification
// configuration into the encrypted store on first run. It never prints secrets
// and is a no-op once the store already holds an integration.
func maybeMigrateNotification(ctx context.Context, db *sql.DB, master []byte, cfg *config.Config) {
	if _, ok, _ := store.GetSetting(ctx, db, "notification_config"); ok {
		return
	}
	provider := cfg.Notification.Provider
	if provider == "" || provider == "stdout" {
		return
	}
	stored := map[string]any{"provider": provider}
	var secret string
	switch provider {
	case "webhook":
		if cfg.Notification.WebhookURL == "" {
			return
		}
		stored["webhook_url"] = cfg.Notification.WebhookURL
	case "telegram":
		secret = cfg.Notification.Credential("TAILWATCH_TELEGRAM_BOT_TOKEN")
		stored["telegram"] = map[string]string{"chat_id": cfg.Notification.Telegram.ChatID}
	case "whatsapp":
		secret = cfg.Notification.Credential("TAILWATCH_WHATSAPP_ACCESS_TOKEN")
		w := cfg.Notification.WhatsApp
		stored["whatsapp"] = map[string]string{
			"phone_number_id": w.PhoneNumberID, "recipient": w.Recipient,
			"template": w.Template, "language": w.Language, "api_version": w.APIVersion,
		}
	default:
		return
	}
	if secret != "" {
		sealed, err := crypto.Encrypt(master, secret)
		if err != nil {
			return
		}
		stored["credential"] = sealed
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return
	}
	store.PutSetting(ctx, db, "notification_config", string(data))
}
