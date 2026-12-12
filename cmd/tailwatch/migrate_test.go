package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/store"
)

func TestMigrateLegacyNotificationEncryptsCredential(t *testing.T) {
	t.Setenv("TAILWATCH_TELEGRAM_BOT_TOKEN", "123456:PLAINTEXT-SECRET")
	db, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	master, _ := crypto.NewMasterKey()
	cfg := &config.Config{}
	cfg.Notification.Provider = "telegram"
	cfg.Notification.Telegram.ChatID = "42"

	if err := maybeMigrateNotification(context.Background(), db, master, cfg); err != nil {
		t.Fatal(err)
	}

	raw, ok, _ := store.GetSetting(context.Background(), db, "notification_config")
	if !ok {
		t.Fatal("notification not migrated")
	}
	if strings.Contains(raw, "PLAINTEXT-SECRET") {
		t.Fatal("plaintext credential stored")
	}
	var stored struct {
		Provider   string `json:"provider"`
		Credential string `json:"credential"`
	}
	json.Unmarshal([]byte(raw), &stored)
	if stored.Provider != "telegram" || stored.Credential == "" {
		t.Fatalf("unexpected stored config: %s", raw)
	}
	secret, err := crypto.Decrypt(master, stored.Credential)
	if err != nil || secret != "123456:PLAINTEXT-SECRET" {
		t.Fatalf("decrypt failed: %q err=%v", secret, err)
	}
}

func TestMigrateSkipsStdoutAndExisting(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	master, _ := crypto.NewMasterKey()

	// stdout provider is a no-op.
	if err := maybeMigrateNotification(context.Background(), db, master, &config.Config{}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := store.GetSetting(context.Background(), db, "notification_config"); ok {
		t.Fatal("stdout should not migrate")
	}
	// Existing config is preserved.
	store.PutSetting(context.Background(), db, "notification_config", `{"provider":"webhook"}`)
	cfg := &config.Config{}
	cfg.Notification.Provider = "telegram"
	if err := maybeMigrateNotification(context.Background(), db, master, cfg); err != nil {
		t.Fatal(err)
	}
	raw, _, _ := store.GetSetting(context.Background(), db, "notification_config")
	if raw != `{"provider":"webhook"}` {
		t.Fatalf("existing config overwritten: %s", raw)
	}
}
