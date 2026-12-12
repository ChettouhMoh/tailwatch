package notifier

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/events"
	"tailwatch/internal/store"
)

type fakeSender struct {
	err error
}

func (f fakeSender) Send(context.Context, events.Event) error { return f.err }

func managerTestDB(t *testing.T) (*store.DB, []byte) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	master, err := crypto.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	return (*store.DB)(db), master
}

func TestSenderManagerBeforeInitialization(t *testing.T) {
	db, master := managerTestDB(t)
	m := NewSenderManager(db.SQL(), master, &config.Config{})
	if err := m.SendDestination(context.Background(), "telegram", events.Event{}); err == nil {
		t.Fatal("send to unconfigured destination unexpectedly succeeded")
	}
}

func TestSenderManagerMigrationPreservesCiphertextAndPendingOutbox(t *testing.T) {
	rawDB, master := managerTestDB(t)
	db := rawDB.SQL()
	ctx := context.Background()
	ciphertext, err := crypto.Encrypt(master, "123456:LEGACY-TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutSetting(ctx, db, "notification_config",
		`{"provider":"telegram","credential":"`+ciphertext+`","telegram":{"chat_id":"-10042"}}`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Append(ctx, db, store.AppendTx{Event: store.Event{
		ID: "legacy-event", TS: time.Now(), Server: "host", SSHServer: "openssh",
		SSHUsername: "root", Classification: "TRUSTED", Severity: "NORMAL",
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO outbox (event_id, created_at, attempts, last_error) VALUES ('legacy-event', ?, 2, 'temporary')`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}

	manager := NewSenderManager(db, master, &config.Config{})
	if err := manager.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.SendDestination(ctx, "telegram", events.Event{}); err == nil {
		t.Fatal("a migration-created sender should be available; expected a Telegram response error")
	}
	destinations, err := store.ListNotificationDestinations(ctx, db, false)
	if err != nil || len(destinations) != 1 {
		t.Fatalf("destinations=%+v err=%v", destinations, err)
	}
	var migrated struct {
		Credential string `json:"credential"`
		Telegram   struct {
			ChatID string `json:"chat_id"`
		} `json:"telegram"`
	}
	if err := json.Unmarshal([]byte(destinations[0].Config), &migrated); err != nil {
		t.Fatal(err)
	}
	if migrated.Credential != ciphertext || migrated.Telegram.ChatID != "-10042" {
		t.Fatalf("legacy data changed: %+v", migrated)
	}
	var state, errorText string
	var attempts int
	if err := db.QueryRowContext(ctx, `SELECT state, attempts, last_error FROM notification_deliveries WHERE event_id = 'legacy-event'`).Scan(&state, &attempts, &errorText); err != nil {
		t.Fatal(err)
	}
	if state != "pending" || attempts != 2 || errorText != "temporary" {
		t.Fatalf("legacy delivery state=%s attempts=%d error=%q", state, attempts, errorText)
	}
	var legacyDelivered int
	if err := db.QueryRowContext(ctx, `SELECT delivered FROM outbox WHERE event_id = 'legacy-event'`).Scan(&legacyDelivered); err != nil || legacyDelivered != 1 {
		t.Fatalf("legacy outbox delivered=%d err=%v", legacyDelivered, err)
	}
	if err := manager.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_deliveries WHERE event_id = 'legacy-event'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("migration duplicated delivery count=%d err=%v", count, err)
	}
}

func TestSenderManagerMigrationEncryptsLegacyWebhookURL(t *testing.T) {
	rawDB, master := managerTestDB(t)
	db := rawDB.SQL()
	ctx := context.Background()
	if err := store.PutSetting(ctx, db, "notification_config",
		`{"provider":"webhook","webhook_url":"https://hooks.example.test/secret/token"}`); err != nil {
		t.Fatal(err)
	}
	manager := NewSenderManager(db, master, &config.Config{})
	if err := manager.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	destinations, err := store.ListNotificationDestinations(ctx, db, false)
	if err != nil || len(destinations) != 1 {
		t.Fatalf("destinations=%+v err=%v", destinations, err)
	}
	var stored storedDestination
	if err := json.Unmarshal([]byte(destinations[0].Config), &stored); err != nil {
		t.Fatal(err)
	}
	plain, err := crypto.Decrypt(master, stored.WebhookURL)
	if err != nil || plain != "https://hooks.example.test/secret/token" || stored.WebhookHost != "hooks.example.test" {
		t.Fatalf("webhook migration URL=%q host=%q err=%v", plain, stored.WebhookHost, err)
	}
	legacy, _, err := store.GetSetting(ctx, db, "notification_config")
	if err != nil || strings.Contains(legacy, "/secret/token") {
		t.Fatalf("legacy webhook URL remains plaintext: %q err=%v", legacy, err)
	}
}

func TestSenderManagerReloadFailurePreservesActiveSenders(t *testing.T) {
	rawDB, master := managerTestDB(t)
	db := rawDB.SQL()
	ctx := context.Background()
	manager := NewSenderManager(db, master, &config.Config{})
	manager.mu.Lock()
	manager.senders["test"] = fakeSender{}
	before := manager.senders["test"]
	manager.mu.Unlock()
	if err := store.PutSetting(ctx, db, "notification_config", "{"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Reload(ctx); err == nil {
		t.Fatal("invalid legacy config unexpectedly loaded")
	}
	manager.mu.RLock()
	after := manager.senders["test"]
	manager.mu.RUnlock()
	if before != after {
		t.Fatal("active senders changed after failed reload")
	}
}

func TestDisabledAndRemovedDestinationsAreNotRouted(t *testing.T) {
	rawDB, master := managerTestDB(t)
	db := rawDB.SQL()
	ctx := context.Background()
	token, err := crypto.Encrypt(master, "123456:TEST-TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	destination := store.NotificationDestination{
		ID: "telegram", Provider: "telegram", Enabled: true,
		Config: `{"credential":"` + token + `","telegram":{"chat_id":"42"}}`,
	}
	manager := NewSenderManager(db, master, &config.Config{})
	if err := manager.SaveDestination(ctx, destination); err != nil {
		t.Fatal(err)
	}
	if err := manager.SendDestination(ctx, "telegram", events.Event{}); err == nil {
		t.Fatal("Telegram network call unexpectedly succeeded")
	}
	destination.Enabled = false
	if err := manager.SaveDestination(ctx, destination); err != nil {
		t.Fatal(err)
	}
	if err := manager.SendDestination(ctx, "telegram", events.Event{}); err == nil {
		t.Fatal("disabled Telegram destination was still routed")
	}
	if err := manager.RemoveDestination(ctx, "telegram"); err != nil {
		t.Fatal(err)
	}
	if err := manager.SendDestination(ctx, "telegram", events.Event{}); err == nil {
		t.Fatal("removed Telegram destination was still routed")
	}
}

func TestSenderManagerSendRequiresSelectedDestination(t *testing.T) {
	rawDB, master := managerTestDB(t)
	db := rawDB.SQL()
	ctx := context.Background()
	manager := NewSenderManager(db, master, &config.Config{})
	manager.senders["one"] = fakeSender{}
	if err := manager.Send(ctx, events.Event{}); err != nil {
		t.Fatal(err)
	}
	manager.senders["two"] = fakeSender{err: errors.New("not sent")}
	if err := manager.Send(ctx, events.Event{}); err == nil {
		t.Fatal("manager broadcasted without an explicit destination")
	}
}
