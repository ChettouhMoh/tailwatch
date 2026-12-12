package store

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"tailwatch/internal/events"
)

func workerTestDB(t *testing.T) (context.Context, *sqlDB) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "worker.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return ctx, db
}

func appendWorkerEvents(t *testing.T, ctx context.Context, db *sqlDB, count int) []string {
	t.Helper()
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{
		ID: "test", Provider: "test", Enabled: true, Config: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, count)
	for i := 0; i < count; i++ {
		id := "worker-" + string(rune('a'+i))
		if _, err := Append(ctx, db, AppendTx{Event: sampleEvent(id, time.Now())}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

func testDeliveryWorker(db *sqlDB, sender DestinationSender) *DestinationDeliveryWorker {
	return NewDestinationDeliveryWorker(db, sender, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestDestinationDeliveryWorkerDrainsBacklog(t *testing.T) {
	ctx, db := workerTestDB(t)
	appendWorkerEvents(t, ctx, db, 3)
	var sent []string
	w := testDeliveryWorker(db, func(_ context.Context, destination string, e events.Event) error {
		sent = append(sent, destination+":"+e.ID)
		return nil
	})
	w.processPending(ctx)
	if len(sent) != 3 {
		t.Fatalf("sent=%v", sent)
	}
	pending, err := PendingCount(ctx, db)
	if err != nil || pending != 0 {
		t.Fatalf("pending=%d err=%v", pending, err)
	}
}

func TestDestinationDeliveryWorkerRetriesOnlyFailedDestination(t *testing.T) {
	ctx, db := workerTestDB(t)
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{ID: "telegram", Provider: "telegram", Enabled: true, Config: `{}`}); err != nil {
		t.Fatal(err)
	}
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{ID: "whatsapp", Provider: "whatsapp", Enabled: true, Config: `{}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := Append(ctx, db, AppendTx{Event: sampleEvent("multi", time.Now())}); err != nil {
		t.Fatal(err)
	}
	failWhatsApp := true
	var telegramSends, whatsappSends int
	w := testDeliveryWorker(db, func(_ context.Context, destination string, _ events.Event) error {
		switch destination {
		case "telegram":
			telegramSends++
		case "whatsapp":
			whatsappSends++
			if failWhatsApp {
				return errors.New("temporary failure")
			}
		}
		return nil
	})
	w.processPending(ctx)
	if telegramSends != 1 || whatsappSends != 1 {
		t.Fatalf("first attempts Telegram=%d WhatsApp=%d", telegramSends, whatsappSends)
	}
	pending, err := PendingCount(ctx, db)
	if err != nil || pending != 1 {
		t.Fatalf("pending=%d err=%v", pending, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE notification_deliveries SET next_attempt_at = 0 WHERE destination_id = 'whatsapp'`); err != nil {
		t.Fatal(err)
	}
	failWhatsApp = false
	w.processPending(ctx)
	if telegramSends != 1 || whatsappSends != 2 {
		t.Fatalf("retry resent successful provider: Telegram=%d WhatsApp=%d", telegramSends, whatsappSends)
	}
	pending, err = PendingCount(ctx, db)
	if err != nil || pending != 0 {
		t.Fatalf("pending after retry=%d err=%v", pending, err)
	}
}

func TestDestinationSnapshotDisableRemoveAndNoHistoricalFanout(t *testing.T) {
	ctx, db := workerTestDB(t)
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{ID: "telegram", Provider: "telegram", Enabled: true, Config: `{}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := Append(ctx, db, AppendTx{Event: sampleEvent("before", time.Now())}); err != nil {
		t.Fatal(err)
	}
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{ID: "whatsapp", Provider: "whatsapp", Enabled: true, Config: `{}`}); err != nil {
		t.Fatal(err)
	}
	var oldWhatsApp int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_deliveries WHERE event_id = 'before' AND destination_id = 'whatsapp'`).Scan(&oldWhatsApp); err != nil || oldWhatsApp != 0 {
		t.Fatalf("new destination received historical event: count=%d err=%v", oldWhatsApp, err)
	}
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{ID: "telegram", Provider: "telegram", Enabled: false, Config: `{}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := Append(ctx, db, AppendTx{Event: sampleEvent("after-disable", time.Now())}); err != nil {
		t.Fatal(err)
	}
	var disabledJobs int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_deliveries WHERE event_id = 'after-disable' AND destination_id = 'telegram'`).Scan(&disabledJobs); err != nil || disabledJobs != 0 {
		t.Fatalf("disabled provider enqueued: count=%d err=%v", disabledJobs, err)
	}
	var cancelled int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_deliveries WHERE destination_id = 'telegram' AND state = 'cancelled'`).Scan(&cancelled); err != nil || cancelled != 1 {
		t.Fatalf("pending delivery was not cancelled: count=%d err=%v", cancelled, err)
	}
	if err := RemoveNotificationDestination(ctx, db, "whatsapp"); err != nil {
		t.Fatal(err)
	}
	var removedState string
	if err := db.QueryRowContext(ctx, `SELECT state FROM notification_deliveries WHERE destination_id = 'whatsapp'`).Scan(&removedState); err != nil || removedState != "cancelled" {
		t.Fatalf("removed delivery state=%q err=%v", removedState, err)
	}
}

func TestDeliveryClaimSafetyAndRetryState(t *testing.T) {
	ctx, db := workerTestDB(t)
	appendWorkerEvents(t, ctx, db, 1)
	item, err := ClaimNotificationDelivery(ctx, db)
	if err != nil || item.ID == 0 || item.Attempts != 1 {
		t.Fatalf("claim=%+v err=%v", item, err)
	}
	before := time.Now().Unix()
	if err := MarkNotificationFailed(ctx, db, item, "temporary"); err != nil {
		t.Fatal(err)
	}
	var attempts int
	var nextAttempt int64
	var lastError string
	if err := db.QueryRowContext(ctx, `
		SELECT attempts, next_attempt_at, last_error FROM notification_deliveries WHERE id = ?`, item.ID).
		Scan(&attempts, &nextAttempt, &lastError); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || lastError != "temporary" || nextAttempt < before+2 || nextAttempt > before+3 {
		t.Fatalf("attempts=%d next=%d error=%q", attempts, nextAttempt, lastError)
	}
	if _, err := db.ExecContext(ctx, `UPDATE notification_deliveries SET next_attempt_at = 0, claim_until = 0 WHERE id = ?`, item.ID); err != nil {
		t.Fatal(err)
	}
	retry, err := ClaimNotificationDelivery(ctx, db)
	if err != nil || retry.Attempts != 2 {
		t.Fatalf("retry=%+v err=%v", retry, err)
	}
	if err := MarkNotificationDelivered(ctx, db, item); err == nil {
		t.Fatal("stale claim acknowledged delivery")
	}
	if err := MarkNotificationDelivered(ctx, db, retry); err != nil {
		t.Fatal(err)
	}
	var state, clearedError string
	if err := db.QueryRowContext(ctx, `SELECT state, last_error FROM notification_deliveries WHERE id = ?`, retry.ID).Scan(&state, &clearedError); err != nil {
		t.Fatal(err)
	}
	if state != "delivered" || clearedError != "" {
		t.Fatalf("state=%s error=%q", state, clearedError)
	}
}

func TestDisablingCancelsClaimedDelivery(t *testing.T) {
	ctx, db := workerTestDB(t)
	appendWorkerEvents(t, ctx, db, 1)
	item, err := ClaimNotificationDelivery(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{
		ID: "test", Provider: "test", Enabled: false, Config: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := MarkNotificationFailed(ctx, db, item, "late failure"); err == nil {
		t.Fatal("cancelled claim accepted failure")
	}
	var state string
	if err := db.QueryRowContext(ctx, `SELECT state FROM notification_deliveries WHERE id = ?`, item.ID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "cancelled" {
		t.Fatalf("state=%q, want cancelled", state)
	}
}
