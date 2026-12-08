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

func TestDeliveryWorkerDrainsBacklog(t *testing.T) {
	ctx, db := workerTestDB(t)
	appendWorkerEvents(t, ctx, db, 3)
	var sent []string
	w := NewDeliveryWorker(db, func(ctx context.Context, e events.Event) error {
		sent = append(sent, e.ID)
		return nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.processPending(ctx)
	if len(sent) != 3 {
		t.Fatalf("sent=%v", sent)
	}
	pending, err := PendingCount(ctx, db)
	if err != nil || pending != 0 {
		t.Fatalf("pending=%d err=%v", pending, err)
	}
}

func TestDeliveryWorkerFailureDoesNotBlockLaterAndRetries(t *testing.T) {
	ctx, db := workerTestDB(t)
	ids := appendWorkerEvents(t, ctx, db, 3)
	var sent []string
	failSecond := true
	w := NewDeliveryWorker(db, func(ctx context.Context, e events.Event) error {
		sent = append(sent, e.ID)
		if failSecond && e.ID == ids[1] {
			return errors.New("temporary failure")
		}
		return nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.processPending(ctx)
	pending, err := PendingCount(ctx, db)
	if err != nil || pending != 1 {
		t.Fatalf("pending=%d err=%v sent=%v", pending, err, sent)
	}
	if _, err := db.ExecContext(ctx, `UPDATE outbox SET next_attempt_at = 0 WHERE event_id = ?`, ids[1]); err != nil {
		t.Fatal(err)
	}
	failSecond = false
	w.processPending(ctx)
	pending, err = PendingCount(ctx, db)
	if err != nil || pending != 0 {
		t.Fatalf("pending after retry=%d err=%v", pending, err)
	}
	var eventCount, outboxCount int
	db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&eventCount)
	db.QueryRow(`SELECT COUNT(*) FROM outbox`).Scan(&outboxCount)
	if eventCount != 3 || outboxCount != 3 {
		t.Fatalf("duplicate rows: events=%d outbox=%d", eventCount, outboxCount)
	}
}

func TestDeliveryWorkerNoPrematureAcknowledgement(t *testing.T) {
	ctx, db := workerTestDB(t)
	appendWorkerEvents(t, ctx, db, 1)
	w := NewDeliveryWorker(db, func(ctx context.Context, e events.Event) error {
		var delivered int
		if err := db.QueryRow(`SELECT delivered FROM outbox WHERE event_id = ?`, e.ID).Scan(&delivered); err != nil {
			t.Fatal(err)
		}
		if delivered != 0 {
			t.Fatalf("outbox acknowledged before send returned: %d", delivered)
		}
		return nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.processPending(ctx)
	var delivered int
	db.QueryRow(`SELECT delivered FROM outbox`).Scan(&delivered)
	if delivered != 1 {
		t.Fatalf("delivered=%d, want 1", delivered)
	}
}

func TestClaimTokenSafety(t *testing.T) {
	ctx, db := workerTestDB(t)
	appendWorkerEvents(t, ctx, db, 1)
	a, err := ClaimOutbox(ctx, db, "worker-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE outbox SET claim_until = 0 WHERE id = ?`, a.ID); err != nil {
		t.Fatal(err)
	}
	b, err := ClaimOutbox(ctx, db, "worker-b")
	if err != nil {
		t.Fatal(err)
	}
	if a.ClaimedBy == b.ClaimedBy {
		t.Fatal("claim tokens reused")
	}
	if err := MarkDelivered(ctx, db, a.ID, a.ClaimedBy); err == nil {
		t.Fatal("stale worker acknowledged reclaimed item")
	}
	if err := MarkFailed(ctx, db, a.ID, a.ClaimedBy, "stale", a.Attempts); err == nil {
		t.Fatal("stale worker failed reclaimed item")
	}
	if err := MarkDelivered(ctx, db, b.ID, b.ClaimedBy); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseClaimAfterCancellation(t *testing.T) {
	ctx, db := workerTestDB(t)
	appendWorkerEvents(t, ctx, db, 1)
	item, err := ClaimOutbox(ctx, db, "worker")
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	w := NewDeliveryWorker(db, func(context.Context, events.Event) error { return nil },
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.releaseClaim(item)
	var claimed string
	if err := db.QueryRow(`SELECT claimed_by FROM outbox WHERE id = ?`, item.ID).Scan(&claimed); err != nil {
		t.Fatal(err)
	}
	if claimed != "" {
		t.Fatalf("claim not released: %q", claimed)
	}
	_ = canceled
}

func TestDeliveryRetryAttemptAndClearError(t *testing.T) {
	ctx, db := workerTestDB(t)
	appendWorkerEvents(t, ctx, db, 1)
	item, err := ClaimOutbox(ctx, db, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if item.Attempts != 1 {
		t.Fatalf("attempt=%d, want 1", item.Attempts)
	}
	before := time.Now().Unix()
	if err := MarkFailed(ctx, db, item.ID, item.ClaimedBy, "temporary", item.Attempts); err != nil {
		t.Fatal(err)
	}
	var attempts int
	var nextAttempt int64
	var lastError string
	if err := db.QueryRow(`SELECT attempts, next_attempt_at, last_error FROM outbox WHERE id = ?`, item.ID).Scan(&attempts, &nextAttempt, &lastError); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || lastError != "temporary" || nextAttempt < before+2 || nextAttempt > before+3 {
		t.Fatalf("attempts=%d next=%d error=%q", attempts, nextAttempt, lastError)
	}
	if _, err := db.Exec(`UPDATE outbox SET next_attempt_at = 0 WHERE id = ?`, item.ID); err != nil {
		t.Fatal(err)
	}
	retry, err := ClaimOutbox(ctx, db, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if retry.Attempts != 2 {
		t.Fatalf("retry attempt=%d, want 2", retry.Attempts)
	}
	if err := MarkDelivered(ctx, db, retry.ID, retry.ClaimedBy); err != nil {
		t.Fatal(err)
	}
	var delivered int
	var clearedError string
	if err := db.QueryRow(`SELECT delivered, last_error FROM outbox WHERE id = ?`, retry.ID).Scan(&delivered, &clearedError); err != nil {
		t.Fatal(err)
	}
	if delivered != 1 || clearedError != "" {
		t.Fatalf("delivered=%d error=%q", delivered, clearedError)
	}
}
