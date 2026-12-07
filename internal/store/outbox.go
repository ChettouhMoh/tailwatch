package store

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"math/rand"
	"time"

	"tailwatch/internal/events"
)

// OutboxItem is a pending notification delivery.
type OutboxItem struct {
	ID          int64
	EventID     string
	Attempts    int
	LastError   string
	NextAttempt int64
	ClaimedBy   string
	ClaimUntil  int64
}

// ClaimOutbox atomically claims up to limit undelivered outbox items that are
// ready for retry, oldest first. It reserves them for the given worker ID.
// Returns claimed items with their attempt count incremented.
func ClaimOutbox(ctx context.Context, db *sql.DB, limit int, workerID string) ([]OutboxItem, error) {
	now := time.Now().Unix()
	claimUntil := now + 300 // 5 minutes claim duration

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT id, event_id, attempts, last_error FROM outbox
		WHERE delivered = 0
		  AND (next_attempt_at = 0 OR next_attempt_at <= ?)
		  AND (claimed_by = '' OR claim_until <= ?)
		ORDER BY id LIMIT ?`, now, now, limit)
	if err != nil {
		return nil, err
	}
	var items []OutboxItem
	for rows.Next() {
		var it OutboxItem
		if err := rows.Scan(&it.ID, &it.EventID, &it.Attempts, &it.LastError); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return items, nil
	}

	for i := range items {
		if _, err := tx.ExecContext(ctx,
			`UPDATE outbox SET attempts = attempts + 1, claimed_by = ?, claim_until = ? WHERE id = ?`,
			workerID, claimUntil, items[i].ID); err != nil {
			return nil, err
		}
		items[i].Attempts++
		items[i].ClaimedBy = workerID
		items[i].ClaimUntil = claimUntil
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return items, nil
}

// MarkDelivered flags an outbox item as delivered. It verifies the claim token
// so a stale worker cannot acknowledge an item another worker has reclaimed.
func MarkDelivered(ctx context.Context, db *sql.DB, id int64, workerID string) error {
	res, err := db.ExecContext(ctx,
		`UPDATE outbox SET delivered = 1, last_error = '', claimed_by = '', claim_until = 0 WHERE id = ? AND claimed_by = ?`, id, workerID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("outbox item not found or claimed by another worker")
	}
	return nil
}

// MarkOutboxDeliveredByEvent marks the outbox row for an event delivered. The
// legacy streaming engine performs delivery, so the history sink reconciles the
// outbox to reflect that the event was sent.
func MarkOutboxDeliveredByEvent(ctx context.Context, db *sql.DB, eventID string) error {
	_, err := db.ExecContext(ctx,
		`UPDATE outbox SET delivered = 1, last_error = '', claimed_by = '', claim_until = 0 WHERE event_id = ?`, eventID)
	return err
}

// MarkFailed records a delivery error for later retry. It verifies the claim
// token so a stale worker cannot mark a reassigned item as failed.
func MarkFailed(ctx context.Context, db *sql.DB, id int64, workerID, msg string) error {
	res, err := db.ExecContext(ctx,
		`UPDATE outbox SET last_error = ?, claimed_by = '', claim_until = 0, next_attempt_at = ? WHERE id = ? AND claimed_by = ?`,
		msg, time.Now().Unix()+int64(Backoff(1).Seconds()), id, workerID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("outbox item not found or claimed by another worker")
	}
	return nil
}

// PendingCount returns the number of undelivered outbox items.
func PendingCount(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE delivered = 0`).Scan(&n)
	return n, err
}

// LastDeliveryError returns the most recent outbox error, if any.
func LastDeliveryError(ctx context.Context, db *sql.DB) (string, bool, error) {
	var msg string
	err := db.QueryRowContext(ctx,
		`SELECT last_error FROM outbox WHERE delivered = 0 AND last_error <> '' ORDER BY id DESC LIMIT 1`).
		Scan(&msg)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return msg, true, nil
}

// Backoff computes a retry delay after n attempts with capped exponential growth.
func Backoff(attempts int) time.Duration {
	const base = 2 * time.Second
	const max = 5 * time.Minute
	if attempts < 1 {
		attempts = 1
	}
	d := base << (attempts - 1)
	if d > max || d <= 0 {
		return max
	}
	return d
}

// DeliveryWorker processes pending outbox entries.
type DeliveryWorker struct {
	db           *sql.DB
	sender       func(context.Context, events.Event) error
	logger       *slog.Logger
	pollInterval time.Duration
	stopCh       chan struct{}
	workerID     string
}

func NewDeliveryWorker(db *sql.DB, sender func(context.Context, events.Event) error, logger *slog.Logger) *DeliveryWorker {
	return &DeliveryWorker{
		db:           db,
		sender:       sender,
		logger:       logger,
		pollInterval: 10 * time.Second,
		stopCh:       make(chan struct{}),
		workerID:     "worker-" + randString(8),
	}
}

func randString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func (w *DeliveryWorker) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(w.pollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-w.stopCh:
				return
			case <-ticker.C:
				w.processPending(ctx)
			}
		}
	}()
}

func (w *DeliveryWorker) Stop() {
	close(w.stopCh)
}

func (w *DeliveryWorker) processPending(ctx context.Context) {
	items, err := ClaimOutbox(ctx, w.db, 50, w.workerID)
	if err != nil {
		w.logger.Error("claim outbox", "error", err)
		return
	}
	for _, item := range items {
		if ctx.Err() != nil {
			return
		}
		event, err := GetEvent(ctx, w.db, item.EventID)
		if err != nil {
			w.logger.Error("get event for delivery", "event_id", item.EventID, "error", err)
			continue
		}
		if event == nil {
			w.logger.Error("event not found for delivery", "event_id", item.EventID)
			if err := MarkFailed(ctx, w.db, item.ID, w.workerID, "event not found"); err != nil {
				w.logger.Error("mark failed", "error", err)
			}
			continue
		}
		sendErr := w.sender(ctx, ToNotifierEvent(*event))
		if sendErr != nil {
			w.logger.Warn("delivery failed", "event_id", item.EventID, "attempt", item.Attempts+1, "error", sendErr)
			if err := MarkFailed(ctx, w.db, item.ID, w.workerID, sendErr.Error()); err != nil {
				w.logger.Error("mark failed", "error", err)
			}
			continue
		}
		if err := MarkDelivered(ctx, w.db, item.ID, w.workerID); err != nil {
			w.logger.Error("mark delivered", "error", err)
		}
	}
}

// EventFilter narrows an event history query. Empty fields are ignored.