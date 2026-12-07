package store

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"tailwatch/internal/events"
)

// OutboxItem is a pending notification delivery.
type OutboxItem struct {
	ID        int64
	EventID   string
	Attempts  int
	LastError string
}

// ClaimOutbox returns up to limit undelivered outbox items, oldest first, and
// increments their attempt counter so concurrent/restarted workers make
// progress without endless immediate retries.
func ClaimOutbox(ctx context.Context, db *sql.DB, limit int) ([]OutboxItem, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `
		SELECT id, event_id, attempts, last_error FROM outbox
		WHERE delivered = 0 ORDER BY id LIMIT ?`, limit)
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
	for i := range items {
		if _, err := tx.ExecContext(ctx,
			`UPDATE outbox SET attempts = attempts + 1 WHERE id = ?`, items[i].ID); err != nil {
			return nil, err
		}
		items[i].Attempts++
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return items, nil
}

// MarkDelivered flags an outbox item as delivered.
func MarkDelivered(ctx context.Context, db *sql.DB, id int64) error {
	_, err := db.ExecContext(ctx,
		`UPDATE outbox SET delivered = 1, last_error = '' WHERE id = ?`, id)
	return err
}

// MarkOutboxDeliveredByEvent marks the outbox row for an event delivered. The
// legacy streaming engine performs delivery, so the history sink reconciles the
// outbox to reflect that the event was sent.
func MarkOutboxDeliveredByEvent(ctx context.Context, db *sql.DB, eventID string) error {
	_, err := db.ExecContext(ctx,
		`UPDATE outbox SET delivered = 1, last_error = '' WHERE event_id = ?`, eventID)
	return err
}

// MarkFailed records a delivery error for later retry.
func MarkFailed(ctx context.Context, db *sql.DB, id int64, msg string) error {
	_, err := db.ExecContext(ctx,
		`UPDATE outbox SET last_error = ? WHERE id = ?`, msg, id)
	return err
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
	db          *sql.DB
	sender      func(context.Context, events.Event) error
	logger      *slog.Logger
	pollInterval time.Duration
	stopCh      chan struct{}
}

func NewDeliveryWorker(db *sql.DB, sender func(context.Context, events.Event) error, logger *slog.Logger) *DeliveryWorker {
	return &DeliveryWorker{
		db:           db,
		sender:       sender,
		logger:       logger,
		pollInterval: 10 * time.Second,
		stopCh:       make(chan struct{}),
	}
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
	items, err := ClaimOutbox(ctx, w.db, 50)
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
			MarkFailed(ctx, w.db, item.ID, "event not found")
			continue
		}
		sendErr := w.sender(ctx, ToNotifierEvent(*event))
		if sendErr != nil {
			w.logger.Warn("delivery failed", "event_id", item.EventID, "attempt", item.Attempts+1, "error", sendErr)
			if err := MarkFailed(ctx, w.db, item.ID, sendErr.Error()); err != nil {
				w.logger.Error("mark failed", "error", err)
			}
			continue
		}
		if err := MarkDelivered(ctx, w.db, item.ID); err != nil {
			w.logger.Error("mark delivered", "error", err)
		}
	}
}

// EventFilter narrows an event history query. Empty fields are ignored.