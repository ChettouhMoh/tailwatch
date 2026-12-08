package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"log/slog"
	"sync"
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

// ClaimOutbox atomically claims one undelivered outbox item that is
// ready for retry, oldest first. It reserves it for the given worker ID.
// Returns claimed item with its attempt count incremented.
func ClaimOutbox(ctx context.Context, db *sql.DB, workerID string) (OutboxItem, error) {
	_ = workerID
	now := time.Now().Unix()
	claimUntil := now + 300 // 5 minutes claim duration
	claimToken, err := newClaimToken()
	if err != nil {
		return OutboxItem{}, err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return OutboxItem{}, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT id, event_id, attempts, last_error FROM outbox
		WHERE delivered = 0
		  AND (next_attempt_at = 0 OR next_attempt_at <= ?)
		  AND (claimed_by = '' OR claim_until <= ?)
		ORDER BY id LIMIT 1`, now, now)
	if err != nil {
		return OutboxItem{}, err
	}
	var item OutboxItem
	if !rows.Next() {
		rows.Close()
		if err := tx.Commit(); err != nil {
			return OutboxItem{}, err
		}
		return OutboxItem{}, nil
	}
	if err := rows.Scan(&item.ID, &item.EventID, &item.Attempts, &item.LastError); err != nil {
		rows.Close()
		return OutboxItem{}, err
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return OutboxItem{}, err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE outbox SET attempts = attempts + 1, claimed_by = ?, claim_until = ? WHERE id = ?`,
		claimToken, claimUntil, item.ID); err != nil {
		return OutboxItem{}, err
	}
	item.Attempts++
	item.ClaimedBy = claimToken
	item.ClaimUntil = claimUntil
	if err := tx.Commit(); err != nil {
		return OutboxItem{}, err
	}
	return item, nil
}

// MarkDelivered flags an outbox item as delivered. It verifies the claim token
// so a stale worker cannot acknowledge an item another worker has reclaimed.
func MarkDelivered(ctx context.Context, db *sql.DB, id int64, workerID string) error {
	res, err := db.ExecContext(ctx,
		`UPDATE outbox SET delivered = 1, last_error = '', claimed_by = '', claim_until = 0, next_attempt_at = 0 WHERE id = ? AND claimed_by = ?`, id, workerID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("outbox item not found or claimed by another worker")
	}
	return nil
}

func newClaimToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ReleaseClaim removes a claim without acknowledging or failing the item.
// It is used when processing is interrupted before delivery.
func ReleaseClaim(ctx context.Context, db *sql.DB, id int64, claimToken string) error {
	res, err := db.ExecContext(ctx,
		`UPDATE outbox SET claimed_by = '', claim_until = 0 WHERE id = ? AND claimed_by = ?`,
		id, claimToken)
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
		`UPDATE outbox SET delivered = 1, last_error = '', claimed_by = '', claim_until = 0, next_attempt_at = 0 WHERE event_id = ?`, eventID)
	return err
}

// MarkFailed records a delivery error for later retry. It verifies the claim
// token so a stale worker cannot mark a reassigned item as failed.
func MarkFailed(ctx context.Context, db *sql.DB, id int64, workerID, msg string, attempt int) error {
	delay := Backoff(attempt)
	res, err := db.ExecContext(ctx,
		`UPDATE outbox SET last_error = ?, claimed_by = '', claim_until = 0, next_attempt_at = ? WHERE id = ? AND claimed_by = ?`,
		msg, time.Now().Unix()+int64(delay.Seconds()), id, workerID)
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
	stopOnce     sync.Once
	workerID     string
}

func NewDeliveryWorker(db *sql.DB, sender func(context.Context, events.Event) error, logger *slog.Logger) *DeliveryWorker {
	workerID, _ := newClaimToken()
	return &DeliveryWorker{
		db:           db,
		sender:       sender,
		logger:       logger,
		pollInterval: 10 * time.Second,
		stopCh:       make(chan struct{}),
		workerID:     "worker-" + workerID,
	}
}

func (w *DeliveryWorker) Start(ctx context.Context) {
	go func() {
		w.processPending(ctx)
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
	w.stopOnce.Do(func() { close(w.stopCh) })
}

func (w *DeliveryWorker) processPending(ctx context.Context) {
	for ctx.Err() == nil {
		item, err := ClaimOutbox(ctx, w.db, w.workerID)
		if err != nil {
			w.logger.Error("claim outbox", "error", err)
			return
		}
		if item.ID == 0 {
			return
		}
		if ctx.Err() != nil {
			w.releaseClaim(item)
			return
		}

		event, err := GetEvent(ctx, w.db, item.EventID)
		if err != nil {
			w.logger.Error("get event for delivery", "event_id", item.EventID, "error", err)
			w.markClaimFailure(ctx, item, "event lookup failed")
			continue
		}
		if event == nil {
			w.logger.Error("event not found for delivery", "event_id", item.EventID)
			w.markClaimFailure(ctx, item, "event not found")
			continue
		}

		sendErr := w.sender(ctx, ToNotifierEvent(*event))
		if sendErr != nil {
			w.logger.Warn("delivery failed", "event_id", item.EventID, "attempt", item.Attempts, "error", sendErr)
			w.markClaimFailure(ctx, item, sendErr.Error())
			continue
		}
		if err := MarkDelivered(ctx, w.db, item.ID, item.ClaimedBy); err != nil {
			w.logger.Error("mark delivered", "event_id", item.EventID, "error", err)
			// A successful send remains at least-once eligible under the lease.
		}
	}
}

func (w *DeliveryWorker) cleanupContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

func (w *DeliveryWorker) markClaimFailure(ctx context.Context, item OutboxItem, msg string) {
	cleanupCtx := ctx
	cancel := func() {}
	if ctx.Err() != nil {
		cleanupCtx, cancel = w.cleanupContext()
	}
	defer cancel()
	if err := MarkFailed(cleanupCtx, w.db, item.ID, item.ClaimedBy, msg, item.Attempts); err != nil {
		w.logger.Error("mark delivery failed", "event_id", item.EventID, "error", err)
	}
}

func (w *DeliveryWorker) releaseClaim(item OutboxItem) {
	cleanupCtx, cancel := w.cleanupContext()
	defer cancel()
	if err := ReleaseClaim(cleanupCtx, w.db, item.ID, item.ClaimedBy); err != nil {
		w.logger.Error("release outbox claim", "event_id", item.EventID, "error", err)
	}
}

// EventFilter narrows an event history query. Empty fields are ignored.
