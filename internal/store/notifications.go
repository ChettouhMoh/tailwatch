package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"tailwatch/internal/events"
)

const notificationMigrationKey = "notification_destinations_migrated"

type NotificationDestination struct {
	ID        string
	Provider  string
	Name      string
	Enabled   bool
	Deleted   bool
	Config    string
	CreatedAt int64
	UpdatedAt int64
}

type NotificationDelivery struct {
	ID          int64
	EventID     string
	Destination string
	Attempts    int
	LastError   string
	ClaimedBy   string
	ClaimUntil  int64
}

type NotificationDeliverySummary struct {
	Pending   int
	Delivered int
	LastError string
}

func ListNotificationDestinations(ctx context.Context, db *sql.DB, includeDeleted bool) ([]NotificationDestination, error) {
	query := `SELECT id, provider, name, enabled, deleted, config, created_at, updated_at
		FROM notification_destinations`
	if !includeDeleted {
		query += ` WHERE deleted = 0`
	}
	query += ` ORDER BY provider`
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var destinations []NotificationDestination
	for rows.Next() {
		var destination NotificationDestination
		var enabled, deleted int
		if err := rows.Scan(&destination.ID, &destination.Provider, &destination.Name,
			&enabled, &deleted, &destination.Config, &destination.CreatedAt, &destination.UpdatedAt); err != nil {
			return nil, err
		}
		destination.Enabled = enabled != 0
		destination.Deleted = deleted != 0
		destinations = append(destinations, destination)
	}
	return destinations, rows.Err()
}

func GetNotificationDestination(ctx context.Context, db *sql.DB, id string) (NotificationDestination, bool, error) {
	var destination NotificationDestination
	var enabled, deleted int
	err := db.QueryRowContext(ctx, `
		SELECT id, provider, name, enabled, deleted, config, created_at, updated_at
		FROM notification_destinations WHERE id = ?`, id).Scan(
		&destination.ID, &destination.Provider, &destination.Name, &enabled, &deleted,
		&destination.Config, &destination.CreatedAt, &destination.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return NotificationDestination{}, false, nil
	}
	if err != nil {
		return NotificationDestination{}, false, err
	}
	destination.Enabled = enabled != 0
	destination.Deleted = deleted != 0
	return destination, true, nil
}

func SaveNotificationDestination(ctx context.Context, db *sql.DB, destination NotificationDestination) error {
	if destination.ID == "" || destination.Provider == "" || destination.ID != destination.Provider {
		return errors.New("invalid notification destination")
	}
	if destination.Config == "" {
		destination.Config = "{}"
	}
	now := time.Now().Unix()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	enabled := 0
	if destination.Enabled {
		enabled = 1
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO notification_destinations
			(id, provider, name, enabled, deleted, config, created_at, updated_at)
		VALUES (?, ?, ?, ?, 0, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name, enabled = excluded.enabled, deleted = 0,
			config = excluded.config, updated_at = excluded.updated_at`,
		destination.ID, destination.Provider, destination.Name, enabled, destination.Config, now, now); err != nil {
		return err
	}
	if !destination.Enabled {
		if _, err := tx.ExecContext(ctx, `
			UPDATE notification_deliveries
			SET state = 'cancelled', last_error = '', claimed_by = '', claim_until = 0, updated_at = ?
			WHERE destination_id = ? AND state = 'pending'`, now, destination.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func RemoveNotificationDestination(ctx context.Context, db *sql.DB, id string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	result, err := tx.ExecContext(ctx, `
		UPDATE notification_destinations
		SET enabled = 0, deleted = 1, name = '', config = '{}', updated_at = ?
		WHERE id = ? AND deleted = 0`, now, id)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE notification_deliveries
		SET state = 'cancelled', last_error = '', claimed_by = '', claim_until = 0, updated_at = ?
		WHERE destination_id = ? AND state = 'pending'`, now, id); err != nil {
		return err
	}
	return tx.Commit()
}

func NotificationDeliverySummaries(ctx context.Context, db *sql.DB) (map[string]NotificationDeliverySummary, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT destination_id,
			SUM(CASE WHEN state = 'pending' THEN 1 ELSE 0 END),
			SUM(CASE WHEN state = 'delivered' THEN 1 ELSE 0 END),
			COALESCE(MAX(CASE WHEN state = 'pending' AND last_error <> '' THEN updated_at END), 0)
		FROM notification_deliveries GROUP BY destination_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type entry struct {
		id         string
		summary    NotificationDeliverySummary
		errorStamp int64
	}
	entries := make([]entry, 0)
	for rows.Next() {
		var item entry
		var pending, delivered int
		if err := rows.Scan(&item.id, &pending, &delivered, &item.errorStamp); err != nil {
			return nil, err
		}
		item.summary.Pending = pending
		item.summary.Delivered = delivered
		entries = append(entries, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	summaries := make(map[string]NotificationDeliverySummary, len(entries))
	for _, item := range entries {
		summaries[item.id] = item.summary
		if item.errorStamp == 0 {
			continue
		}
		var lastError string
		if err := db.QueryRowContext(ctx, `
			SELECT last_error FROM notification_deliveries
			WHERE destination_id = ? AND state = 'pending' AND last_error <> '' AND updated_at = ?
			ORDER BY id DESC LIMIT 1`, item.id, item.errorStamp).Scan(&lastError); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		summary := summaries[item.id]
		summary.LastError = lastError
		summaries[item.id] = summary
	}
	return summaries, nil
}

// MigrateLegacyNotifications imports the previous single-provider setting and
// pending event-level outbox rows once. The setting is retained for recovery.
func MigrateLegacyNotifications(ctx context.Context, db *sql.DB, destination *NotificationDestination, encryptedLegacyConfig string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var marker string
	err = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, notificationMigrationKey).Scan(&marker)
	if err == nil {
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	now := time.Now().Unix()
	if destination != nil {
		enabled := 0
		if destination.Enabled {
			enabled = 1
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO notification_destinations
				(id, provider, name, enabled, deleted, config, created_at, updated_at)
			VALUES (?, ?, ?, ?, 0, ?, ?, ?)
			ON CONFLICT(id) DO NOTHING`,
			destination.ID, destination.Provider, destination.Name, enabled,
			destination.Config, now, now); err != nil {
			return err
		}
		if destination.Enabled {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO notification_deliveries
					(event_id, destination_id, state, attempts, last_error, next_attempt_at, created_at, updated_at)
				SELECT event_id, ?, 'pending', attempts, last_error, next_attempt_at, created_at, ?
				FROM outbox WHERE delivered = 0
				ON CONFLICT(event_id, destination_id) DO NOTHING`,
				destination.ID, now); err != nil {
				return err
			}
		}
		if encryptedLegacyConfig != "" {
			if _, err := tx.ExecContext(ctx, `
				UPDATE settings SET value = ? WHERE key = 'notification_config'`,
				encryptedLegacyConfig); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE outbox SET delivered = 1, last_error = '', claimed_by = '', claim_until = 0, next_attempt_at = 0
		WHERE delivered = 0`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO settings (key, value) VALUES (?, '1')`, notificationMigrationKey); err != nil {
		return err
	}
	return tx.Commit()
}

func ClaimNotificationDelivery(ctx context.Context, db *sql.DB) (NotificationDelivery, error) {
	now := time.Now().Unix()
	token, err := newClaimToken()
	if err != nil {
		return NotificationDelivery{}, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return NotificationDelivery{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		UPDATE notification_deliveries
		SET state = 'cancelled', last_error = '', claimed_by = '', claim_until = 0, updated_at = ?
		WHERE state = 'pending' AND NOT EXISTS (
			SELECT 1 FROM notification_destinations d
			WHERE d.id = notification_deliveries.destination_id
				AND d.enabled = 1 AND d.deleted = 0
		)`, now); err != nil {
		return NotificationDelivery{}, err
	}
	var item NotificationDelivery
	err = tx.QueryRowContext(ctx, `
		SELECT n.id, n.event_id, n.destination_id, n.attempts, n.last_error
		FROM notification_deliveries n
		JOIN notification_destinations d ON d.id = n.destination_id
		WHERE n.state = 'pending'
		  AND (n.next_attempt_at = 0 OR n.next_attempt_at <= ?)
		  AND (n.claimed_by = '' OR n.claim_until <= ?)
		  AND d.enabled = 1 AND d.deleted = 0
		ORDER BY n.id LIMIT 1`, now, now).Scan(
		&item.ID, &item.EventID, &item.Destination, &item.Attempts, &item.LastError)
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.Commit(); err != nil {
			return NotificationDelivery{}, err
		}
		return NotificationDelivery{}, nil
	}
	if err != nil {
		return NotificationDelivery{}, err
	}
	item.Attempts++
	item.ClaimedBy = token
	item.ClaimUntil = now + 300
	if _, err := tx.ExecContext(ctx, `
		UPDATE notification_deliveries
		SET attempts = attempts + 1, claimed_by = ?, claim_until = ?, updated_at = ?
		WHERE id = ? AND state = 'pending'`, token, item.ClaimUntil, now, item.ID); err != nil {
		return NotificationDelivery{}, err
	}
	if err := tx.Commit(); err != nil {
		return NotificationDelivery{}, err
	}
	return item, nil
}

func MarkNotificationDelivered(ctx context.Context, db *sql.DB, item NotificationDelivery) error {
	result, err := db.ExecContext(ctx, `
		UPDATE notification_deliveries
		SET state = 'delivered', last_error = '', claimed_by = '', claim_until = 0,
			next_attempt_at = 0, updated_at = ?
		WHERE id = ? AND state = 'pending' AND claimed_by = ?`,
		time.Now().Unix(), item.ID, item.ClaimedBy)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errors.New("notification delivery claim lost")
	}
	return nil
}

func MarkNotificationFailed(ctx context.Context, db *sql.DB, item NotificationDelivery, message string) error {
	delay := Backoff(item.Attempts)
	result, err := db.ExecContext(ctx, `
		UPDATE notification_deliveries
		SET last_error = ?, claimed_by = '', claim_until = 0, next_attempt_at = ?, updated_at = ?
		WHERE id = ? AND state = 'pending' AND claimed_by = ?`,
		message, time.Now().Unix()+int64(delay.Seconds()), time.Now().Unix(), item.ID, item.ClaimedBy)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errors.New("notification delivery claim lost")
	}
	return nil
}

func ReleaseNotificationClaim(ctx context.Context, db *sql.DB, item NotificationDelivery) error {
	result, err := db.ExecContext(ctx, `
		UPDATE notification_deliveries SET claimed_by = '', claim_until = 0, updated_at = ?
		WHERE id = ? AND state = 'pending' AND claimed_by = ?`,
		time.Now().Unix(), item.ID, item.ClaimedBy)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errors.New("notification delivery claim lost")
	}
	return nil
}

type DestinationSender func(context.Context, string, events.Event) error

type DestinationDeliveryWorker struct {
	db           *sql.DB
	sender       DestinationSender
	logger       *slog.Logger
	pollInterval time.Duration
	stopCh       chan struct{}
	stopOnce     sync.Once
}

func NewDestinationDeliveryWorker(db *sql.DB, sender DestinationSender, logger *slog.Logger) *DestinationDeliveryWorker {
	return &DestinationDeliveryWorker{
		db: db, sender: sender, logger: logger, pollInterval: 10 * time.Second,
		stopCh: make(chan struct{}),
	}
}

func (w *DestinationDeliveryWorker) Start(ctx context.Context) {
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

func (w *DestinationDeliveryWorker) Stop() {
	w.stopOnce.Do(func() { close(w.stopCh) })
}

func (w *DestinationDeliveryWorker) processPending(ctx context.Context) {
	for ctx.Err() == nil {
		item, err := ClaimNotificationDelivery(ctx, w.db)
		if err != nil {
			w.logger.Error("claim notification delivery", "error", err)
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
		if err != nil || event == nil {
			w.logger.Error("get event for notification", "event_id", item.EventID, "error", err)
			w.markFailure(ctx, item, "event lookup failed")
			continue
		}
		sendErr := w.sender(ctx, item.Destination, ToNotifierEvent(*event))
		if sendErr != nil {
			w.logger.Warn("notification delivery failed", "event_id", item.EventID,
				"destination", item.Destination, "attempt", item.Attempts, "error", sendErr)
			w.markFailure(ctx, item, sendErr.Error())
			continue
		}
		if err := MarkNotificationDelivered(ctx, w.db, item); err != nil {
			w.logger.Error("mark notification delivered", "event_id", item.EventID,
				"destination", item.Destination, "error", err)
		}
	}
}

func (w *DestinationDeliveryWorker) markFailure(ctx context.Context, item NotificationDelivery, message string) {
	cleanupCtx := ctx
	cancel := func() {}
	if ctx.Err() != nil {
		cleanupCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	}
	defer cancel()
	if err := MarkNotificationFailed(cleanupCtx, w.db, item, message); err != nil {
		w.logger.Error("mark notification failed", "event_id", item.EventID,
			"destination", item.Destination, "error", err)
	}
}

func (w *DestinationDeliveryWorker) releaseClaim(item NotificationDelivery) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ReleaseNotificationClaim(ctx, w.db, item); err != nil {
		w.logger.Error("release notification claim", "event_id", item.EventID,
			"destination", item.Destination, "error", err)
	}
}

func PendingCount(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_deliveries WHERE state = 'pending'`).Scan(&n)
	return n, err
}

func LastDeliveryError(ctx context.Context, db *sql.DB) (string, bool, error) {
	var msg string
	err := db.QueryRowContext(ctx, `
		SELECT last_error FROM notification_deliveries
		WHERE state = 'pending' AND last_error <> ''
		ORDER BY updated_at DESC, id DESC LIMIT 1`).Scan(&msg)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return msg, true, nil
}

func EnsureDestinationExists(ctx context.Context, db *sql.DB, id string) error {
	var found int
	err := db.QueryRowContext(ctx, `SELECT 1 FROM notification_destinations WHERE id = ? AND deleted = 0`, id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("notification destination %q not found", id)
	}
	return err
}
