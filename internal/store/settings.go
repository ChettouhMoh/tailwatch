package store

import (
	"context"
	"database/sql"
	"errors"
)

// GetSetting returns a stored setting value and whether it was present.
func GetSetting(ctx context.Context, db *sql.DB, key string) (string, bool, error) {
	var value string
	err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// PutSetting inserts or updates a setting value.
func PutSetting(ctx context.Context, db *sql.DB, key, value string) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// DeleteSetting removes a setting.
func DeleteSetting(ctx context.Context, db *sql.DB, key string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// GetCheckpoint returns the opaque checkpoint blob for a named source kind.
func GetCheckpoint(ctx context.Context, db *sql.DB, kind string) (string, bool, error) {
	var data string
	err := db.QueryRowContext(ctx, `SELECT data FROM checkpoints WHERE id = 1 AND kind = ?`, kind).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return data, true, nil
}

// PutCheckpoint stores the opaque checkpoint blob for a named source kind.
func PutCheckpoint(ctx context.Context, db *sql.DB, kind, data string) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO checkpoints (id, kind, data) VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, data = excluded.data`, kind, data)
	return err
}

// GetHealth returns the stored collector health JSON and whether present.
func GetHealth(ctx context.Context, db *sql.DB) (string, bool, error) {
	return GetSetting(ctx, db, "collector_health")
}

// PutHealth stores collector health JSON.
func PutHealth(ctx context.Context, db *sql.DB, data string) error {
	return PutSetting(ctx, db, "collector_health", data)
}
