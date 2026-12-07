package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Admin is the single dashboard administrator.
type Admin struct {
	Username     string
	PasswordHash string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// GetAdmin returns the administrator, or ErrNoAdmin if none exists.
func GetAdmin(ctx context.Context, db *sql.DB) (*Admin, error) {
	var a Admin
	var created, updated int64
	err := db.QueryRowContext(ctx,
		`SELECT username, password_hash, created_at, updated_at FROM admin WHERE id = 1`).
		Scan(&a.Username, &a.PasswordHash, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoAdmin
	}
	if err != nil {
		return nil, err
	}
	a.CreatedAt = time.Unix(created, 0).UTC()
	a.UpdatedAt = time.Unix(updated, 0).UTC()
	return &a, nil
}

// PutAdmin creates or replaces the single administrator row.
func PutAdmin(ctx context.Context, db *sql.DB, username, passwordHash string) error {
	now := time.Now().Unix()
	_, err := db.ExecContext(ctx, `
		INSERT INTO admin (id, username, password_hash, created_at, updated_at)
		VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			username = excluded.username,
			password_hash = excluded.password_hash,
			updated_at = excluded.updated_at`,
		username, passwordHash, now, now)
	return err
}

// UpdatePassword sets a new password hash for the administrator and revokes all existing sessions.
func UpdatePassword(ctx context.Context, db *sql.DB, passwordHash string) error {
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`UPDATE admin SET password_hash = ?, updated_at = ? WHERE id = 1`,
		passwordHash, time.Now().Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoAdmin
	}

	// Revoke all existing sessions
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE admin_id = 1`); err != nil {
		return err
	}

	return tx.Commit()
}

// Session is a server-side dashboard session.
type Session struct {
	Token     string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// CreateSession stores a new session with the given TTL.
func CreateSession(ctx context.Context, db *sql.DB, token string, ttl time.Duration) error {
	now := time.Now()
	_, err := db.ExecContext(ctx,
		`INSERT INTO sessions (token, admin_id, created_at, expires_at, last_seen)
		 VALUES (?, 1, ?, ?, ?)`,
		token, now.Unix(), now.Add(ttl).Unix(), now.Unix())
	return err
}

// ValidateSession returns the session if it exists and is unexpired, refreshing
// last_seen. Expired sessions are deleted and reported as invalid.
func ValidateSession(ctx context.Context, db *sql.DB, token string) (*Session, bool) {
	var created, expires, seen int64
	err := db.QueryRowContext(ctx,
		`SELECT created_at, expires_at, last_seen FROM sessions WHERE token = ?`, token).
		Scan(&created, &expires, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	now := time.Now().Unix()
	if now >= expires {
		db.ExecContext(ctx, `DELETE FROM sessions WHERE token = ?`, token)
		return nil, false
	}
	db.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE token = ?`, now, token)
	return &Session{Token: token, CreatedAt: time.Unix(created, 0).UTC(), ExpiresAt: time.Unix(expires, 0).UTC()}, true
}

// DeleteSession removes a single session (logout).
func DeleteSession(ctx context.Context, db *sql.DB, token string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE token = ?`, token)
	return err
}

// DeleteExpiredSessions removes all expired sessions.
func DeleteExpiredSessions(ctx context.Context, db *sql.DB) (int64, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
