// Package store provides the persistent, transactional event store for
// Tailwatch. It uses a pure-Go SQLite driver so the daemon keeps building with
// CGO_ENABLED=0 for linux/amd64 and linux/arm64.
package store

import (
	"database/sql"
	"errors"
	"fmt"

	_ "modernc.org/sqlite"
)

// migration is a single, forward-only schema step.
type migration struct {
	version int
	stmt    string
}

// migrations are applied in order. Never edit an applied migration; add a new
// one with the next version number instead.
var migrations = []migration{
	{version: 1, stmt: schemaV1},
	{version: 2, stmt: schemaV2},
	{version: 3, stmt: schemaV3},
	{version: 4, stmt: schemaV4},
	{version: 5, stmt: schemaV5},
	{version: 6, stmt: schemaV6},
}

// Open opens (creating if needed) the SQLite database at path and applies any
// pending migrations. Callers own the returned *sql.DB and must Close it.
func Open(path string) (*sql.DB, error) {
	// _pragma sets busy_timeout and enables foreign keys per connection.
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	// SQLite with modernc performs best with a single writer; keep one conn.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func migrate(db *sql.DB) error {
	var current int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&current); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.stmt); err != nil {
			tx.Rollback()
			return fmt.Errorf("apply migration %d: %w", m.version, err)
		}
		// PRAGMA user_version does not accept a bound parameter.
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, m.version)); err != nil {
			tx.Rollback()
			return fmt.Errorf("set schema version %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		current = m.version
	}
	return nil
}

const schemaV1 = `
CREATE TABLE IF NOT EXISTS admin (
	id            INTEGER PRIMARY KEY CHECK (id = 1),
	username      TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	created_at    INTEGER NOT NULL,
	updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
	token       TEXT PRIMARY KEY,
	admin_id    INTEGER NOT NULL REFERENCES admin(id) ON DELETE CASCADE,
	created_at  INTEGER NOT NULL,
	expires_at  INTEGER NOT NULL,
	last_seen   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS settings (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
	id              TEXT PRIMARY KEY,
	ts              INTEGER NOT NULL,
	server          TEXT NOT NULL,
	ssh_server      TEXT NOT NULL,
	ssh_username    TEXT NOT NULL,
	source_ip       TEXT NOT NULL DEFAULT '',
	auth_method     TEXT NOT NULL DEFAULT '',
	device_hostname TEXT NOT NULL DEFAULT '',
	device_id       TEXT NOT NULL DEFAULT '',
	tailscale_login TEXT NOT NULL DEFAULT '',
	peer_login      TEXT NOT NULL DEFAULT '',
	classification  TEXT NOT NULL,
	severity        TEXT NOT NULL,
	reason          TEXT NOT NULL,
	source_kind     TEXT NOT NULL DEFAULT '',
	raw             TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_class ON events(classification);

CREATE TABLE IF NOT EXISTS outbox (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id   TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
	created_at INTEGER NOT NULL,
	attempts   INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	delivered  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox(delivered, id);

CREATE TABLE IF NOT EXISTS checkpoints (
	id     INTEGER PRIMARY KEY CHECK (id = 1),
	kind   TEXT NOT NULL,
	data   TEXT NOT NULL
);
`

const schemaV2 = `
CREATE TABLE IF NOT EXISTS health (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	data        TEXT NOT NULL,
	updated_at  INTEGER NOT NULL
);
`

const schemaV3 = `
-- Add claim fields to outbox for reliable delivery worker claims
ALTER TABLE outbox ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE outbox ADD COLUMN claimed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE outbox ADD COLUMN claim_until INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_outbox_claim ON outbox(delivered, next_attempt_at, claim_until);
`

const schemaV4 = `
ALTER TABLE checkpoints RENAME TO checkpoints_v3;
CREATE TABLE checkpoints (
	kind TEXT PRIMARY KEY,
	data TEXT NOT NULL
);
INSERT OR IGNORE INTO checkpoints(kind, data)
SELECT kind, data FROM checkpoints_v3;
DROP TABLE checkpoints_v3;
`

const schemaV5 = `
CREATE TABLE notification_destinations (
	id         TEXT PRIMARY KEY,
	provider   TEXT NOT NULL UNIQUE,
	name       TEXT NOT NULL DEFAULT '',
	enabled    INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
	deleted    INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
	config     TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE notification_deliveries (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id         TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
	destination_id   TEXT NOT NULL,
	state            TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'cancelled')),
	attempts         INTEGER NOT NULL DEFAULT 0,
	last_error       TEXT NOT NULL DEFAULT '',
	next_attempt_at  INTEGER NOT NULL DEFAULT 0,
	claimed_by       TEXT NOT NULL DEFAULT '',
	claim_until      INTEGER NOT NULL DEFAULT 0,
	created_at       INTEGER NOT NULL,
	updated_at       INTEGER NOT NULL,
	UNIQUE (event_id, destination_id)
);
CREATE INDEX idx_notification_deliveries_pending
	ON notification_deliveries(state, next_attempt_at, claim_until, id);
CREATE INDEX idx_notification_deliveries_destination
	ON notification_deliveries(destination_id, state, updated_at);
`

const schemaV6 = `
CREATE TABLE IF NOT EXISTS authentication_attempts (
	id              TEXT PRIMARY KEY,
	ts              INTEGER NOT NULL,
	server          TEXT NOT NULL,
	ssh_server      TEXT NOT NULL,
	transport       TEXT NOT NULL,
	outcome         TEXT NOT NULL CHECK (outcome IN ('SUCCESS','FAILED','DENIED')),
	username        TEXT NOT NULL DEFAULT '',
	source_ip       TEXT NOT NULL DEFAULT '',
	auth_method     TEXT NOT NULL DEFAULT '',
	tailscale_login TEXT NOT NULL DEFAULT '',
	device_hostname TEXT NOT NULL DEFAULT '',
	device_id       TEXT NOT NULL DEFAULT '',
	reason          TEXT NOT NULL DEFAULT '',
	collector       TEXT NOT NULL DEFAULT '',
	raw             TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_ts ON authentication_attempts(ts DESC);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_outcome_ts ON authentication_attempts(outcome, ts DESC);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_category_ts ON authentication_attempts(ssh_server, transport, ts DESC);
`

// ErrNoAdmin indicates the dashboard administrator has not been created yet.
var ErrNoAdmin = errors.New("no dashboard administrator configured")
