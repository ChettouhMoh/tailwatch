package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// Event is the persisted, flattened form of a normalized SSH login event.
type Event struct {
	ID             string
	TS             time.Time
	Server         string
	SSHServer      string
	SSHUsername    string
	SourceIP       string
	AuthMethod     string
	DeviceHostname string
	DeviceID       string
	TailscaleLogin string
	PeerLogin      string
	Classification string
	Severity       string
	Reason         string
	SourceKind     string
	Raw            string
}

// AppendTx describes the atomic write of one event, its destination deliveries,
// and the source checkpoint all commit together so a crash can never
// advance the cursor past an event that was not persisted.
type AppendTx struct {
	Event          Event
	Authentication *AuthenticationAttempt
	CheckpointKind string
	Checkpoint     string // opaque checkpoint blob; empty to leave unchanged
}

func normalizeClassification(classification string) string {
	if classification == "UNRECOGNIZED_TAILNET" {
		return "UNTRUSTED_TAILNET"
	}
	return classification
}

// Append atomically stores an event, snapshots enabled destinations into
// independent delivery rows, and advances the source checkpoint. Duplicate event IDs are ignored for the event and deliveries
// rows but still advance the checkpoint. Returns true if a new event was stored.
func Append(ctx context.Context, db *sql.DB, a AppendTx) (bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO events
		(id, ts, server, ssh_server, ssh_username, source_ip, auth_method,
		 device_hostname, device_id, tailscale_login, peer_login,
		 classification, severity, reason, source_kind, raw)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.Event.ID, a.Event.TS.Unix(), a.Event.Server, a.Event.SSHServer,
		a.Event.SSHUsername, a.Event.SourceIP, a.Event.AuthMethod,
		a.Event.DeviceHostname, a.Event.DeviceID, a.Event.TailscaleLogin,
		a.Event.PeerLogin, a.Event.Classification, a.Event.Severity,
		a.Event.Reason, a.Event.SourceKind, a.Event.Raw)
	if err != nil {
		return false, err
	}
	inserted, _ := res.RowsAffected()
	if inserted > 0 {
		now := time.Now().Unix()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO notification_deliveries
				(event_id, destination_id, state, created_at, updated_at)
			SELECT ?, id, 'pending', ?, ?
			FROM notification_destinations
			WHERE enabled = 1 AND deleted = 0
			ON CONFLICT(event_id, destination_id) DO NOTHING`,
			a.Event.ID, now, now); err != nil {
			return false, err
		}
		if a.Authentication != nil {
			if err := validateAuthenticationAttempt(*a.Authentication); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT OR IGNORE INTO authentication_attempts
					(id, ts, server, ssh_server, transport, outcome, username, source_ip,
					 auth_method, tailscale_login, device_hostname, device_id, reason, collector, raw)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				a.Authentication.ID, a.Authentication.TS.Unix(), a.Authentication.Server,
				a.Authentication.SSHServer, a.Authentication.Transport, a.Authentication.Outcome,
				a.Authentication.Username, a.Authentication.SourceIP, a.Authentication.AuthMethod,
				a.Authentication.TailscaleLogin, a.Authentication.DeviceHostname,
				a.Authentication.DeviceID, a.Authentication.Reason, a.Authentication.Collector, ""); err != nil {
				return false, err
			}
		}
	}
	if a.Checkpoint != "" {
		kind := a.CheckpointKind
		if kind == "" {
			kind = "journal"
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO checkpoints (kind, data) VALUES (?, ?)
			ON CONFLICT(kind) DO UPDATE SET data = excluded.data`,
			kind, a.Checkpoint); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return inserted > 0, nil
}

// EventFilter narrows an event history query. Empty fields are ignored.
type EventFilter struct {
	Since          *time.Time
	Until          *time.Time
	SSHServer      string
	Username       string
	SourceIP       string
	TailscaleLogin string
	DeviceHostname string
	Classification string
	Severity       string
	Limit          int
	Offset         int
}

// QueryEvents returns events matching the filter, newest first.
func QueryEvents(ctx context.Context, db *sql.DB, f EventFilter) ([]Event, error) {
	var where []string
	var args []any
	if f.Since != nil {
		where = append(where, "ts >= ?")
		args = append(args, f.Since.Unix())
	}
	if f.Until != nil {
		where = append(where, "ts <= ?")
		args = append(args, f.Until.Unix())
	}
	if f.SSHServer != "" {
		where = append(where, "ssh_server = ?")
		args = append(args, f.SSHServer)
	}
	if f.Username != "" {
		where = append(where, "ssh_username LIKE ?")
		args = append(args, "%"+f.Username+"%")
	}
	if f.SourceIP != "" {
		where = append(where, "source_ip = ?")
		args = append(args, f.SourceIP)
	}
	if f.TailscaleLogin != "" {
		where = append(where, "tailscale_login LIKE ?")
		args = append(args, "%"+f.TailscaleLogin+"%")
	}
	if f.DeviceHostname != "" {
		where = append(where, "device_hostname LIKE ?")
		args = append(args, "%"+f.DeviceHostname+"%")
	}
	if f.Classification != "" {
		if f.Classification == "UNTRUSTED_TAILNET" {
			where = append(where, "(classification = ? OR classification = ?)")
			args = append(args, "UNTRUSTED_TAILNET", "UNRECOGNIZED_TAILNET")
		} else {
			where = append(where, "classification = ?")
			args = append(args, f.Classification)
		}
	}
	if f.Severity != "" {
		where = append(where, "severity = ?")
		args = append(args, f.Severity)
	}
	q := strings.Builder{}
	q.WriteString(`SELECT id, ts, server, ssh_server, ssh_username, source_ip, auth_method,
		device_hostname, device_id, tailscale_login, peer_login,
		classification, severity, reason, source_kind, raw FROM events`)
	if len(where) > 0 {
		q.WriteString(" WHERE " + strings.Join(where, " AND "))
	}
	q.WriteString(" ORDER BY ts DESC, id DESC")
	if f.Limit > 0 {
		q.WriteString(" LIMIT ?")
		args = append(args, f.Limit)
		if f.Offset > 0 {
			q.WriteString(" OFFSET ?")
			args = append(args, f.Offset)
		}
	}
	rows, err := db.QueryContext(ctx, q.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Server, &e.SSHServer, &e.SSHUsername,
			&e.SourceIP, &e.AuthMethod, &e.DeviceHostname, &e.DeviceID,
			&e.TailscaleLogin, &e.PeerLogin, &e.Classification, &e.Severity,
			&e.Reason, &e.SourceKind, &e.Raw); err != nil {
			return nil, err
		}
		e.TS = time.Unix(ts, 0).UTC()
		e.Classification = normalizeClassification(e.Classification)
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetEvent returns a single event by ID.
func GetEvent(ctx context.Context, db *sql.DB, id string) (*Event, error) {
	var e Event
	var ts int64
	err := db.QueryRowContext(ctx, `SELECT id, ts, server, ssh_server, ssh_username, source_ip,
		auth_method, device_hostname, device_id, tailscale_login, peer_login,
		classification, severity, reason, source_kind, raw FROM events WHERE id = ?`, id).
		Scan(&e.ID, &ts, &e.Server, &e.SSHServer, &e.SSHUsername, &e.SourceIP,
			&e.AuthMethod, &e.DeviceHostname, &e.DeviceID, &e.TailscaleLogin,
			&e.PeerLogin, &e.Classification, &e.Severity, &e.Reason, &e.SourceKind, &e.Raw)
	if err != nil {
		return nil, err
	}
	e.TS = time.Unix(ts, 0).UTC()
	e.Classification = normalizeClassification(e.Classification)
	return &e, nil
}

// Stats are aggregate counts shown on the overview page.
type Stats struct {
	Total     int
	Last24h   int
	Critical  int
	LastEvent *time.Time
}

// ComputeStats calculates overview metrics from stored events.
func ComputeStats(ctx context.Context, db *sql.DB) (Stats, error) {
	var s Stats
	var last sql.NullInt64
	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END), 0),
		       MAX(ts)
		FROM events`,
		time.Now().Add(-24*time.Hour).Unix()).
		Scan(&s.Total, &s.Last24h, &s.Critical, &last)
	if err != nil {
		return s, err
	}
	if last.Valid {
		t := time.Unix(last.Int64, 0).UTC()
		s.LastEvent = &t
	}
	return s, nil
}

// PruneEvents deletes events older than the retention period, returning the
// number removed. Outbox rows for pruned events are removed by cascade.
func PruneEvents(ctx context.Context, db *sql.DB, olderThan time.Time) (int64, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM events WHERE ts < ?`, olderThan.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
