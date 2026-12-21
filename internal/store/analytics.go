package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	OutcomeSuccess = "SUCCESS"
	OutcomeFailed  = "FAILED"
	OutcomeDenied  = "DENIED"
)

type AuthenticationAttempt struct {
	ID             string
	TS             time.Time
	Server         string
	SSHServer      string
	Transport      string
	Outcome        string
	Username       string
	SourceIP       string
	AuthMethod     string
	TailscaleLogin string
	DeviceHostname string
	DeviceID       string
	Reason         string
	Collector      string
	Raw            string
}

type AnalyticsRange struct {
	Total      int               `json:"total_attempts"`
	Successful int               `json:"successful_attempts"`
	Failed     int               `json:"failed_attempts"`
	Denied     int               `json:"denied_attempts"`
	SuccessPct float64           `json:"success_percentage"`
	FailurePct float64           `json:"failure_percentage"`
	Categories map[string]int    `json:"counts_by_success_category"`
	Buckets    []AnalyticsBucket `json:"time_series"`
}

type AnalyticsBucket struct {
	Start      time.Time      `json:"start"`
	From       time.Time      `json:"from"`
	To         time.Time      `json:"to"`
	Successful int            `json:"successful"`
	Failed     int            `json:"failed"`
	Denied     int            `json:"denied"`
	Categories map[string]int `json:"success_categories"`
}

type AuthenticationAttemptTx struct {
	Attempt        AuthenticationAttempt
	CheckpointKind string
	Checkpoint     string
}

func AppendAuthenticationAttempt(ctx context.Context, db *sql.DB, attempt AuthenticationAttempt) (bool, error) {
	if err := validateAuthenticationAttempt(attempt); err != nil {
		return false, err
	}
	res, err := db.ExecContext(ctx, `
		INSERT OR IGNORE INTO authentication_attempts
			(id, ts, server, ssh_server, transport, outcome, username, source_ip,
			 auth_method, tailscale_login, device_hostname, device_id, reason, collector, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		attempt.ID, attempt.TS.Unix(), attempt.Server, attempt.SSHServer, attempt.Transport,
		attempt.Outcome, attempt.Username, attempt.SourceIP, attempt.AuthMethod,
		attempt.TailscaleLogin, attempt.DeviceHostname, attempt.DeviceID,
		attempt.Reason, attempt.Collector, attempt.Raw)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func AppendAuthenticationAttemptTx(ctx context.Context, db *sql.DB, txAttempt AuthenticationAttemptTx) (bool, error) {
	if err := validateAuthenticationAttempt(txAttempt.Attempt); err != nil {
		return false, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO authentication_attempts
			(id, ts, server, ssh_server, transport, outcome, username, source_ip,
			 auth_method, tailscale_login, device_hostname, device_id, reason, collector, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		txAttempt.Attempt.ID, txAttempt.Attempt.TS.Unix(), txAttempt.Attempt.Server,
		txAttempt.Attempt.SSHServer, txAttempt.Attempt.Transport, txAttempt.Attempt.Outcome,
		txAttempt.Attempt.Username, txAttempt.Attempt.SourceIP, txAttempt.Attempt.AuthMethod,
		txAttempt.Attempt.TailscaleLogin, txAttempt.Attempt.DeviceHostname,
		txAttempt.Attempt.DeviceID, txAttempt.Attempt.Reason, txAttempt.Attempt.Collector, "")
	if err != nil {
		return false, err
	}
	inserted, _ := res.RowsAffected()
	if txAttempt.Checkpoint != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO checkpoints (kind, data) VALUES (?, ?)
			ON CONFLICT(kind) DO UPDATE SET data=excluded.data`,
			txAttempt.CheckpointKind, txAttempt.Checkpoint); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return inserted > 0, nil
}

func validateAuthenticationAttempt(attempt AuthenticationAttempt) error {
	if attempt.ID == "" || attempt.TS.IsZero() {
		return errors.New("invalid authentication attempt")
	}
	if attempt.Outcome != OutcomeSuccess && attempt.Outcome != OutcomeFailed && attempt.Outcome != OutcomeDenied {
		return errors.New("invalid authentication outcome")
	}
	if len(attempt.ID) > 512 || len(attempt.Server) > 255 || len(attempt.Username) > 255 ||
		len(attempt.AuthMethod) > 128 || len(attempt.TailscaleLogin) > 255 ||
		len(attempt.DeviceHostname) > 255 || len(attempt.DeviceID) > 255 ||
		len(attempt.Reason) > 512 || len(attempt.Collector) > 128 {
		return errors.New("authentication attempt field exceeds supported size")
	}
	if attempt.Transport != "" && attempt.Transport != "direct" &&
		attempt.Transport != "tailscale" && attempt.Transport != "unknown" {
		return errors.New("invalid authentication transport")
	}
	if attempt.SourceIP != "" {
		if ip, err := netip.ParseAddr(attempt.SourceIP); err != nil || ip.Zone() != "" {
			return errors.New("invalid authentication source IP")
		}
	}
	return nil
}

func ParseAnalyticsRange(value string, now time.Time) (since time.Time, bucketSeconds int64, err error) {
	switch value {
	case "1h":
		return now.Add(-time.Hour), int64(5 * time.Minute / time.Second), nil
	case "24h", "":
		return now.Add(-24 * time.Hour), int64(time.Hour / time.Second), nil
	case "7d":
		return now.Add(-7 * 24 * time.Hour), int64(24 * time.Hour / time.Second), nil
	case "30d":
		return now.Add(-30 * 24 * time.Hour), int64(24 * time.Hour / time.Second), nil
	default:
		return time.Time{}, 0, fmt.Errorf("invalid analytics range")
	}
}

func QueryAuthenticationAnalytics(ctx context.Context, db *sql.DB, rangeValue string, now time.Time) (AnalyticsRange, error) {
	since, bucketSeconds, err := ParseAnalyticsRange(rangeValue, now)
	if err != nil {
		return AnalyticsRange{}, err
	}
	now = time.Unix(now.Unix(), 0).UTC()
	since = time.Unix(since.Unix(), 0).UTC()
	rangeEnd := now.Add(time.Second)
	out := AnalyticsRange{Categories: map[string]int{}, Buckets: []AnalyticsBucket{}}
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN outcome='SUCCESS' THEN 1 ELSE 0 END),0),
		       COALESCE(SUM(CASE WHEN outcome='FAILED' THEN 1 ELSE 0 END),0),
		       COALESCE(SUM(CASE WHEN outcome='DENIED' THEN 1 ELSE 0 END),0)
		FROM authentication_attempts WHERE ts >= ? AND ts < ?`,
		since.Unix(), rangeEnd.Unix()).Scan(&out.Total, &out.Successful, &out.Failed, &out.Denied)
	if err != nil {
		return AnalyticsRange{}, err
	}
	if out.Total > 0 {
		out.SuccessPct = float64(out.Successful) * 100 / float64(out.Total)
		out.FailurePct = float64(out.Failed+out.Denied) * 100 / float64(out.Total)
	}
	rows, err := db.QueryContext(ctx, `
		SELECT ssh_server, transport, COUNT(*) FROM authentication_attempts
		WHERE ts >= ? AND ts < ? AND outcome='SUCCESS'
		GROUP BY ssh_server, transport`, since.Unix(), rangeEnd.Unix())
	if err != nil {
		return AnalyticsRange{}, err
	}
	for rows.Next() {
		var sshServer, transport string
		var count int
		if err := rows.Scan(&sshServer, &transport, &count); err != nil {
			rows.Close()
			return AnalyticsRange{}, err
		}
		category := "UNKNOWN"
		switch {
		case sshServer == "openssh" && transport == "tailscale":
			category = "OPENSSH_TAILSCALE"
		case sshServer == "openssh" && transport == "direct":
			category = "OPENSSH_DIRECT"
		case sshServer == "tailscale":
			category = "TAILSCALE_SSH"
		}
		out.Categories[category] += count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return AnalyticsRange{}, err
	}
	if err := rows.Close(); err != nil {
		return AnalyticsRange{}, err
	}
	timeRows, err := db.QueryContext(ctx, `
		SELECT (ts / ?) * ?, outcome, ssh_server, transport, COUNT(*)
		FROM authentication_attempts
		WHERE ts >= ? AND ts < ?
		GROUP BY (ts / ?) * ?, outcome, ssh_server, transport
		ORDER BY (ts / ?) * ?`, bucketSeconds, bucketSeconds,
		since.Unix(), rangeEnd.Unix(), bucketSeconds, bucketSeconds,
		bucketSeconds, bucketSeconds)
	if err != nil {
		return AnalyticsRange{}, err
	}
	defer timeRows.Close()
	bucketMap := map[int64]*AnalyticsBucket{}
	for timeRows.Next() {
		var start int64
		var sshServer, transport, outcome string
		var count int
		if err := timeRows.Scan(&start, &outcome, &sshServer, &transport, &count); err != nil {
			return AnalyticsRange{}, err
		}
		bucket := bucketMap[start]
		if bucket == nil {
			bucket = &AnalyticsBucket{Start: time.Unix(start, 0).UTC(), Categories: map[string]int{}}
			bucketMap[start] = bucket
		}
		switch outcome {
		case "SUCCESS":
			bucket.Successful += count
			category := "UNKNOWN"
			switch {
			case sshServer == "openssh" && transport == "tailscale":
				category = "OPENSSH_TAILSCALE"
			case sshServer == "openssh" && transport == "direct":
				category = "OPENSSH_DIRECT"
			case sshServer == "tailscale":
				category = "TAILSCALE_SSH"
			}
			bucket.Categories[category] += count
		case "FAILED":
			bucket.Failed += count
		case "DENIED":
			bucket.Denied += count
		}
	}
	if err := timeRows.Err(); err != nil {
		return AnalyticsRange{}, err
	}
	for start := since.Unix() - (since.Unix() % bucketSeconds); start < rangeEnd.Unix(); start += bucketSeconds {
		bucketStart := start
		if bucketStart < since.Unix() {
			bucketStart = since.Unix()
		}
		bucketEnd := start + bucketSeconds
		if bucketEnd > rangeEnd.Unix() {
			bucketEnd = rangeEnd.Unix()
		}
		if bucket := bucketMap[start]; bucket != nil {
			bucket.Start = time.Unix(start, 0).UTC()
			bucket.From = time.Unix(bucketStart, 0).UTC()
			bucket.To = time.Unix(bucketEnd, 0).UTC()
			out.Buckets = append(out.Buckets, *bucket)
		} else {
			out.Buckets = append(out.Buckets, AnalyticsBucket{
				Start:      time.Unix(start, 0).UTC(),
				From:       time.Unix(bucketStart, 0).UTC(),
				To:         time.Unix(bucketEnd, 0).UTC(),
				Categories: map[string]int{},
			})
		}
	}
	return out, nil
}

func PruneAuthenticationAttempts(ctx context.Context, db *sql.DB, before time.Time) (int64, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM authentication_attempts WHERE ts < ?`, before.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type AuthenticationAttemptFilter struct {
	Since     time.Time
	Until     time.Time
	Outcome   string
	Category  string
	Collector string
	Cursor    string
	Limit     int
}

func QueryAuthenticationAttempts(ctx context.Context, db *sql.DB, filter AuthenticationAttemptFilter) ([]AuthenticationAttempt, error) {
	if filter.Limit <= 0 {
		filter.Limit = 50
	}
	if filter.Limit > 201 {
		return nil, fmt.Errorf("limit exceeds 200")
	}
	query := `SELECT id, ts, server, ssh_server, transport, outcome, username, source_ip,
		auth_method, tailscale_login, device_hostname, device_id, reason, collector
		FROM authentication_attempts WHERE ts >= ? AND ts < ?`
	args := []any{filter.Since.Unix(), filter.Until.Unix()}
	if filter.Outcome != "" {
		if filter.Outcome != OutcomeSuccess && filter.Outcome != OutcomeFailed && filter.Outcome != OutcomeDenied {
			return nil, fmt.Errorf("invalid outcome")
		}
		query += ` AND outcome = ?`
		args = append(args, filter.Outcome)
	}
	if filter.Category != "" {
		switch filter.Category {
		case "OPENSSH_DIRECT":
			query += ` AND outcome='SUCCESS' AND ssh_server='openssh' AND transport='direct'`
		case "OPENSSH_TAILSCALE":
			query += ` AND outcome='SUCCESS' AND ssh_server='openssh' AND transport='tailscale'`
		case "TAILSCALE_SSH":
			query += ` AND outcome='SUCCESS' AND ssh_server='tailscale'`
		case "UNKNOWN":
			query += ` AND outcome='SUCCESS' AND NOT (ssh_server='openssh' AND transport IN ('direct','tailscale')) AND NOT (ssh_server='tailscale')`
		default:
			return nil, fmt.Errorf("invalid category")
		}
	}
	if filter.Collector != "" {
		if len(filter.Collector) > 128 {
			return nil, fmt.Errorf("invalid collector")
		}
		query += ` AND collector = ?`
		args = append(args, filter.Collector)
	}
	if filter.Cursor != "" {
		parts := strings.SplitN(filter.Cursor, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid cursor")
		}
		cursorTS, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || parts[1] == "" {
			return nil, fmt.Errorf("invalid cursor")
		}
		query += ` AND (ts < ? OR (ts = ? AND id < ?))`
		args = append(args, cursorTS, cursorTS, parts[1])
	}
	query += ` ORDER BY ts DESC, id DESC LIMIT ?`
	args = append(args, filter.Limit+1)
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthenticationAttempt
	for rows.Next() {
		var attempt AuthenticationAttempt
		var ts int64
		if err := rows.Scan(&attempt.ID, &ts, &attempt.Server, &attempt.SSHServer,
			&attempt.Transport, &attempt.Outcome, &attempt.Username, &attempt.SourceIP,
			&attempt.AuthMethod, &attempt.TailscaleLogin, &attempt.DeviceHostname,
			&attempt.DeviceID, &attempt.Reason, &attempt.Collector); err != nil {
			return nil, err
		}
		attempt.TS = time.Unix(ts, 0).UTC()
		out = append(out, attempt)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
