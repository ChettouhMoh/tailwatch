package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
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
	Successful int            `json:"successful"`
	Failed     int            `json:"failed"`
	Denied     int            `json:"denied"`
	Categories map[string]int `json:"success_categories"`
}

func AppendAuthenticationAttempt(ctx context.Context, db *sql.DB, attempt AuthenticationAttempt) (bool, error) {
	if attempt.ID == "" || attempt.TS.IsZero() {
		return false, errors.New("invalid authentication attempt")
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
	out := AnalyticsRange{Categories: map[string]int{}, Buckets: []AnalyticsBucket{}}
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN outcome='SUCCESS' THEN 1 ELSE 0 END),0),
		       COALESCE(SUM(CASE WHEN outcome='FAILED' THEN 1 ELSE 0 END),0),
		       COALESCE(SUM(CASE WHEN outcome='DENIED' THEN 1 ELSE 0 END),0)
		FROM authentication_attempts WHERE ts >= ? AND ts <= ?`,
		since.Unix(), now.Unix()).Scan(&out.Total, &out.Successful, &out.Failed, &out.Denied)
	if err != nil {
		return AnalyticsRange{}, err
	}
	if out.Total > 0 {
		out.SuccessPct = float64(out.Successful) * 100 / float64(out.Total)
		out.FailurePct = float64(out.Failed+out.Denied) * 100 / float64(out.Total)
	}
	rows, err := db.QueryContext(ctx, `
		SELECT ssh_server, transport, COUNT(*) FROM authentication_attempts
		WHERE ts >= ? AND ts <= ? AND outcome='SUCCESS'
		GROUP BY ssh_server, transport`, since.Unix(), now.Unix())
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
		case sshServer == "openssh":
			category = "OPENSSH_DIRECT"
		case sshServer == "tailscale":
			category = "TAILSCALE_SSH"
		}
		out.Categories[category] += count
	}
	if err := rows.Close(); err != nil {
		return AnalyticsRange{}, err
	}
	timeRows, err := db.QueryContext(ctx, `
		SELECT ts, ssh_server, transport, outcome FROM authentication_attempts
		WHERE ts >= ? AND ts <= ?
		ORDER BY ts`, since.Unix(), now.Unix())
	if err != nil {
		return AnalyticsRange{}, err
	}
	defer timeRows.Close()
	bucketMap := map[int64]*AnalyticsBucket{}
	for timeRows.Next() {
		var ts int64
		var sshServer, transport, outcome string
		if err := timeRows.Scan(&ts, &sshServer, &transport, &outcome); err != nil {
			return AnalyticsRange{}, err
		}
		start := ts - (ts % bucketSeconds)
		bucket := bucketMap[start]
		if bucket == nil {
			bucket = &AnalyticsBucket{Start: time.Unix(start, 0).UTC(), Categories: map[string]int{}}
			bucketMap[start] = bucket
		}
		switch outcome {
		case "SUCCESS":
			bucket.Successful++
			category := "UNKNOWN"
			switch {
			case sshServer == "openssh" && transport == "tailscale":
				category = "OPENSSH_TAILSCALE"
			case sshServer == "openssh":
				category = "OPENSSH_DIRECT"
			case sshServer == "tailscale":
				category = "TAILSCALE_SSH"
			}
			bucket.Categories[category]++
		case "FAILED":
			bucket.Failed++
		case "DENIED":
			bucket.Denied++
		}
	}
	for start := since.Unix() - (since.Unix() % bucketSeconds); start <= now.Unix(); start += bucketSeconds {
		if bucket := bucketMap[start]; bucket != nil {
			out.Buckets = append(out.Buckets, *bucket)
		} else {
			out.Buckets = append(out.Buckets, AnalyticsBucket{
				Start: time.Unix(start, 0).UTC(), Categories: map[string]int{},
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
