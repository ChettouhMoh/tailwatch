package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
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

// GetTrustedUsers returns the list of trusted Tailscale users.
func GetTrustedUsers(ctx context.Context, db *sql.DB) ([]string, error) {
	raw, ok, err := GetSetting(ctx, db, "trusted_users")
	if err != nil || !ok {
		return nil, err
	}
	var users []string
	if err := json.Unmarshal([]byte(raw), &users); err != nil {
		return nil, err
	}
	return users, nil
}

// PutTrustedUsers stores the list of trusted Tailscale users.
func PutTrustedUsers(ctx context.Context, db *sql.DB, users []string) error {
	data, err := json.Marshal(users)
	if err != nil {
		return err
	}
	return PutSetting(context.Background(), db, "trusted_users", string(data))
}

// GetTrustedDeviceIDs returns the list of trusted device IDs.
func GetTrustedDeviceIDs(ctx context.Context, db *sql.DB) ([]string, error) {
	raw, ok, err := GetSetting(ctx, db, "trusted_device_ids")
	if err != nil || !ok {
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil, err
	}
	return ids, nil
}

// PutTrustedDeviceIDs stores the list of trusted device IDs.
func PutTrustedDeviceIDs(ctx context.Context, db *sql.DB, ids []string) error {
	data, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return PutSetting(context.Background(), db, "trusted_device_ids", string(data))
}

// GetTrustedIPs returns the list of trusted IP addresses.
func GetTrustedIPs(ctx context.Context, db *sql.DB) ([]netip.Addr, error) {
	raw, ok, err := GetSetting(ctx, db, "trusted_ips")
	if err != nil || !ok {
		return nil, err
	}
	var ipsStr []string
	if err := json.Unmarshal([]byte(raw), &ipsStr); err != nil {
		return nil, err
	}
	var ips []netip.Addr
	for _, s := range ipsStr {
		if ip, err := netip.ParseAddr(s); err == nil {
			ips = append(ips, ip.Unmap())
		}
	}
	return ips, nil
}

// PutTrustedIPs stores the list of trusted IP addresses.
func PutTrustedIPs(ctx context.Context, db *sql.DB, ips []netip.Addr) error {
	var ipsStr []string
	for _, ip := range ips {
		ipsStr = append(ipsStr, ip.String())
	}
	data, err := json.Marshal(ipsStr)
	if err != nil {
		return err
	}
	return PutSetting(context.Background(), db, "trusted_ips", string(data))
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
