package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"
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
	return PutSetting(ctx, db, "trusted_users", string(data))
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
	return PutSetting(ctx, db, "trusted_device_ids", string(data))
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
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("invalid persisted trusted IP %q", s)
		}
		ips = append(ips, ip.Unmap())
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
	return PutSetting(ctx, db, "trusted_ips", string(data))
}

type TrustConfig struct {
	TrustedUsers     []string          `json:"trusted_users"`
	TrustedDeviceIDs []string          `json:"trusted_device_ids"`
	TrustedIPs       []netip.Addr      `json:"trusted_ips"`
	TrustedIPLabels  map[string]string `json:"trusted_ip_labels,omitempty"`
}

func validateStoredTrust(users, ids []string, ips []netip.Addr) error {
	for _, value := range users {
		if value == "" || strings.TrimSpace(value) != value {
			return fmt.Errorf("invalid persisted trusted_users entry")
		}
	}
	for _, value := range ids {
		if value == "" || strings.TrimSpace(value) != value {
			return fmt.Errorf("invalid persisted trusted_device_ids entry")
		}
	}
	for _, ip := range ips {
		if !ip.IsValid() || ip.Zone() != "" {
			return fmt.Errorf("invalid persisted trusted IP")
		}
	}
	return nil
}

func normalizeTrustLabels(labels map[string]string, ips []netip.Addr) (map[string]string, error) {
	if len(labels) == 0 {
		return nil, nil
	}
	trusted := make(map[netip.Addr]struct{}, len(ips))
	for _, ip := range ips {
		trusted[ip.Unmap()] = struct{}{}
	}
	normalized := make(map[string]string, len(labels))
	for rawIP, label := range labels {
		ip, err := netip.ParseAddr(rawIP)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("invalid trusted IP label key %q", rawIP)
		}
		ip = ip.Unmap()
		if _, ok := trusted[ip]; !ok {
			return nil, fmt.Errorf("trusted IP label %q has no matching trusted IP", rawIP)
		}
		if strings.TrimSpace(label) != label || label == "" || utf8.RuneCountInString(label) > 80 {
			return nil, fmt.Errorf("trusted IP label for %q must be 1-80 characters without surrounding whitespace", rawIP)
		}
		key := ip.String()
		if _, exists := normalized[key]; exists {
			return nil, fmt.Errorf("duplicate trusted IP label key %q", key)
		}
		normalized[key] = label
	}
	return normalized, nil
}

// GetTrustConfig reads the authoritative persisted trust snapshot.
func GetTrustConfig(ctx context.Context, db *sql.DB) (TrustConfig, bool, error) {
	raw, ok, err := GetSetting(ctx, db, "trusted_config")
	if err != nil {
		return TrustConfig{}, false, err
	}
	if !ok {
		return TrustConfig{}, false, nil
	}
	var trust TrustConfig
	if err := json.Unmarshal([]byte(raw), &trust); err != nil {
		return TrustConfig{}, false, fmt.Errorf("invalid persisted trust configuration: %w", err)
	}
	for i := range trust.TrustedIPs {
		trust.TrustedIPs[i] = trust.TrustedIPs[i].Unmap()
	}
	if err := validateStoredTrust(trust.TrustedUsers, trust.TrustedDeviceIDs, trust.TrustedIPs); err != nil {
		return TrustConfig{}, false, err
	}
	trust.TrustedIPLabels, err = normalizeTrustLabels(trust.TrustedIPLabels, trust.TrustedIPs)
	if err != nil {
		return TrustConfig{}, false, fmt.Errorf("invalid persisted trusted IP labels: %w", err)
	}
	return trust, true, nil
}

// PutTrustConfig atomically persists the complete trust snapshot and compatibility keys.
func PutTrustConfig(ctx context.Context, db *sql.DB, users, ids []string, ips []netip.Addr) error {
	return PutTrustConfigWithLabels(ctx, db, users, ids, ips, nil)
}

// PutTrustConfigWithLabels atomically persists the trust snapshot, IP labels,
// and compatibility keys. Labels are metadata and are never used for matching.
func PutTrustConfigWithLabels(ctx context.Context, db *sql.DB, users, ids []string,
	ips []netip.Addr, labels map[string]string) error {
	users = append([]string(nil), users...)
	ids = append([]string(nil), ids...)
	ips = append([]netip.Addr(nil), ips...)
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}
	if err := validateStoredTrust(users, ids, ips); err != nil {
		return err
	}

	normalizedLabels, err := normalizeTrustLabels(labels, ips)
	if err != nil {
		return err
	}
	trust := TrustConfig{
		TrustedUsers: users, TrustedDeviceIDs: ids, TrustedIPs: ips,
		TrustedIPLabels: normalizedLabels,
	}
	combined, err := json.Marshal(trust)
	if err != nil {
		return err
	}
	usersJSON, _ := json.Marshal(users)
	idsJSON, _ := json.Marshal(ids)
	ipsStr := make([]string, 0, len(ips))
	for _, ip := range ips {
		ipsStr = append(ipsStr, ip.String())
	}
	ipsJSON, _ := json.Marshal(ipsStr)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for key, value := range map[string]string{
		"trusted_config":     string(combined),
		"trusted_users":      string(usersJSON),
		"trusted_device_ids": string(idsJSON),
		"trusted_ips":        string(ipsJSON),
	} {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO settings (key, value) VALUES (?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LoadTrustConfig seeds JSON trust values once, migrates existing individual
// settings when present, and otherwise makes persisted data authoritative.
func LoadTrustConfig(ctx context.Context, db *sql.DB, fallback TrustConfig) (TrustConfig, error) {
	trust, ok, err := GetTrustConfig(ctx, db)
	if err != nil {
		return TrustConfig{}, err
	}
	if ok {
		return trust, nil
	}

	trust = TrustConfig{
		TrustedUsers:     append([]string(nil), fallback.TrustedUsers...),
		TrustedDeviceIDs: append([]string(nil), fallback.TrustedDeviceIDs...),
		TrustedIPs:       append([]netip.Addr(nil), fallback.TrustedIPs...),
		TrustedIPLabels:  make(map[string]string, len(fallback.TrustedIPLabels)),
	}
	for ip, label := range fallback.TrustedIPLabels {
		trust.TrustedIPLabels[ip] = label
	}

	if raw, present, err := GetSetting(ctx, db, "trusted_users"); err != nil {
		return TrustConfig{}, err
	} else if present {
		if err := json.Unmarshal([]byte(raw), &trust.TrustedUsers); err != nil {
			return TrustConfig{}, fmt.Errorf("invalid persisted trusted_users: %w", err)
		}
	}
	if raw, present, err := GetSetting(ctx, db, "trusted_device_ids"); err != nil {
		return TrustConfig{}, err
	} else if present {
		if err := json.Unmarshal([]byte(raw), &trust.TrustedDeviceIDs); err != nil {
			return TrustConfig{}, fmt.Errorf("invalid persisted trusted_device_ids: %w", err)
		}
	}
	if raw, present, err := GetSetting(ctx, db, "trusted_ips"); err != nil {
		return TrustConfig{}, err
	} else if present {
		var stringsIP []string
		if err := json.Unmarshal([]byte(raw), &stringsIP); err != nil {
			return TrustConfig{}, fmt.Errorf("invalid persisted trusted_ips: %w", err)
		}
		trust.TrustedIPs = trust.TrustedIPs[:0]
		for _, value := range stringsIP {
			ip, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil {
				return TrustConfig{}, fmt.Errorf("invalid persisted trusted IP %q", value)
			}
			trust.TrustedIPs = append(trust.TrustedIPs, ip.Unmap())
		}
	}
	if err := validateStoredTrust(trust.TrustedUsers, trust.TrustedDeviceIDs, trust.TrustedIPs); err != nil {
		return TrustConfig{}, err
	}
	trust.TrustedIPLabels, err = normalizeTrustLabels(trust.TrustedIPLabels, trust.TrustedIPs)
	if err != nil {
		return TrustConfig{}, fmt.Errorf("invalid persisted trusted IP labels: %w", err)
	}
	if err := PutTrustConfigWithLabels(ctx, db, trust.TrustedUsers, trust.TrustedDeviceIDs,
		trust.TrustedIPs, trust.TrustedIPLabels); err != nil {
		return TrustConfig{}, err
	}
	return trust, nil
}

// GetCheckpoint returns the opaque checkpoint blob for a named source kind.
func GetCheckpoint(ctx context.Context, db *sql.DB, kind string) (string, bool, error) {
	var data string
	err := db.QueryRowContext(ctx, `SELECT data FROM checkpoints WHERE kind = ?`, kind).Scan(&data)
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
		INSERT INTO checkpoints (kind, data) VALUES (?, ?)
		ON CONFLICT(kind) DO UPDATE SET data = excluded.data`, kind, data)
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
