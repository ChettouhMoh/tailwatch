package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Bootstrap is the one-time, root-owned payload the setup wizard hands to the
// service through a systemd credential. It lets the unprivileged daemon create
// the first administrator and encryption key inside its own state directory.
type Bootstrap struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	MasterKey    string `json:"master_key"` // base64 of 32 random bytes
}

// ReadBootstrap loads a bootstrap credential file. An empty or missing file
// yields ok=false (the service is already provisioned).
func ReadBootstrap(path string) (*Bootstrap, bool, error) {
	if path == "" {
		return nil, false, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read bootstrap credential: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, false, nil
	}
	var b Bootstrap
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, false, errors.New("invalid bootstrap credential")
	}
	if b.Username == "" || b.PasswordHash == "" || b.MasterKey == "" {
		return nil, false, errors.New("incomplete bootstrap credential")
	}
	if _, err := decodeBootstrapKey(b.MasterKey); err != nil {
		return nil, false, err
	}
	return &b, true, nil
}

// Provision creates the first administrator and persists the master key when the
// database has no admin yet. It is safe to call on every start and handles
// recovery from partial provisioning (e.g., admin created but master key write failed).
func Provision(ctx context.Context, db *sql.DB, stateDir string, boot *Bootstrap) error {
	admin, err := GetAdmin(ctx, db)
	if err == nil {
		keyPath := masterKeyPath(stateDir)
		info, lstatErr := os.Lstat(keyPath)
		if lstatErr == nil {
			if !info.Mode().IsRegular() {
				return errors.New("master key exists but is not a regular file")
			}
			if _, err := LoadMasterKey(stateDir); err != nil {
				return fmt.Errorf("existing master key is invalid or unreadable: %w", err)
			}
			return nil
		}
		if !errors.Is(lstatErr, os.ErrNotExist) {
			return fmt.Errorf("check existing master key: %w", lstatErr)
		}
		if boot != nil {
			if boot.Username != admin.Username || boot.PasswordHash != admin.PasswordHash {
				return errors.New("bootstrap identity does not match the existing administrator")
			}
			return recoverMasterKey(stateDir, boot)
		}
		return fmt.Errorf("master key missing and no bootstrap credential available for recovery")
	} else if !errors.Is(err, ErrNoAdmin) {
		return err
	}

	// No admin exists - fresh provisioning
	if boot == nil {
		return ErrNoAdmin
	}
	key, err := decodeBootstrapKey(boot.MasterKey)
	if err != nil {
		return err
	}

	// Use a transaction to ensure atomicity of admin creation and key writing
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := putAdminTx(tx, boot.Username, boot.PasswordHash); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	// Write master key atomically after successful admin creation
	return writeMasterKey(stateDir, key)
}

// recoverMasterKey writes the master key when admin exists but key is missing.
func recoverMasterKey(stateDir string, boot *Bootstrap) error {
	key, err := decodeBootstrapKey(boot.MasterKey)
	if err != nil {
		return err
	}
	return writeMasterKey(stateDir, key)
}

func decodeBootstrapKey(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("bootstrap master key is invalid base64")
	}
	if len(key) != 32 {
		return nil, errors.New("bootstrap master key must be exactly 32 bytes")
	}
	return key, nil
}

// LoadMasterKey reads the master key from the state directory.
func LoadMasterKey(stateDir string) ([]byte, error) {
	path := masterKeyPath(stateDir)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("master key file is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil || len(key) != 32 {
		return nil, errors.New("master key file is invalid")
	}
	return key, nil
}

// CheckProvisioned reports whether the database contains an administrator and
// the corresponding state directory contains a loadable master key. It opens
// the database read-only so setup can verify service provisioning without
// creating or migrating the service database itself.
func CheckProvisioned(ctx context.Context, dbPath, stateDir string) (bool, error) {
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("stat provisioning database: %w", err)
	}

	dbURL := url.URL{Scheme: "file", Path: dbPath}
	db, err := sql.Open("sqlite", dbURL.String()+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return false, fmt.Errorf("open provisioning database: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return false, fmt.Errorf("open provisioning database: %w", err)
	}

	if _, err := GetAdmin(ctx, db); errors.Is(err, ErrNoAdmin) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("check provisioned administrator: %w", err)
	}
	if _, err := LoadMasterKey(stateDir); err != nil {
		return false, fmt.Errorf("check provisioned master key: %w", err)
	}
	return true, nil
}

func writeMasterKey(stateDir string, key []byte) error {
	if len(key) != 32 {
		return errors.New("master key must be exactly 32 bytes")
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if err := os.Chmod(stateDir, 0700); err != nil {
		return fmt.Errorf("secure state directory: %w", err)
	}
	path := masterKeyPath(stateDir)
	if _, err := os.Lstat(path); err == nil {
		return errors.New("master key already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check existing master key: %w", err)
	}

	f, err := os.CreateTemp(stateDir, ".master.key-*")
	if err != nil {
		return fmt.Errorf("create temporary master key: %w", err)
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return fmt.Errorf("secure temporary master key: %w", err)
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key)); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temporary master key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temporary master key: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temporary master key: %w", err)
	}

	// Link is atomic and fails rather than replacing master.key if another
	// provisioning attempt or process won race to create it.
	if err := os.Link(tmpPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("master key already exists")
		}
		return fmt.Errorf("install master key: %w", err)
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(stateDir)
		if err != nil {
			return fmt.Errorf("open state directory for sync: %w", err)
		}
		syncErr := dir.Sync()
		closeErr := dir.Close()
		if syncErr != nil {
			return fmt.Errorf("sync state directory: %w", syncErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close state directory: %w", closeErr)
		}
	}
	return nil
}

func masterKeyPath(stateDir string) string {
	return filepath.Join(stateDir, "master.key")
}

// putAdminTx inserts admin within a transaction (used by Provision).
func putAdminTx(tx *sql.Tx, username, passwordHash string) error {
	_, err := tx.Exec(`
		INSERT INTO admin (id, username, password_hash, created_at, updated_at)
		VALUES (1, ?, ?, ?, ?)`,
		username, passwordHash, time.Now().Unix(), time.Now().Unix())
	return err
}
