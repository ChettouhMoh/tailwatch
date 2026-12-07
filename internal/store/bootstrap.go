package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
		return nil, false, err
	}
	if len(data) == 0 {
		return nil, false, nil
	}
	var b Bootstrap
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, false, errors.New("invalid bootstrap credential")
	}
	if b.Username == "" || b.PasswordHash == "" || b.MasterKey == "" {
		return nil, false, errors.New("incomplete bootstrap credential")
	}
	return &b, true, nil
}

// Provision creates the first administrator and persists the master key when the
// database has no admin yet. It is safe to call on every start and handles
// recovery from partial provisioning (e.g., admin created but master key write failed).
func Provision(ctx context.Context, db *sql.DB, stateDir string, boot *Bootstrap) error {
	_, err := GetAdmin(ctx, db)
	if err == nil {
		// Admin exists, check if master key exists
		if _, err := LoadMasterKey(stateDir); err == nil {
			return nil // fully provisioned
		}
		// Admin exists but master key missing - attempt recovery if bootstrap provided
		if boot != nil {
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
	key, err := base64.StdEncoding.DecodeString(boot.MasterKey)
	if err != nil || len(key) != 32 {
		return errors.New("bootstrap master key must be 32 bytes base64")
	}

	// Use a transaction to ensure atomicity of admin creation and key writing
	tx, err := db.BeginTx(context.Background(), nil)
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
	key, err := base64.StdEncoding.DecodeString(boot.MasterKey)
	if err != nil || len(key) != 32 {
		return errors.New("bootstrap master key must be 32 bytes base64")
	}
	return writeMasterKey(stateDir, key)
}

// LoadMasterKey reads the master key from the state directory.
func LoadMasterKey(stateDir string) ([]byte, error) {
	data, err := os.ReadFile(masterKeyPath(stateDir))
	if err != nil {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil || len(key) != 32 {
		return nil, errors.New("master key file is invalid")
	}
	return key, nil
}

func writeMasterKey(stateDir string, key []byte) error {
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	path := masterKeyPath(stateDir)
	// Write to temp file first, then atomic rename
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(tmpPath)
	}()
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Atomic rename
	return os.Rename(tmpPath, path)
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
