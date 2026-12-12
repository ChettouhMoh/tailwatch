package setup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"tailwatch/internal/source"
	"tailwatch/internal/store"
)

func testOpts(t *testing.T, input string) (Options, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	opts := Options{
		ConfigPath:    filepath.Join(dir, "config.json"),
		BootstrapPath: filepath.Join(dir, "bootstrap.json"),
		StateDir:      dir,
		Streams:       Streams{In: strings.NewReader(input), Out: &out, Err: &errb},
		Detect: func(context.Context) (source.Health, source.TailscaleSubSource, source.AuditSource) {
			return source.Health{OpenSSHSource: true, TailscaleInstalled: true, TailscaleSSH: true}, source.SubAudit, source.AuditSourceJournal
		},
	}
	return opts, &out, &errb
}

func TestSetupRejectsNonRoot(t *testing.T) {
	old := isRoot
	isRoot = func() bool { return false }
	defer func() { isRoot = old }()
	opts, _, _ := testOpts(t, "")
	if err := Run(context.Background(), opts); err != ErrNotRoot {
		t.Fatalf("expected ErrNotRoot, got %v", err)
	}
}

func TestSetupPasswordMismatch(t *testing.T) {
	old := isRoot
	isRoot = func() bool { return true }
	defer func() { isRoot = old }()
	opts, _, _ := testOpts(t, "admin\nshortpassword\notherpassword\n")
	if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "match") {
		t.Fatalf("expected mismatch error, got %v", err)
	}
}

func TestSetupWeakPassword(t *testing.T) {
	old := isRoot
	isRoot = func() bool { return true }
	defer func() { isRoot = old }()
	opts, _, _ := testOpts(t, "admin\nshort\nshort\n")
	if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "12 characters") {
		t.Fatalf("expected weak password error, got %v", err)
	}
}

func TestSetupHappyPathWritesConfigAndBootstrap(t *testing.T) {
	old := isRoot
	isRoot = func() bool { return true }
	defer func() { isRoot = old }()

	password := "correct horse battery"
	opts, out, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n2\n1\n")

	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), password) {
		t.Fatal("password leaked to output")
	}
	// Config records the selected mode and local binding.
	data, err := os.ReadFile(opts.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Monitor struct {
			Mode string `json:"mode"`
		} `json:"monitor"`
		Dashboard struct {
			Bind string `json:"bind"`
		} `json:"dashboard"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Monitor.Mode != "openssh" || cfg.Dashboard.Bind != "local" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	// Bootstrap is root-only and carries a hash, never the plaintext password.
	boot, err := os.ReadFile(opts.BootstrapPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(boot), password) {
		t.Fatal("bootstrap leaked plaintext password")
	}
	fi, _ := os.Stat(opts.BootstrapPath)
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
		t.Fatalf("bootstrap permissions too open: %v", fi.Mode())
	}
}

func TestSetupPreservesExistingTrustLists(t *testing.T) {
	old := isRoot
	isRoot = func() bool { return true }
	defer func() { isRoot = old }()

	password := "correct horse battery"
	opts, _, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
	// Seed an existing config with trust entries.
	seed := `{"trusted_users":["alice@example.com"],"trusted_ips":["100.100.1.2"]}`
	if err := os.WriteFile(opts.ConfigPath, []byte(seed), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(opts.ConfigPath)
	var cfg struct {
		TrustedUsers []string `json:"trusted_users"`
	}
	json.Unmarshal(data, &cfg)
	if len(cfg.TrustedUsers) != 1 || cfg.TrustedUsers[0] != "alice@example.com" {
		t.Fatalf("trust list not preserved: %+v", cfg)
	}
}

func TestValidatePasswordRules(t *testing.T) {
	if err := validatePassword("short", "admin"); err == nil {
		t.Fatal("expected weak password rejection")
	}
	if err := validatePassword("administrator", "administrator"); err == nil {
		t.Fatal("expected password==username rejection")
	}
	if err := validatePassword("correct horse battery", "admin"); err != nil {
		t.Fatalf("unexpected rejection: %v", err)
	}
}

func TestSetupBootstrapCleanup(t *testing.T) {
	password := "correct horse battery"

	t.Run("restart succeeds but provisioning fails", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, out, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.Restart = func(context.Context) error { return nil }
		opts.ProvisioningWaitTimeout = 20 * time.Millisecond
		opts.ProvisioningPollInterval = time.Millisecond
		if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "provisioning was not verified") {
			t.Fatalf("setup error=%v, want provisioning verification failure", err)
		}
		if _, err := os.Stat(opts.BootstrapPath); err != nil {
			t.Fatalf("bootstrap was removed after provisioning failure: %v", err)
		}
		if strings.Contains(out.String(), "Tailwatch configured.") {
			t.Fatal("setup printed a successful summary after provisioning failure")
		}
	})

	t.Run("failed restart preserves bootstrap", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, out, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.Restart = func(context.Context) error { return errors.New("restart failed") }
		if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "could not restart service") {
			t.Fatalf("setup error=%v, want restart failure", err)
		}
		if _, err := os.Stat(opts.BootstrapPath); err != nil {
			t.Fatalf("bootstrap was removed after failed restart: %v", err)
		}
		if strings.Contains(out.String(), "Tailwatch configured.") {
			t.Fatal("setup printed a successful summary after restart failure")
		}
	})

	t.Run("successful provisioning clears bootstrap", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, _, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.Restart = func(ctx context.Context) error {
			boot, ok, err := store.ReadBootstrap(opts.BootstrapPath)
			if err != nil || !ok {
				return errors.New("bootstrap unavailable to service")
			}
			db, err := store.Open(filepath.Join(opts.StateDir, "tailwatch.db"))
			if err != nil {
				return err
			}
			defer db.Close()
			return store.Provision(ctx, db, opts.StateDir, boot)
		}
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		assertBootstrapCleared(t, opts.BootstrapPath)
	})

	t.Run("existing provisioned installation remains unchanged", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, _, _ := testOpts(t, "newadmin\n"+password+"\n"+password+"\n1\n1\n")
		dbPath := filepath.Join(opts.StateDir, "tailwatch.db")
		db, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		key := make([]byte, 32)
		for i := range key {
			key[i] = byte(i + 1)
		}
		existing := &store.Bootstrap{
			Username:     "existing",
			PasswordHash: "existing-password-hash",
			MasterKey:    base64.StdEncoding.EncodeToString(key),
		}
		if err := store.Provision(context.Background(), db, opts.StateDir, existing); err != nil {
			db.Close()
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}

		opts.Restart = func(ctx context.Context) error {
			boot, _, err := store.ReadBootstrap(opts.BootstrapPath)
			if err != nil {
				return err
			}
			serviceDB, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer serviceDB.Close()
			return store.Provision(ctx, serviceDB, opts.StateDir, boot)
		}
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		checkDB, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer checkDB.Close()
		admin, err := store.GetAdmin(context.Background(), checkDB)
		if err != nil || admin.Username != existing.Username || admin.PasswordHash != existing.PasswordHash {
			t.Fatalf("existing administrator changed: admin=%+v err=%v", admin, err)
		}
		gotKey, err := store.LoadMasterKey(opts.StateDir)
		if err != nil || string(gotKey) != string(key) {
			t.Fatalf("existing master key changed: err=%v", err)
		}
		assertBootstrapCleared(t, opts.BootstrapPath)
	})

	t.Run("partial provisioning recovers without replacing bootstrap", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, _, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.ProvisioningWaitTimeout = 20 * time.Millisecond
		opts.ProvisioningPollInterval = time.Millisecond
		opts.Restart = func(ctx context.Context) error {
			boot, ok, err := store.ReadBootstrap(opts.BootstrapPath)
			if err != nil || !ok {
				return errors.New("bootstrap unavailable")
			}
			db, err := store.Open(filepath.Join(opts.StateDir, "tailwatch.db"))
			if err != nil {
				return err
			}
			defer db.Close()
			if err := store.PutAdmin(ctx, db, boot.Username, boot.PasswordHash); err != nil {
				return err
			}
			return nil
		}
		err := Run(context.Background(), opts)
		if err == nil {
			t.Fatal("partial provisioning unexpectedly succeeded")
		}
		originalBoot, ok, err := store.ReadBootstrap(opts.BootstrapPath)
		if err != nil || !ok {
			t.Fatalf("bootstrap not retained for recovery: ok=%v err=%v", ok, err)
		}
		db, err := store.Open(filepath.Join(opts.StateDir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		admin, adminErr := store.GetAdmin(context.Background(), db)
		db.Close()
		if adminErr != nil || admin.Username != originalBoot.Username ||
			admin.PasswordHash != originalBoot.PasswordHash {
			t.Fatalf("first attempt did not leave the expected partial administrator: admin=%+v err=%v",
				admin, adminErr)
		}
		if _, err := store.LoadMasterKey(opts.StateDir); err == nil {
			t.Fatal("first attempt unexpectedly persisted the master key")
		}

		opts.Streams.In = strings.NewReader("1\n1\n")
		opts.Restart = func(ctx context.Context) error {
			boot, ok, err := store.ReadBootstrap(opts.BootstrapPath)
			if err != nil || !ok {
				return errors.New("bootstrap unavailable for recovery")
			}
			if boot.Username != originalBoot.Username || boot.PasswordHash != originalBoot.PasswordHash ||
				boot.MasterKey != originalBoot.MasterKey {
				return errors.New("setup replaced recovery bootstrap")
			}
			db, err := store.Open(filepath.Join(opts.StateDir, "tailwatch.db"))
			if err != nil {
				return err
			}
			defer db.Close()
			return store.Provision(ctx, db, opts.StateDir, boot)
		}
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		assertBootstrapCleared(t, opts.BootstrapPath)
	})

	t.Run("no restart callback preserves bootstrap", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, _, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.Restart = nil
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(opts.BootstrapPath); err != nil {
			t.Fatalf("bootstrap was removed without restart callback: %v", err)
		}
	})

	t.Run("cleanup failure is returned", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, out, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.Restart = func(context.Context) error {
			boot, ok, err := store.ReadBootstrap(opts.BootstrapPath)
			if err != nil || !ok {
				return errors.New("bootstrap unavailable")
			}
			db, err := store.Open(filepath.Join(opts.StateDir, "tailwatch.db"))
			if err != nil {
				return err
			}
			if err := store.Provision(context.Background(), db, opts.StateDir, boot); err != nil {
				db.Close()
				return err
			}
			if err := db.Close(); err != nil {
				return err
			}
			if err := os.Remove(opts.BootstrapPath); err != nil {
				return err
			}
			if err := os.Mkdir(opts.BootstrapPath, 0700); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(opts.BootstrapPath, "block"), []byte("x"), 0600); err != nil {
				return err
			}
			return nil
		}
		if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "could not clear bootstrap credential") {
			t.Fatalf("setup error=%v, want cleanup failure", err)
		}
		if strings.Contains(out.String(), "Tailwatch configured.") {
			t.Fatal("setup printed a successful summary after bootstrap cleanup failure")
		}
	})
}

func assertBootstrapCleared(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cleared bootstrap placeholder: %v", err)
	}
	if len(data) != 0 {
		t.Fatalf("bootstrap still contains %d bytes after provisioning", len(data))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat cleared bootstrap placeholder: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("cleared bootstrap permissions=%v, want 0600", info.Mode().Perm())
	}
}
