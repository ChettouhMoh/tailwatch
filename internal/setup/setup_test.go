package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tailwatch/internal/source"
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

	t.Run("successful restart removes bootstrap", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, _, _ := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.Restart = func(context.Context) error { return nil }
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(opts.BootstrapPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("bootstrap was not removed: %v", err)
		}
	})

	t.Run("failed restart preserves bootstrap", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, _, errOut := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.Restart = func(context.Context) error { return errors.New("restart failed") }
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(opts.BootstrapPath); err != nil {
			t.Fatalf("bootstrap was removed after failed restart: %v", err)
		}
		if !strings.Contains(errOut.String(), "could not restart service") {
			t.Fatalf("restart warning missing: %q", errOut.String())
		}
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

	t.Run("cleanup failure warns", func(t *testing.T) {
		old := isRoot
		isRoot = func() bool { return true }
		defer func() { isRoot = old }()
		opts, _, errOut := testOpts(t, "admin\n"+password+"\n"+password+"\n1\n1\n")
		opts.Restart = func(context.Context) error {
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
		if err := Run(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(errOut.String(), "could not remove bootstrap credential") {
			t.Fatalf("cleanup warning missing: %q", errOut.String())
		}
	})
}
