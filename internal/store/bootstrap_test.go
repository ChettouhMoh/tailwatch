package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validBootstrap(username string) *Bootstrap {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return &Bootstrap{
		Username:     username,
		PasswordHash: "$argon2id$test",
		MasterKey:    base64.StdEncoding.EncodeToString(key),
	}
}

func TestReadBootstrapStates(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	if boot, ok, err := ReadBootstrap(missing); err != nil || ok || boot != nil {
		t.Fatalf("missing: boot=%v ok=%v err=%v", boot, ok, err)
	}

	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte("  \n"), 0600); err != nil {
		t.Fatal(err)
	}
	if boot, ok, err := ReadBootstrap(empty); err != nil || ok || boot != nil {
		t.Fatalf("empty: boot=%v ok=%v err=%v", boot, ok, err)
	}

	valid := filepath.Join(dir, "valid.json")
	validBoot := validBootstrap("admin")
	data, err := jsonMarshal(validBoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(valid, data, 0600); err != nil {
		t.Fatal(err)
	}
	if boot, ok, err := ReadBootstrap(valid); err != nil || !ok || boot.Username != "admin" {
		t.Fatalf("valid: boot=%v ok=%v err=%v", boot, ok, err)
	}

	for name, content := range map[string]string{
		"malformed":  "{",
		"incomplete": `{"username":"admin"}`,
		"bad-base64": `{"username":"admin","password_hash":"hash","master_key":"***"}`,
		"wrong-size": `{"username":"admin","password_hash":"hash","master_key":"YWJj"}`,
	} {
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := ReadBootstrap(path); err == nil || ok {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
	}

	unreadable := filepath.Join(dir, "unreadable")
	if err := os.Mkdir(unreadable, 0700); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := ReadBootstrap(unreadable); err == nil || ok {
		t.Fatalf("directory bootstrap: ok=%v err=%v", ok, err)
	}
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

func TestProvisionFreshAndRecovery(t *testing.T) {
	ctx := context.Background()

	t.Run("fresh valid", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		admin, err := GetAdmin(ctx, db)
		if err != nil || admin.Username != "admin" {
			t.Fatalf("admin=%+v err=%v", admin, err)
		}
		if _, err := LoadMasterKey(dir); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("fresh without bootstrap", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := Provision(ctx, db, dir, nil); !errors.Is(err, ErrNoAdmin) {
			t.Fatalf("error=%v, want ErrNoAdmin", err)
		}
	})

	t.Run("existing admin valid key unchanged", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(masterKeyPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(masterKeyPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Fatal("existing master key was replaced")
		}
	})

	t.Run("missing key valid bootstrap recovers", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(masterKeyPath(dir)); err != nil {
			t.Fatal(err)
		}
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadMasterKey(dir); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("missing key no bootstrap", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(masterKeyPath(dir)); err != nil {
			t.Fatal(err)
		}
		err = Provision(ctx, db, dir, nil)
		if err == nil || !strings.Contains(err.Error(), "no bootstrap") {
			t.Fatalf("error=%v", err)
		}
	})

	t.Run("corrupt key is not overwritten", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		path := masterKeyPath(dir)
		corrupt := []byte("corrupted")
		if err := os.WriteFile(path, corrupt, 0600); err != nil {
			t.Fatal(err)
		}
		if err := Provision(ctx, db, dir, boot); err == nil {
			t.Fatal("corrupt key provisioning unexpectedly succeeded")
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(corrupt) {
			t.Fatal("corrupt key was overwritten")
		}
	})

	t.Run("unreadable key shape is not overwritten", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		path := masterKeyPath(dir)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := Provision(ctx, db, dir, boot); err == nil {
			t.Fatal("unreadable key shape unexpectedly recovered")
		}
	})

	t.Run("identity mismatch does not recover", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(masterKeyPath(dir)); err != nil {
			t.Fatal(err)
		}
		if err := Provision(ctx, db, dir, validBootstrap("other")); err == nil {
			t.Fatal("identity mismatch recovery unexpectedly succeeded")
		}
	})

	t.Run("invalid bootstrap key rejected", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		boot.MasterKey = "not-base64"
		if err := Provision(ctx, db, dir, boot); err == nil {
			t.Fatal("invalid base64 bootstrap unexpectedly succeeded")
		}
		boot = validBootstrap("admin")
		boot.MasterKey = base64.StdEncoding.EncodeToString([]byte("too short"))
		if err := Provision(ctx, db, dir, boot); err == nil {
			t.Fatal("wrong-length bootstrap unexpectedly succeeded")
		}
	})

	t.Run("second provisioning never replaces key", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(masterKeyPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		second := validBootstrap("admin")
		second.MasterKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		if err := Provision(ctx, db, dir, second); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(masterKeyPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Fatal("second provisioning replaced master key")
		}
	})

	t.Run("failed key write does not report success", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "blocked")
		if err := os.WriteFile(dir, []byte("not a directory"), 0600); err != nil {
			t.Fatal(err)
		}
		db, err := Open(filepath.Join(t.TempDir(), "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		boot := validBootstrap("admin")
		if err := Provision(ctx, db, dir, boot); err == nil {
			t.Fatal("failed key write unexpectedly reported success")
		}
	})

	t.Run("cancelled context prevents fresh provisioning", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "tailwatch.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		boot := validBootstrap("admin")
		err = Provision(cancelled, db, dir, boot)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled provisioning error=%v, want context.Canceled", err)
		}
		if _, err := os.Stat(masterKeyPath(dir)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("master key created after cancellation: %v", err)
		}
	})
}

func TestCheckProvisioned(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tailwatch.db")

	ready, err := CheckProvisioned(ctx, dbPath, dir)
	if err != nil || ready {
		t.Fatalf("missing database: ready=%v err=%v", ready, err)
	}
	if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only check created missing database: %v", err)
	}

	unmigratedPath := filepath.Join(dir, "unmigrated.db")
	if err := os.WriteFile(unmigratedPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if ready, err := CheckProvisioned(ctx, unmigratedPath, dir); err == nil || ready {
		t.Fatalf("unmigrated database: ready=%v err=%v, want read-only schema error", ready, err)
	}
	if info, err := os.Stat(unmigratedPath); err != nil {
		t.Fatal(err)
	} else if info.Size() != 0 {
		t.Fatalf("read-only check modified unmigrated database size to %d", info.Size())
	}

	db, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	boot := validBootstrap("admin")
	if err := Provision(ctx, db, dir, boot); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	ready, err = CheckProvisioned(ctx, dbPath, dir)
	if err != nil || !ready {
		t.Fatalf("provisioned database: ready=%v err=%v", ready, err)
	}
}
