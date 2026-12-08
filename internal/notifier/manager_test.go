package notifier

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/events"
	"tailwatch/internal/store"
)

type fakeSender struct {
	err error
}

func (f fakeSender) Send(context.Context, events.Event) error { return f.err }

func TestSenderManagerBeforeInitialization(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := NewSenderManager(db, make([]byte, 32), &config.Config{})
	if err := m.Send(context.Background(), events.Event{}); !errors.Is(err, ErrNoSenderConfigured) {
		t.Fatalf("Send error=%v, want ErrNoSenderConfigured", err)
	}
}

func TestSenderManagerExplicitStdout(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{}
	cfg.Notification.Provider = "stdout"
	m := NewSenderManager(db, make([]byte, 32), cfg)
	if err := m.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), events.Event{}); err != nil {
		t.Fatalf("stdout send: %v", err)
	}
}

func TestSenderManagerMissingSettingFallback(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{}
	cfg.Notification.Provider = "stdout"
	m := NewSenderManager(db, make([]byte, 32), cfg)
	if err := m.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.mu.RLock()
	sender := m.sender
	m.mu.RUnlock()
	if _, ok := sender.(noRemoteSender); !ok {
		t.Fatalf("fallback sender type=%T, want noRemoteSender", sender)
	}
}

func TestSenderManagerReloadErrorsPreserveSender(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Notification.Provider = "stdout"
	m := NewSenderManager(db, make([]byte, 32), cfg)
	m.Replace(fakeSender{})

	if err := store.PutSetting(context.Background(), db, "notification_config", "{"); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(context.Background()); err == nil {
		t.Fatal("invalid JSON reload unexpectedly succeeded")
	}
	m.mu.RLock()
	original := m.sender
	m.mu.RUnlock()
	if _, ok := original.(fakeSender); !ok {
		t.Fatalf("sender changed after invalid JSON: %T", original)
	}

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(context.Background()); err == nil {
		t.Fatal("closed database reload unexpectedly succeeded")
	}
	m.mu.RLock()
	original = m.sender
	m.mu.RUnlock()
	if _, ok := original.(fakeSender); !ok {
		t.Fatalf("sender changed after database failure: %T", original)
	}
}

func TestSenderManagerSuccessfulReloadAndConcurrency(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	master, err := crypto.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	m := NewSenderManager(db, master, cfg)

	if err := store.PutSetting(context.Background(), db, "notification_config",
		`{"provider":"stdout"}`); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = m.Send(context.Background(), events.Event{})
		}()
	}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				m.Replace(fakeSender{})
			} else {
				_ = m.Reload(context.Background())
			}
		}(i)
	}
	wg.Wait()
}
