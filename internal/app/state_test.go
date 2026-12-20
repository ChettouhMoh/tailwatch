package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"tailwatch/internal/config"
	"tailwatch/internal/events"
	"tailwatch/internal/source"
	"tailwatch/internal/store"
	"tailwatch/internal/tailscale"
)

func TestFailedDeliverySurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	state, err := loadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := json.Marshal(`ssh-session(sess-original): handling new SSH connection from admin (100.100.1.2) to ssh-user "ops"`)
	record := source.Record{Unit: "tailscaled.service", Command: "tailscaled", Host: "server", Cursor: "c1", Micros: "1768468800000000", Message: msg}
	ctx := context.Background()
	a := New(&config.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	lookups := 0
	a.resolve = func(context.Context, netip.Addr) (*tailscale.Device, error) {
		lookups++
		return &tailscale.Device{ID: "n-1", Hostname: "laptop", LoginName: "admin"}, nil
	}
	offline := errors.New("offline")
	a.notify = func(context.Context, events.Event) error { return offline }
	reader := stream{app: a, state: state, statePath: path}
	if err := reader.handle(ctx, record); !errors.Is(err, offline) {
		t.Fatalf("unexpected delivery result: %v", err)
	}
	recovered, err := loadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Cursor != "" || recovered.Pending == nil || recovered.Pending.Cursor != "c1" || recovered.Pending.Event.TailscaleDeviceID != "n-1" {
		t.Fatalf("lost undelivered alert: %+v", recovered)
	}
	var sent []events.Event
	a.notify = func(_ context.Context, event events.Event) error { sent = append(sent, event); return nil }
	if err := a.finishPending(ctx, recovered, path); err != nil {
		t.Fatal(err)
	}

	recovered, err = loadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Cursor != "c1" || recovered.Pending != nil {
		t.Fatalf("bad recovered state: %+v", recovered)
	}
	reader = stream{app: a, state: recovered, statePath: path}
	record.Cursor = "c2"
	if err := reader.handle(ctx, record); err != nil {
		t.Fatal(err)
	}
	if lookups != 1 || len(sent) != 1 || sent[0].ID != "sess-original" || sent[0].TrustClassification != events.UntrustedTailnet {
		t.Fatalf("lookups=%d sent=%+v", lookups, sent)
	}
}

func TestCorruptCheckpointDoesNotResetCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	for _, data := range []string{"{", "{}", `{"since":1,"pending":{"cursor":"c1"}}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadCheckpoint(path); err == nil {
			t.Fatalf("unexpectedly reset %s", data)
		}
	}
}

func TestPendingLoginFromPreviousVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	old := `{"since":1,"pending":{"cursor":"c1","event":{"id":"sess-old","event_type":"SSH_SESSION_STARTED","severity":"NORMAL","ssh_username":"ops"}}}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := loadCheckpoint(path)
	if err != nil {
		t.Fatal(err)
	}
	if state.Pending.Event.SSHServer != events.TailscaleSSH || state.Pending.Event.ID != "sess-old" {
		t.Fatalf("unexpected pending login: %+v", state.Pending)
	}
}

func TestStandaloneGrantProducesUnknownAlert(t *testing.T) {
	cfg := &config.Config{TrustedUsers: []string{"admin"}}
	a := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	a.resolve = func(context.Context, netip.Addr) (*tailscale.Device, error) {
		t.Fatal("grant without IP triggered identity lookup")
		return nil, nil
	}
	msg, _ := json.Marshal(`ssh-session(sess-fallback): access granted to admin as ssh-user "ops"`)
	record := source.Record{Unit: "tailscaled.service", Command: "tailscaled", Host: "server", Micros: "1768468800000000", Message: msg}
	var sent []events.Event
	a.notify = func(_ context.Context, event events.Event) error { sent = append(sent, event); return nil }
	stream := stream{app: a, state: &checkpoint{}}
	for i := 0; i < 2; i++ {
		if err := stream.handle(context.Background(), record); err != nil {
			t.Fatal(err)
		}
	}
	if len(sent) != 1 || sent[0].TrustClassification != events.Unknown || sent[0].SourceIP.IsValid() {
		t.Fatalf("unexpected fallback events: %+v", sent)
	}
}

func TestDuplicateTailscaleAuditDiagnosticIsDeduplicated(t *testing.T) {
	a := New(&config.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	lookups := 0
	a.resolve = func(context.Context, netip.Addr) (*tailscale.Device, error) {
		lookups++
		return &tailscale.Device{
			ID: "n-device", Hostname: "desktop", LoginName: "chettouhmoh80@gmail.com",
		}, nil
	}
	var sent []events.Event
	a.notify = func(_ context.Context, event events.Event) error {
		sent = append(sent, event)
		return nil
	}
	message, _ := json.Marshal("audit: SSH login: user=tailwatch-demo uid=1001 from=100.106.34.101 ts_user=chettouhmoh80@gmail.com node=desktop-m59vso3.tail1270d2.ts.net.")
	record := source.Record{
		Cursor: "s=abc;i=123", Unit: "tailscaled.service", Command: "tailscaled",
		Host: "server", Micros: "1768468810000000", Message: message,
	}
	stream := stream{app: a, state: &checkpoint{}}
	for i := 0; i < 2; i++ {
		if err := stream.handle(context.Background(), record); err != nil {
			t.Fatal(err)
		}
	}
	if lookups != 1 || len(sent) != 1 || sent[0].SSHUsername != "tailwatch-demo" {
		t.Fatalf("lookups=%d sent=%+v", lookups, sent)
	}
}

func TestOpenSSHPeerEnrichment(t *testing.T) {
	cfg := &config.Config{TrustedUsers: []string{"alice@example.com"}}
	a := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	calls := 0
	a.resolve = func(context.Context, netip.Addr) (*tailscale.Device, error) {
		calls++
		return &tailscale.Device{ID: "n-1", Hostname: "laptop", LoginName: "alice@example.com"}, nil
	}
	session := events.Session{SSHServer: events.OpenSSH, SSHUsername: "root", SourceIP: netip.MustParseAddr("100.100.1.2")}
	peer, err := a.event(context.Background(), session)
	if err != nil || peer.PeerLogin != "alice@example.com" || peer.SSHUsername != "root" || peer.TailscaleUserIdentity != "" || peer.TrustClassification != events.Trusted {
		t.Fatalf("wrong peer attribution: %+v %v", peer, err)
	}
	for _, addr := range []string{"203.0.113.5", "192.168.1.1"} {
		session.SourceIP = netip.MustParseAddr(addr)
		plain, err := a.event(context.Background(), session)
		if err != nil || plain.PeerLogin != "" || plain.TailscaleDeviceID != "" || calls != 1 {
			t.Fatalf("unexpected public/LAN attribution: %+v %v", plain, err)
		}
	}
}

func TestSQLiteJournalCheckpointMigration(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	statePath := filepath.Join(dir, "state.json")
	legacy := `{"since":123,"cursor":"legacy-cursor","recent":["old-session"],"pending":{"cursor":"pending-cursor","event":{"id":"pending-session","event_type":"SSH_SESSION_STARTED","severity":"NORMAL","ssh_username":"ops","ssh_server":"tailscale"}}}`
	if err := os.WriteFile(statePath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	state, err := loadOrMigrateSQLiteJournal(ctx, db, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.Since != 123 || state.Cursor != "pending-cursor" ||
		len(state.Recent) != 2 || state.Recent[1] != "pending-session" || state.Pending != nil {
		t.Fatalf("migrated state=%+v", state)
	}
	raw, ok, err := store.GetCheckpoint(ctx, db, "journal")
	if err != nil || !ok {
		t.Fatalf("checkpoint missing: ok=%v err=%v", ok, err)
	}
	sqlState, err := decodeCheckpoint(raw)
	if err != nil {
		t.Fatal(err)
	}
	if sqlState.Cursor != "pending-cursor" || sqlState.Pending != nil {
		t.Fatalf("SQLite checkpoint=%+v", sqlState)
	}
	var eventCount, deliveryCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM notification_deliveries`).Scan(&deliveryCount); err != nil {
		t.Fatal(err)
	}
	if eventCount != 1 || deliveryCount != 0 {
		t.Fatalf("pending migration counts: events=%d deliveries=%d", eventCount, deliveryCount)
	}

	// A second startup uses SQLite and ignores stale legacy pending state.
	stale := `{"since":999,"cursor":"stale","recent":["stale"],"pending":{"cursor":"stale-pending","event":{"id":"stale-pending","event_type":"SSH_SESSION_STARTED","severity":"NORMAL","ssh_username":"ops","ssh_server":"tailscale"}}}`
	if err := os.WriteFile(statePath, []byte(stale), 0600); err != nil {
		t.Fatal(err)
	}
	restarted, err := loadOrMigrateSQLiteJournal(ctx, db, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Cursor != "pending-cursor" || restarted.Since != 123 {
		t.Fatalf("SQLite did not win: %+v", restarted)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if eventCount != 1 {
		t.Fatalf("stale pending replayed: events=%d", eventCount)
	}
}

func TestSQLiteJournalMigrationJSONOnly(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	statePath := filepath.Join(dir, "state.json")
	if err := os.WriteFile(statePath, []byte(`{"since":456,"cursor":"cursor-456","recent":["a","b"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := loadOrMigrateSQLiteJournal(context.Background(), db, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.Since != 456 || state.Cursor != "cursor-456" ||
		len(state.Recent) != 2 || state.Recent[0] != "a" {
		t.Fatalf("JSON migration state=%+v", state)
	}
	raw, ok, err := store.GetCheckpoint(context.Background(), db, "journal")
	if err != nil || !ok {
		t.Fatalf("journal checkpoint not persisted: ok=%v err=%v", ok, err)
	}
	decoded, err := decodeCheckpoint(raw)
	if err != nil || decoded.Cursor != "cursor-456" {
		t.Fatalf("persisted journal checkpoint=%q err=%v", raw, err)
	}
}

func TestSQLiteRawCursorMigratesLegacyJSON(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tailwatch.db")
	rawDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`CREATE TABLE checkpoints (id INTEGER PRIMARY KEY CHECK (id=1), kind TEXT NOT NULL, data TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`INSERT INTO checkpoints(id, kind, data) VALUES (1, 'journal', 'c7')`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	statePath := filepath.Join(dir, "state.json")
	if err := os.WriteFile(statePath, []byte(`{"since":123,"cursor":"legacy-c7","recent":["old"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := loadOrMigrateSQLiteJournal(context.Background(), db, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.Since != 123 || state.Cursor != "legacy-c7" {
		t.Fatalf("migrated raw cursor state=%+v", state)
	}
	raw, ok, err := store.GetCheckpoint(context.Background(), db, "journal")
	if err != nil || !ok {
		t.Fatalf("migrated checkpoint missing: ok=%v err=%v", ok, err)
	}
	if raw == "c7" {
		t.Fatal("raw cursor remains authoritative")
	}
	serialized, err := decodeCheckpoint(raw)
	if err != nil || serialized.Cursor != "legacy-c7" {
		t.Fatalf("new serialized checkpoint=%q err=%v", raw, err)
	}

	restarted, err := loadOrMigrateSQLiteJournal(context.Background(), db, filepath.Join(dir, "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Cursor != "legacy-c7" {
		t.Fatalf("new checkpoint not authoritative: %+v", restarted)
	}
}

func TestSQLiteRawCursorMissingOrCorruptLegacyJSONFails(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content *string
	}{
		{name: "missing"},
		{name: "corrupt", content: func() *string { s := "{"; return &s }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			db, err := store.Open(filepath.Join(dir, "tailwatch.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := store.PutCheckpoint(context.Background(), db, "journal", "c7"); err != nil {
				t.Fatal(err)
			}
			statePath := filepath.Join(dir, "state.json")
			if tc.content != nil {
				if err := os.WriteFile(statePath, []byte(*tc.content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := loadOrMigrateSQLiteJournal(context.Background(), db, statePath); err == nil {
				t.Fatal("raw cursor migration unexpectedly succeeded")
			}
			raw, ok, err := store.GetCheckpoint(context.Background(), db, "journal")
			if err != nil || !ok || raw != "c7" {
				t.Fatalf("failed migration changed cursor: raw=%q ok=%v err=%v", raw, ok, err)
			}
		})
	}
}
