package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestDB(t *testing.T) (context.Context, *sqlDB) {
	t.Helper()
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return ctx, db
}

// sqlDB aliases the standard type to keep signatures short in tests.
type sqlDB = sql.DB

func sampleEvent(id string, ts time.Time) Event {
	return Event{
		ID: id, TS: ts, Server: "vps", SSHServer: "openssh",
		SSHUsername: "deploy", SourceIP: "203.0.113.7",
		Classification: "EXTERNAL", Severity: "CRITICAL",
		Reason: "test", SourceKind: "journal",
	}
}

func TestMigrationsAndVersion(t *testing.T) {
	ctx, db := newTestDB(t)
	var v int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != 6 {
		t.Fatalf("expected schema version 6, got %d", v)
	}
	for _, table := range []string{"notification_destinations", "notification_deliveries", "authentication_attempts"} {
		var count int
		if err := db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("expected table %q to exist", table)
		}
	}
}

func TestHistoricalUnrecognizedClassificationIsNormalizedOnRead(t *testing.T) {
	ctx, db := newTestDB(t)
	legacy := sampleEvent("legacy", time.Unix(100, 0))
	legacy.Classification = "UNRECOGNIZED_TAILNET"
	if _, err := Append(ctx, db, AppendTx{Event: legacy}); err != nil {
		t.Fatal(err)
	}
	event, err := GetEvent(ctx, db, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if event.Classification != "UNTRUSTED_TAILNET" {
		t.Fatalf("read classification=%q", event.Classification)
	}
}

func TestMigrationV4PreservesAndSeparatesCheckpoints(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v3.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE checkpoints (id INTEGER PRIMARY KEY CHECK (id=1), kind TEXT NOT NULL, data TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO checkpoints(id, kind, data) VALUES (1, 'journal', '{"cursor":"old"}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cp, ok, err := GetCheckpoint(context.Background(), db, "journal")
	if err != nil || !ok || cp != `{"cursor":"old"}` {
		t.Fatalf("journal migration: cp=%q ok=%v err=%v", cp, ok, err)
	}
	if err := PutCheckpoint(context.Background(), db, "audit_file", `{"inode":123}`); err != nil {
		t.Fatal(err)
	}
	journal, _, _ := GetCheckpoint(context.Background(), db, "journal")
	audit, _, _ := GetCheckpoint(context.Background(), db, "audit_file")
	if journal != `{"cursor":"old"}` || audit != `{"inode":123}` {
		t.Fatalf("checkpoints diverged: journal=%q audit=%q", journal, audit)
	}
}

func TestMigrationV4PreservesRawJournalCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v3.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE checkpoints (id INTEGER PRIMARY KEY CHECK (id=1), kind TEXT NOT NULL, data TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO checkpoints(id, kind, data) VALUES (1, 'journal', 'c7')`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cp, ok, err := GetCheckpoint(context.Background(), db, "journal")
	if err != nil || !ok || cp != "c7" {
		t.Fatalf("raw cursor migration: cp=%q ok=%v err=%v", cp, ok, err)
	}
}

func TestAppendFailureDoesNotAdvanceCheckpoint(t *testing.T) {
	ctx, db := newTestDB(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	inserted, err := Append(ctx, db, AppendTx{
		Event:          sampleEvent("failed", time.Now()),
		CheckpointKind: "journal",
		Checkpoint:     `{"since":123,"cursor":"c1","recent":["failed"]}`,
	})
	if err == nil || inserted {
		t.Fatalf("closed database append: inserted=%v err=%v", inserted, err)
	}
}

func TestAppendDeduplicatesAndAdvancesCheckpoint(t *testing.T) {
	ctx, db := newTestDB(t)
	now := time.Now().UTC()
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{
		ID: "telegram", Provider: "telegram", Enabled: true, Config: `{}`,
	}); err != nil {
		t.Fatal(err)
	}

	inserted, err := Append(ctx, db, AppendTx{Event: sampleEvent("e1", now), CheckpointKind: "journal", Checkpoint: `{"cursor":"c1"}`})
	if err != nil || !inserted {
		t.Fatalf("first append inserted=%v err=%v", inserted, err)
	}
	// Duplicate id must not insert a second event or destination delivery.
	inserted, err = Append(ctx, db, AppendTx{Event: sampleEvent("e1", now), CheckpointKind: "journal", Checkpoint: `{"cursor":"c2"}`})
	if err != nil || inserted {
		t.Fatalf("duplicate inserted=%v err=%v", inserted, err)
	}
	var n int
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&n)
	if n != 1 {
		t.Fatalf("expected 1 event, got %d", n)
	}
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_deliveries`).Scan(&n)
	if n != 1 {
		t.Fatalf("expected 1 notification delivery, got %d", n)
	}
	cp, ok, _ := GetCheckpoint(ctx, db, "journal")
	if !ok || cp != `{"cursor":"c2"}` {
		t.Fatalf("checkpoint not advanced: %q ok=%v", cp, ok)
	}
}

func TestQueryAndStats(t *testing.T) {
	ctx, db := newTestDB(t)
	base := time.Now().UTC().Add(-time.Hour)
	Append(ctx, db, AppendTx{Event: sampleEvent("e1", base)})
	e2 := sampleEvent("e2", base.Add(time.Minute))
	e2.SSHServer = "tailscale"
	e2.Classification = "TRUSTED"
	e2.Severity = "NORMAL"
	Append(ctx, db, AppendTx{Event: e2})

	all, err := QueryEvents(ctx, db, EventFilter{})
	if err != nil || len(all) != 2 {
		t.Fatalf("all=%d err=%v", len(all), err)
	}
	if all[0].ID != "e2" {
		t.Fatalf("expected newest first, got %s", all[0].ID)
	}
	trusted, _ := QueryEvents(ctx, db, EventFilter{Classification: "TRUSTED"})
	if len(trusted) != 1 {
		t.Fatalf("expected 1 trusted, got %d", len(trusted))
	}
	stats, err := ComputeStats(ctx, db)
	if err != nil || stats.Total != 2 || stats.Critical != 1 {
		t.Fatalf("stats=%+v err=%v", stats, err)
	}
}

func TestNotificationDeliveryLifecycle(t *testing.T) {
	ctx, db := newTestDB(t)
	if err := SaveNotificationDestination(ctx, db, NotificationDestination{
		ID: "telegram", Provider: "telegram", Enabled: true, Config: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	Append(ctx, db, AppendTx{Event: sampleEvent("e1", time.Now())})

	item, err := ClaimNotificationDelivery(ctx, db)
	if err != nil || item.ID == 0 {
		t.Fatalf("claim err=%v id=%d", err, item.ID)
	}
	if item.Attempts != 1 {
		t.Fatalf("expected attempt increment, got %d", item.Attempts)
	}
	if item.Destination != "telegram" {
		t.Fatalf("destination=%q, want telegram", item.Destination)
	}
	if err := MarkNotificationDelivered(ctx, db, item); err != nil {
		t.Fatal(err)
	}
	pending, _ := PendingCount(ctx, db)
	if pending != 0 {
		t.Fatalf("expected 0 pending, got %d", pending)
	}
}

func TestLegacyNotificationMigrationFailureKeepsOutboxPending(t *testing.T) {
	ctx, db := newTestDB(t)
	if _, err := Append(ctx, db, AppendTx{Event: sampleEvent("legacy-pending", time.Now())}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO outbox (event_id, created_at, attempts, last_error)
		VALUES ('legacy-pending', ?, 1, 'temporary')`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		CREATE TRIGGER reject_legacy_delivery BEFORE INSERT ON notification_deliveries
		BEGIN SELECT RAISE(ABORT, 'injected delivery migration failure'); END`); err != nil {
		t.Fatal(err)
	}
	destination := &NotificationDestination{
		ID: "telegram", Provider: "telegram", Enabled: true, Config: `{}`,
	}
	if err := MigrateLegacyNotifications(ctx, db, destination, ""); err == nil {
		t.Fatal("migration unexpectedly succeeded")
	}
	var delivered, destinations, deliveryRows, marker int
	if err := db.QueryRowContext(ctx, `SELECT delivered FROM outbox WHERE event_id = 'legacy-pending'`).Scan(&delivered); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_destinations`).Scan(&destinations); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_deliveries WHERE event_id = 'legacy-pending'`).Scan(&deliveryRows); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE key = ?`, notificationMigrationKey).Scan(&marker); err != nil {
		t.Fatal(err)
	}
	if delivered != 0 || destinations != 0 || deliveryRows != 0 || marker != 0 {
		t.Fatalf("failed migration partially committed: delivered=%d destinations=%d deliveries=%d marker=%d",
			delivered, destinations, deliveryRows, marker)
	}
}

func TestAdminAndSessions(t *testing.T) {
	ctx, db := newTestDB(t)
	if _, err := GetAdmin(ctx, db); err != ErrNoAdmin {
		t.Fatalf("expected ErrNoAdmin, got %v", err)
	}
	if err := PutAdmin(ctx, db, "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	a, err := GetAdmin(ctx, db)
	if err != nil || a.Username != "admin" {
		t.Fatalf("admin=%+v err=%v", a, err)
	}
	if err := CreateSession(ctx, db, "tok", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, ok := ValidateSession(ctx, db, "tok"); !ok {
		t.Fatal("valid session rejected")
	}
	if _, ok := ValidateSession(ctx, db, "missing"); ok {
		t.Fatal("missing session accepted")
	}
	if err := CreateSession(ctx, db, "exp", -time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, ok := ValidateSession(ctx, db, "exp"); ok {
		t.Fatal("expired session accepted")
	}
	if err := DeleteSession(ctx, db, "tok"); err != nil {
		t.Fatal(err)
	}
	if _, ok := ValidateSession(ctx, db, "tok"); ok {
		t.Fatal("deleted session accepted")
	}
}

func TestPrune(t *testing.T) {
	ctx, db := newTestDB(t)
	old := time.Now().UTC().Add(-72 * time.Hour)
	Append(ctx, db, AppendTx{Event: sampleEvent("old", old)})
	Append(ctx, db, AppendTx{Event: sampleEvent("new", time.Now())})
	n, err := PruneEvents(ctx, db, time.Now().Add(-48*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("pruned=%d err=%v", n, err)
	}
}

func TestAuthenticationAttemptKeysetPagination(t *testing.T) {
	ctx, db := newTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 3; i++ {
		attempt := AuthenticationAttempt{
			ID: fmt.Sprintf("same-%d", i), TS: now,
			Server: "server", SSHServer: "openssh", Transport: "direct",
			Outcome: OutcomeFailed,
		}
		if _, err := AppendAuthenticationAttempt(ctx, db, attempt); err != nil {
			t.Fatal(err)
		}
	}
	first, err := QueryAuthenticationAttempts(ctx, db, AuthenticationAttemptFilter{
		Since: now.Add(-time.Hour), Until: now.Add(time.Second), Limit: 2,
	})
	if err != nil || len(first) != 3 {
		t.Fatalf("first page=%+v err=%v", first, err)
	}
	pageOne := first[:2]
	cursor := fmt.Sprintf("%d:%s", pageOne[len(pageOne)-1].TS.Unix(), pageOne[len(pageOne)-1].ID)
	second, err := QueryAuthenticationAttempts(ctx, db, AuthenticationAttemptFilter{
		Since: now.Add(-time.Hour), Until: now.Add(time.Second), Limit: 2, Cursor: cursor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 1 {
		t.Fatalf("second page=%+v", second)
	}
	for _, item := range second {
		for _, prior := range pageOne {
			if item.ID == prior.ID {
				t.Fatalf("duplicate keyset record %q", item.ID)
			}
		}
	}
}

func TestAuthenticationAnalyticsAndPruning(t *testing.T) {
	ctx, db := newTestDB(t)
	now := time.Now().UTC().Truncate(time.Hour)
	attempts := []AuthenticationAttempt{
		{ID: "success-direct", TS: now, Server: "server", SSHServer: "openssh", Transport: "direct", Outcome: "SUCCESS"},
		{ID: "success-tailscale", TS: now.Add(-time.Minute), Server: "server", SSHServer: "openssh", Transport: "tailscale", Outcome: "SUCCESS"},
		{ID: "failed", TS: now.Add(-2 * time.Minute), Server: "server", SSHServer: "openssh", Transport: "direct", Outcome: "FAILED"},
		{ID: "denied", TS: now.Add(-3 * time.Minute), Server: "server", SSHServer: "tailscale", Transport: "tailscale", Outcome: "DENIED"},
		{ID: "old", TS: now.Add(-72 * time.Hour), Server: "server", SSHServer: "openssh", Transport: "direct", Outcome: "FAILED"},
	}
	for _, attempt := range attempts {
		inserted, err := AppendAuthenticationAttempt(ctx, db, attempt)
		if err != nil || !inserted {
			t.Fatalf("append attempt=%+v inserted=%v err=%v", attempt, inserted, err)
		}
		inserted, err = AppendAuthenticationAttempt(ctx, db, attempt)
		if err != nil || inserted {
			t.Fatalf("duplicate attempt=%+v inserted=%v err=%v", attempt, inserted, err)
		}
	}
	result, err := QueryAuthenticationAnalytics(ctx, db, "24h", now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != 4 || result.Successful != 2 || result.Failed != 1 || result.Denied != 1 ||
		result.Categories["OPENSSH_DIRECT"] != 1 || result.Categories["OPENSSH_TAILSCALE"] != 1 {
		t.Fatalf("unexpected analytics: %+v", result)
	}
	n, err := PruneAuthenticationAttempts(ctx, db, now.Add(-30*time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("pruned analytics=%d err=%v", n, err)
	}
}

func TestBackoff(t *testing.T) {
	if Backoff(1) != 2*time.Second {
		t.Fatal("unexpected base backoff")
	}
	if Backoff(2) != 4*time.Second {
		t.Fatal("unexpected second retry backoff")
	}
	if Backoff(3) != 8*time.Second {
		t.Fatal("unexpected third retry backoff")
	}
	if Backoff(100) != 5*time.Minute {
		t.Fatal("backoff should cap")
	}
}

func TestTrustConfigSeedAndPersist(t *testing.T) {
	ctx, db := newTestDB(t)
	fallback := TrustConfig{
		TrustedUsers:     []string{"json-user"},
		TrustedDeviceIDs: []string{"json-device"},
		TrustedIPs:       []netip.Addr{netip.MustParseAddr("100.64.0.1")},
	}
	loaded, err := LoadTrustConfig(ctx, db, fallback)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.TrustedUsers) != 1 || loaded.TrustedUsers[0] != "json-user" {
		t.Fatalf("seeded users=%v", loaded.TrustedUsers)
	}

	savedIPs := []netip.Addr{netip.MustParseAddr("100.64.0.2")}
	labels := map[string]string{"100.64.0.2": "Office server"}
	if err := PutTrustConfigWithLabels(ctx, db, []string{"saved-user"}, []string{"saved-device"}, savedIPs, labels); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadTrustConfig(ctx, db, fallback)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.TrustedUsers) != 1 || loaded.TrustedUsers[0] != "saved-user" ||
		len(loaded.TrustedDeviceIDs) != 1 || loaded.TrustedDeviceIDs[0] != "saved-device" ||
		len(loaded.TrustedIPs) != 1 || loaded.TrustedIPs[0] != savedIPs[0] ||
		loaded.TrustedIPLabels["100.64.0.2"] != "Office server" {
		t.Fatalf("persisted trust=%+v", loaded)
	}

	if err := PutSetting(ctx, db, "trusted_config",
		`{"trusted_users":["old-user"],"trusted_device_ids":["old-device"],"trusted_ips":["2001:0db8::1"]}`); err != nil {
		t.Fatal(err)
	}
	oldFormat, ok, err := GetTrustConfig(ctx, db)
	if err != nil || !ok {
		t.Fatalf("old trust format: ok=%v err=%v", ok, err)
	}
	if oldFormat.TrustedIPs[0] != netip.MustParseAddr("2001:db8::1") || len(oldFormat.TrustedIPLabels) != 0 {
		t.Fatalf("old trust format did not load compatibly: %+v", oldFormat)
	}
}

func TestPutTrustConfigWithLabelsNormalizesAndValidates(t *testing.T) {
	ctx, db := newTestDB(t)
	ip := netip.MustParseAddr("::ffff:192.0.2.10")
	if err := PutTrustConfigWithLabels(ctx, db, nil, nil, []netip.Addr{ip},
		map[string]string{"::ffff:192.0.2.10": "Laptop"}); err != nil {
		t.Fatal(err)
	}
	trust, ok, err := GetTrustConfig(ctx, db)
	if err != nil || !ok {
		t.Fatalf("load normalized trust: ok=%v err=%v", ok, err)
	}
	if trust.TrustedIPs[0] != netip.MustParseAddr("192.0.2.10") ||
		trust.TrustedIPLabels["192.0.2.10"] != "Laptop" {
		t.Fatalf("normalized trust=%+v", trust)
	}
	for _, labels := range []map[string]string{
		{"not-an-ip": "Laptop"},
		{"192.0.2.11": "Laptop"},
		{"192.0.2.10": " "},
		{"192.0.2.10": strings.Repeat("x", 81)},
	} {
		if err := PutTrustConfigWithLabels(ctx, db, nil, nil,
			[]netip.Addr{netip.MustParseAddr("192.0.2.10")}, labels); err == nil {
			t.Fatalf("invalid labels unexpectedly persisted: %v", labels)
		}
	}
}

func TestTrustConfigExistingIndividualKeys(t *testing.T) {
	ctx, db := newTestDB(t)
	if err := PutSetting(ctx, db, "trusted_users", `["alice"]`); err != nil {
		t.Fatal(err)
	}
	if err := PutSetting(ctx, db, "trusted_device_ids", `["n-device"]`); err != nil {
		t.Fatal(err)
	}
	if err := PutSetting(ctx, db, "trusted_ips", `["100.64.0.3"]`); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadTrustConfig(ctx, db, TrustConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.TrustedUsers) != 1 || loaded.TrustedUsers[0] != "alice" ||
		len(loaded.TrustedDeviceIDs) != 1 || loaded.TrustedDeviceIDs[0] != "n-device" ||
		len(loaded.TrustedIPs) != 1 || loaded.TrustedIPs[0].String() != "100.64.0.3" {
		t.Fatalf("migrated trust=%+v", loaded)
	}
	if _, ok, err := GetTrustConfig(ctx, db); err != nil || !ok {
		t.Fatalf("combined trust not seeded: ok=%v err=%v", ok, err)
	}
}

func TestInvalidPersistedTrustConfig(t *testing.T) {
	ctx, db := newTestDB(t)
	if err := PutSetting(ctx, db, "trusted_config", `{"trusted_users":[],"trusted_device_ids":[],"trusted_ips":["bad-ip"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustConfig(ctx, db, TrustConfig{}); err == nil {
		t.Fatal("invalid persisted trust unexpectedly accepted")
	}
}

func TestUntrustedFilterIncludesLegacyClassification(t *testing.T) {
	ctx, db := newTestDB(t)
	legacy := sampleEvent("legacy", time.Unix(100, 0))
	legacy.Classification = "UNRECOGNIZED_TAILNET"
	legacy.TS = time.Unix(100, 0)
	if _, err := Append(ctx, db, AppendTx{Event: legacy}); err != nil {
		t.Fatal(err)
	}

	events, err := QueryEvents(ctx, db, EventFilter{Classification: "UNTRUSTED_TAILNET"})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ID != "legacy" {
		t.Fatalf("legacy event missing from untrusted filter: %+v", events)
	}
}
