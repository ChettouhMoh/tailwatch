package store

import (
	"context"
	"database/sql"
	"path/filepath"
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
	if v != 2 {
		t.Fatalf("expected schema version 2, got %d", v)
	}
}

func TestAppendDeduplicatesAndAdvancesCheckpoint(t *testing.T) {
	ctx, db := newTestDB(t)
	now := time.Now().UTC()

	inserted, err := Append(ctx, db, AppendTx{Event: sampleEvent("e1", now), Checkpoint: `{"cursor":"c1"}`})
	if err != nil || !inserted {
		t.Fatalf("first append inserted=%v err=%v", inserted, err)
	}
	// Duplicate id must not insert a second row or outbox entry.
	inserted, err = Append(ctx, db, AppendTx{Event: sampleEvent("e1", now), Checkpoint: `{"cursor":"c2"}`})
	if err != nil || inserted {
		t.Fatalf("duplicate inserted=%v err=%v", inserted, err)
	}
	var n int
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&n)
	if n != 1 {
		t.Fatalf("expected 1 event, got %d", n)
	}
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&n)
	if n != 1 {
		t.Fatalf("expected 1 outbox row, got %d", n)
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

func TestOutboxLifecycle(t *testing.T) {
	ctx, db := newTestDB(t)
	Append(ctx, db, AppendTx{Event: sampleEvent("e1", time.Now())})

	items, err := ClaimOutbox(ctx, db, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("claim=%d err=%v", len(items), err)
	}
	if items[0].Attempts != 1 {
		t.Fatalf("expected attempt increment, got %d", items[0].Attempts)
	}
	if err := MarkFailed(ctx, db, items[0].ID, "boom"); err != nil {
		t.Fatal(err)
	}
	msg, ok, _ := LastDeliveryError(ctx, db)
	if !ok || msg != "boom" {
		t.Fatalf("last error=%q ok=%v", msg, ok)
	}
	if err := MarkDelivered(ctx, db, items[0].ID); err != nil {
		t.Fatal(err)
	}
	pending, _ := PendingCount(ctx, db)
	if pending != 0 {
		t.Fatalf("expected 0 pending, got %d", pending)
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

func TestBackoff(t *testing.T) {
	if Backoff(1) != 2*time.Second {
		t.Fatal("unexpected base backoff")
	}
	if Backoff(100) != 5*time.Minute {
		t.Fatal("backoff should cap")
	}
}
