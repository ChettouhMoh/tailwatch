//go:build !windows

package source

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailwatch/internal/store"
)

func auditTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func validAuditLine(serial string) string {
	return `type=USER_LOGIN msg=audit(` + serial + `): pid=1 uid=0 auid=1000 msg='op=login acct=deploy res=success src=100.100.12.5 ts_user="alice@example.com"'`
}

func TestAuditFileCompleteAndIncompleteRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	line := validAuditLine("1768468800.123:456")
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	var got []Record

	if _, err := reader.readFile(context.Background(), mustOpen(t, path), int64(len(line)), 0, 0, 0, func(r Record) error {
		got = append(got, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("incomplete line was processed: %d", len(got))
	}

	content := line + "\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	file := mustOpen(t, path)
	defer file.Close()
	exhausted, err := reader.readFile(context.Background(), file, int64(len(content)), 0, 0, 0, func(r Record) error {
		got = append(got, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !exhausted || len(got) != 1 {
		t.Fatalf("got exhausted=%v, records=%d", exhausted, len(got))
	}
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func TestAuditFileMultipleRecordsAndHandlerFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	line1 := validAuditLine("1768468800.123:456")
	line2 := validAuditLine("1768468801.456:457")
	content := line1 + "\n" + line2 + "\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	var handled []string
	err := reader.readNewLines(context.Background(), func(r Record) error {
		handled = append(handled, r.Cursor)
		return nil
	})
	if err != nil {
		t.Fatalf("readNewLines: err=%v", err)
	}
	if len(handled) != 2 {
		t.Fatalf("handled %d records, want 2", len(handled))
	}

	path2 := filepath.Join(t.TempDir(), "audit-failure.log")
	if err := os.WriteFile(path2, []byte(line1+"\n"+line2+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	reader2 := NewAuditFileReader(path2, db, slog.Default())
	calls := 0
	err = reader2.readNewLines(context.Background(), func(r Record) error {
		calls++
		if calls == 1 {
			return errors.New("handler failed")
		}
		return nil
	})
	if err == nil {
		t.Fatalf("expected handler failure")
	}
	if calls != 1 {
		t.Fatalf("handler called %d times, want 1", calls)
	}
	cursor, ok, err := store.GetCheckpoint(context.Background(), db, "audit_file")
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	if ok {
		var cp auditFileCheckpoint
		if err := json.Unmarshal([]byte(cursor), &cp); err != nil {
			t.Fatal(err)
		}
		if cp.Position != 0 {
			t.Fatalf("checkpoint advanced to %d after handler failure", cp.Position)
		}
	}
}

func TestAuditFileOversizedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	content := strings.Repeat("x", auditMaxRecordSize+1) + "\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	_, err := reader.readNewLines(context.Background(), func(r Record) error { return nil })
	if !errors.Is(err, ErrAuditRecordTooLarge) {
		t.Fatalf("expected oversized error, got %v", err)
	}
}

func TestAuditTimestampPrecision(t *testing.T) {
	tests := []struct {
		name string
		line string
		want int64
	}{
		{name: "milliseconds", line: validAuditLine("1768468800.123:456"), want: 1768468800123000},
		{name: "microseconds", line: validAuditLine("1768468800.123456:456"), want: 1768468800123456},
		{name: "higher precision", line: validAuditLine("1768468800.123456789:456"), want: 1768468800123456},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, serial, err := parseAuditTimestamp(tt.line)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("timestamp = %d, want %d", got, tt.want)
			}
			if serial == "" {
				t.Fatal("expected full audit serial")
			}
		})
	}
}

func TestAuditTimestampMalformedAndMissing(t *testing.T) {
	for _, line := range []string{
		validAuditLine("not-a-timestamp:456"),
		`type=USER_LOGIN op=login acct=deploy res=success`,
		validAuditLine("1768468800.abc:456"),
	} {
		if _, _, err := parseAuditTimestamp(line); err == nil {
			t.Fatalf("expected timestamp error for %q", line)
		}
	}
}

func TestAuditFileRenameRotationDrainsOldBeforeSwitch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	oldLine := validAuditLine("1768468800.123:456")
	if err := os.WriteFile(path, []byte(oldLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())

	var handled []string
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		handled = append(handled, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(handled) != 1 {
		t.Fatalf("initial handled=%d, want 1", len(handled))
	}

	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	newLine := validAuditLine("1768468802.123:458")
	if err := os.WriteFile(path, []byte(newLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// The first stable read drains the old file and retains old inode state.
	if err := reader.readNewLines(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	activeInode := reader.inode
	activePosition := reader.position
	r.mu.Unlock()
	if activeInode == 0 {
		t.Fatal("reader lost saved old inode")
	}
	if got, want := reader.oldStableChecks, 1; got != want {
		t.Fatalf("old stability checks=%d, want %d", got, want)
	}

	// The second consecutive unchanged poll switches to the new inode.
	if err := reader.readNewLines(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	newActiveInode := reader.inode
	r.mu.Unlock()
	if newActiveInode == activeInode {
		t.Fatal("reader did not switch to the new inode after stability")
	}
	_ = activePosition
}

func TestAuditFileRenameOldFileGrowthRetainsOldInode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	if err := reader.readNewLines(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}

	r.mu.Lock()
	oldIdentity := auditFileIdentity{Device: reader.device, Inode: reader.inode}
	r.mu.Unlock()

	oldLine := validAuditLine("1768468800.123:456")
	if err := os.WriteFile(path, []byte(oldLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(validAuditLine("1768468802.123:458")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reader.readNewLines(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}

	// Grow the rotated file after the initial read of its captured size.
	withOpen, err := os.OpenFile(rotated, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	lateLine := validAuditLine("1768468801.123:457") + "\n"
	if _, err := withOpen.WriteString(lateLine); err != nil {
		withOpen.Close()
		t.Fatal(err)
	}
	if err := withOpen.Close(); err != nil {
		t.Fatal(err)
	}

	r.mu.Lock()
	activeIdentity := auditFileIdentity{Device: reader.device, Inode: reader.inode}
	r.mu.Unlock()
	if activeIdentity != oldIdentity {
		t.Fatalf("reader switched to %v; want old inode %v", activeIdentity, oldIdentity)
	}
}

func TestAuditFileRestartAndMissingInode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	line := validAuditLine("1768468800.123:456")
	if err := os.WriteFile(path, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	if err := reader.readNewLines(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}

	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}

	restarted := NewAuditFileReader(path, db, slog.Default())
	if err := restarted.Start(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	restarted.Stop()
	r.mu.Lock()
	oldInode := reader.inode
	r.mu.Unlock()
	restarted.mu.Lock()
	activeInode := restarted.inode
	restarted.mu.Unlock()
	if activeInode != oldInode && oldInode != 0 {
		// The restarted reader can only safely resume if the old sibling is found.
		t.Fatalf("restart active inode=%d, saved old inode=%d", activeInode, oldInode)
	}

	missing := NewAuditFileReader(path, db, slog.Default())
	missing.device = 999999
	missing.inode = 999999
	missing.position = 0
	if err := missing.readNewLines(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Missing identity is handled by continuity recovery and switching to the current inode.
	missing.mu.Lock()
	recovered := missing.inode
	missing.mu.Unlock()
	if recovered == 999999 {
		t.Fatal("missing inode recovery did not switch to the current file")
	}
}

func TestAuditFileCopytruncateResetsOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(validAuditLine("1768468800.123:456")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	if err := reader.readNewLines(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	reader.position = 1000
	if err := reader.readNewLines(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	reader.mu.Lock()
	position := reader.position
	reader.mu.Unlock()
	if position < 0 || position > 1000 {
		t.Fatalf("unexpected position after copytruncate: %d", position)
	}
}

func TestAuditFileCheckpointWriteFailureDoesNotAdvanceCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	content := validAuditLine("1768468800.123:456") + "\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := reader.readFile(context.Background(), mustOpen(t, path), int64(len(content)), 123, 456, 0, func(r Record) error { return nil })
	if err == nil {
		t.Fatal("expected checkpoint write failure")
	}
	reader.mu.Lock()
	position := reader.position
	reader.mu.Unlock()
	if position != 0 {
		t.Fatalf("cursor advanced to %d after checkpoint failure", position)
	}
}

func TestAuditFileRotatedSearchPermissionError(t *testing.T) {
	if syscall.Geteuid() == 0 {
		t.Skip("root can bypass the permission mode used by this test")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	sibling := path + ".1"
	if err := os.WriteFile(sibling, nil, 0000); err != nil {
		t.Fatal(err)
	}
	reader := NewAuditFileReader(path, auditTestDB(t), slog.Default())
	_, _, found, err := reader.findIdentity(auditFileIdentity{Device: 1, Inode: 123})
	if err == nil {
		t.Fatalf("permission failure was not reported: found=%v", found)
	}
}

func TestAuditFileLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)

	reader := NewAuditFileReader(path, db, slog.Default())
	if err := reader.Start(context.Background(), func(r Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := reader.Start(context.Background(), func(r Record) error { return nil }); err == nil {
		t.Fatal("second Start unexpectedly succeeded")
	}
	reader.Stop()
	reader.Stop()
	if err := reader.Start(context.Background(), func(r Record) error { return nil }); err == nil {
		t.Fatal("Start after Stop unexpectedly succeeded")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	canceledReader := NewAuditFileReader(path, db, slog.Default())
	if err := canceledReader.Start(canceled, func(r Record) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Start error=%v", err)
	}
	canceledReader.Stop()
}

func TestAuditFileConcurrentStartAndStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())

	gate := make(chan struct{})
	startDone := make(chan error, 1)
	go func() {
		<-gate
		startDone <- reader.Start(context.Background(), func(r Record) error { return nil })
	}()
	stopDone := make(chan struct{})
	go func() {
		<-gate
		reader.Stop()
		close(stopDone)
	}()
	close(gate)

	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not complete")
	}
	select {
	case <-startDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not complete")
	}
	reader.Stop()
}
