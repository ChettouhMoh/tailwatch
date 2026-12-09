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
	err := reader.readNewLines(context.Background(), func(r Record) error { return nil })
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
	reader.mu.Lock()
	activeInode := reader.inode
	activePosition := reader.position
	reader.mu.Unlock()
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
	reader.mu.Lock()
	newActiveInode := reader.inode
	reader.mu.Unlock()
	if newActiveInode == activeInode {
		t.Fatal("reader did not switch to the new inode after stability")
	}
	_ = activePosition
}

func TestAuditFileRenameActualRecordSequence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	if err := reader.readNewLines(context.Background(), func(Record) error { return nil }); err != nil {
		t.Fatal(err)
	}

	oldLine := validAuditLine("1768468800.123:456")
	if err := os.WriteFile(path, []byte(oldLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	newContent := validAuditLine("1768468802.123:458") + "\n"
	if err := os.WriteFile(path, []byte(newContent), 0600); err != nil {
		t.Fatal(err)
	}

	var sequence []string
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(sequence) != 1 || sequence[0] != "1768468800.123:456" {
		t.Fatalf("first poll sequence=%v, want old record only", sequence)
	}

	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(sequence) != 2 ||
		sequence[0] != "1768468800.123:456" ||
		sequence[1] != "1768468802.123:458" {
		t.Fatalf("record sequence=%v, want old then new", sequence)
	}

	raw, ok, err := store.GetCheckpoint(context.Background(), db, "audit_file")
	if err != nil || !ok {
		t.Fatalf("read final checkpoint: ok=%v err=%v", ok, err)
	}
	var cp auditFileCheckpoint
	if err := json.Unmarshal([]byte(raw), &cp); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	identity, _ := linuxAuditIdentity(info)
	if cp.Inode != identity.Inode || cp.Device != identity.Device || cp.Position != int64(len(newContent)) {
		t.Fatalf("final checkpoint=%+v, want inode/device %v and offset %d", cp, identity, len(newContent))
	}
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

	reader.mu.Lock()
	oldIdentity := auditFileIdentity{Device: reader.device, Inode: reader.inode}
	reader.mu.Unlock()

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

	var sequence []string
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(sequence) != 1 || sequence[0] != "1768468801.123:457" {
		t.Fatalf("late growth sequence=%v, want late old record", sequence)
	}

	reader.mu.Lock()
	activeIdentity := auditFileIdentity{Device: reader.device, Inode: reader.inode}
	reader.mu.Unlock()
	if activeIdentity != oldIdentity {
		t.Fatalf("reader switched to %v; want old inode %v", activeIdentity, oldIdentity)
	}

	for i := 0; i < 2; i++ {
		if err := reader.readNewLines(context.Background(), func(r Record) error {
			sequence = append(sequence, r.Cursor)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if sequence[len(sequence)-1] != "1768468802.123:458" {
		t.Fatalf("sequence after switch=%v, want new-inode record last", sequence)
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
	reader.mu.Lock()
	oldInode := reader.inode
	reader.mu.Unlock()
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

func TestAuditFileRestartAfterRotationResumesOldUnreadRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	initial := NewAuditFileReader(path, db, slog.Default())
	if err := initial.readNewLines(context.Background(), func(Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	initial.mu.Lock()
	oldIdentity := auditFileIdentity{Device: initial.device, Inode: initial.inode}
	initial.mu.Unlock()

	oldLine := validAuditLine("1768468800.123:456") + "\n"
	if err := os.WriteFile(path, []byte(oldLine), 0600); err != nil {
		t.Fatal(err)
	}
	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	newContent := validAuditLine("1768468802.123:458") + "\n"
	if err := os.WriteFile(path, []byte(newContent), 0600); err != nil {
		t.Fatal(err)
	}

	restarted := NewAuditFileReader(path, db, slog.Default())
	var sequence []string
	if err := restarted.Start(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	restarted.Stop()

	if len(sequence) != 1 || sequence[0] != "1768468800.123:456" {
		t.Fatalf("restart sequence=%v, want unread old record only", sequence)
	}
	restarted.mu.Lock()
	activeIdentity := auditFileIdentity{Device: restarted.device, Inode: restarted.inode}
	restarted.mu.Unlock()
	if activeIdentity != oldIdentity {
		t.Fatalf("restart active identity=%v, want saved old identity=%v", activeIdentity, oldIdentity)
	}
}

func TestAuditFileCopytruncateResetsOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	initial := validAuditLine("1768468800.123:456") + "\n"
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	var sequence []string
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	identityBefore, _ := linuxAuditIdentity(infoBefore)
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	different := validAuditLine("1768468803.123:459") + "\n"
	if err := os.WriteFile(path, []byte(different), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reader.mu.Lock()
	position := reader.position
	reader.mu.Unlock()
	if len(sequence) != 2 || sequence[1] != "1768468803.123:459" {
		t.Fatalf("copytruncate sequence=%v", sequence)
	}
	infoAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	identityAfter, _ := linuxAuditIdentity(infoAfter)
	if identityBefore != identityAfter {
		t.Fatalf("copytruncate replaced inode: before=%v after=%v", identityBefore, identityAfter)
	}
	if position != int64(len(different)) {
		t.Fatalf("copytruncate offset=%d, want %d", position, len(different))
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

func TestAuditFileReplacementLargerThanOldOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	initial := validAuditLine("1768468800.123:456") + "\n"
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	var sequence []string
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	oldPosition := reader.position

	replacement := validAuditLine("1768468803.123:459") + "\n" +
		validAuditLine("1768468804.123:460") + "\n"
	if err := os.WriteFile(path, []byte(replacement), 0600); err != nil {
		t.Fatal(err)
	}
	if int64(len(replacement)) <= oldPosition {
		t.Fatal("test replacement is not larger than the old offset")
	}
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(sequence) != 3 ||
		sequence[1] != "1768468803.123:459" ||
		sequence[2] != "1768468804.123:460" {
		t.Fatalf("larger rewrite sequence=%v", sequence)
	}
}

func TestAuditFileNormalAppendPreservesAnchor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	initial := validAuditLine("1768468800.123:456") + "\n"
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	var sequence []string
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	appended := validAuditLine("1768468801.123:457") + "\n"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(appended); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(sequence) != 2 ||
		sequence[0] != "1768468800.123:456" ||
		sequence[1] != "1768468801.123:457" {
		t.Fatalf("append sequence=%v", sequence)
	}
}

func TestAuditFileOldCheckpointEstablishesAnchor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	initial := validAuditLine("1768468800.123:456") + "\n"
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	identity, _ := linuxAuditIdentity(info)
	oldJSON, err := json.Marshal(auditFileCheckpoint{
		Position: int64(len(initial)),
		Device:   identity.Device,
		Inode:    identity.Inode,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutCheckpoint(context.Background(), db, "audit_file", string(oldJSON)); err != nil {
		t.Fatal(err)
	}

	reader := NewAuditFileReader(path, db, slog.Default())
	var sequence []string
	if err := reader.Start(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reader.Stop()
	if len(sequence) != 0 {
		t.Fatalf("old checkpoint replayed records: %v", sequence)
	}
	reader.mu.Lock()
	anchorSHA := reader.anchorSHA256
	anchorOffset := reader.anchorOffset
	anchorLength := reader.anchorLength
	reader.mu.Unlock()
	if anchorSHA == "" || anchorOffset != 0 || anchorLength != int64(len(initial)) {
		t.Fatalf("baseline anchor offset=%d length=%d hash=%q", anchorOffset, anchorLength, anchorSHA)
	}

	appended := validAuditLine("1768468801.123:457") + "\n"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(appended); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	sequence = nil
	if err := reader.readNewLines(context.Background(), func(r Record) error {
		sequence = append(sequence, r.Cursor)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(sequence) != 1 || sequence[0] != "1768468801.123:457" {
		t.Fatalf("post-baseline append=%v", sequence)
	}
}

func TestAuditFileHandlerFailureDoesNotAdvanceAnchor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	initial := validAuditLine("1768468800.123:456") + "\n"
	appended := validAuditLine("1768468801.123:457") + "\n"
	if err := os.WriteFile(path, []byte(initial+appended), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())
	if _, err := reader.readFile(context.Background(), mustOpen(t, path),
		int64(len(initial+appended)), 0, 0, 0,
		func(Record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	oldPosition := reader.position
	oldAnchor := reader.anchorSHA256
	if oldPosition != int64(len(initial+appended)) || oldAnchor == "" {
		t.Fatalf("unexpected initial state position=%d anchor=%q", oldPosition, oldAnchor)
	}

	// Start a second reader at the same content and make the only new handler fail.
	reader2 := NewAuditFileReader(path, db, slog.Default())
	reader2.position = int64(len(initial))
	reader2.device = reader.device
	reader2.inode = reader.inode
	reader2.anchorOffset = 0
	reader2.anchorLength = int64(len(initial))
	reader2.anchorSHA256 = anchorHash([]byte(initial))
	_, err := reader2.readFile(context.Background(), mustOpen(t, path),
		int64(len(initial+appended)), reader2.device, reader2.inode,
		reader2.position, func(Record) error { return errors.New("handler failed") })
	if err == nil {
		t.Fatal("handler failure unexpectedly succeeded")
	}
	if reader2.position != int64(len(initial)) || reader2.anchorSHA256 != anchorHash([]byte(initial)) {
		t.Fatalf("handler failure advanced checkpoint: position=%d anchor=%q",
			reader2.position, reader2.anchorSHA256)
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
	line := validAuditLine("1768468800.123:456") + "\n"
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	db := auditTestDB(t)
	reader := NewAuditFileReader(path, db, slog.Default())

	handlerEntered := make(chan struct{})
	releaseHandler := make(chan struct{})
	startDone := make(chan error, 1)
	go func() {
		startDone <- reader.Start(context.Background(), func(r Record) error {
			close(handlerEntered)
			<-releaseHandler
			return nil
		})
	}()

	select {
	case <-handlerEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not reach initial handler")
	}

	stopDone := make(chan struct{})
	go func() {
		reader.Stop()
		close(stopDone)
	}()

	select {
	case <-stopDone:
		t.Fatal("Stop completed before Start initialization was released")
	default:
	}

	close(releaseHandler)
	select {
	case <-startDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not complete")
	}
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not complete after Start was released")
	}
	reader.Stop()
}
