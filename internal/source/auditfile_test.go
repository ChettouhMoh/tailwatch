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
	"testing"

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
