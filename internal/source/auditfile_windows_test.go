//go:build windows

package source

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"tailwatch/internal/store"
)

func TestAuditFileReaderUnsupportedOnWindows(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "tailwatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	reader := NewAuditFileReader(`C:\Temp\audit.log`, db, nil)
	err = reader.Start(context.Background(), func(Record) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "not supported on Windows") {
		t.Fatalf("Start error=%v", err)
	}
	state, detail := reader.RuntimeHealth()
	if state != "unavailable" || !strings.Contains(detail, "not supported on Windows") {
		t.Fatalf("RuntimeHealth state=%q detail=%q", state, detail)
	}
	reader.Stop()
}
