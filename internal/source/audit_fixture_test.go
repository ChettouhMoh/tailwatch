package source

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReadAuditFixture(t *testing.T) {
	path, err := filepath.Abs("../../testdata/audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var sessions []string
	err = Read(context.Background(), f, func(r Record) error {
		s, err := r.Session()
		if err != nil {
			return err
		}
		if s != nil {
			sessions = append(sessions, s.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Two successful logins are recognized; the failed record is ignored.
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d: %v", len(sessions), sessions)
	}
	if sessions[0] != "tailscale-audit-1768468810.100:900" {
		t.Fatalf("unexpected first id %q", sessions[0])
	}
}
