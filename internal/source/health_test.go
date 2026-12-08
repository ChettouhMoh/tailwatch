package source

import "testing"

func TestSelectAuditSource(t *testing.T) {
	tests := []struct {
		name       string
		journal    bool
		file       bool
		wantSub    TailscaleSubSource
		wantSource AuditSource
	}{
		{name: "journal has priority", journal: true, file: true, wantSub: SubAudit, wantSource: AuditSourceJournal},
		{name: "file fallback", file: true, wantSub: SubAudit, wantSource: AuditSourceFile},
		{name: "legacy fallback", wantSub: SubLegacy, wantSource: AuditSourceLegacy},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sub, source := selectAuditSource(tt.journal, tt.file)
			if sub != tt.wantSub || source != tt.wantSource {
				t.Fatalf("selectAuditSource(%v, %v) = (%q, %q), want (%q, %q)",
					tt.journal, tt.file, sub, source, tt.wantSub, tt.wantSource)
			}
		})
	}
}
