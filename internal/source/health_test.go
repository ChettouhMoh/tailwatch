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

func TestJournalProbeRequiresAnEntry(t *testing.T) {
	for _, output := range [][]byte{nil, []byte(" \n"), []byte(`{}`), []byte(`{"MESSAGE":null}`)} {
		if journalProbeHasEntry(output, nil) {
			t.Errorf("empty or incomplete journal output was considered available: %q", output)
		}
	}
	if !journalProbeHasEntry([]byte(`{"MESSAGE":"type=USER_LOGIN res=success"}`), nil) {
		t.Fatal("journal record was not detected")
	}
	sub, source := selectAuditSource(journalProbeHasEntry(nil, nil), false)
	if sub != SubLegacy || source != AuditSourceLegacy {
		t.Fatalf("empty journal query selected (%q, %q), want legacy fallback", sub, source)
	}
}

func TestParseTailscaleSSHPreference(t *testing.T) {
	for _, test := range []struct {
		name        string
		data        string
		wantEnabled bool
		wantKnown   bool
	}{
		{"enabled preference", `{"RunSSH":true}`, true, true},
		{"disabled preference", `{"RunSSH":false}`, false, true},
		{"advertised capability only", `{"Self":{"Capabilities":["https://tailscale.com/cap/ssh"]}}`, false, false},
		{"missing preference", `{}`, false, false},
		{"invalid JSON", `{`, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			enabled, known := parseTailscaleSSHPreference([]byte(test.data))
			if enabled != test.wantEnabled || known != test.wantKnown {
				t.Fatalf("parseTailscaleSSHPreference() = (%v, %v), want (%v, %v)",
					enabled, known, test.wantEnabled, test.wantKnown)
			}
		})
	}
}
