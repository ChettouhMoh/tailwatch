package source

import (
	"encoding/json"
	"testing"

	"tailwatch/internal/events"
)

// journald auditd-forwarded record (MESSAGE payload).
const auditJournald = `type=USER_LOGIN msg=audit(1768468800.123:456): pid=1 uid=0 auid=1000 ses=1 msg='op=login acct=deploy uid=1000 gid=1000 src=100.100.12.5 src_port=52344 dst=100.100.12.1 dst_port=22 hostname="vps-demo" exe="/usr/bin/tailscaled" terminal=ssh res=success ts_user="alice@example.com" ts_user_id=12345 ts_display_name="Alice" ts_node="mohamed-laptop" ts_node_id=67890'`

// kernel-emitted record when auditd is not running (MESSAGE payload).
const auditKernel = `audit: type=1112 ssubj=unconfined op=login acct=deploy uid=1000 gid=1000 src=100.100.12.5 src_port=52344 dst=100.100.12.1 dst_port=22 hostname="vps-demo" exe="/usr/bin/tailscaled" terminal=ssh res=success ts_user="alice@example.com" ts_user_id=12345 ts_display_name="Alice" ts_node="mohamed-laptop" ts_node_id=67890`

func TestParseAuditJournald(t *testing.T) {
	a, ok := parseAuditRecord(auditJournald)
	if !ok {
		t.Fatal("expected journald audit record to parse")
	}
	if a.LocalUser != "deploy" || a.UID != "1000" {
		t.Fatalf("local user/uid wrong: %+v", a)
	}
	if a.SourceIP.String() != "100.100.12.5" || a.SourcePort != "52344" {
		t.Fatalf("source wrong: %+v", a)
	}
	if a.TailscaleUs != "alice@example.com" || a.NodeName != "mohamed-laptop" || a.NodeID != "67890" {
		t.Fatalf("identity wrong: %+v", a)
	}
	if a.Serial != "1768468800.123:456" {
		t.Fatalf("serial = %q, want 1768468800.123:456", a.Serial)
	}
	s := auditSession(a, "cursor-x")
	if s.ID != "tailscale-audit-1768468800.123:456" {
		t.Fatalf("session id = %q", s.ID)
	}
	if s.SSHUsername != "deploy" || s.TailscaleUserIdentity != "alice@example.com" {
		t.Fatalf("session identity wrong: %+v", s)
	}
}

func TestParseAuditKernel(t *testing.T) {
	a, ok := parseAuditRecord(auditKernel)
	if !ok {
		t.Fatal("expected kernel audit record to parse")
	}
	if a.LocalUser != "deploy" || a.TailscaleUs != "alice@example.com" {
		t.Fatalf("identity wrong: %+v", a)
	}
	// No audit(serial) in the kernel form; session falls back to the cursor.
	s := auditSession(a, "cursor-y")
	if s.ID != "cursor-y" {
		t.Fatalf("expected cursor fallback id, got %q", s.ID)
	}
}

func TestParseTailscaleSSHLoginDiagnostic(t *testing.T) {
	const message = "audit: SSH login: user=tailwatch-demo uid=1001 from=100.106.34.101 ts_user=chettouhmoh80@gmail.com node=desktop-m59vso3.tail1270d2.ts.net."
	data, _ := json.Marshal(message)
	record := Record{
		Cursor: "s=abc;i=123", Unit: "tailscaled.service", Command: "tailscaled",
		Micros: "1768468810000000", Host: "server", Message: data,
	}
	session, err := record.Session()
	if err != nil {
		t.Fatal(err)
	}
	if session == nil {
		t.Fatal("expected Tailscale SSH audit diagnostic to parse")
	}
	if session.ID != "tailscale-ssh-s=abc;i=123" ||
		session.SSHUsername != "tailwatch-demo" ||
		session.SourceIP.String() != "100.106.34.101" ||
		session.TailscaleUserIdentity != "chettouhmoh80@gmail.com" ||
		session.SSHServer != events.TailscaleSSH {
		t.Fatalf("incorrect diagnostic session: %+v", session)
	}

	duplicate, err := record.Session()
	if err != nil || duplicate == nil || duplicate.ID != session.ID {
		t.Fatalf("duplicate diagnostic did not retain its event ID: session=%+v err=%v", duplicate, err)
	}
}

func TestRejectsInsufficientTailscaleSSHDiagnostics(t *testing.T) {
	for _, message := range []string{
		"audit: SSH login failed: user=admin uid=1001 from=100.106.34.101 ts_user=user@example.com node=device.example.ts.net",
		"audit: SSH login: user=admin uid=1001 from=not-an-ip ts_user=user@example.com node=device.example.ts.net",
		"audit: SSH login: user=admin from=100.106.34.101 ts_user=user@example.com node=device.example.ts.net",
		"diagnostic: SSH login: user=admin uid=1001 from=100.106.34.101 ts_user=user@example.com node=device.example.ts.net",
	} {
		data, _ := json.Marshal(message)
		record := Record{
			Unit: "tailscaled.service", Command: "tailscaled",
			Micros: "1768468810000000", Host: "server", Message: data,
		}
		session, err := record.Session()
		if err != nil || session != nil {
			t.Errorf("unexpectedly accepted diagnostic %q: session=%+v err=%v", message, session, err)
		}
	}
}

func TestParseAuditRejectsNonLogin(t *testing.T) {
	cases := []string{
		`type=1112 op=login acct=deploy res=failed src=1.2.3.4`,   // not success
		`type=1112 op=login acct=deploy src=1.2.3.4`,              // missing res
		`type=1300 op=login acct=deploy res=success`,              // wrong type
		`type=USER_LOGIN msg=audit(1.2): op=other res=success`,    // wrong op
		`Accepted publickey for deploy from 1.2.3.4 port 22 ssh2`, // openssh, not audit
		``,
	}
	for _, c := range cases {
		if _, ok := parseAuditRecord(c); ok {
			t.Fatalf("expected reject: %q", c)
		}
	}
}

func TestParseAuditMissingSourceIP(t *testing.T) {
	// A granted session may lack src in some records; identity still resolves.
	msg := `type=1112 op=login acct=deploy uid=1000 gid=1000 dst=100.100.12.1 dst_port=22 res=success ts_user="bob@example.com" ts_node="phone" ts_node_id=42`
	a, ok := parseAuditRecord(msg)
	if !ok {
		t.Fatal("expected parse without src")
	}
	if a.SourceIP.IsValid() {
		t.Fatalf("expected invalid source IP, got %v", a.SourceIP)
	}
	if a.TailscaleUs != "bob@example.com" {
		t.Fatalf("identity wrong: %+v", a)
	}
}

func TestAuditFieldsQuoted(t *testing.T) {
	f := auditFields(`a=1 b="two words" c='three' d=plain`)
	if f["a"] != "1" || f["b"] != "two words" || f["c"] != "three" || f["d"] != "plain" {
		t.Fatalf("fields wrong: %+v", f)
	}
}

func TestAuditSerial(t *testing.T) {
	if got := auditSerial(`msg=audit(1768468800.123:456):`); got != "1768468800.123:456" {
		t.Fatalf("serial = %q", got)
	}
	if got := auditSerial(`no serial here`); got != "" {
		t.Fatalf("expected empty serial, got %q", got)
	}
}
