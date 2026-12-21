package source

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestSessionRecord(t *testing.T) {
	const message = `ssh-session(sess-20260115T092000-aabbccddee): handling new SSH connection from alice@example.com (100.100.12.5) to ssh-user "deploy"`
	for _, tc := range []struct {
		name, unit, comm, msg string
		want, invalid         bool
	}{
		{"start", "tailscaled.service", "tailscaled", message, false, false},
		{"prefix and IPv6", "tailscaled.service", "tailscaled", "ssh: " + strings.Replace(message, "100.100.12.5", "fd7a:115c:a1e0::1", 1), false, false},
		{"grant fallback", "tailscaled.service", "tailscaled", `ssh-session(sess-20260115T092000-aabbccddee): access granted to alice@example.com as ssh-user "deploy"`, true, false},
		{"failed authentication", "tailscaled.service", "tailscaled", "ssh-conn-1: access denied", false, false},
		{"another service", "sshd.service", "tailscaled", message, false, false},
		{"another process", "tailscaled.service", "logger", message, false, false},
		{"embedded message", "tailscaled.service", "tailscaled", "warning: " + message, false, false},
		{"bad address", "tailscaled.service", "tailscaled", strings.Replace(message, "100.100.12.5", "bad", 1), false, true},
		{"changed format", "tailscaled.service", "tailscaled", strings.Replace(message, "to ssh-user", "as account", 1), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, _ := json.Marshal(tc.msg)
			record := Record{Unit: tc.unit, Command: tc.comm, Message: data, Micros: "1768468800123456", Host: "vps"}
			session, err := record.Session()
			if (err != nil) != tc.invalid || (session != nil) != tc.want {
				t.Fatalf("session=%+v error=%v", session, err)
			}
			if session != nil && (session.ID != "sess-20260115T092000-aabbccddee" || session.TailscaleUserIdentity != "alice@example.com" ||
				session.SSHUsername != "deploy" || session.Server != "vps" || session.Timestamp.UnixMicro() != 1768468800123456) {
				t.Fatalf("incorrect session: %+v", session)
			}
		})
	}
}

func TestTailscaleSessionParserUsesSuccessfulGrantAndSuppressesDiagnostic(t *testing.T) {
	const sessionID = "sess-20260115T092000-aabbccddee"
	messages := []string{
		"ssh-session(" + sessionID + "): handling new SSH connection from alice@example.com (100.100.12.5) to ssh-user \"deploy\"",
		"ssh-session(" + sessionID + "): access granted to alice@example.com as ssh-user \"deploy\"",
		"audit: SSH login: user=deploy uid=1001 from=100.100.12.5 ts_user=alice@example.com node=laptop.example.ts.net.",
	}
	parser := NewSessionParser(SessionParserState{})
	for i, message := range messages {
		data, _ := json.Marshal(message)
		session, err := parser.Session(Record{
			Unit: "tailscaled.service", Command: "tailscaled", InvocationID: "invocation-1",
			Message: data, Micros: "1768468800123456", Host: "vps",
		})
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		if i == 1 {
			if session == nil || session.ID != sessionID || session.SSHUsername != "deploy" ||
				session.TailscaleUserIdentity != "alice@example.com" || session.SourceIP.String() != "100.100.12.5" {
				t.Fatalf("grant did not produce attributed session: %+v", session)
			}
		} else if session != nil {
			t.Fatalf("record %d unexpectedly produced a session: %+v", i, session)
		}
	}
}

func TestOpenSSHAuthenticationFailureAttempt(t *testing.T) {
	for _, message := range []string{
		"Failed password for deploy from 203.0.113.7 port 49152 ssh2",
		"Failed publickey for invalid user ops from 100.100.12.6 port 50700 ssh2",
		"Failed keyboard-interactive/pam for ops from 100.100.12.6 port 50700 ssh2",
	} {
		data, _ := json.Marshal(message)
		attempt, err := (Record{
			Cursor: "cursor-failed", Unit: "ssh.service", Command: "sshd",
			UID: "0", Host: "server", Micros: "1768468800123456", Message: data,
		}).AuthenticationAttempt()
		if err != nil {
			t.Fatal(err)
		}
		if attempt == nil || attempt.Outcome != "FAILED" || attempt.SourceIP.IsValid() == false {
			t.Fatalf("message %q produced %+v", message, attempt)
		}
	}
	for _, message := range []string{"Connection closed", "Disconnected from 203.0.113.7 port 1234", "Invalid user ops"} {
		data, _ := json.Marshal(message)
		attempt, err := (Record{
			Cursor: "cursor-ignore", Unit: "ssh.service", Command: "sshd",
			UID: "0", Host: "server", Micros: "1768468800123456", Message: data,
		}).AuthenticationAttempt()
		if err != nil || attempt != nil {
			t.Fatalf("non-authentication message %q produced %+v", message, attempt)
		}
	}
}

func TestTailscaleDenialPreservesStartAttribution(t *testing.T) {
	parser := NewSessionParser(SessionParserState{})
	startMsg, _ := json.Marshal(`ssh-session(sess-denied): handling new SSH connection from alice@example.com (100.100.12.5) to ssh-user "deploy"`)
	denialMsg, _ := json.Marshal(`ssh-session(sess-denied): access denied`)
	startRecord := Record{Cursor: "start", Unit: "tailscaled.service", Command: "tailscaled", Host: "server", Micros: "1768468800123456", Message: startMsg}
	denialRecord := Record{Cursor: "denied", Unit: "tailscaled.service", Command: "tailscaled", Host: "server", Micros: "1768468801123456", Message: denialMsg}
	if session, attempt, err := parser.Process(startRecord); err != nil || session != nil || attempt != nil {
		t.Fatalf("start record unexpectedly emitted session=%+v attempt=%+v err=%v", session, attempt, err)
	}
	session, attempt, err := parser.Process(denialRecord)
	if err != nil || session != nil {
		t.Fatalf("denial returned session=%+v err=%v", session, err)
	}
	if attempt == nil || attempt.Outcome != "DENIED" || attempt.Username != "deploy" ||
		attempt.SourceIP.String() != "100.100.12.5" || attempt.TailscaleLogin != "alice@example.com" {
		t.Fatalf("denial attribution lost: %+v", attempt)
	}
}

func TestTailscaleSessionParserRejectsIncompleteConnection(t *testing.T) {
	parser := NewSessionParser(SessionParserState{})
	for _, message := range []string{
		"ssh-session(sess-failed): handling new SSH connection from alice@example.com (100.100.12.5) to ssh-user \"deploy\"",
		"ssh-session(sess-failed): access denied",
	} {
		data, _ := json.Marshal(message)
		session, err := parser.Session(Record{
			Unit: "tailscaled.service", Command: "tailscaled", Message: data,
			Micros: "1768468800123456", Host: "vps",
		})
		if err != nil || session != nil {
			t.Fatalf("incomplete connection produced session=%+v error=%v", session, err)
		}
	}
}

func TestJournalFiltersSelectExpectedSources(t *testing.T) {
	tests := []struct {
		name string
		mode Mode
		sub  TailscaleSubSource
		want []string
	}{
		{
			name: "OpenSSH",
			mode: ModeOpenSSH,
			want: []string{"_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"},
		},
		{
			name: "kernel audit",
			mode: ModeTailscale,
			sub:  SubAudit,
			want: []string{"_TRANSPORT=audit"},
		},
		{
			name: "tailscaled diagnostics fallback",
			mode: ModeTailscale,
			sub:  SubLegacy,
			want: []string{"_SYSTEMD_UNIT=tailscaled.service", "_COMM=tailscaled"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := journalFilters(test.mode, test.sub)
			if len(got) != len(test.want) {
				t.Fatalf("journalFilters()=%v, want %v", got, test.want)
			}
			for i := range test.want {
				if got[i] != test.want[i] {
					t.Fatalf("journalFilters()=%v, want %v", got, test.want)
				}
			}
		})
	}
}

func TestReadRejectsBrokenExport(t *testing.T) {
	err := Read(context.Background(), strings.NewReader("{}\nnot-json"), func(Record) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("expected line number; got %v", err)
	}
}

func helperJournalCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmdArgs := append([]string{"-test.run=TestJournalHelperProcess", "--"}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], cmdArgs...)
	cmd.Env = append(os.Environ(), "GO_WANT_JOURNAL_HELPER=1")
	return cmd
}

func TestJournalHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_JOURNAL_HELPER") != "1" {
		return
	}
	mode := ""
	for _, arg := range os.Args {
		if strings.HasPrefix(arg, "mode=") {
			mode = strings.TrimPrefix(arg, "mode=")
		}
	}
	switch mode {
	case "invalid":
		os.Stdout.WriteString("not-json\n")
	case "cancel":
		os.Stdout.WriteString("{}\n")
	default:
		os.Stdout.WriteString("{\"MESSAGE\":\"test\"}\n")
	}
	os.Exit(0)
}

func TestRunJournalPreservesHandlerError(t *testing.T) {
	original := journalCommandContext
	journalCommandContext = helperJournalCommand
	defer func() { journalCommandContext = original }()

	want := errors.New("handler-specific-failure")
	child, cancel := context.WithCancel(context.Background())
	err := runJournal(child, cancel, nil, os.Stderr, nil, func(Record) error { return want })
	if !errors.Is(err, want) {
		t.Fatalf("runJournal error=%v, want handler error", err)
	}
}

func TestRunJournalPreservesInvalidJSONError(t *testing.T) {
	original := journalCommandContext
	journalCommandContext = helperJournalCommand
	defer func() { journalCommandContext = original }()

	child, cancel := context.WithCancel(context.Background())
	err := runJournal(child, cancel, []string{"mode=invalid"}, os.Stderr, nil, func(Record) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "journal JSON") {
		t.Fatalf("invalid JSON error=%v", err)
	}
}

func TestRunJournalPreservesParentCancellation(t *testing.T) {
	original := journalCommandContext
	journalCommandContext = helperJournalCommand
	defer func() { journalCommandContext = original }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	child, childCancel := context.WithCancel(ctx)
	err := runJournal(child, childCancel, []string{"mode=cancel"}, os.Stderr, nil, func(Record) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("parent cancellation error=%v", err)
	}
}

func TestRunJournalPreservesCommandStartFailure(t *testing.T) {
	original := journalCommandContext
	journalCommandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "tailwatch-command-that-does-not-exist")
	}
	defer func() { journalCommandContext = original }()

	child, cancel := context.WithCancel(context.Background())
	err := runJournal(child, cancel, nil, os.Stderr, nil, func(Record) error { return nil })
	var startup *JournalStartupError
	if !errors.As(err, &startup) {
		t.Fatalf("startup error=%T %v", err, err)
	}
}
