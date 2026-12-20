package source

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tailwatch/internal/events"
)

// journalctl encodes timestamps as decimal strings of microseconds since the Unix epoch.
type Record struct {
	Cursor    string          `json:"__CURSOR"`
	Micros    string          `json:"__REALTIME_TIMESTAMP"`
	Host      string          `json:"_HOSTNAME"`
	Unit      string          `json:"_SYSTEMD_UNIT"`
	Command   string          `json:"_COMM"`
	UID       string          `json:"_UID"`
	Transport string          `json:"_TRANSPORT"`
	Message   json.RawMessage `json:"MESSAGE"`
}

var (
	sessionPrefix = regexp.MustCompile(`^ssh-session\((sess-[A-Za-z0-9-]+)\): (.*)$`)
	startDetails  = regexp.MustCompile(`^handling new SSH connection from (.*?) \(([^() ]+)\) to ssh-user (".*")$`)
	grantDetails  = regexp.MustCompile(`^access granted to (.*?) as ssh-user (".*")$`)
)

func (r Record) Session() (*events.Session, error) {
	var msg string
	if len(r.Message) == 0 {
		return nil, nil
	}
	switch r.Message[0] {
	case '"':
		if err := json.Unmarshal(r.Message, &msg); err != nil {
			return nil, err
		}
	case '[':
		// journalctl uses byte arrays for non-printable field values.
		var data []byte
		if err := json.Unmarshal(r.Message, &data); err != nil {
			return nil, nil
		}
		msg = string(data)
	default:
		return nil, nil
	}
	var session *events.Session
	var err error
	switch {
	case r.Unit == "tailscaled.service" && r.Command == "tailscaled":
		session, err = tailscaleSession(msg)
		if session == nil && err == nil {
			session = tailscaleDiagnosticSession(r, msg)
		}
	case r.UID == "0" && (r.Command == "sshd" || r.Command == "sshd-session" || r.Command == "sshd-auth"):
		session, err = r.openSSHSession(msg)
	}
	if session == nil && err == nil {
		// Kernel audit records (AUDIT_USER_LOGIN) may arrive via auditd or the
		// kernel transport. Recognize only successful Tailscale SSH logins.
		if a, ok := parseAuditRecord(msg); ok {
			s := auditSession(a, r.Cursor)
			session = &s
		}
	}
	if err != nil || session == nil {
		return nil, err
	}
	micros, err := strconv.ParseInt(r.Micros, 10, 64)
	if err != nil || micros <= 0 || r.Host == "" {
		return nil, errors.New("missing journal host or valid timestamp")
	}
	session.Timestamp = time.UnixMicro(micros).UTC()
	session.Server = r.Host
	return session, nil
}

// The detailed start and adjacent access grant describe the same Tailscale session.
func tailscaleSession(msg string) (*events.Session, error) {
	msg = strings.TrimPrefix(msg, "ssh: ")
	header := sessionPrefix.FindStringSubmatch(msg)
	if header == nil {
		return nil, nil
	}
	var login, account string
	var ip netip.Addr
	detail := header[2]
	switch {
	case strings.HasPrefix(detail, "handling new SSH connection"):
		fields := startDetails.FindStringSubmatch(detail)
		if fields == nil {
			return nil, errors.New("unrecognized Tailscale SSH start message format")
		}
		addr, err := netip.ParseAddr(fields[2])
		if err != nil || addr.Zone() != "" {
			return nil, errors.New("invalid source IP in SSH start message")
		}
		ip, login, account = addr.Unmap(), fields[1], fields[3]
	case strings.HasPrefix(detail, "access granted"):
		fields := grantDetails.FindStringSubmatch(detail)
		if fields == nil {
			return nil, errors.New("unrecognized Tailscale SSH grant message format")
		}
		login, account = fields[1], fields[2]
	default:
		return nil, nil
	}
	user, err := strconv.Unquote(account)
	if err != nil || user == "" {
		return nil, errors.New("invalid SSH account in start message")
	}
	return &events.Session{
		ID:                    header[1],
		SSHServer:             events.TailscaleSSH,
		SourceIP:              ip,
		SSHUsername:           user,
		TailscaleUserIdentity: login,
	}, nil
}

func Read(ctx context.Context, reader io.Reader, handle func(Record) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 4<<20)
	for line := 1; scanner.Scan(); line++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var record Record
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			return fmt.Errorf("journal JSON at line %d: %w", line, err)
		}
		if err := handle(record); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read journal: %w", err)
	}
	return ctx.Err()
}

// Mode selects which SSH implementation the collector observes.
type Mode string

const (
	// ModeOpenSSH observes successful OpenSSH authentication (Modes A and B).
	ModeOpenSSH Mode = "openssh"
	// ModeTailscale observes successful Tailscale SSH authentication (Mode C).
	ModeTailscale Mode = "tailscale"
)

// TailscaleSubSource identifies how Tailscale SSH events are collected.
type TailscaleSubSource string

const (
	// SubAudit prefers kernel AUDIT_USER_LOGIN records (journald or auditd file).
	SubAudit TailscaleSubSource = "audit"
	// SubLegacy uses the version-sensitive tailscaled diagnostic messages.
	SubLegacy TailscaleSubSource = "legacy"
)

// journalFilters returns the journalctl match arguments for the given mode and
// Tailscale sub-source. Filters are OR-combined by journalctl.
func journalFilters(mode Mode, sub TailscaleSubSource) []string {
	switch mode {
	case ModeTailscale:
		if sub == SubLegacy {
			return []string{"_SYSTEMD_UNIT=tailscaled.service", "_COMM=tailscaled"}
		}
		// Preferred: audit records forwarded to journald by auditd.
		return []string{"_TRANSPORT=audit"}
	default:
		return []string{"_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"}
	}
}

// legacyFilters is the original combined filter (Tailscale diagnostics + OpenSSH)
// retained for the default Follow entry point and backward compatibility.
func legacyFilters() []string {
	return []string{"_SYSTEMD_UNIT=tailscaled.service", "_COMM=tailscaled", "+",
		"_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"}
}

func followArgs(mode Mode, sub TailscaleSubSource, since int64, cursor string) []string {
	start := "--since=@" + strconv.FormatInt(since, 10)
	if cursor != "" {
		start = "--after-cursor=" + cursor
	}
	args := []string{"--follow", "--no-tail", "--no-pager", "--output=json",
		"--output-fields=MESSAGE,_HOSTNAME,_SYSTEMD_UNIT,_COMM,_UID,_TRANSPORT", start}
	return append(args, journalFilters(mode, sub)...)
}

func Follow(ctx context.Context, since int64, cursor string, stderr io.Writer, handle func(Record) error) error {
	start := "--since=@" + strconv.FormatInt(since, 10)
	if cursor != "" {
		start = "--after-cursor=" + cursor
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	args := []string{"--follow", "--no-tail", "--no-pager", "--output=json",
		"--output-fields=MESSAGE,_HOSTNAME,_SYSTEMD_UNIT,_COMM,_UID,_TRANSPORT", start}
	args = append(args, legacyFilters()...)
	return runJournal(child, cancel, args, stderr, nil, handle)
}

// FollowMode tails the journal for the selected mode.
func FollowMode(ctx context.Context, mode Mode, sub TailscaleSubSource, since int64, cursor string, stderr io.Writer, handle func(Record) error) error {
	return FollowModeWithStartup(ctx, mode, sub, since, cursor, stderr, nil, handle)
}

func FollowModeWithStartup(ctx context.Context, mode Mode, sub TailscaleSubSource, since int64, cursor string, stderr io.Writer, started func(), handle func(Record) error) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	return runJournal(child, cancel, followArgs(mode, sub, since, cursor), stderr, started, handle)
}

var journalCommandContext = exec.CommandContext

type JournalStartupError struct {
	Err error
}

func (e *JournalStartupError) Error() string {
	return fmt.Sprintf("start journalctl: %v", e.Err)
}
func (e *JournalStartupError) Unwrap() error { return e.Err }

func runJournal(child context.Context, cancel context.CancelFunc, args []string, stderr io.Writer, started func(), handle func(Record) error) error {
	if err := child.Err(); err != nil {
		return err
	}
	cmd := journalCommandContext(child, "journalctl", args...)
	cmd.Stderr = stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		if child.Err() != nil {
			return child.Err()
		}
		return &JournalStartupError{Err: err}
	}
	if started != nil {
		started()
	}
	readErr := Read(child, out, handle)
	parentCanceled := child.Err() != nil
	if readErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if parentCanceled {
		if child.Err() != nil {
			return child.Err()
		}
		return context.Canceled
	}
	if readErr != nil {
		return readErr
	}
	if waitErr != nil {
		return fmt.Errorf("journalctl stopped: %w", waitErr)
	}
	return errors.New("journalctl stopped following the journal")
}
