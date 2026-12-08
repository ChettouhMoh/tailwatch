package source

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"time"
)

// AuditSource identifies the actual collection mechanism for Tailscale SSH.
type AuditSource string

const (
	// AuditSourceJournal uses kernel AUDIT_USER_LOGIN records from journald.
	AuditSourceJournal AuditSource = "journal"
	// AuditSourceFile uses /var/log/audit/audit.log via auditd.
	AuditSourceFile AuditSource = "file"
	// AuditSourceLegacy uses version-sensitive tailscaled diagnostic messages.
	AuditSourceLegacy AuditSource = "legacy"
)

// Health is the collector status surfaced to the dashboard. It is stored as
// JSON and reports what is actually observable, not merely that the process is
// running.
type Health struct {
	Mode            Mode         `json:"mode"`
	TailscaleSource TailscaleSubSource `json:"tailscale_source"`
	AuditSource     AuditSource  `json:"audit_source"`
	UpdatedAt       time.Time    `json:"updated_at"`

	JournalReadable    bool     `json:"journal_readable"`
	JournalError       string   `json:"journal_error,omitempty"`
	OpenSSHSource      bool     `json:"openssh_source"`
	TailscaleInstalled bool     `json:"tailscale_installed"`
	TailscaleSSH       bool     `json:"tailscale_ssh"`
	AuditAvailable     bool     `json:"audit_available"`
	AuditDetail        string   `json:"audit_detail,omitempty"`
	IdentityResolver   bool     `json:"identity_resolver"`
	LastEventAt        *time.Time `json:"last_event_at,omitempty"`
	Events24h          int      `json:"events_24h"`
	FormatDrift        bool     `json:"format_drift"`
	Notes              []string `json:"notes,omitempty"`
}

// Detect probes the host and returns collector health plus the resolved
// Tailscale sub-source to use. It never modifies system configuration.
func Detect(ctx context.Context, mode Mode, tailscaleBinary string) (Health, TailscaleSubSource, AuditSource) {
	h := Health{Mode: mode, TailscaleSource: SubAudit, UpdatedAt: time.Now().UTC()}

	// Probe journal readability independently
	h.JournalReadable = probeJournal(ctx, "_COMM=sshd")
	if !h.JournalReadable {
		h.Notes = append(h.Notes, "systemd journal is not readable; SSH monitoring will not receive events")
	}
	h.OpenSSHSource = h.JournalReadable

	h.TailscaleInstalled = probeCommand(ctx, tailscaleBinary, "version")
	if h.TailscaleInstalled {
		h.IdentityResolver = true
		h.TailscaleSSH = probeTailscaleSSH(ctx, tailscaleBinary)
	}

	// Probe audit sources independently
	switch {
	case h.JournalReadable && probeJournal(ctx, "_TRANSPORT=audit"):
		h.AuditAvailable = true
		h.TailscaleSource = SubAudit
		h.AuditSource = AuditSourceJournal
		h.AuditDetail = "kernel audit records available via journald (_TRANSPORT=audit)"
	case fileReadable("/var/log/audit/audit.log"):
		h.AuditAvailable = true
		h.TailscaleSource = SubAudit
		h.AuditSource = AuditSourceFile
		h.AuditDetail = "auditd log readable at /var/log/audit/audit.log"
	default:
		h.TailscaleSource = SubLegacy
		h.AuditSource = AuditSourceLegacy
		h.AuditDetail = "kernel audit source unavailable; using legacy tailscaled diagnostics"
		h.Notes = append(h.Notes, "Tailscale SSH uses the version-sensitive diagnostic log parser; audit events are not available")
	}
	if mode == ModeTailscale && !h.TailscaleInstalled {
		h.Notes = append(h.Notes, "Tailscale is not installed; Tailscale SSH monitoring cannot receive events")
	}
	return h, h.TailscaleSource, h.AuditSource
}

func probeJournal(ctx context.Context, match string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", "--no-pager", "--no-tail", "-n", "1", "-o", "json", match)
	return cmd.Run() == nil
}

func probeCommand(ctx context.Context, name string, args ...string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Run() == nil
}

// probeTailscaleSSH reports whether the local node advertises Tailscale SSH.
func probeTailscaleSSH(ctx context.Context, binary string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "status", "--json").Output()
	if err != nil {
		return false
	}
	var status struct {
		Self struct {
			TailscaleSSHEnabled bool `json:"TailscaleSSHEnabled"`
		} `json:"Self"`
	}
	if json.Unmarshal(out, &status) != nil {
		return false
	}
	return status.Self.TailscaleSSHEnabled
}

func fileReadable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	f.Close()
	return true
}
