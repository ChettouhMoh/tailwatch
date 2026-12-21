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
	// AuditSourceLegacy uses recognized successful login messages from tailscaled.
	AuditSourceLegacy AuditSource = "legacy"
)

// Health is the collector status surfaced to the dashboard. It is stored as
// JSON and reports what is actually observable, not merely that the process is
// running.
type Health struct {
	Mode            Mode               `json:"mode"`
	TailscaleSource TailscaleSubSource `json:"tailscale_source"`
	AuditSource     AuditSource        `json:"audit_source"`
	UpdatedAt       time.Time          `json:"updated_at"`

	SelectedCollector     string `json:"selected_collector,omitempty"`
	CollectorStartup      string `json:"collector_startup,omitempty"`
	CollectorRuntimeState string `json:"collector_runtime_state,omitempty"`
	LastCollectorError    string `json:"last_collector_error,omitempty"`

	JournalReadable    bool                       `json:"journal_readable"`
	JournalError       string                     `json:"journal_error,omitempty"`
	OpenSSHSource      bool                       `json:"openssh_source"`
	TailscaleInstalled bool                       `json:"tailscale_installed"`
	TailscaleSSH       bool                       `json:"tailscale_ssh"`
	TailscaleSSHDetail string                     `json:"tailscale_ssh_detail,omitempty"`
	AuditAvailable     bool                       `json:"audit_available"`
	AuditDetail        string                     `json:"audit_detail,omitempty"`
	IdentityResolver   bool                       `json:"identity_resolver"`
	LastEventAt        *time.Time                 `json:"last_event_at,omitempty"`
	Events24h          int                        `json:"events_24h"`
	FormatDrift        bool                       `json:"format_drift"`
	Notes              []string                   `json:"notes,omitempty"`
	Collectors         map[string]CollectorHealth `json:"collectors,omitempty"`
}

type CollectorHealth struct {
	ID           string     `json:"id"`
	Source       string     `json:"source"`
	Startup      string     `json:"startup"`
	Runtime      string     `json:"runtime"`
	LastActivity *time.Time `json:"last_activity,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
	Enabled      bool       `json:"enabled"`
}

// Detect probes the host and returns collector health plus the resolved
// Tailscale sub-source to use. It never modifies system configuration.
func Detect(ctx context.Context, mode Mode, tailscaleBinary string) (Health, TailscaleSubSource, AuditSource) {
	h := Health{Mode: mode, TailscaleSource: SubAudit, UpdatedAt: time.Now().UTC()}

	// Probe each source independently. In particular, audit transport
	// availability must not depend on whether OpenSSH is readable.
	h.JournalReadable = probeJournalAccess(ctx)
	if !h.JournalReadable {
		h.Notes = append(h.Notes, "systemd journal is not readable; SSH monitoring will not receive events")
	}
	h.OpenSSHSource = h.JournalReadable

	h.TailscaleInstalled = probeCommand(ctx, tailscaleBinary, "version")
	if h.TailscaleInstalled {
		h.IdentityResolver = true
		h.TailscaleSSH, h.TailscaleSSHDetail = probeTailscaleSSH(ctx, tailscaleBinary)
	} else {
		h.TailscaleSSHDetail = "Tailscale is not installed; the local RunSSH preference cannot be checked."
	}

	auditJournalAvailable := probeJournal(ctx, "_TRANSPORT=audit")
	auditFileAvailable := fileReadable("/var/log/audit/audit.log")
	h.TailscaleSource, h.AuditSource = selectAuditSource(auditJournalAvailable, auditFileAvailable)
	h.AuditAvailable = auditJournalAvailable || auditFileAvailable
	switch h.AuditSource {
	case AuditSourceJournal:
		h.AuditDetail = "kernel audit records available via journald (_TRANSPORT=audit)"
	case AuditSourceFile:
		h.AuditDetail = "auditd log readable at /var/log/audit/audit.log"
	default:
		h.AuditDetail = "No kernel audit records are available in journald and /var/log/audit/audit.log is unreadable; collecting recognized SSH login records from tailscaled.service."
		h.Notes = append(h.Notes, "Tailscale SSH is using the tailscaled.service journal fallback because no kernel audit source is available")
	}
	if mode == ModeTailscale && !h.TailscaleInstalled {
		h.Notes = append(h.Notes, "Tailscale is not installed; Tailscale SSH monitoring cannot receive events")
	}
	return h, h.TailscaleSource, h.AuditSource
}

func selectAuditSource(auditJournalAvailable, auditFileAvailable bool) (TailscaleSubSource, AuditSource) {
	switch {
	case auditJournalAvailable:
		return SubAudit, AuditSourceJournal
	case auditFileAvailable:
		return SubAudit, AuditSourceFile
	default:
		return SubLegacy, AuditSourceLegacy
	}
}

func probeJournal(ctx context.Context, match string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "journalctl", "--no-pager", "-n", "1", "-o", "json", match).Output()
	return journalProbeHasEntry(out, err)
}

func journalProbeHasEntry(output []byte, queryErr error) bool {
	if queryErr != nil {
		return false
	}
	var record struct {
		Message json.RawMessage `json:"MESSAGE"`
	}
	if err := json.Unmarshal(output, &record); err != nil {
		return false
	}
	return len(record.Message) > 0 && string(record.Message) != "null"
}

func probeJournalAccess(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "journalctl", "--no-pager", "-n", "0").Run() == nil
}

func probeCommand(ctx context.Context, name string, args ...string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Run() == nil
}

// probeTailscaleSSH reads the local RunSSH preference; capability advertisement
// alone does not establish that the node is configured to run the SSH server.
func probeTailscaleSSH(ctx context.Context, binary string) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "debug", "prefs").Output()
	if err != nil {
		return false, "Could not read the local Tailscale RunSSH preference."
	}
	enabled, known := parseTailscaleSSHPreference(out)
	if !known {
		return false, "Tailscale preferences did not report RunSSH; an advertised SSH capability does not confirm that SSH is enabled."
	}
	if enabled {
		return true, "The local Tailscale RunSSH preference is enabled."
	}
	return false, "The local Tailscale RunSSH preference is disabled."
}

func parseTailscaleSSHPreference(data []byte) (enabled, known bool) {
	var preferences struct {
		RunSSH *bool `json:"RunSSH"`
	}
	if err := json.Unmarshal(data, &preferences); err != nil || preferences.RunSSH == nil {
		return false, false
	}
	return *preferences.RunSSH, true
}

func fileReadable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	f.Close()
	return true
}
