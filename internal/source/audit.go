package source

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"tailwatch/internal/events"
)

// auditUserLoginType is AUDIT_USER_LOGIN from linux/audit.h. Tailscale emits
// this message type for successful Tailscale SSH authentication.
const auditUserLoginType = "1112"

var tailscaleSSHLogin = regexp.MustCompile(`^audit: SSH login: user=([^\s]+) uid=([0-9]+) from=([^\s]+) ts_user=([^\s]+) node=([^\s]+)$`)

// auditLogin is the parsed form of a successful Tailscale SSH audit record.
type auditLogin struct {
	LocalUser   string
	UID         string
	SourceIP    netip.Addr
	SourcePort  string
	DestIP      string
	DestPort    string
	Hostname    string
	TailscaleUs string
	NodeName    string
	NodeID      string
	Serial      string // audit(epoch:serial) identifier when reading auditd files
}

// auditFields parses `key=value` tokens where values may be quoted with single
// or double quotes. It is intentionally small and dependency free.
func auditFields(s string) map[string]string {
	out := make(map[string]string)
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == ':') {
			i++
		}
		start := i
		for i < n && s[i] != '=' && s[i] != ' ' {
			i++
		}
		if i >= n || s[i] != '=' {
			// Not a key=value token; skip to next space.
			for i < n && s[i] != ' ' {
				i++
			}
			_ = start
			continue
		}
		key := s[start:i]
		i++ // skip '='
		var val strings.Builder
		if i < n && (s[i] == '"' || s[i] == '\'') {
			quote := s[i]
			i++
			for i < n && s[i] != quote {
				if s[i] == '\\' && i+1 < n {
					i++
				}
				val.WriteByte(s[i])
				i++
			}
			if i < n {
				i++ // closing quote
			}
		} else {
			for i < n && s[i] != ' ' {
				val.WriteByte(s[i])
				i++
			}
		}
		out[key] = val.String()
	}
	return out
}

// parseAuditRecord recognizes a successful Tailscale SSH login from either a
// journald MESSAGE payload or an auditd log line. It returns ok=false for any
// record that is not a successful Tailscale SSH authentication.
func parseAuditRecord(msg string) (*auditLogin, bool) {
	fields := auditFields(msg)
	// auditd file lines nest the real payload inside msg='...'; merge it so the
	// login fields are visible at the top level (inner values win).
	if inner, ok := fields["msg"]; ok && strings.Contains(inner, "op=") {
		for k, v := range auditFields(inner) {
			fields[k] = v
		}
	}
	typ := fields["type"]
	if typ != auditUserLoginType && typ != "USER_LOGIN" {
		return nil, false
	}
	if fields["op"] != "login" || fields["res"] != "success" {
		return nil, false
	}
	acct := fields["acct"]
	if acct == "" {
		return nil, false
	}
	var src netip.Addr
	if fields["src"] != "" {
		if a, err := netip.ParseAddr(fields["src"]); err == nil {
			src = a.Unmap()
		}
	}
	return &auditLogin{
		LocalUser:   acct,
		UID:         fields["uid"],
		SourceIP:    src,
		SourcePort:  fields["src_port"],
		DestIP:      fields["dst"],
		DestPort:    fields["dst_port"],
		Hostname:    fields["hostname"],
		TailscaleUs: fields["ts_user"],
		NodeName:    fields["ts_node"],
		NodeID:      fields["ts_node_id"],
		Serial:      auditSerial(msg),
	}, true
}

// auditSession converts a parsed audit login into a normalized session. The id
// is derived from the audit serial when present (auditd file mode) so repeated
// observations of the same kernel record deduplicate.
func auditSession(a *auditLogin, fallbackID string) events.Session {
	id := fallbackID
	if a.Serial != "" {
		id = "tailscale-audit-" + a.Serial
	}
	return events.Session{
		ID:                    id,
		SSHServer:             events.TailscaleSSH,
		SourceIP:              a.SourceIP,
		SSHUsername:           a.LocalUser,
		TailscaleUserIdentity: a.TailscaleUs,
		AuthMethod:            "audit",
	}
}

// tailscaleDiagnosticSession accepts only the observed, explicit successful
// login format. Other tailscaled diagnostics are not authentication evidence.
func tailscaleDiagnosticSession(record Record, msg string) *events.Session {
	fields := tailscaleSSHLogin.FindStringSubmatch(msg)
	if fields == nil {
		return nil
	}
	if _, err := strconv.ParseUint(fields[2], 10, 32); err != nil {
		return nil
	}
	ip, err := netip.ParseAddr(fields[3])
	if err != nil || ip.Zone() != "" {
		return nil
	}
	node := strings.TrimSuffix(fields[5], ".")
	if node == "" {
		return nil
	}

	id := record.Cursor
	if id == "" {
		sum := sha256.Sum256([]byte(record.Host + "\x00" + record.Micros + "\x00" + msg))
		id = fmt.Sprintf("tailscale-ssh-%x", sum[:])
	} else {
		id = "tailscale-ssh-" + id
	}
	return &events.Session{
		ID:                    id,
		SSHServer:             events.TailscaleSSH,
		SourceIP:              ip.Unmap(),
		SSHUsername:           fields[1],
		AuthMethod:            "audit",
		TailscaleUserIdentity: fields[4],
	}
}

// auditSerial parses the complete audit identifier from an audit(epoch:serial) fragment.
// Returns the full identifier including epoch and serial (e.g., "1768468800.123:456").
func auditSerial(msg string) string {
	idx := strings.Index(msg, "audit(")
	if idx < 0 {
		return ""
	}
	rest := msg[idx+len("audit("):]
	end := strings.Index(rest, ")")
	if end < 0 {
		return ""
	}
	return rest[:end] // Return full epoch:serial
}

// parseAuditRecord recognizes a successful Tailscale SSH login from either a
