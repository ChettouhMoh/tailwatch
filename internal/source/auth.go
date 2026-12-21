package source

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tailwatch/internal/events"
)

type AuthenticationAttempt struct {
	ID             string
	Timestamp      time.Time
	Server         string
	SSHServer      events.SSHServer
	Transport      string
	Outcome        string
	Username       string
	SourceIP       netip.Addr
	AuthMethod     string
	TailscaleLogin string
	DeviceHostname string
	Reason         string
	Collector      string
	Raw            string
}

var (
	openSSHFailure       = regexp.MustCompile(`^Failed ([^ ]+) for (invalid user )?([^ ]+) from ([^ ]+) port ([0-9]+) ssh2$`)
	openSSHFailureSuffix = regexp.MustCompile(`^Failed ([^ ]+) for (?:invalid user )?([^ ]+) from ([^ ]+) port ([0-9]+) ssh2.*$`)
)

func authenticationID(collector, cursor, raw string, host, micros string) string {
	key := cursor
	if key == "" {
		key = host + "\x00" + micros + "\x00" + raw
	}
	return fmt.Sprintf("%s-auth-%x", collector, sha256.Sum256([]byte(key)))
}

func tailscaleMessage(r Record) string {
	var msg string
	if len(r.Message) == 0 {
		return ""
	}
	switch r.Message[0] {
	case '"':
		_ = json.Unmarshal(r.Message, &msg)
	case '[':
		var data []byte
		if json.Unmarshal(r.Message, &data) == nil {
			msg = string(data)
		}
	}
	return strings.TrimPrefix(msg, "ssh: ")
}

func (r Record) AuthenticationAttempt() (*AuthenticationAttempt, error) {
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
		var data []byte
		if err := json.Unmarshal(r.Message, &data); err != nil {
			return nil, nil
		}
		msg = string(data)
	default:
		return nil, nil
	}
	micros, err := strconv.ParseInt(r.Micros, 10, 64)
	if err != nil || micros <= 0 || r.Host == "" {
		return nil, nil
	}
	if r.UID == "0" && (r.Command == "sshd" || r.Command == "sshd-session" || r.Command == "sshd-auth") {
		fields := openSSHFailure.FindStringSubmatch(msg)
		usernameIndex := 3
		if fields == nil {
			fields = openSSHFailureSuffix.FindStringSubmatch(msg)
			usernameIndex = 2
		}
		if fields == nil {
			return nil, nil
		}
		ipIndex := 4
		portIndex := 5
		if usernameIndex == 2 {
			ipIndex, portIndex = 3, 4
		}
		addr, err := netip.ParseAddr(fields[ipIndex])
		if err != nil {
			return nil, nil
		}
		if _, err := strconv.ParseUint(fields[portIndex], 10, 16); err != nil {
			return nil, nil
		}
		username := fields[usernameIndex]
		method := fields[1]
		return &AuthenticationAttempt{
			ID:        authenticationID("openssh", r.Cursor, msg, r.Host, r.Micros),
			Timestamp: time.UnixMicro(micros).UTC(), Server: r.Host,
			SSHServer: events.OpenSSH, Transport: "unknown", Outcome: "FAILED",
			Username: username, SourceIP: addr.Unmap(), AuthMethod: method,
			Reason: "OpenSSH authentication failure", Collector: "openssh",
			Raw: msg,
		}, nil
	}
	if r.Unit == "tailscaled.service" && r.Command == "tailscaled" {
		for _, prefix := range []string{"ssh-session(", "ssh: ssh-session("} {
			if strings.HasPrefix(msg, prefix) {
				lower := strings.ToLower(msg)
				if strings.Contains(lower, "access denied") || strings.Contains(lower, "access rejected") {
					id := authenticationID("tailscale", r.Cursor, msg, r.Host, r.Micros)
					return &AuthenticationAttempt{
						ID: id, Timestamp: time.UnixMicro(micros).UTC(), Server: r.Host,
						SSHServer: events.TailscaleSSH, Transport: "tailscale", Outcome: "DENIED",
						Reason: "Tailscale SSH access denied or rejected", Collector: "tailscale",
						Raw: msg,
					}, nil
				}
			}
		}
	}
	return nil, nil
}
