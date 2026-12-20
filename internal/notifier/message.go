package notifier

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"tailwatch/internal/events"
)

type loginMessage struct {
	events.Event
	Message string `json:"message"`
}

func envelope(e events.Event) loginMessage {
	return loginMessage{Event: e, Message: message(e)}
}

func message(e events.Event) string {
	via := "Tailscale SSH"
	if e.SSHServer == events.OpenSSH {
		via = "OpenSSH"
		if e.TailscaleDeviceID != "" {
			via = "OpenSSH over Tailscale"
		}
	}
	if isUntrustedTailnet(e) {
		parts := []string{
			fmt.Sprintf("A device from the Tailscale network accessed %s through OpenSSH over Tailscale", field(e.Server)),
			"recognized by Tailscale",
			"not trusted by Tailwatch",
		}
		if e.DeviceHostname != "" {
			parts = append(parts, "device "+field(e.DeviceHostname))
		}
		if e.TailscaleDeviceID != "" {
			parts = append(parts, "Tailscale Device ID "+fullDeviceID(e.TailscaleDeviceID))
		}
		return strings.Join(parts, " · ")
	}
	parts := []string{fmt.Sprintf("SSH login on %s as %s via %s", field(e.Server), field(e.SSHUsername), via)}
	if e.AuthMethod != "" {
		parts = append(parts, "method "+field(e.AuthMethod))
	}
	if e.SourceIP.IsValid() {
		parts = append(parts, "from "+e.SourceIP.String())
	}
	if e.TailscaleUserIdentity != "" {
		parts = append(parts, "Tailscale login "+field(e.TailscaleUserIdentity))
	}
	if e.DeviceHostname != "" {
		parts = append(parts, "device "+field(e.DeviceHostname))
	}
	if e.PeerLogin != "" {
		parts = append(parts, "peer owner "+field(e.PeerLogin))
	}
	parts = append(parts, string(e.TrustClassification), e.Timestamp.UTC().Format(time.RFC3339))
	return strings.Join(parts, " · ")
}

type loginDetails struct {
	server         string
	username       string
	accessMethod   string
	authMethod     string
	sourceIP       string
	classification string
	severity       string
	timestamp      string
	tailscaleUser  string
	deviceHostname string
	peerLogin      string
	deviceID       string
}

func details(e events.Event) loginDetails {
	var timestamp string
	if !e.Timestamp.IsZero() {
		timestamp = e.Timestamp.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	sourceIP := ""
	if e.SourceIP.IsValid() {
		sourceIP = e.SourceIP.String()
	}
	return loginDetails{
		server:         field(e.Server),
		username:       field(e.SSHUsername),
		accessMethod:   accessMethod(e),
		authMethod:     field(e.AuthMethod),
		sourceIP:       sourceIP,
		classification: field(string(e.TrustClassification)),
		severity:       field(string(e.Severity)),
		timestamp:      timestamp,
		tailscaleUser:  field(e.TailscaleUserIdentity),
		deviceHostname: field(e.DeviceHostname),
		peerLogin:      field(e.PeerLogin),
		deviceID:       fullDeviceID(e.TailscaleDeviceID),
	}
}

func isUntrustedTailnet(e events.Event) bool {
	return e.TrustClassification == events.UntrustedTailnet &&
		e.SSHServer == events.OpenSSH
}

func humanClassification(class events.TrustClassification) string {
	switch class {
	case events.Trusted:
		return "Trusted"
	case events.UntrustedTailnet:
		return "Recognized · Not trusted"
	case events.External:
		return "External"
	default:
		return "Unknown"
	}
}

func fullDeviceID(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return ' '
		}
		return r
	}, strings.TrimSpace(value))
}

// Keep externally supplied fields on one line in plain-text alerts, including
// WhatsApp template parameters. The structured event retains the original values.
func field(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return ' '
		}
		return r
	}, value)
	runes := []rune(strings.Join(strings.Fields(value), " "))
	if len(runes) > 96 {
		return string(runes[:95]) + "…"
	}
	return string(runes)
}
