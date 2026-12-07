package store

import (
	"net/netip"
	"time"

	"tailwatch/internal/events"
)

// FromEvent flattens a normalized runtime event into its stored form.
func FromEvent(e events.Event) Event {
	srcIP := ""
	if e.SourceIP.IsValid() {
		srcIP = e.SourceIP.String()
	}
	return Event{
		ID:             e.ID,
		TS:             e.Timestamp.UTC(),
		Server:         e.Server,
		SSHServer:      string(e.SSHServer),
		SSHUsername:    e.SSHUsername,
		SourceIP:       srcIP,
		AuthMethod:     e.AuthMethod,
		DeviceHostname: e.DeviceHostname,
		DeviceID:       e.TailscaleDeviceID,
		TailscaleLogin: e.TailscaleUserIdentity,
		PeerLogin:      e.PeerLogin,
		Classification: string(e.TrustClassification),
		Severity:       string(e.Severity),
		Reason:         e.Reason,
		SourceKind:     string(e.SSHServer),
	}
}

// ToNotifierEvent converts a stored event to an events.Event for notification delivery.
func ToNotifierEvent(e Event) events.Event {
	var ip netip.Addr
	if e.SourceIP != "" {
		ip, _ = netip.ParseAddr(e.SourceIP)
	}
	return events.Event{
		Session: events.Session{
			ID: e.ID, Timestamp: e.TS, Server: e.Server,
			SSHServer: events.SSHServer(e.SSHServer), SSHUsername: e.SSHUsername,
			SourceIP: ip, AuthMethod: e.AuthMethod,
			TailscaleUserIdentity: e.TailscaleLogin,
		},
		Decision: events.Decision{
			TrustClassification: events.TrustClassification(e.Classification),
			Severity:            events.Severity(e.Severity), Reason: e.Reason,
		},
		EventType:         "SSH_SESSION_STARTED",
		DeviceHostname:    e.DeviceHostname,
		TailscaleDeviceID: e.DeviceID,
		PeerLogin:         e.PeerLogin,
	}
}

// TimePtr is a small helper for building filters.
func TimePtr(t time.Time) *time.Time { return &t }
