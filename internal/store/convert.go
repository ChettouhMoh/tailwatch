package store

import (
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

// TimePtr is a small helper for building filters.
func TimePtr(t time.Time) *time.Time { return &t }
