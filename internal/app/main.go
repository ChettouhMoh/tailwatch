package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"time"

	"tailwatch/internal/config"
	"tailwatch/internal/events"
	"tailwatch/internal/monitor"
	"tailwatch/internal/source"
	"tailwatch/internal/store"
	"tailwatch/internal/tailscale"
)

type App struct {
	cfg       *config.Config
	logger    *slog.Logger
	resolve   func(context.Context, netip.Addr) (*tailscale.Device, error)
	notify    func(context.Context, events.Event) error
	persist   func(context.Context, events.Event) error
	deliveryW *store.DestinationDeliveryWorker
	db        *sql.DB
}

// SetPersist registers an optional history sink invoked after an event is
// delivered. It is nil-safe so the streaming engine works without storage.
func (a *App) SetPersist(fn func(context.Context, events.Event) error) { a.persist = fn }

// SetDB sets the database for the app (used for the new delivery worker).
func (a *App) SetDB(db *sql.DB) { a.db = db }

// StartDeliveryWorker starts the background delivery worker.
func (a *App) StartDeliveryWorker(ctx context.Context, sender interface {
	SendDestination(context.Context, string, events.Event) error
}, logger *slog.Logger) {
	if a.db != nil {
		a.deliveryW = store.NewDestinationDeliveryWorker(a.db, sender.SendDestination, logger)
		a.deliveryW.Start(ctx)
	}
}

// StopDeliveryWorker stops the background delivery worker.
func (a *App) StopDeliveryWorker() {
	if a.deliveryW != nil {
		a.deliveryW.Stop()
	}
}

func New(cfg *config.Config, logger *slog.Logger, send func(context.Context, events.Event) error) *App {
	resolver := tailscale.NewResolver(
		cfg.Tailscale.Binary,
		time.Duration(cfg.Tailscale.LookupTimeoutSeconds)*time.Second,
		time.Duration(cfg.Monitor.IdentityCacheSeconds)*time.Second,
	)
	return &App{cfg: cfg, logger: logger, resolve: resolver.Resolve, notify: send}
}

func (a *App) event(ctx context.Context, session events.Session) (events.Event, error) {
	var device *tailscale.Device
	if session.SourceIP.IsValid() && (session.SSHServer != events.OpenSSH || monitor.IsTailnetAddress(session.SourceIP)) {
		var err error
		device, err = a.resolve(ctx, session.SourceIP)
		if err != nil && ctx.Err() == nil {
			a.logger.Warn("identity lookup failed", "session", session.ID, "ip", session.SourceIP.String(), "error", err)
			device = nil
		}
	}
	if err := ctx.Err(); err != nil {
		return events.Event{}, err
	}
	switch session.SSHServer {
	case events.TailscaleSSH:
		session.Transport = "tailscale"
	case events.OpenSSH:
		if device != nil {
			session.Transport = "tailscale"
		} else if session.SourceIP.IsValid() && !monitor.IsTailnetAddress(session.SourceIP) {
			session.Transport = "direct"
		} else {
			session.Transport = "unknown"
		}
	}
	event := events.Event{Session: session, EventType: "SSH_SESSION_STARTED", Decision: monitor.Classify(a.cfg, session, device)}
	if device != nil && (session.SSHServer == events.OpenSSH || device.LoginName == "" || device.LoginName == session.TailscaleUserIdentity) {
		event.DeviceHostname = device.Hostname
		event.TailscaleDeviceID = device.ID
		if session.SSHServer == events.OpenSSH && !device.Tagged {
			event.PeerLogin = device.LoginName
		}
	}
	return event, nil
}

func authenticationAttemptForEvent(event events.Event) store.AuthenticationAttempt {
	transport := event.Transport
	if transport == "" {
		transport = "unknown"
	}
	return store.AuthenticationAttempt{
		ID: event.ID, TS: event.Timestamp, Server: event.Server,
		SSHServer: string(event.SSHServer), Transport: transport,
		Outcome: "SUCCESS", Username: event.SSHUsername,
		SourceIP: func() string {
			if event.SourceIP.IsValid() {
				return event.SourceIP.String()
			}
			return ""
		}(),
		AuthMethod: event.AuthMethod, TailscaleLogin: event.TailscaleUserIdentity,
		DeviceHostname: event.DeviceHostname, DeviceID: event.TailscaleDeviceID,
		Collector: string(event.SSHServer),
		Reason:    event.Reason,
	}
}

func authenticationAttemptPointer(attempt store.AuthenticationAttempt) *store.AuthenticationAttempt {
	return &attempt
}

// finishPending advances the cursor after the event has been persisted to the outbox.
// For replay mode (no persist), it sends directly to the notify function for local output.
// For live mode, the DeliveryWorker handles remote delivery via the outbox.
func (a *App) finishPending(ctx context.Context, s *checkpoint, path string) error {
	pending := s.Pending
	s.Cursor = pending.Cursor
	s.remember(pending.Event.ID)
	s.Pending = nil
	// For replay mode (no persist), send directly to notify for local output.
	// For live mode, the DeliveryWorker handles remote delivery via the outbox.
	if a.persist == nil {
		if err := a.notify(ctx, pending.Event); err != nil {
			return fmt.Errorf("deliver session %s: %w", pending.Event.ID, err)
		}
	} else if a.persist != nil {
		if err := a.persist(ctx, pending.Event); err != nil {
			return fmt.Errorf("persist event %s: %w", pending.Event.ID, err)
		}
	}
	if path != "" {
		return s.save(path)
	}
	return nil
}

type stream struct {
	app            *App
	state          *checkpoint
	statePath      string
	checkpointKind string
	recordParser   *source.SessionParser
	lastSave       time.Time
	delivered      int
	malformed      int
}

func (s *stream) handle(ctx context.Context, record source.Record) error {
	if s.checkpointKind == "" {
		s.checkpointKind = CheckpointJournal
	}
	if s.statePath != "" && record.Cursor == "" {
		return errors.New("journal entry has no cursor")
	}
	if s.recordParser == nil {
		s.recordParser = source.NewSessionParser(
			source.SessionParserState{
				InvocationID:     s.state.TailscaleInvocationID,
				SessionLogFormat: s.state.TailscaleSessionLogFormat,
				PendingSessions:  s.state.TailscalePendingSessions,
			},
		)
	}
	session, attempt, err := s.recordParser.Process(record)
	parserState := s.recordParser.State()
	s.state.TailscaleInvocationID = parserState.InvocationID
	s.state.TailscaleSessionLogFormat = parserState.SessionLogFormat
	s.state.TailscalePendingSessions = parserState.PendingSessions
	attemptErr := err
	if attemptErr != nil {
		s.malformed++
		s.app.logger.Warn("skipping malformed SSH authentication record", "error", attemptErr, "cursor", record.Cursor)
	}
	if attempt != nil && s.app.db != nil {
		next := *s.state
		next.Cursor = record.Cursor
		next.Recent = append([]string(nil), s.state.Recent...)
		serialized, err := marshalCheckpoint(&next)
		if err != nil {
			return fmt.Errorf("serialize authentication checkpoint: %w", err)
		}
		stored, err := store.AppendAuthenticationAttemptTx(ctx, s.app.db, store.AuthenticationAttemptTx{
			Attempt: store.AuthenticationAttempt{
				ID: attempt.ID, TS: attempt.Timestamp, Server: attempt.Server,
				SSHServer: string(attempt.SSHServer), Transport: attempt.Transport,
				Outcome: attempt.Outcome, Username: attempt.Username,
				SourceIP: func() string {
					if attempt.SourceIP.IsValid() {
						return attempt.SourceIP.String()
					}
					return ""
				}(), AuthMethod: attempt.AuthMethod,
				TailscaleLogin: attempt.TailscaleLogin, Reason: attempt.Reason,
				Collector: attempt.Collector, Raw: attempt.Raw,
			},
			CheckpointKind: s.checkpointKind,
			Checkpoint:     serialized,
		})
		if err != nil {
			return fmt.Errorf("persist authentication attempt: %w", err)
		}
		s.state.Cursor = next.Cursor
		s.state.Recent = next.Recent
		s.lastSave = time.Now()
		if stored {
			s.app.logger.Debug("recorded SSH authentication attempt", "attempt", attempt.ID, "outcome", attempt.Outcome)
		}
	}
	if err != nil {
		s.malformed++
		s.app.logger.Warn("skipping malformed SSH login record", "error", err, "cursor", record.Cursor)
	}
	if session == nil || slices.Contains(s.state.Recent, session.ID) {
		// Limit writes for ordinary daemon chatter. Re-reading these entries is harmless.
		if s.app.db != nil && time.Since(s.lastSave) >= time.Minute {
			next := *s.state
			next.Cursor = record.Cursor
			serialized, err := marshalCheckpoint(&next)
			if err != nil {
				return fmt.Errorf("serialize journal checkpoint: %w", err)
			}
			if err := store.PutCheckpoint(ctx, s.app.db, s.checkpointKind, serialized); err != nil {
				return fmt.Errorf("checkpoint journal cursor: %w", err)
			}
			s.state.Cursor = record.Cursor
			s.lastSave = time.Now()
			return nil
		}
		if s.app.db == nil && s.statePath != "" && time.Since(s.lastSave) >= time.Minute {
			s.lastSave = time.Now()
			s.state.Cursor = record.Cursor
			return s.state.save(s.statePath)
		}
		return nil
	}
	event, err := s.app.event(ctx, *session)
	if err != nil {
		return err
	}
	if s.app.persist != nil {
		ev := store.FromEvent(event)
		next := *s.state
		next.Cursor = record.Cursor
		next.Recent = append([]string(nil), s.state.Recent...)
		next.Pending = nil
		next.remember(event.ID)
		serialized, err := marshalCheckpoint(&next)
		if err != nil {
			return fmt.Errorf("serialize journal checkpoint: %w", err)
		}
		if _, err := store.Append(ctx, s.app.db, store.AppendTx{
			Event: ev, Authentication: authenticationAttemptPointer(authenticationAttemptForEvent(event)),
			CheckpointKind: s.checkpointKind, Checkpoint: serialized,
		}); err != nil {
			return fmt.Errorf("append event: %w", err)
		}
		s.state.Cursor = next.Cursor
		s.state.Recent = next.Recent
		s.state.Pending = nil
		s.delivered++
		s.lastSave = time.Now()
		s.app.logger.Debug("processed SSH session", "session", event.ID, "classification", event.TrustClassification)
		return nil
	}
	s.state.Pending = &pendingEvent{Cursor: record.Cursor, Event: event}
	if s.statePath != "" {
		if err := s.state.save(s.statePath); err != nil {
			return fmt.Errorf("save undelivered event: %w", err)
		}
	}
	if err := s.app.finishPending(ctx, s.state, s.statePath); err != nil {
		return err
	}
	s.delivered++
	s.lastSave = time.Now()
	s.app.logger.Debug("processed SSH session", "session", event.ID, "classification", event.TrustClassification)
	return nil
}

func (a *App) Replay(ctx context.Context, reader io.Reader) error {
	stream := stream{app: a, state: &checkpoint{}}
	err := source.Read(ctx, reader, func(r source.Record) error { return stream.handle(ctx, r) })
	a.logger.Info("journal replay finished", "sessions", stream.delivered, "malformed", stream.malformed)
	return err
}

// handleRecord processes a single source record and persists the resulting event.
// This is used by both journal and audit file collectors.
func (a *App) HandleRecord(ctx context.Context, record source.Record) error {
	attempt, attemptErr := record.AuthenticationAttempt()
	if attemptErr == nil && attempt != nil && a.db != nil {
		_, err := store.AppendAuthenticationAttempt(ctx, a.db, store.AuthenticationAttempt{
			ID: attempt.ID, TS: attempt.Timestamp, Server: attempt.Server,
			SSHServer: string(attempt.SSHServer), Transport: attempt.Transport,
			Outcome: attempt.Outcome, Username: attempt.Username,
			SourceIP: func() string {
				if attempt.SourceIP.IsValid() {
					return attempt.SourceIP.String()
				}
				return ""
			}(), AuthMethod: attempt.AuthMethod,
			TailscaleLogin: attempt.TailscaleLogin, Reason: attempt.Reason,
			Collector: attempt.Collector, Raw: attempt.Raw,
		})
		if err != nil {
			return fmt.Errorf("persist authentication attempt: %w", err)
		}
	}
	session, err := record.Session()
	if err != nil {
		a.logger.Warn("skipping malformed SSH login record", "error", err, "cursor", record.Cursor)
		return nil
	}
	if session == nil {
		return nil
	}
	event, err := a.event(ctx, *session)
	if err != nil {
		return err
	}
	// Persist the event atomically with outbox entry and checkpoint
	if a.persist != nil {
		ev := store.FromEvent(event)
		if _, err := store.Append(ctx, a.db, store.AppendTx{
			Event:          ev,
			Authentication: authenticationAttemptPointer(authenticationAttemptForEvent(event)),
			CheckpointKind: CheckpointAuditFile,
		}); err != nil {
			return fmt.Errorf("append event: %w", err)
		}
	}
	// For live mode, the DeliveryWorker handles remote delivery via the outbox.
	// For replay mode (no persist), send directly to notify for local output.
	if a.persist == nil {
		if err := a.notify(ctx, event); err != nil {
			return err
		}
	}
	return nil
}

// ReplayWithNotify replays the journal and sends events to the provided notify function.
// This is used for replay mode where events should be printed to stdout but not sent remotely.
func (a *App) ReplayWithNotify(ctx context.Context, reader io.Reader, notify func(context.Context, events.Event) error) error {
	oldNotify := a.notify
	a.notify = notify
	defer func() { a.notify = oldNotify }()
	return a.Replay(ctx, reader)
}

func (a *App) Follow(ctx context.Context, statePath string, stderr io.Writer) error {
	return a.followWith(ctx, statePath, stderr, CheckpointJournal, true, source.Follow)
}

// FollowMode tails the journal for a specific SSH monitoring mode.
func (a *App) FollowMode(ctx context.Context, mode source.Mode, sub source.TailscaleSubSource, statePath string, stderr io.Writer) error {
	checkpointKind := CheckpointOpenSSH
	if mode == source.ModeTailscale {
		checkpointKind = CheckpointTailscale
	}
	return a.followWith(ctx, statePath, stderr, checkpointKind, true, func(ctx context.Context, since int64, cursor string, stderr io.Writer, handle func(source.Record) error) error {
		return source.FollowMode(ctx, mode, sub, since, cursor, stderr, handle)
	})
}

func (a *App) FollowModeWithStartup(ctx context.Context, mode source.Mode, sub source.TailscaleSubSource, statePath string, stderr io.Writer, started func()) error {
	checkpointKind := CheckpointOpenSSH
	if mode == source.ModeTailscale {
		checkpointKind = CheckpointTailscale
	}
	return a.followWith(ctx, statePath, stderr, checkpointKind, true, func(ctx context.Context, since int64, cursor string, stderr io.Writer, handle func(source.Record) error) error {
		return source.FollowModeWithStartup(ctx, mode, sub, since, cursor, stderr, started, handle)
	})
}

func (a *App) FollowModeWithStartupIndependent(ctx context.Context, mode source.Mode, sub source.TailscaleSubSource, statePath string, stderr io.Writer, started func()) error {
	checkpointKind := CheckpointOpenSSH
	if mode == source.ModeTailscale {
		checkpointKind = CheckpointTailscale
	}
	return a.followWith(ctx, statePath, stderr, checkpointKind, false, func(ctx context.Context, since int64, cursor string, stderr io.Writer, handle func(source.Record) error) error {
		return source.FollowModeWithStartup(ctx, mode, sub, since, cursor, stderr, started, handle)
	})
}

func (a *App) followWith(ctx context.Context, statePath string, stderr io.Writer, checkpointKind string, allowLegacy bool, follow func(context.Context, int64, string, io.Writer, func(source.Record) error) error) error {
	if statePath == "" {
		return errors.New("live monitoring requires a state file")
	}
	lock, err := lockJournal(statePath)
	if err != nil {
		return err
	}
	defer lock.Close()
	var state *checkpoint
	if a.db != nil {
		state, err = loadOrMigrateSQLiteJournalKey(ctx, a.db, statePath, checkpointKind, allowLegacy)
		if err != nil {
			return err
		}
	} else {
		state, err = loadCheckpoint(statePath)
		if err != nil {
			return fmt.Errorf("open journal state: %w", err)
		}
		if state.Pending != nil {
			if err := a.finishPending(ctx, state, statePath); err != nil {
				return err
			}
		}
	}
	a.logger.Info("watching the journal for SSH logins", "state", statePath, "resuming", state.Cursor != "")
	stream := stream{app: a, state: state, statePath: statePath, checkpointKind: checkpointKind, lastSave: time.Now()}
	return follow(ctx, state.Since, state.Cursor, stderr, func(r source.Record) error { return stream.handle(ctx, r) })
}

func loadOrMigrateSQLiteJournal(ctx context.Context, db *sql.DB, statePath string) (*checkpoint, error) {
	return loadOrMigrateSQLiteJournalKey(ctx, db, statePath, CheckpointJournal, true)
}

func MigrateLegacyCollectorCheckpoint(ctx context.Context, db *sql.DB, currentMode string) (string, error) {
	raw, ok, err := store.GetCheckpoint(ctx, db, CheckpointJournal)
	if err != nil {
		return "", err
	}
	if !ok {
		return "legacy-checkpoint-not-found", nil
	}
	for _, key := range []string{CheckpointOpenSSH, CheckpointTailscale} {
		if _, exists, err := store.GetCheckpoint(ctx, db, key); err != nil {
			return "", err
		} else if exists {
			return "namespaced-checkpoint-already-migrated", nil
		}
	}
	healthRaw, hasHealth, err := store.GetHealth(ctx, db)
	if err != nil {
		return "", err
	}
	owner := ""
	if hasHealth {
		var health source.Health
		if json.Unmarshal([]byte(healthRaw), &health) == nil {
			switch health.Mode {
			case source.ModeOpenSSH:
				owner = CheckpointOpenSSH
			case source.ModeTailscale:
				owner = CheckpointTailscale
			}
		}
		if owner == "" && currentMode == "openssh" {
			owner = CheckpointOpenSSH
		}
		if owner == "" && currentMode == "tailscale" {
			owner = CheckpointTailscale
		}
	}
	if owner == "" {
		return "legacy-checkpoint-owner-unknown", errors.New("legacy journal checkpoint owner could not be determined; migration skipped")
	}
	if !json.Valid([]byte(raw)) {
		return "legacy-checkpoint-invalid", errors.New("legacy journal checkpoint is invalid")
	}
	if err := store.PutCheckpoint(ctx, db, owner, raw); err != nil {
		return "", fmt.Errorf("write migrated collector checkpoint: %w", err)
	}
	_, exists, err := store.GetCheckpoint(ctx, db, owner)
	if err != nil || !exists {
		return "", errors.New("validate migrated collector checkpoint")
	}
	return owner, nil
}

func loadOrMigrateSQLiteJournalKey(ctx context.Context, db *sql.DB, statePath string, checkpointKind string, allowLegacy bool) (*checkpoint, error) {
	raw, ok, err := store.GetCheckpoint(ctx, db, checkpointKind)
	if err != nil {
		return nil, fmt.Errorf("load SQLite journal checkpoint: %w", err)
	}
	if ok {
		state, err := decodeCheckpoint(raw)
		if err == nil {
			return state, nil
		}
		// A raw cursor is from the pre-v4 implementation. The legacy JSON
		// file carries Since/Recent/Pending, so it is the only safe migration source.
		trimmed := raw
		if len(trimmed) >= 1 && trimmed[0] == '{' {
			return nil, err
		}
		legacy, migrationErr := loadStrictLegacyJournalMigration(statePath)
		if migrationErr != nil {
			return nil, fmt.Errorf("cannot migrate legacy SQLite journal cursor %q: %w", raw, migrationErr)
		}
		if legacy.Pending != nil {
			next := *legacy
			next.Cursor = legacy.Pending.Cursor
			next.Recent = append([]string(nil), legacy.Recent...)
			next.remember(legacy.Pending.Event.ID)
			next.Pending = nil
			serialized, marshalErr := marshalCheckpoint(&next)
			if marshalErr != nil {
				return nil, fmt.Errorf("serialize migrated legacy SQLite checkpoint: %w", marshalErr)
			}
			ev := store.FromEvent(legacy.Pending.Event)
			if _, appendErr := store.Append(ctx, db, store.AppendTx{
				Event: ev, CheckpointKind: checkpointKind, Checkpoint: serialized,
			}); appendErr != nil {
				return nil, fmt.Errorf("migrate legacy SQLite cursor and pending event: %w", appendErr)
			}
			return &next, nil
		}
		serialized, marshalErr := marshalCheckpoint(legacy)
		if marshalErr != nil {
			return nil, fmt.Errorf("serialize migrated legacy SQLite checkpoint: %w", marshalErr)
		}
		if putErr := store.PutCheckpoint(ctx, db, checkpointKind, serialized); putErr != nil {
			return nil, fmt.Errorf("persist migrated legacy SQLite checkpoint: %w", putErr)
		}
		return legacy, nil
	}

	if !allowLegacy {
		state := &checkpoint{Since: time.Now().Unix()}
		serialized, err := marshalCheckpoint(state)
		if err != nil {
			return nil, err
		}
		if err := store.PutCheckpoint(ctx, db, checkpointKind, serialized); err != nil {
			return nil, err
		}
		return state, nil
	}
	state, err := loadLegacyJournalMigration(statePath)
	if err != nil {
		return nil, err
	}
	if state.Pending != nil {
		next := *state
		next.Cursor = state.Pending.Cursor
		next.Recent = append([]string(nil), state.Recent...)
		next.remember(state.Pending.Event.ID)
		next.Pending = nil
		serialized, err := marshalCheckpoint(&next)
		if err != nil {
			return nil, fmt.Errorf("serialize migrated journal checkpoint: %w", err)
		}
		ev := store.FromEvent(state.Pending.Event)
		if _, err := store.Append(ctx, db, store.AppendTx{
			Event: ev, CheckpointKind: checkpointKind, Checkpoint: serialized,
		}); err != nil {
			return nil, fmt.Errorf("migrate pending journal event: %w", err)
		}
		return &next, nil
	}
	serialized, err := marshalCheckpoint(state)
	if err != nil {
		return nil, fmt.Errorf("serialize journal checkpoint: %w", err)
	}
	if err := store.PutCheckpoint(ctx, db, checkpointKind, serialized); err != nil {
		return nil, fmt.Errorf("persist initial journal checkpoint: %w", err)
	}
	return state, nil
}

func loadLegacyJournalMigration(statePath string) (*checkpoint, error) {
	data, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return &checkpoint{Since: time.Now().Unix()}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read legacy journal checkpoint: %w", err)
	}
	var state checkpoint
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("read legacy journal checkpoint: %w", err)
	}
	if err := validateCheckpointState(&state); err != nil {
		return nil, err
	}
	return &state, nil
}

func loadStrictLegacyJournalMigration(statePath string) (*checkpoint, error) {
	data, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("legacy JSON journal state is missing; cannot safely migrate raw SQLite cursor")
	}
	if err != nil {
		return nil, fmt.Errorf("read legacy JSON journal state: %w", err)
	}
	var state checkpoint
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("read legacy JSON journal state: %w", err)
	}
	if err := validateCheckpointState(&state); err != nil {
		return nil, fmt.Errorf("invalid legacy JSON journal state: %w", err)
	}
	return &state, nil
}
