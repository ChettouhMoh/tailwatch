package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"tailwatch/internal/app"
	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/dashboard"
	"tailwatch/internal/events"
	"tailwatch/internal/notifier"
	"tailwatch/internal/setup"
	"tailwatch/internal/source"
	"tailwatch/internal/store"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "tailwatch:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "setup":
			return runSetup(ctx, args[1:], stdout, stderr)
		case "admin":
			return runAdmin(ctx, args[1:], stdout, stderr)
		}
	}

	flags := flag.NewFlagSet("tailwatch", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "config.json", "Path to the JSON configuration")
	channelPath := flags.String("channel", "", "Path to the private notification channel configuration")
	bootstrapPath := flags.String("bootstrap", "", "Path to the one-time bootstrap credential")
	check := flags.Bool("check", false, "Validate settings and credential format, then exit")
	state := flags.String("state", "tailwatch-state.json", "Path to the live journal checkpoint")
	dbPath := flags.String("db", "", "Path to the SQLite database (default: alongside -state)")
	replay := flags.String("replay", "", "Read a journal JSON-lines file once and print events to stdout")
	verbose := flags.Bool("verbose", false, "Enable debug logging on stderr")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *check && *replay != "" {
		return errors.New("-check and -replay must be used separately")
	}
	cfg, err := config.LoadWithChannel(*configPath, *channelPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level}))

	if *check {
		if _, err := notifier.Remote(cfg.Notification); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Configuration valid (%s).\n", cfg.Notification.Provider)
		return nil
	}

	if *replay != "" {
		// Replay prints locally and never contacts a remote provider.
		daemon := app.New(cfg, logger, notifier.NewOutput(stdout, nil).Send)
		f, err := os.Open(*replay)
		if err != nil {
			return err
		}
		defer f.Close()
		return daemon.ReplayWithNotify(ctx, f, notifier.NewOutput(stdout, nil).Send)
	}

	dbFile := *dbPath
	if dbFile == "" {
		dbFile = filepath.Join(filepath.Dir(*state), "tailwatch.db")
	}
	return serve(ctx, cfg, dbFile, *bootstrapPath, *state, stdout, stderr, logger)
}

func runSetup(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "/etc/tailwatch/config.json", "Path to the JSON configuration")
	bootstrapPath := flags.String("bootstrap", "/etc/tailwatch/bootstrap.json", "Path to the bootstrap credential")
	stateDir := flags.String("state-dir", "/var/lib/tailwatch", "Service state directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	return setup.Run(ctx, setup.Options{
		ConfigPath:    *configPath,
		BootstrapPath: *bootstrapPath,
		StateDir:      *stateDir,
		Streams:       setup.Streams{In: os.Stdin, Out: stdout, Err: stderr, Interactive: true},
		Restart: func(ctx context.Context) error {
			if out, err := runCommand("systemctl", "restart", "tailwatch"); err != nil {
				return fmt.Errorf("systemctl restart tailwatch: %s", strings.TrimSpace(out))
			}
			return nil
		},
	})
}

func runAdmin(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "reset-password" {
		return errors.New("usage: tailwatch admin reset-password")
	}
	flags := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dbPath := flags.String("db", "/var/lib/tailwatch/tailwatch.db", "Path to the SQLite database")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	db, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	fmt.Fprint(stdout, "New dashboard administrator password: ")
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(stdout)
	if err != nil {
		return err
	}
	if len(pw) < 12 {
		return errors.New("password must be at least 12 characters")
	}
	hash, err := crypto.HashPassword(string(pw))
	if err != nil {
		return err
	}
	if err := store.UpdatePassword(ctx, db, hash); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Password updated.")
	return nil
}

func startRetentionMaintenance(ctx context.Context, db *sql.DB, days int, logger *slog.Logger) func() {
	prune := func() {
		cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
		if _, err := store.PruneEvents(ctx, db, cutoff); err != nil {
			logger.Error("event retention pruning failed", "error", err)
		}
		if _, err := store.PruneAuthenticationAttempts(ctx, db, cutoff); err != nil {
			logger.Error("authentication retention pruning failed", "error", err)
		}
	}
	prune()
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				prune()
			}
		}
	}()
	return func() {
		select {
		case <-done:
		default:
		}
	}
}

// serve runs the collector and the embedded dashboard together.
func serve(ctx context.Context, cfg *config.Config, dbFile, bootstrapPath, statePath string, stdout, stderr io.Writer, logger *slog.Logger) error {
	db, err := store.Open(dbFile)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	if migrationResult, err := app.MigrateLegacyCollectorCheckpoint(ctx, db, cfg.Monitor.Mode); err != nil {
		return fmt.Errorf("migrate legacy collector checkpoint: %w", err)
	} else if migrationResult != "legacy-checkpoint-not-found" &&
		migrationResult != "namespaced-checkpoint-already-migrated" &&
		migrationResult != "legacy-checkpoint-owner-unknown" {
		logger.Info("migrated legacy journal checkpoint", "collector_checkpoint", migrationResult)
	}
	if cfg.Monitor.EventRetentionDays > 0 {
		stopRetention := startRetentionMaintenance(ctx, db, cfg.Monitor.EventRetentionDays, logger)
		defer stopRetention()
	}

	boot, _, err := store.ReadBootstrap(bootstrapPath)
	if err != nil {
		return fmt.Errorf("load bootstrap credential: %w", err)
	}
	if err := store.Provision(ctx, db, filepath.Dir(dbFile), boot); err != nil {
		return fmt.Errorf("provision: %w", err)
	}
	master, err := store.LoadMasterKey(filepath.Dir(dbFile))
	if err != nil {
		return fmt.Errorf("master key: %w", err)
	}

	trust, err := store.LoadTrustConfig(ctx, db, store.TrustConfig{
		TrustedUsers:     cfg.TrustedUsers,
		TrustedDeviceIDs: cfg.TrustedDeviceIDs,
		TrustedIPs:       cfg.TrustedIPs,
	})
	if err != nil {
		return fmt.Errorf("load trust configuration: %w", err)
	}
	cfg.UpdateTrust(trust.TrustedUsers, trust.TrustedDeviceIDs, trust.TrustedIPs)

	if err := maybeMigrateNotification(ctx, db, master, cfg); err != nil {
		return fmt.Errorf("migrate notification configuration: %w", err)
	}

	// Create shared SenderManager for both DeliveryWorker and Dashboard
	senderMgr := notifier.NewSenderManager(db, master, cfg)
	if err := senderMgr.Reload(ctx); err != nil {
		return fmt.Errorf("load notification sender: %w", err)
	}

	daemon := app.New(cfg, logger, notifier.NewOutput(stdout, nil).Send)
	daemon.SetDB(db)
	daemon.SetPersist(persistFunc(db))

	// DeliveryWorker handles remote delivery with retry/backoff using the shared manager
	daemon.StartDeliveryWorker(ctx, senderMgr, logger)
	defer daemon.StopDeliveryWorker()

	srv, err := dashboard.New(dashboard.Options{
		DB: db, MasterKey: master, Config: cfg, Logger: logger,
		Send: senderMgr, Secure: cfg.Dashboard.Bind == "https",
	})
	if err != nil {
		return err
	}
	httpSrv, err := startHTTP(cfg, srv.Handler())
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		httpSrv.Shutdown(shutdownCtx)
	}()

	mode := source.ModeOpenSSH
	sub := source.SubAudit
	auditSource := source.AuditSourceJournal
	if cfg.Monitor.Mode == "tailscale" {
		mode = source.ModeTailscale
		_, sub, auditSource = source.Detect(ctx, mode, cfg.Tailscale.Binary)
	}
	logger.Info("tailwatch started", "mode", mode, "sub", sub, "audit_source", auditSource, "dashboard", cfg.Dashboard.Bind, "db", dbFile)

	var auditFileReader *source.AuditFileReader

	// Select and start the appropriate collector based on the detected source
	switch {
	case cfg.Monitor.Mode == "both":
		_, tailscaleSub, tailscaleAuditSource := source.Detect(ctx, source.ModeTailscale, cfg.Tailscale.Binary)
		logger.Info("starting concurrent OpenSSH and Tailscale SSH collectors")
		return runBothCollectors(ctx, db, daemon, logger, cfg, statePath, stderr, tailscaleSub, tailscaleAuditSource)
	case mode == source.ModeTailscale && auditSource == source.AuditSourceFile:
		// Tailscale SSH with audit file source - start AuditFileReader only
		logger.Info("starting audit file reader", "path", "/var/log/audit/audit.log")
		auditFileReader = source.NewAuditFileReader("/var/log/audit/audit.log", db, logger)
		recordCollectorHealth(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
			"tailscale_audit_file", "starting", "starting", "")
		if err := auditFileReader.Start(ctx, func(r source.Record) error { return daemon.HandleRecord(ctx, r) }); err != nil {
			recordCollectorHealth(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
				"tailscale_audit_file", "failed", "error", err.Error())
			return fmt.Errorf("failed to start audit file reader: %w", err)
		}
		recordCollectorHealth(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
			"tailscale_audit_file", "success", "running", "")
		state := newCollectorHealthState("success", "running", "")
		healthLoopStop := startHealthLoop(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
			"tailscale_audit_file", state, func() (string, string) {
				return auditFileReader.RuntimeHealth()
			})
		// Keep the service alive while the audit file reader runs
		<-ctx.Done()
		if auditFileReader != nil {
			auditFileReader.Stop()
		}
		runtime, lastError := auditFileReader.RuntimeHealth()
		state.setRuntime(runtime, lastError)
		healthLoopStop()
		finalCtx, finalCancel := context.WithTimeout(context.Background(), 5*time.Second)
		recordCollectorHealth(finalCtx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
			"tailscale_audit_file", "success", runtime, lastError)
		finalCancel()
		return ctx.Err()

	case mode == source.ModeTailscale && auditSource == source.AuditSourceJournal:
		// Tailscale SSH with journal audit records
		sub = source.SubAudit
		logger.Info("starting journal collector for Tailscale SSH audit records")
		return runJournalCollector(ctx, db, daemon, logger, cfg, statePath, stderr, mode, source.SubAudit, "tailscale_audit_journal")

	case mode == source.ModeTailscale && auditSource == source.AuditSourceLegacy:
		// Tailscale SSH with legacy diagnostic parser
		sub = source.SubLegacy
		logger.Info("starting journal collector for Tailscale SSH legacy diagnostics")
		return runJournalCollector(ctx, db, daemon, logger, cfg, statePath, stderr, mode, source.SubLegacy, "tailscale_legacy_journal")

	default:
		// Standard OpenSSH (Mode A and B) - use legacy journal collector
		logger.Info("starting journal collector for OpenSSH")
		return runJournalCollector(ctx, db, daemon, logger, cfg, statePath, stderr, mode, sub, "openssh_journal")
	}
}

func startHTTP(cfg *config.Config, h http.Handler) (*http.Server, error) {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	switch cfg.Dashboard.Bind {
	case "https":
		srv.Addr = fmt.Sprintf(":%d", cfg.Dashboard.Port)
		ln, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			return nil, err
		}
		go srv.ServeTLS(ln, cfg.Dashboard.TLSCert, cfg.Dashboard.TLSKey)
		return srv, nil
	case "tailscale":
		ip := tailscaleIPv4()
		if ip == "" {
			return nil, errors.New("tailscale dashboard selected but no Tailscale IPv4 address is available")
		}
		srv.Addr = net.JoinHostPort(ip, fmt.Sprint(cfg.Dashboard.Port))
	default:
		srv.Addr = fmt.Sprintf("127.0.0.1:%d", cfg.Dashboard.Port)
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return nil, err
	}
	go srv.Serve(ln)
	return srv, nil
}

func tailscaleIPv4() string {
	out, err := runCommand("tailscale", "ip", "-4")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// persistFunc enqueues the event for delivery by the DeliveryWorker.
// It does NOT mark the outbox as delivered; the DeliveryWorker does that
// only after successful remote delivery.
func persistFunc(db *sql.DB) func(context.Context, events.Event) error {
	return func(ctx context.Context, e events.Event) error {
		ev := store.FromEvent(e)
		_, err := store.Append(ctx, db, store.AppendTx{Event: ev})
		return err
	}
}

var collectorHealthMu sync.Mutex

func recordCollectorHealth(ctx context.Context, db *sql.DB, binary, mode, selected, startupState, runtimeState, lastError string) {
	collectorHealthMu.Lock()
	defer collectorHealthMu.Unlock()
	h, _, _ := source.Detect(ctx, source.Mode(mode), binary)
	h.SelectedCollector = selected
	h.CollectorStartup = startupState
	h.CollectorRuntimeState = runtimeState
	h.LastCollectorError = lastError
	if raw, ok, _ := store.GetHealth(ctx, db); ok {
		var previous source.Health
		if json.Unmarshal([]byte(raw), &previous) == nil && previous.Collectors != nil {
			h.Collectors = previous.Collectors
		}
	}
	if h.Collectors == nil {
		h.Collectors = map[string]source.CollectorHealth{}
	}
	id := selected
	switch selected {
	case "openssh_journal":
		id = "openssh"
	case "tailscale_audit_journal", "tailscale_audit_file", "tailscale_legacy_journal", "tailscale_journal":
		id = "tailscale"
	}
	h.Collectors[id] = source.CollectorHealth{
		ID: id, Source: selected, Startup: startupState, Runtime: runtimeState,
		LastError: lastError, Enabled: true,
	}
	if data, err := json.Marshal(h); err == nil {
		_ = store.PutHealth(ctx, db, string(data))
	}
}

type collectorHealthState struct {
	mu           sync.Mutex
	startupState string
	runtimeState string
	lastError    string
}

func newCollectorHealthState(startup, runtime, lastError string) *collectorHealthState {
	return &collectorHealthState{startupState: startup, runtimeState: runtime, lastError: lastError}
}

func (s *collectorHealthState) setStartup(state, runtime string) {
	s.mu.Lock()
	s.startupState = state
	s.runtimeState = runtime
	s.mu.Unlock()
}

func (s *collectorHealthState) setRuntime(runtime, lastError string) {
	s.mu.Lock()
	s.runtimeState = runtime
	s.lastError = lastError
	s.mu.Unlock()
}

func (s *collectorHealthState) snapshot() (string, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startupState, s.runtimeState, s.lastError
}

func startHealthLoop(ctx context.Context, db *sql.DB, binary, mode, selected string,
	state *collectorHealthState, runtime func() (string, string)) func() {
	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		record := func() {
			if runtime != nil {
				runtimeState, lastError := runtime()
				state.setRuntime(runtimeState, lastError)
			}
			startup, runtimeState, lastError := state.snapshot()
			recordCollectorHealth(loopCtx, db, binary, mode, selected, startup, runtimeState, lastError)
		}
		record()
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-tick.C:
				record()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func runJournalCollector(ctx context.Context, db *sql.DB, daemon *app.App, logger *slog.Logger,
	cfg *config.Config, statePath string, stderr io.Writer, mode source.Mode, sub source.TailscaleSubSource,
	selected string) error {
	_ = logger
	state := newCollectorHealthState("starting", "starting", "")
	recordCollectorHealth(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
		selected, "starting", "starting", "")
	healthLoopStop := startHealthLoop(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
		selected, state, func() (string, string) {
			_, runtime, lastError := state.snapshot()
			return runtime, lastError
		})

	started := false
	followErr := error(nil)
	if cfg.Monitor.Mode == "both" {
		followErr = daemon.FollowModeWithStartupIndependent(ctx, mode, sub, statePath, stderr, func() {
			started = true
			state.setStartup("success", "running")
		})
	} else {
		followErr = daemon.FollowModeWithStartup(ctx, mode, sub, statePath, stderr, func() {
			started = true
			state.setStartup("success", "running")
		})
	}
	err := followErr
	healthLoopStop()

	finalCtx, finalCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer finalCancel()
	startup, runtime, lastError, terminalErr := collectorTerminalState(ctx, started, err)
	state.setStartup(startup, runtime)
	state.setRuntime(runtime, lastError)
	recordCollectorHealth(finalCtx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
		selected, startup, runtime, lastError)
	if terminalErr != nil {
		return terminalErr
	}
	if err != nil {
		return fmt.Errorf("%s collector stopped: %w", selected, err)
	}
	return nil
}

func runBothCollectors(ctx context.Context, db *sql.DB, daemon *app.App, logger *slog.Logger,
	cfg *config.Config, statePath string, stderr io.Writer, tailscaleSub source.TailscaleSubSource,
	auditSource source.AuditSource) error {
	var wg sync.WaitGroup
	errCh := make(chan error, 3)
	var auditReader *source.AuditFileReader
	start := func(name, collectorStatePath, selected string, mode source.Mode, sub source.TailscaleSubSource) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := runJournalCollector(ctx, db, daemon, logger, cfg, collectorStatePath, stderr, mode, sub, selected)
			if err != nil && ctx.Err() == nil {
				logger.Error("SSH collector stopped", "collector", name, "error", err)
				errCh <- err
			}
		}()
	}
	start("openssh", statePath+".openssh", "openssh_journal", source.ModeOpenSSH, source.SubAudit)
	switch auditSource {
	case source.AuditSourceFile:
		wg.Add(1)
		go func() {
			defer wg.Done()
			auditReader = source.NewAuditFileReader("/var/log/audit/audit.log", db, logger)
			recordCollectorHealth(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
				"tailscale_audit_file", "starting", "starting", "")
			err := auditReader.Start(ctx, func(r source.Record) error { return daemon.HandleRecord(ctx, r) })
			if err != nil && ctx.Err() == nil {
				logger.Error("SSH collector stopped", "collector", "tailscale", "source", "audit_file", "error", err)
				errCh <- err
				return
			}
			if err == nil {
				recordCollectorHealth(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
					"tailscale_audit_file", "success", "running", "")
				go func() {
					for {
						select {
						case update := <-auditReader.HealthUpdates():
							runtime := update.State
							recordCollectorHealth(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
								"tailscale_audit_file", "success", runtime, update.Error)
						case <-auditReader.Done():
							return
						case <-ctx.Done():
							return
						}
					}
				}()
				<-auditReader.Done()
				if ctx.Err() == nil {
					runtime, lastError := auditReader.RuntimeHealth()
					if runtime == "error" && lastError != "" {
						errCh <- fmt.Errorf("audit-file collector stopped: %s", lastError)
					}
					recordCollectorHealth(ctx, db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
						"tailscale_audit_file", "success", runtime, lastError)
				} else {
					recordCollectorHealth(context.Background(), db, cfg.Tailscale.Binary, cfg.Monitor.Mode,
						"tailscale_audit_file", "success", "stopped", "")
				}
			}
		}()
	case source.AuditSourceLegacy:
		start("tailscale", statePath+".tailscale", "tailscale_legacy_journal", source.ModeTailscale, source.SubLegacy)
	default:
		start("tailscale", statePath+".tailscale", "tailscale_audit_journal", source.ModeTailscale, source.SubAudit)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	var unexpected error
	for {
		select {
		case <-ctx.Done():
			<-done
			return ctx.Err()
		case err := <-errCh:
			logger.Error("independent collector failure", "error", err)
			if unexpected == nil {
				unexpected = err
			}
		case <-done:
			if unexpected != nil {
				return fmt.Errorf("SSH collectors stopped: %w", unexpected)
			}
			return nil
		}
	}
}

func collectorTerminalState(ctx context.Context, started bool, err error) (startup, runtime, lastError string, terminalErr error) {
	startup = "failed"
	if started {
		startup = "success"
	}
	if ctx.Err() != nil {
		return startup, "stopped", ctx.Err().Error(), ctx.Err()
	}
	if err == nil {
		return startup, "stopped", "", nil
	}
	return startup, "error", err.Error(), err
}

func buildSender(ctx context.Context, db *sql.DB, master []byte, cfg *config.Config) notifier.Sender {
	raw, ok, _ := store.GetSetting(ctx, db, "notification_config")
	if !ok {
		sender, _ := notifier.Remote(cfg.Notification)
		return sender
	}
	var stored struct {
		Provider   string `json:"provider"`
		WebhookURL string `json:"webhook_url"`
		Credential string `json:"credential"`
		Telegram   struct {
			ChatID string `json:"chat_id"`
		} `json:"telegram"`
		WhatsApp config.WhatsAppConfig `json:"whatsapp"`
	}
	if json.Unmarshal([]byte(raw), &stored) != nil {
		sender, _ := notifier.Remote(cfg.Notification)
		return sender
	}
	nc := config.NotificationConfig{Provider: stored.Provider, WebhookURL: stored.WebhookURL}
	nc.Telegram.ChatID = stored.Telegram.ChatID
	nc.WhatsApp = stored.WhatsApp
	if stored.Credential != "" {
		secret, err := crypto.Decrypt(master, stored.Credential)
		if err != nil {
			return nil
		}
		if stored.Provider == "webhook" {
			// Webhook URL might be stored encrypted
			nc.WebhookURL = secret
		} else {
			nc = nc.WithCredential(secret)
		}
	} else if stored.Provider == "webhook" && stored.WebhookURL != "" {
		// Webhook URL might be encrypted even without a separate credential field
		if secret, err := crypto.Decrypt(master, stored.WebhookURL); err == nil {
			nc.WebhookURL = secret
		}
	}
	sender, err := notifier.Remote(nc)
	if err != nil {
		return nil
	}
	return sender
}

func runCommand(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	return string(out), err
}
