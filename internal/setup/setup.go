// Package setup implements the first-run `tailwatch setup` wizard. It creates
// the dashboard administrator, selects the SSH monitoring mode and dashboard
// network binding, then writes configuration and a one-time bootstrap credential
// for the unprivileged service. It never asks for notification credentials.
package setup

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"tailwatch/internal/config"
	"tailwatch/internal/crypto"
	"tailwatch/internal/source"
	"tailwatch/internal/store"
)

// isRoot reports whether the process may perform privileged setup. It is a
// variable so tests can override the platform check.
var isRoot = checkRoot

// Streams bundles input/output so the wizard is testable without a TTY.
type Streams struct {
	In          io.Reader
	Out         io.Writer
	Err         io.Writer
	Interactive bool
}

// Options configures a setup run.
type Options struct {
	ConfigPath    string
	BootstrapPath string
	StateDir      string
	Streams       Streams
	// ProvisioningWaitTimeout and ProvisioningPollInterval override the
	// post-restart verification timing. Zero values use production defaults.
	ProvisioningWaitTimeout  time.Duration
	ProvisioningPollInterval time.Duration
	// Detect probes the host; defaults to source.Detect when nil.
	Detect func(ctx context.Context) (source.Health, source.TailscaleSubSource, source.AuditSource)
	// Restart restarts the service; nil skips (foreground/non-systemd).
	Restart func(ctx context.Context) error
}

// ErrNotRoot is returned when setup is not run with sufficient privileges.
var ErrNotRoot = errors.New("tailwatch setup must be run as root (use sudo)")

const (
	provisioningWaitTimeout  = 2 * time.Minute
	provisioningPollInterval = 250 * time.Millisecond
)

// Run executes the wizard.
func Run(ctx context.Context, opts Options) error {
	if opts.Streams.Out == nil {
		opts.Streams.Out = os.Stdout
	}
	if opts.Streams.Err == nil {
		opts.Streams.Err = os.Stderr
	}
	r := bufio.NewReader(opts.Streams.In)

	if isRoot != nil && !isRoot() {
		return ErrNotRoot
	}

	// Reuse a pending bootstrap so retries can recover an admin created before
	// the master key was persisted. Never replace recovery credentials.
	boot, hasBootstrap, err := store.ReadBootstrap(opts.BootstrapPath)
	if err != nil {
		return fmt.Errorf("read existing bootstrap: %w", err)
	}
	if hasBootstrap {
		fmt.Fprintln(opts.Streams.Out, "Reusing the existing bootstrap credential for provisioning.")
	} else {
		boot, err = promptAdministrator(r, opts.Streams)
		if err != nil {
			return err
		}
	}

	// Step 2 — monitoring mode.
	health, sub, _ := source.Health{}, source.SubAudit, source.AuditSourceJournal
	if opts.Detect != nil {
		health, sub, _ = opts.Detect(ctx)
	} else {
		health, sub, _ = source.Detect(ctx, source.ModeOpenSSH, "tailscale")
	}
	mode, err := promptMode(r, opts.Streams, health)
	if err != nil {
		return err
	}
	_ = sub

	// Step 3 — dashboard binding.
	bind, err := promptBind(r, opts.Streams, health)
	if err != nil {
		return err
	}

	// Persist configuration, preserving any existing trust lists.
	cfg, err := loadOrInit(opts.ConfigPath)
	if err != nil {
		return err
	}
	cfg.Monitor.Mode = mode
	cfg.Dashboard.Bind = bind
	cfg.Dashboard.Port = 8080
	if err := writeJSON(opts.ConfigPath, cfg, 0644); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	// One-time bootstrap credential for the service.
	if !hasBootstrap {
		if err := writeBootstrap(opts.BootstrapPath, boot); err != nil {
			return fmt.Errorf("write bootstrap: %w", err)
		}
	}

	// Step 4 — start and verify.
	if opts.Restart != nil {
		if err := opts.Restart(ctx); err != nil {
			return fmt.Errorf("could not restart service: %w", err)
		}
		if err := waitForProvisioning(ctx, opts.StateDir,
			opts.ProvisioningWaitTimeout, opts.ProvisioningPollInterval); err != nil {
			return err
		}
		if opts.BootstrapPath != "" {
			if err := clearBootstrap(opts.BootstrapPath); err != nil {
				return fmt.Errorf("could not clear bootstrap credential: %w", err)
			}
		}
	}
	printSummary(opts.Streams.Out, mode, bind, health)
	return nil
}

func promptAdministrator(r *bufio.Reader, streams Streams) (*store.Bootstrap, error) {
	fmt.Fprintln(streams.Out, "Create the Tailwatch dashboard administrator.")
	username, err := prompt(r, streams, "Dashboard administrator username: ")
	if err != nil {
		return nil, err
	}
	if err := validateUsername(username); err != nil {
		return nil, err
	}
	password, err := promptPassword(r, streams, "Dashboard administrator password: ")
	if err != nil {
		return nil, err
	}
	confirm, err := promptPassword(r, streams, "Confirm password: ")
	if err != nil {
		return nil, err
	}
	if password != confirm {
		return nil, errors.New("passwords do not match")
	}
	if err := validatePassword(password, username); err != nil {
		return nil, err
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, err
	}
	key, err := crypto.NewMasterKey()
	if err != nil {
		return nil, err
	}
	return &store.Bootstrap{
		Username:     username,
		PasswordHash: hash,
		MasterKey:    base64.StdEncoding.EncodeToString(key),
	}, nil
}

func waitForProvisioning(ctx context.Context, stateDir string, timeoutDuration, pollInterval time.Duration) error {
	if stateDir == "" {
		return errors.New("cannot verify service provisioning: state directory is required")
	}
	if timeoutDuration <= 0 {
		timeoutDuration = provisioningWaitTimeout
	}
	if pollInterval <= 0 {
		pollInterval = provisioningPollInterval
	}
	dbPath := filepath.Join(stateDir, "tailwatch.db")
	timeout := time.NewTimer(timeoutDuration)
	defer timeout.Stop()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var lastErr error
	for {
		ready, err := store.CheckProvisioned(ctx, dbPath, stateDir)
		if err == nil && ready {
			return nil
		}
		lastErr = err

		select {
		case <-ctx.Done():
			return fmt.Errorf("service provisioning was not verified: %w", ctx.Err())
		case <-timeout.C:
			if lastErr != nil {
				return fmt.Errorf("service provisioning was not verified within %s: %w",
					timeoutDuration, lastErr)
			}
			return fmt.Errorf("service provisioning was not verified within %s: administrator or master key is not persisted",
				timeoutDuration)
		case <-ticker.C:
		}
	}
}

func writeBootstrap(path string, boot *store.Bootstrap) error {
	if err := writeJSON(path, boot, 0600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("secure bootstrap credential: %w", err)
	}
	return nil
}

func clearBootstrap(path string) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("bootstrap path is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0600); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := f.Sync(); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nil
}

func loadOrInit(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err == nil {
		return cfg, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		// Preserve a malformed file rather than silently overwriting it.
		return nil, fmt.Errorf("existing config is invalid: %w", err)
	}
	return &config.Config{}, nil
}

func prompt(r *bufio.Reader, s Streams, label string) (string, error) {
	fmt.Fprint(s.Out, label)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func promptPassword(r *bufio.Reader, s Streams, label string) (string, error) {
	fmt.Fprint(s.Out, label)
	if s.Interactive {
		f, ok := s.In.(*os.File)
		if ok && term.IsTerminal(int(f.Fd())) {
			b, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(s.Out)
			if err != nil {
				return "", err
			}
			return string(b), nil
		}
	}
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func promptMode(r *bufio.Reader, s Streams, h source.Health) (string, error) {
	fmt.Fprintln(s.Out, "\nSSH services detected:")
	fmt.Fprintf(s.Out, "[%s] OpenSSH Server\n", mark(h.OpenSSHSource))
	fmt.Fprintf(s.Out, "[%s] Tailscale installed\n", mark(h.TailscaleInstalled))
	fmt.Fprintf(s.Out, "[%s] Tailscale SSH enabled\n", mark(h.TailscaleSSH))
	fmt.Fprintln(s.Out, "\nChoose the SSH implementation to monitor:")
	fmt.Fprintln(s.Out, "  1. Standard OpenSSH")
	fmt.Fprintln(s.Out, "  2. OpenSSH over Tailscale")
	fmt.Fprintln(s.Out, "  3. Tailscale SSH")
	fmt.Fprintln(s.Out, "  4. Both OpenSSH and Tailscale SSH")
	choice, err := prompt(r, s, "\nSelection [1-4]: ")
	if err != nil {
		return "", err
	}
	switch choice {
	case "1", "2":
		return "openssh", nil
	case "3":
		if !h.TailscaleInstalled {
			return "", errors.New("Tailscale SSH selected but Tailscale is not installed")
		}
		return "tailscale", nil
	case "4":
		if !h.TailscaleInstalled {
			return "", errors.New("both SSH collectors selected but Tailscale is not installed")
		}
		return "both", nil
	default:
		return "", fmt.Errorf("invalid selection %q", choice)
	}
}

func promptBind(r *bufio.Reader, s Streams, h source.Health) (string, error) {
	fmt.Fprintln(s.Out, "\nChoose dashboard network accessibility:")
	fmt.Fprintln(s.Out, "  1. Local access only (recommended)")
	fmt.Fprintln(s.Out, "  2. Tailscale-only access")
	fmt.Fprintln(s.Out, "  3. Public HTTPS access")
	choice, err := prompt(r, s, "\nSelection [1-3]: ")
	if err != nil {
		return "", err
	}
	switch choice {
	case "1":
		return "local", nil
	case "2":
		if !h.TailscaleInstalled {
			return "", errors.New("Tailscale-only access selected but Tailscale is not installed")
		}
		return "tailscale", nil
	case "3":
		return "https", nil
	default:
		return "", fmt.Errorf("invalid selection %q", choice)
	}
}

func printSummary(w io.Writer, mode, bind string, h source.Health) {
	fmt.Fprintln(w, "\nTailwatch configured.")
	fmt.Fprintf(w, "  SSH monitoring mode: %s\n", mode)
	fmt.Fprintf(w, "  Dashboard access:    %s\n", bind)
	switch bind {
	case "local":
		fmt.Fprintln(w, "\nConnect with an SSH tunnel:")
		fmt.Fprintln(w, "  ssh -L 8080:127.0.0.1:8080 <user>@SERVER")
		fmt.Fprintln(w, "Then open http://localhost:8080")
	case "tailscale":
		fmt.Fprintln(w, "\nOpen http://<VPS-TAILSCALE-IP>:8080 from a device on your tailnet.")
	case "https":
		fmt.Fprintln(w, "\nOpen https://<VPS-HOSTNAME>:8080 (TLS certificate required).")
	}
	if len(h.Notes) > 0 {
		fmt.Fprintln(w, "\nNotes:")
		for _, n := range h.Notes {
			fmt.Fprintf(w, "  - %s\n", n)
		}
	}
}

func validateUsername(u string) error {
	if u == "" {
		return errors.New("username is required")
	}
	if strings.ContainsAny(u, " \t\r\n") {
		return errors.New("username must not contain whitespace")
	}
	return nil
}

func validatePassword(p, username string) error {
	if len(p) < 12 {
		return errors.New("password must be at least 12 characters")
	}
	if p == username {
		return errors.New("password must differ from the username")
	}
	return nil
}

func mark(ok bool) string {
	if ok {
		return "✓"
	}
	return " "
}

func writeJSON(path string, v any, perm os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}
