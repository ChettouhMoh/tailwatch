# Tailwatch

Tailwatch is a self-hosted Linux service that records successful SSH logins observed in the system journal or the Tailscale audit log. It enriches events with Tailscale peer information when available, classifies trust, stores event history in SQLite, and can deliver alerts to configured destinations. The application is a Go binary with an embedded authenticated dashboard and a systemd service.

Tailwatch monitors successful authentication events only. It does not monitor failed SSH attempts, record commands, or report session-end events.

## Contents

- [Monitoring behavior](#monitoring-behavior)
- [Events and notifications](#events-and-notifications)
- [Dashboard and security](#dashboard-and-security)
- [Install and configure](#install-and-configure)
- [Configuration and stored data](#configuration-and-stored-data)
- [Upgrades](#upgrades)
- [Development and verification](#development-and-verification)
- [Limitations](#limitations)

## Monitoring behavior

Choose the SSH implementation with `monitor.mode` in [config.example.json](config.example.json), or select it in the first-run wizard:

| Mode | What Tailwatch reads |
| --- | --- |
| `openssh` | Successful `Accepted ...` authentication records from OpenSSH in the system journal. This covers both direct OpenSSH access and OpenSSH connections transported over Tailscale; the latter does not use a separate collector. |
| `tailscale` | Successful Tailscale SSH login records. Tailwatch prefers kernel audit records in journald, then a readable `/var/log/audit/audit.log`, and falls back to strictly parsed successful login diagnostics from `tailscaled.service` when neither audit source is available. |

When Tailscale is installed and a peer can be resolved, Tailwatch enriches OpenSSH events from tailnet addresses with peer identity. The recorded source address remains the address present in the log. Tailscale SSH monitoring prefers structured kernel audit login records from journald, then a readable auditd file, and falls back to strictly recognized successful login messages from `tailscaled.service`. Whether the local Tailscale SSH server is enabled is read from the `RunSSH` preference; advertising the SSH capability alone does not mean the server is enabled.

Allowlisted logins are still recorded and can generate notifications; trust classification does not suppress events. Trusted users, device IDs, and exact IP addresses can be managed in the dashboard. CIDR ranges are not supported.

Tailwatch reports `TRUSTED` only for explicit IP, device-ID, or eligible Tailscale-user allowlist matches. A successfully resolved Tailscale peer with no matching allowlist rule is `UNTRUSTED_TAILNET`; it is not automatically trusted. `UNKNOWN` means resolution or identity consistency was unavailable, and `EXTERNAL` means an unresolved source is outside Tailscale address ranges.

## Events and notifications

Events, source-specific checkpoints, dashboard settings, and delivery state are stored in SQLite. Journal event insertion, notification delivery rows, and the journal checkpoint are committed together. The audit-file reader has its own checkpoint, independent of the journal checkpoint.

Enabled notification destinations receive newly recorded events. Delivery state is persisted per destination and retried after failures. The dashboard can configure one destination for each supported provider:

- **Webhook** — HTTPS endpoint; Tailwatch sends a JSON event and an idempotency key.
- **Telegram** — bot token, chat ID, and optional topic ID.
- **WhatsApp** — Cloud API credentials and an approved message template. Message formats preserve the existing single-message and six-parameter structured contracts; `structured_v2` additionally provides the full Tailscale Device ID as parameter seven. The selected format must match the approved template placeholders.

Provider secrets, including webhook URLs, are encrypted in SQLite with the service's master key and are not returned by the dashboard API. `notification.provider: "stdout"` in the JSON configuration means no remote destination; service diagnostics remain in systemd logs and login events remain in SQLite and the dashboard.

## Dashboard and security

The dashboard offers:

- **Overview** — recorded login totals, pending deliveries, delivery status, and collector health.
- **SSH events** — searchable event history with filters for implementation, username, source IP, classification, and severity.
- **Trust** — persistent trusted-user, device-ID, and IP lists.
- **Notifications** — independent destination configuration, enable/disable, removal, test delivery, and delivery status.
- **Account** — password change.

The **Monitoring** page is currently a coming-soon placeholder. The Overview page and authenticated `GET /api/health` provide the available health summary.

Dashboard access modes are independent of SSH monitoring:

- `local` binds to `127.0.0.1` (default). Use an SSH tunnel, then open `http://localhost:8080`.
- `tailscale` binds to the host's Tailscale IPv4 address and requires Tailscale connectivity.
- `https` serves TLS directly on all interfaces and requires `dashboard.tls_cert` and `dashboard.tls_key` to be set in the config file before selecting this mode in setup.

The dashboard requires the administrator created during setup. Passwords are stored as Argon2id hashes; sessions are stored in SQLite. Mutating API requests require CSRF validation, login attempts are throttled, and security headers are set. Session cookies use the `Secure` attribute when HTTPS mode is enabled. For local access, prefer the SSH tunnel rather than exposing the HTTP listener.

Reset the dashboard password from the server with:

```sh
sudo tailwatch admin reset-password
```

## Install and configure

Tailwatch packages target Linux `amd64` and `arm64` and require systemd 249 or newer. To build a Debian package on a Linux build host with Go and `dpkg-deb` installed:

```sh
sh deploy/build-deb.sh 0.2.0 amd64 tailwatch-amd64.deb
sh deploy/build-deb.sh 0.2.0 arm64 tailwatch-arm64.deb
```

Copy the package for the server's architecture to the server, then install and enable the unit:

```sh
sudo apt install ./tailwatch-amd64.deb
sudo systemctl enable tailwatch
sudo tailwatch setup
```

Use `tailwatch-arm64.deb` for an ARM64 server. The package installs the service unit and example configuration; enabling the unit explicitly ensures it starts on boot. The setup wizard creates the dashboard administrator, asks which SSH implementation and dashboard access mode to use, restarts the service, and verifies that the administrator and encryption key were provisioned.

For the default local dashboard, open a tunnel from your workstation:

```sh
ssh -L 8080:127.0.0.1:8080 <user>@<server>
```

Then visit `http://localhost:8080`. Replace the placeholders with your SSH account and server address; adjust the port if you changed the dashboard's configured port.

The package runs Tailwatch as a dynamic, unprivileged systemd user, grants access to the system journal, and stores state under `/var/lib/tailwatch`. See [deploy/tailwatch.service](deploy/tailwatch.service) and [deploy/build-deb.sh](deploy/build-deb.sh) for the unit and package details.

## Configuration and stored data

The package installs `/etc/tailwatch/config.json`. [config.example.json](config.example.json) is a starter configuration showing common fields and defaults. The most relevant settings are:

| Setting | Purpose |
| --- | --- |
| `monitor.mode` | `openssh` or `tailscale`. |
| `trusted_users`, `trusted_device_ids`, `trusted_ips` | Initial trust lists. On first startup, these seed SQLite if no persisted trust configuration exists; SQLite values take precedence on later starts. |
| `tailscale.binary`, `tailscale.lookup_timeout_seconds` | Tailscale command and peer-lookup timeout. |
| `dashboard.bind`, `dashboard.port` | Dashboard interface and port. Bind can be `local`, `tailscale`, or `https`. |
| `dashboard.tls_cert`, `dashboard.tls_key` | Certificate and key paths when using HTTPS mode. |

The dashboard destinations are stored in SQLite rather than being maintained in the JSON config. Legacy single-provider settings are imported on first startup when present.

| Path | Contents and behavior |
| --- | --- |
| `/etc/tailwatch/config.json` | Runtime configuration and initial trust lists. |
| `/etc/tailwatch/channel.json`, `/etc/tailwatch/environment` | Legacy notification configuration sources used for compatibility and migration. |
| `/etc/tailwatch/bootstrap.json` | Setup bootstrap credential, copied to the service as a systemd credential. After setup verifies provisioning, it truncates this file; the package leaves an empty, permission-restricted placeholder. |
| `/var/lib/tailwatch/tailwatch.db` | SQLite database containing the administrator, sessions, settings, events, notification state, health, and source-specific checkpoints. |
| `/var/lib/tailwatch/master.key` | Service-owned encryption key, mode `0600`. Back it up securely with the database; encrypted notification credentials cannot be recovered without it. |
| `/var/lib/tailwatch/journal.json` | Legacy JSON journal state used only for migration when an authoritative SQLite journal checkpoint is absent or contains an older raw cursor. Live journal state is stored in SQLite; stale JSON does not override a current SQLite checkpoint. |
| `/var/lib/tailwatch/journal.json.lock` | Lock used to prevent multiple journal collectors from running against the same state path. |

The systemd unit uses `StateDirectory=tailwatch` with restrictive permissions. Package removal does not delete `/var/lib/tailwatch`; back up the database and master key before making changes to that directory.

## Upgrades

SQLite migrations preserve existing data and keep journal and audit-file checkpoints separate. Existing JSON trust lists seed SQLite only when no persisted trust configuration is available. Once present, persisted trust settings are authoritative.

The legacy journal JSON file is not written during live SQLite-backed collection. It remains available for one-time migration, including pending events, and should not be deleted during an upgrade until startup succeeds. If an installation has an older raw journal cursor in SQLite, migration requires a valid legacy JSON state file to recover its timestamp, cursor, and duplicate-session history; Tailwatch fails startup rather than silently resetting the monitoring position when that state is unavailable or invalid.

Legacy single-provider notification settings are migrated into the destination store on startup. The old `tailwatch-setup` command remains as a wrapper around `tailwatch setup`.

## Development and verification

Go 1.21 or newer is required. SQLite uses a pure-Go driver, so Linux builds do not require CGO:

```sh
go test ./... -count=1
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...
```

Replay the included journal fixture without a live source, remote delivery, or live checkpoint:

```sh
go run ./cmd/tailwatch -config config.example.json -replay testdata/journal.jsonl
```

`-check` validates the JSON configuration and local notification credential format; it does not send a provider test message. The Linux and Windows test/build workflow is in [.github/workflows/audit-reader.yml](.github/workflows/audit-reader.yml). The application and embedded dashboard are in [cmd/tailwatch](cmd/tailwatch), [internal/app](internal/app), and [internal/dashboard](internal/dashboard).

## Operations and limitations

Follow service logs with:

```sh
sudo journalctl -u tailwatch -f
```

The Monitoring page provides SSH authentication totals and trends, plus collector health diagnostics. `monitor.mode` accepts `openssh`, `tailscale`, or `both`; `both` runs independent OpenSSH and Tailscale collectors with separate journal checkpoints. Failed and denied authentication records use a dedicated analytics table and do not create successful-login notifications.

Terminal recording is disabled by default. `monitor.terminal_recording_enabled` is reserved for explicit opt-in setup and does not install or modify SSH, PAM, shell, or Tailscale configuration. Tailwatch does not claim command/output capture when no supported recorder integration is active.

`monitor.event_retention_days` follows existing event retention policy for authentication analytics. Tailwatch only reports authentication outcomes available in readable log sources. Tailscale SSH's legacy diagnostic fallback is version-sensitive, and event completeness depends on the host making the relevant journal or audit source readable to the service. Tailwatch does not change SSH, Tailscale, ACL, or firewall configuration.