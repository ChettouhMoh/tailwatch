# Tailwatch

Tailwatch is a small, self-hosted SSH monitoring application for Linux VPS servers. It records **every successful SSH login** it observes, resolves Tailscale identity where possible, classifies trust, keeps a persistent event history, and delivers notifications. Everything runs as one Go binary with one systemd service and an embedded, authenticated web dashboard.

> This release monitors **successful authentication only**. Failed SSH attempts, Netstack-based instrumentation, and session-end events are future work and are not implemented or claimed.

## Install on Ubuntu

On an Ubuntu Server VPS with systemd 249+ (22.04 and 24.04 qualify), copy the matching `tailwatch-amd64.deb` or `tailwatch-arm64.deb` onto the server and run:

```sh
sudo apt install "./tailwatch-$(dpkg --print-architecture).deb"
sudo tailwatch setup
```

The package installs and enables the service. `tailwatch setup` is the first-run wizard described below. The daemon itself runs unprivileged (`DynamicUser=yes`) with only journal-read access.

## First-run setup

`sudo tailwatch setup` walks through four steps and never asks for notification credentials (those are configured in the dashboard):

1. **Dashboard administrator** — username and a hidden, confirmed password (min 12 chars). Stored as an Argon2id hash; there is no default account and the dashboard is not reachable until this is created.
2. **SSH monitoring mode** — the wizard shows what it detected and you explicitly choose:
   - **Standard OpenSSH** — `SSH client → Internet/LAN → VPS → sshd`.
   - **OpenSSH over Tailscale** — same OpenSSH collector; Tailscale only provides the private transport. Events from Tailscale addresses are enriched via `tailscale whois`.
   - **Tailscale SSH** — `SSH client → WireGuard → tailscaled`; Tailscale performs authentication. Uses kernel `AUDIT_USER_LOGIN` records when available, with the legacy diagnostic parser as a labelled fallback.
3. **Dashboard network access** (independent of the SSH mode):
   - **Local only (default)** — binds `127.0.0.1`; connect with `ssh -L 8080:127.0.0.1:8080 user@SERVER` then open `http://localhost:8080`.
   - **Tailscale-only** — binds the VPS Tailscale interface address; requires Tailscale on both ends; authentication stays enabled.
   - **Public HTTPS** — requires a TLS certificate/key (or a documented reverse proxy); never plain public HTTP.
4. **Start & verify** — the wizard writes configuration plus a one-time, root-owned bootstrap credential, restarts the service, and prints the access URL/tunnel and collector health.

Reset the dashboard password at any time with `sudo tailwatch admin reset-password`.

## What triggers an event

| Source | Evidence of success | Notes |
| --- | --- | --- |
| OpenSSH (Modes A & B) | `Accepted …` from `sshd`/`sshd-session`/`sshd-auth` after authentication | One collector for both modes; Tailscale addresses enriched via `whois`. A subnet router's address is reported as observed, not invented. |
| Tailscale SSH (Mode C) | Kernel `AUDIT_USER_LOGIN` (`type=1112`, `op=login`, `res=success`) via journald, or auditd file | Preferred over the version-sensitive `tailscaled` diagnostic messages, which remain a labelled fallback. |

Allowlisted logins still produce an event and a notification — trust classification never suppresses events. Failed attempts, incomplete MFA, duplicate PAM session-open messages, and ordinary TCP connections do not produce events.

### Tailscale audit prerequisites

Tailscale emits `AUDIT_USER_LOGIN` records for successful Tailscale SSH logins (requires a Tailscale version with `ssh/tailssh/auditd_linux.go` and `CAP_AUDIT_WRITE` on `tailscaled`). Tailwatch reads them from journald (`_TRANSPORT=audit`) when auditd forwards to the journal. Hosts where auditd consumes records into `/var/log/audit/audit.log` (mode `0640 root:adm`) are **not** read by the unprivileged daemon; granting read access would weaken audit permissions, so Tailwatch reports the source as unavailable and falls back to legacy diagnostics. Tailwatch is never given `CAP_AUDIT_WRITE`.

## The dashboard

A single authenticated surface (Argon2id login, secure sessions, CSRF-protected mutations, login throttling, security headers):

- **Overview** — total/24h logins, critical events, pending deliveries, last error, and real collector health.
- **SSH events** — filter by time, implementation, username, source IP, Tailscale identity, device, classification and severity; click a row for full details distinguishing observed vs resolved fields.
- **Monitoring** — collector status and format-drift/unavailable-source diagnostics. Read-only; never changes SSH/Tailscale/ACL/firewall settings.
- **Trust & allowlists** — manage trusted Tailscale users, device IDs and IPs (validated). Classification behavior is unchanged.
- **Notifications** — choose stdout, webhook, Telegram or WhatsApp, enter credentials (encrypted at rest with AES-256-GCM; never returned to the browser), save, send a test, and see delivery status.
- **Account** — change password, view version and network mode.

## Configuration & data locations

| File | Contents |
| --- | --- |
| `/etc/tailwatch/config.json` | Trust lists, lookup settings, monitor mode, dashboard binding. |
| `/etc/tailwatch/channel.json` | Legacy channel (upgraded installs); superseded by the encrypted store once set in the dashboard. |
| `/etc/tailwatch/bootstrap.json` | One-time root-owned admin bootstrap + master key, consumed on first start. |
| `/var/lib/tailwatch/tailwatch.db` | SQLite: admin, sessions, settings, events, outbox, checkpoints, health. |
| `/var/lib/tailwatch/master.key` | Encryption master key (service-owned, 0600). |
| `/var/lib/tailwatch/journal.json` | Legacy journal checkpoint (still honoured for continuity). |

## Upgrade / migration

Upgrades preserve existing state. Legacy `config.json` trust lists and the journal checkpoint continue to be honoured, so monitoring does not reset and pending events are not lost. An existing channel/environment notification is imported into the encrypted store on first start (plaintext is never printed and is only superseded after the encrypted copy is stored). The old `tailwatch-setup` command remains as a wrapper around `tailwatch setup` but no longer collects notification secrets.

## Build & test

Go 1.21+ is required. The build stays `CGO_ENABLED=0` (pure-Go SQLite) for linux/amd64 and linux/arm64.

```sh
gofmt -w .
go test ./...
go vet ./...
sh deploy/build-deb.sh '0.2.0~dev1' amd64 tailwatch-amd64.deb
```

Replay a journal fixture without a live source (prints four events, no remote delivery, no live checkpoint):

```sh
go run ./cmd/tailwatch -config config.example.json -replay testdata/journal.jsonl
```

## Troubleshooting

`sudo journalctl -u tailwatch -n 50 -o cat` shows events and delivery errors. The dashboard Monitoring page reports: journal readability, OpenSSH source, Tailscale install/SSH state, audit availability and routing, identity resolver, last event, and format-drift warnings. A collector is never marked healthy merely because the process is running.

## Limitations

- Monitors successful authentication only; failed attempts and Netstack instrumentation are future work.
- Tailscale SSH prefers kernel audit; where audit routing is unreadable the legacy diagnostic parser is used and labelled as such.
- The dashboard is unprivileged and never modifies SSH, Tailscale, ACLs or firewall rules.