<p align="left">
  <img src="assets/tether-logo.svg" alt="TetherGuard" height="56" />
</p>

# TetherGuard

A self-contained, zero-trust, Ed25519-pinned parental control and family safety platform built in Rust (forked from Tether). TetherGuard runs with zero required external cloud services: a single-executable control-plane server (`guard-server`) embeds the parent web dashboard and prebuilt client templates, managed Windows/Linux/macOS devices run a unified endpoint agent (`guard-agent` background service + user-session `--helper`) with an embedded `hickory-server` DoH/DoT DNS proxy, and parents can monitor and approve requests on the go from the Android companion app.

## Architecture & Workspace Layout

| Path | Description |
| :--- | :--- |
| `crates/guard-server` | Self-contained control-plane server (`guard-server`): Axum REST/WebSocket API (`/api/v1/*`), `rust-embed` parent web UI, ChaCha20-Poly1305 encrypted SQLite & snapshot storage, mTLS 1.3 tunnel listener, Ed25519 client stamping/OTA updates, and optional external adapters. |
| `crates/guard-agent` | Unified cross-platform endpoint agent (`guard-agent`): privileged background daemon + user-session `--helper`, automatic `os_user_id` account discovery, offline encrypted SQLite policy/counter cache, embedded `hickory-server` DoH/DoT DNS proxy, process/install/USB/hardware enforcement, and reverse mTLS tunnel client. |
| `crates/guard-helper` | User-session desktop companion library invoked via `guard-agent --helper`: smart idle + audio detection, toast warnings, kid tray workflow (bonus time, chore claims, blocked-item requests, Flag-to-Parent), offline TOTP unlock, scoped accessibility probe, and event-triggered single snapshots. |
| `crates/guard-policy` | Pure-Rust, platform-independent policy engine: versioned JSON policy schema, `os_user_id` auto-matching, schedules/curfews/holidays/Time Bank, wildcard/SHA-256/publisher whitelists, `aho-corasick` + regex `rules.toml` scanner with slang/emoji glosses, escalation scoring, and RFC 6238 offline TOTP verification. |
| `crates/tether-core` | Shared networking and security core: mTLS 1.3 transport, Ed25519 signing/verification, `TTHCFG01` binary stamping, encrypted at-rest key derivation, daemon lifecycle, IPC, and protocol framing. |
| `android/` | Kotlin + Jetpack Compose (Material 3) Android parent companion app with QR pairing, biometric lock, live WebSocket overview, approval queue, `FLAG_SECURE` snapshot viewer, offline TOTP vault, UnifiedPush/`ntfy` inline actions, and Jetpack Glance home-screen widget. |
| `scripts/` | Idempotent OS lockdown/hardening scripts: `windows-lockdown.ps1`, `linux-lockdown.sh`, and `macos-lockdown.sh` (all support dry-run/`-WhatIf` and revert modes). |
| `config/` | Starter templates: `config.example.toml`, `policy.example.json`, and `rules.example.toml`. |

## Key Features

- **Self-Contained First:** Zero mandatory third-party cloud services. `guard-server` embeds the parent web UI via `rust-embed`, stores state and triggered snapshots encrypted at rest with ChaCha20-Poly1305 (`TETHERGUARD_MASTER_KEY`), and `guard-agent` embeds a local `hickory-server` DoH/DoT DNS proxy on `127.0.0.1:53` with `1.1.1.3` fail-safe fallback.
- **Single-Executable Stamping & Signed OTA Updates:** `guard-server` stamps per-device Ed25519-signed `TTHCFG01` configuration trailers onto embedded `guard-agent` templates for instant single-file installers, and distributes OS/arch-aware Ed25519-signed binary updates to matching online agents.
- **Cross-Platform Account Discovery & Safety Invariants:** Discovers local accounts automatically across Windows (SIDs), Linux (UIDs), and macOS (UIDs), scoping bindings per `(machine_id, os_user_id)` so identical UIDs on different machines never collide. Supports case-insensitive `auto_match_usernames` and 1-click binding for unassigned accounts.
  - **Admin/Root Never Restricted & Default Account Filtering:** Windows `Administrators` (`S-1-5-32-544`), built-in Administrator (`*-500`), `SYSTEM`, and Linux/macOS `root` (`UID 0`) / `sudo` / `wheel` / `admin` accounts are never auto-bound or restricted. Built-in Windows system/service accounts are filtered out automatically, and parents can manually mark accounts as **Exempt Admin** or **Ignored**.
  - **Agent Self-Protection:** `guard-agent`, its data directory, tunnel server host, and upstream DNS resolver are unconditionally exempt from blocking/sinkholing.
- **Time Budgets, Schedules & Focus Modes:** Weekday/weekend budgets, curfews, custom recurrence and Holiday/School-Break overrides, Rollover Time Bank, Chore-to-Minutes credit, app Category Buckets (`AlwaysAllowed`, `Budgeted`, `Blocked`), allowlist-only **Homework / Focus Mode**, and reminder-only **Trust Mode**.
- **Install, Browser, USB & Hardware Controls:** Blocks unapproved user-space/portable executables (default-deny paths with wildcard, SHA-256, and publisher whitelists), unapproved browsers, and non-whitelisted removable USB drives (by hardware ID/serial). Supports signed, time-limited `AllowInstalls` bypass tokens and scheduled/on-demand mic & webcam controls.
- **On-Demand Remote Control Console (Admin-Only):** Built-in `/remote.html` console accessible to Admin parents for live remote assistance, supporting screen view/input, clipboard sync, an interactive PTY terminal, and a file manager over the existing mTLS 1.3 tunnel.
- **Privacy-Respecting Safety Alerts:** Reloadable `rules.toml` scanner (`aho-corasick` + optional `regex`) with obfuscation, zero-width character, and leetspeak normalization, plain-English slang/emoji glosses, alert cooldowns, and sliding-window escalation scoring. Homework Mode and `AppBlocked` alerts include the blocked app name and path. Accessibility probing runs only on allowlisted browser/chat apps and skips password fields. Single compressed snapshots fire **only** on `High`/`Critical` alerts or kid-initiated **Flag Something Weird** reports — never continuous screen recording or raw keylogging.
- **Offline Resilience & Tamper Defense:** Local encrypted SQLite policy and daily-counter cache enforces rules seamlessly offline, detects clock tampering via monotonic elapsed time (`std::time::Instant`), guards policy/DNS changes with a 60-second dead-man's switch rollback, and supports replay-protected RFC 6238 **offline parent TOTP unlocks**.
- **Multi-Parent Web UI & Android Companion App:** Argon2id parent accounts with optional TOTP MFA, multi-parent audit logging, and encrypted backup export/import. The Android app (`android/`) pairs via `/api/v1/auth/pair` QR codes, enforces `BiometricPrompt` lock, streams live updates over WebSocket, shows `FLAG_SECURE` snapshots, generates offline TOTP codes, supports UnifiedPush/`ntfy` inline approve/deny notifications, and includes a Jetpack Glance home-screen widget.
- **Optional External Adapters (Disabled by Default):** Opt-in integrations in `config.toml` for Discord webhooks/interactive callbacks, Home Assistant MQTT auto-discovery, AdGuard Home LAN sync for non-desktop devices, and `ntfy`/UnifiedPush notifications.

## Quick Start

### Prebuilt Releases (GitHub Actions)
- **Server & Embedded Agent Templates (`.github/workflows/build-release.yml`):** Publishes single-executable servers on pushes to `main` and `v*` tags: `tetherguard-server-windows-x64.exe`, `tetherguard-server-linux-x64`, `tetherguard-server-linux-arm64`, and `tetherguard-server-macos-arm64`, with embedded `guard-agent` templates for `windows-x64`, `windows-arm64`, `linux-x64`, `linux-arm64`, and `macos-arm64`, plus `SHA256SUMS.txt` and build provenance attestations.
- **Android Parent Companion (`.github/workflows/android-release.yml`):** Runs unit tests, applies R8 shrinking, and publishes signed `tetherguard-android.apk` and `tetherguard-android.aab` artifacts on `v*` / `android-v*` tags (unsigned builds when signing secrets are absent on PRs).

### Build from Source

#### Windows
```powershell
cargo build --release -p guard-agent
cargo build --release -p guard-server
.\target\release\guard-server.exe --data-dir .\tetherguard-server-data
```

#### Linux (Ubuntu / Debian)
Install workspace build dependencies first:
```bash
sudo apt-get update
sudo apt-get install -y \
  pkg-config build-essential nasm \
  libxcb1-dev libxcb-randr0-dev libxcb-shm0-dev \
  libdbus-1-dev libxdo-dev libxkbcommon-dev \
  libpipewire-0.3-dev libwayland-dev libgbm-dev libdrm-dev \
  libegl-dev libgl-dev libgles-dev libclang-dev

cargo build --release -p guard-agent
cargo build --release -p guard-server
./target/release/guard-server --data-dir ./tetherguard-server-data
```

#### macOS
On Intel (`x86_64`) Macs, install `nasm` if not already present (`brew install nasm`), then build:
```bash
cargo build --release -p guard-agent
cargo build --release -p guard-server
./target/release/guard-server --data-dir ./tetherguard-server-data
```

> **Note:** `guard-server` binds **HTTPS on `0.0.0.0:443`** by default with automatic **Let's Encrypt** provisioning (TLS-ALPN-01 directly on port 443, HTTP-01 fallback on port 80, and silent self-signed fallback). Open `https://<server-host>/` (or pass `--http-bind 127.0.0.1:8443` for unprivileged local testing) on first boot to complete parent setup and configure your offline emergency override TOTP secret. See `config/config.example.toml` for custom bind addresses, TLS/ACME options, retention rules, and optional adapters.

#### Android Parent Companion App
```bash
cd android
./gradlew :app:assembleDebug :app:testDebugUnitTest
```

### Deploy to Managed Devices
In the Parent Web UI, open **Agents → Build Server-Signed Client**, enter the device name and tunnel address (`<server-host>:9443`), pick the target OS/arch, and download the signed `guard-agent` binary.

**Zero-Setup Automatic Persistence & Supervised Helper:** Simply running a downloaded `guard-agent` binary automatically installs it as a persistent OS service (with graceful user-level fallback if launched non-elevated), hands off to the background service, and supervises `guard-agent --helper` automatically as a child subprocess for every active interactive desktop session — no manual Scheduled Tasks, XDG autostart entries, or LaunchAgent plists are required.

- **Windows (Elevated PowerShell — or double-click/run directly):**
  ```powershell
  .\guard-agent-KIDS-WIN-01-windows-x64.exe
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 -Mode Apply -ServerHost 192.168.1.10 -KidAccounts kid1,kid2 -ExemptAdminAccounts "MicrosoftAccount\parent@example.com" -WhatIf
  ```
  On first launch (or with `--install`), `guard-agent` seals credentials into `C:\ProgramData\TetherGuard\enrolled.tethercfg`, installs to `C:\Program Files\TetherGuard\guard-agent.exe`, registers and starts the `TetherGuardAgent` `LocalSystem` service (or a hidden logon Scheduled Task if non-elevated), cleans up any legacy `\TetherGuard\TetherGuardHelper` task, and spawns/supervises `guard-agent --helper` per active desktop session. `windows-lockdown.ps1` recognizes Microsoft Account (`MicrosoftAccount\...`) and Entra ID (`AzureAD\...`) administrators as well as `-ExemptAdminAccounts`, so at least one exempt admin is preserved even when the local `Administrator` account is disabled.
- **Linux (`root` for boot-time `systemd` service, or standard user for `systemd --user`):**
  ```bash
  chmod +x ./guard-agent-KIDS-LINUX-01-linux-x64
  sudo ./guard-agent-KIDS-LINUX-01-linux-x64
  sudo ./scripts/linux-lockdown.sh --dry-run
  sudo ./scripts/linux-lockdown.sh
  ```
  On first launch (or with `--install`), `guard-agent` installs `/usr/local/bin/guard-agent`, registers and starts `/etc/systemd/system/tetherguard-agent.service` (or `~/.config/systemd/user/tetherguard-agent.service` with `@reboot` cron fallback), and automatically supervises `--helper` for active desktop sessions.
- **macOS (`root` for boot-time `LaunchDaemon`, or standard user for `LaunchAgent`):**
  ```bash
  chmod +x ./guard-agent-KIDS-MACBOOK-macos-arm64
  sudo ./guard-agent-KIDS-MACBOOK-macos-arm64
  sudo ./scripts/macos-lockdown.sh --dry-run
  sudo ./scripts/macos-lockdown.sh
  ```
  On first launch (or with `--install`), `guard-agent` installs `/Library/Application Support/TetherGuard/guard-agent`, registers and loads `/Library/LaunchDaemons/com.tetherguard.agent.plist` (or `~/Library/LaunchAgents/com.tetherguard.agent.plist`), and supervises `--helper` per Aqua GUI session via `launchctl asuser`. Remember to grant Accessibility / Screen Recording / Full Disk Access TCC permissions.

### Server Persistence (Opt-In)
`guard-server` runs on demand by default and includes an opt-in persistence toggle:
- **Parent Web UI:** Open **Settings → Server Persistence (Auto-Start)** and click **Enable Server Persistence** (or **Disable Server Persistence**).
- **CLI:** Run `guard-server service install`, `guard-server service status`, or `guard-server service uninstall` (run elevated/root for a boot-time Windows Service, Linux `systemd` system unit, or macOS `LaunchDaemon`; non-elevated installs a hidden logon task / user service / `LaunchAgent`).

## CLI Reference

### `guard-server`
- `-c, --config <FILE>` — Path to TOML server config file (defaults to `<data-dir>/config.toml` if present, otherwise built-in self-contained defaults)
- `--data-dir <DIR>` — Persistent storage directory for `master.key`, encrypted SQLite DB, snapshots, TLS/ACME certs, and PKI store (default: `./tetherguard-server-data`)
- `--http-bind <ADDR>` (alias `--bind-addr`) — Override Web UI & `/api/v1/*` HTTPS bind address (default: `0.0.0.0:443`)
- `--tunnel-bind <ADDR>` (alias `--agent-bind-addr`) — Override dedicated mTLS 1.3 agent tunnel bind address (default: `0.0.0.0:9443`, or `none` to accept agents solely on `--http-bind` via SNI multiplexing)
- `--http-redirect-port <PORT>` — Optional plain HTTP port (e.g. `80`) that redirects (301) visitors to HTTPS and serves ACME HTTP-01 challenges
- `--acme-domain <DOMAIN_OR_IP>` / `--acme-email <EMAIL>` / `--acme-http-port <PORT>` / `--acme-staging` — Configure automatic Let's Encrypt HTTPS from the CLI (also configurable in **Settings → HTTPS & Let's Encrypt**)
- `--no-auto-tls` — Stay on the auto-generated self-signed HTTPS certificate without contacting Let's Encrypt
- `--tls-cert <FILE>` & `--tls-key <FILE>` — Supply a custom PEM certificate chain and private key
- `--no-tls` — Disable HTTPS and serve plain HTTP (e.g. behind a reverse proxy or for localhost development)
- `service <install|uninstall|status>` — Manage opt-in OS auto-start persistence for `guard-server` from the CLI
- `--background` — Detach console window on Windows (used by non-elevated logon Scheduled Task)
- `--service <NAME>` — Internal flag passed by Windows Service Control Manager

### `guard-agent`
Daemon & service flags:
- `--install` / `--uninstall` — Explicitly install or remove OS persistence across Windows (Service / Logon Task), Linux (`systemd` / cron), and macOS (`LaunchDaemon` / `LaunchAgent`)
- `--persistence-status` — Print JSON persistence status for this machine and exit
- `--service <NAME>` — Internal flag passed by Windows Service Control Manager
- `--service-daemon` — Internal flag passed by Linux `systemd` / macOS `launchd`
- `--background` — Detach console window on Windows (used by user-level logon fallback)
- `--run-foreground` — Run directly in the foreground for diagnostics or local testing (skips automatic persistence install)
- `--no-auto-persist` — Skip automatic persistence installation on launch
- `--no-helper` — Disable automatic child-subprocess supervision of `guard-agent --helper`
- `--config <FILE>` — Path to `agent.toml` or `agent.json`
- `--data-dir <DIR>` — Override data directory for encrypted SQLite DB and master key
- `--policy <FILE>` — Initial `policy.json` file to seed into encrypted local storage
- `--rules <FILE>` — Initial `rules.toml` file to seed into encrypted local storage
- `--dns-listen <ADDR>` — Override embedded DNS proxy listen address (e.g. `127.0.0.1:53` or `127.0.0.1:5353`)
- `--no-dns` — Disable the embedded DNS proxy on this run

User-session helper & one-shot CLI flags:
- `--helper` — Run as the interactive user-session desktop tray, accessibility probe, and snapshot helper
- `--pipe <PATH>` — IPC pipe/socket path used by `--helper` or one-shot commands
- `--activity-poll-secs <SECS>` — Activity & accessibility poll interval in seconds (default: `5`)
- `--status-poll-secs <SECS>` — Periodic status refresh interval in seconds (default: `15`)
- `--no-tray` — Run `--helper` without registering a system tray icon (headless logging mode)
- `--status` — Query and print the current user's remaining budget and mode status
- `--unlock-code <CODE>` — Submit a 6-digit offline parent TOTP unlock code
- `--unlock-mins <MINS>` — Unlock duration in minutes used with `--unlock-code` (default: `30`)
- `--chore <CHORE_ID>` — Report completion of a chore ID (e.g. `clean_room`)

## Environment Variables

- `TETHERGUARD_MASTER_KEY` — Optional key encrypting `guard-server` SQLite tables and triggered snapshot files at rest (otherwise generated automatically in `<data-dir>/master.key`)
- `TETHERGUARD_OFFLINE_TOTP_SECRET` — RFC 6238 shared secret for offline parent TOTP unlocks
- `GUARD_AGENT_TEMPLATE_WINDOWS_X64`, `GUARD_AGENT_TEMPLATE_WINDOWS_ARM64`, `GUARD_AGENT_TEMPLATE_LINUX_X64`, `GUARD_AGENT_TEMPLATE_LINUX_ARM64`, `GUARD_AGENT_TEMPLATE_MACOS_ARM64`, `GUARD_AGENT_TEMPLATE_MACOS_X64` — Build-time or runtime paths to prebuilt `guard-agent` templates for server stamping
- Optional adapter secrets (used only when enabled in `config.toml`):
  - Discord: `TETHERGUARD_DISCORD_WEBHOOK`, `TETHERGUARD_DISCORD_BOT_TOKEN`, `TETHERGUARD_DISCORD_PUBLIC_KEY`
  - Home Assistant MQTT: `TETHERGUARD_MQTT_USER`, `TETHERGUARD_MQTT_PASS`
  - AdGuard Home: `TETHERGUARD_AGH_USER`, `TETHERGUARD_AGH_PASS`
  - Push (`ntfy` / UnifiedPush / FCM): `TETHERGUARD_PUSH_TOKEN`

## Configuration Templates

- [config/config.example.toml](config/config.example.toml) — Server bind addresses, TLS/ACME settings, retention rules, and optional adapters
- [config/policy.example.json](config/policy.example.json) — Example parental control policy document
- [config/rules.example.toml](config/rules.example.toml) — Example safety alert rules and slang/emoji glosses

## License

Copyright (c) 2026 RustedKeyboard.

TetherGuard is licensed under the **GNU Affero General Public License v3.0** (`AGPL-3.0-only`) — see [LICENSE](LICENSE) for the full text.

- You may freely use and modify TetherGuard for **private use** without having to publish your changes.
- If you **distribute** modified versions or **offer a modified version as a network service** to others, you must make the corresponding source code available under the AGPL-3.0.
