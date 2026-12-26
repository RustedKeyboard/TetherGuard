# TetherGuard Production Deployment & Hardening Checklist (Windows, Linux & macOS)

This checklist covers deploying TetherGuard across mixed-OS households from firmware hardening through single-executable `guard-server` deployment, server-signed client generation (`windows-x64`, `windows-arm64`, `linux-x64`, `linux-arm64`, `macos-arm64`, `macos-x64`), OS-specific lockdown, cross-platform `os_user_id` account binding, signed multi-OS OTA updates, and offline TOTP recovery testing.

TetherGuard uses the **single-executable-per-platform** model from Tether:
- **Parent Host (Windows / Linux / macOS):** Download and run **one** self-contained `guard-server` executable (which embeds the parent Web UI and pre-built `guard-agent` client templates).
- **Kids' Devices (Windows / Linux / macOS):** Generate and download **one** Ed25519-signed `guard-agent` executable directly from the Parent Web UI (**Agents → Build Server-Signed Client**). The unified binary runs both the privileged background daemon (`--service` / `systemd` / `launchd`) and the user-session desktop tray/accessibility/snapshot companion (`--helper`).

---

## 1. Firmware & Physical Tamper Hardening (All Platforms)

Before installing software, close physical and boot-level bypasses on every managed PC or Mac:

1. **Windows / Linux (UEFI / BIOS)**
   - Set a strong **UEFI Supervisor / Administrator Password** (never reuse the OS login password) and store it in your family password manager.
   - Disable **USB Boot**, **External Device Boot**, **Optical/CD Boot**, and **PXE / Network Boot**, and lock the **Boot Order** to the internal NVMe/SSD.
   - Disable one-time **F12 / Boot Menu** keys if supported by the motherboard.
   - Keep **Secure Boot = Enabled** and **TPM 2.0 = Enabled**; enable full-disk encryption (**BitLocker** on Windows Pro/Enterprise, **LUKS2** on Linux) to prevent offline edits from a live USB or removed SSD.
2. **macOS (Apple Silicon & Intel)**
   - Keep **System Integrity Protection (SIP)** and **FileVault** enabled.
   - On Apple Silicon Macs, ensure the **Startup Security Utility** policy stays at **Full Security** and protect the admin account required to enter macOS Recovery.
   - On Intel Macs, enable a **Firmware Password** in macOS Recovery so external boot media and Single User Mode require parent authorization.

---

## 2. Local Account Layout & Safety Invariants (Mixed-OS Households)

TetherGuard enforces strict safety invariants across all operating systems:
- **Windows:** Local `Administrators` (`S-1-5-32-544`), built-in Administrator (`*-500`), and `SYSTEM` are **never** auto-bound or restricted.
- **Linux & macOS:** `root` (`UID 0`) and privileged admin accounts (`sudo` / `wheel` / `admin` group members) are **never** auto-bound or restricted.
- **Cross-Machine `os_user_id` Isolation:** Bound accounts are scoped by `(machine_id, os_user_id)`. Two kids using `UID 1000` on two different Linux machines—or `UID 501` on two different Macs—bind cleanly to different kid profiles without colliding.

Recommended setup per device:
1. Keep at least **one parent Administrator account** (Windows `Administrators`, Linux `sudo`/`wheel`, macOS `Admin`) protected by a password kids do not know.
2. Create **one Standard (non-admin) User account per child** (e.g., `kid1`, `kid2`) — **never** grant admin/sudo privileges to kid accounts.
3. Disable guest accounts on every OS (Windows `Guest` `*-501`, macOS Guest User, Linux display-manager guest sessions).

---

## 3. Parent Server Setup (`guard-server` — Single Executable)

Download the release archive for your server OS (`windows-x64`, `linux-x64`, `linux-arm64`, `macos-arm64`, or `macos-x64`) from GitHub Releases, or build from source:

```bash
# Building guard-server embeds available release guard-agent templates automatically:
cargo build --release -p guard-server
```

To embed cross-compiled `guard-agent` templates for additional OS/arch targets into `guard-server` at build time (or override them at runtime), set any combination of:
- `GUARD_AGENT_TEMPLATE_WINDOWS_X64`
- `GUARD_AGENT_TEMPLATE_WINDOWS_ARM64`
- `GUARD_AGENT_TEMPLATE_LINUX_X64`
- `GUARD_AGENT_TEMPLATE_LINUX_ARM64`
- `GUARD_AGENT_TEMPLATE_MACOS_ARM64`
- `GUARD_AGENT_TEMPLATE_MACOS_X64`

1. **Create Server Data Directory & Starter Configs**
   - Copy `config/config.example.toml` → `config.toml`, `config/policy.example.json` → `policy.json`, and `config/rules.example.toml` → `rules.toml` inside your server directory (e.g., `C:\TetherGuardServer` or `/var/lib/tetherguard`).
   - Edit `config.toml`:
     - Set `server.http_bind` (defaults to `0.0.0.0:443` with HTTPS + automatic Let's Encrypt TLS-ALPN-01 on port 443 and silent self-signed fallback; use `127.0.0.1:8443` for unprivileged local testing, or set `server.tls.enabled = false` / `--no-tls` behind a reverse proxy). On Linux, grant port 443 bind capability to non-root binaries with `sudo setcap cap_net_bind_service=+ep ./guard-server`.
     - Optionally set `[server.tls]` (`acme_domain`, `acme_email`, `http_redirect_port = 80`) or manage Let's Encrypt / custom PEM certificates directly in **Settings → HTTPS & Let's Encrypt**.
     - Set `tunnel.bind_addr` (e.g., `0.0.0.0:9443`, or `"none"` to accept agents exclusively on port 443 via single-port SNI multiplexing) to accept outbound mTLS 1.3 agent connections.
     - Keep optional adapters (`discord`, `home_assistant`, `adguard_home`, `push`) disabled until core deployment is verified.
2. **Initialize Cryptographic Keys Automatically on First Boot**
   - Start `guard-server`:
     ```bash
     ./guard-server --config ./config.toml --data-dir ./data
     ```
   - On first start, `guard-server` automatically generates and persists inside `--data-dir`:
     - **At-rest Master Key** (`master.key`, 256-bit CSPRNG, `0600` / Admin+SYSTEM ACL) encrypting `guard-server.db` and triggered snapshots via ChaCha20-Poly1305.
     - **Web Dashboard HTTPS TLS & ACME** (`acme_cert.pem`/`acme_key.pem` via Let's Encrypt TLS-ALPN-01 on port 443 or HTTP-01 on port 80, with automatic persistent ECDSA P-256 self-signed fallback in `web_tls_{cert,key}.pem`).
     - **mTLS 1.3 PKI** (`pki.json` with an Ed25519 Root CA and server TLS certificate).
     - **Parent Ed25519 Signing Key** (`parent-signing.key`, PKCS#8 DER) used to sign `AllowInstalls` tokens and OTA agent updates.
     - **Offline Emergency Override TOTP Secret** (stored encrypted inside SQLite).
3. **Create Primary Parent Account, Scan Offline TOTP & Enable Optional Persistence**
   - Open `https://<server-host>/` in a browser and complete first-run parent setup (Argon2id password + optional MFA + optional second parent account).
   - Open **Policies & Rules → Offline Emergency Override TOTP**, scan the QR code into your authenticator app (Aegis / 1Password / Google Authenticator), and verify 6-digit code generation.
   - Export an encrypted backup bundle (**Policies & Rules → Export Encrypted Backup**) and store it offline.
   - *(Optional)* To make `guard-server` start automatically on reboot or login, open **Settings → Server Persistence (Auto-Start)** in the Web UI and click **Enable Server Persistence**, or run `./guard-server service install` (run as Administrator / `sudo` for a boot-time system service).

---

## 4. Windows Deployment & Hardening

1. **Generate Signed Windows Agent**
   - In the Parent Web UI, go to **Agents → Build Server-Signed Client (Single Executable)**.
   - Enter **Device Name** (e.g., `KIDS-WIN-01`), **Tunnel Address** (e.g., `192.168.1.10:9443`), and select **Windows x64** or **Windows ARM64**.
   - Click **Build & Download Signed Client Binary** to download `guard-agent-<device>-windows-x64.exe`.
2. **Zero-Setup Service Install (Elevated Administrator PowerShell)**
   ```powershell
   .\guard-agent-KIDS-WIN-01-windows-x64.exe
   # (or explicitly: .\guard-agent-KIDS-WIN-01-windows-x64.exe --install)
   ```
   On first launch (without `--run-foreground` or `--no-auto-persist`), `guard-agent` verifies the Ed25519-signed `TTHCFG01` trailer, seals credentials into `C:\ProgramData\TetherGuard\enrolled.tethercfg` (`SYSTEM` + `Administrators` ACL), installs a trailer-stripped copy to `C:\Program Files\TetherGuard\guard-agent.exe`, registers and starts the `TetherGuardAgent` `LocalSystem` service (falling back to a hidden user logon Scheduled Task if run non-elevated), and cleans up any legacy `\TetherGuard\TetherGuardHelper` task. Once running, `guard-agent` automatically spawns and supervises `guard-agent --helper` inside every active interactive desktop session. Delete the downloaded installer once launch finishes.
3. **Run One-Shot Windows Lockdown Script**
   ```powershell
   # Preview changes with -WhatIf:
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
     -Mode Apply -ServerHost 192.168.1.10 -KidAccounts kid1,kid2 -WhatIf

   # Apply idempotently (backs up original registry state first):
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
     -Mode Apply -ServerHost 192.168.1.10 -KidAccounts kid1,kid2

   # Verify compliance:
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
     -Mode Verify -KidAccounts kid1,kid2

   # Clean rollback if ever needed:
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 -Revert
   ```
   Confirm `Resolve-DnsName example.com -Server 127.0.0.1` succeeds and the PC appears **Online** with a **Windows** OS badge in the Parent Web UI.

---

## 5. Linux Deployment & Lockdown (`systemd` + `nftables`)

Supported distributions: Ubuntu 22.04+/24.04+, Debian 12+, Fedora 40+, Arch Linux (`x86_64` and `aarch64`), desktop sessions on X11 or Wayland.

1. **Generate & Install Signed Linux Agent**
   - In the Parent Web UI (**Agents → Build Server-Signed Client**), choose **Linux x64** (`linux-x64`) or **Linux ARM64** (`linux-arm64`) and download `guard-agent-<device>-linux-x64`.
   - On the Linux PC, mark executable and launch as `root` (auto-installs persistence on first run; `--install` is also supported):
     ```bash
     chmod +x ./guard-agent-KIDS-LINUX-01-linux-x64
     sudo ./guard-agent-KIDS-LINUX-01-linux-x64
     ```
     This installs `/usr/local/bin/guard-agent`, seals credentials into `/etc/tetherguard/enrolled.tethercfg` (`chmod 600`), and enables + starts `/etc/systemd/system/tetherguard-agent.service` (non-root launches fall back to `~/.config/systemd/user/tetherguard-agent.service` or `@reboot` cron).
   - Delete the temporary downloaded binary once installed.
2. **Apply Linux Lockdown (`nftables`, Browser DoH Disable & `systemd`)**
   - Preview all changes first using `--dry-run`:
     ```bash
     sudo ./scripts/linux-lockdown.sh --dry-run
     ```
   - Apply lockdown:
     ```bash
     sudo ./scripts/linux-lockdown.sh
     ```
     This script:
     - Writes `/etc/nftables.conf.tetherguard` (`table inet tetherguard`) allowing loopback DNS (`127.0.0.1:53`) while dropping direct outbound UDP/TCP port `53` and TCP port `853` (DoT) bypass traffic.
     - Disables browser DNS-over-HTTPS via managed enterprise policies for Google Chrome (`/etc/opt/chrome/policies/managed/tetherguard.json`), Chromium (`/etc/chromium/policies/managed/tetherguard.json`), and Firefox (`/etc/firefox/policies/policies.json`).
     - Ensures `/etc/systemd/system/tetherguard-agent.service` is registered and enabled running `/usr/local/bin/guard-agent --service-daemon` with automatic restart on failure.
   - **DNS Stub Listener Note (`systemd-resolved`):** If `systemd-resolved` is already bound to `127.0.0.53:53` or `127.0.0.1:53`, point `/etc/resolv.conf` at `127.0.0.1` (or set `DNSStubListener=no` in `/etc/systemd/resolved.conf.d/tetherguard.conf` and restart `systemd-resolved`) so `guard-agent`'s embedded `hickory-server` proxy owns `127.0.0.1:53`.
   - **Verify `systemd` & `nftables`:**
     ```bash
     sudo systemctl status tetherguard-agent.service
     sudo nft list table inet tetherguard
     dig @127.0.0.1 example.com +short
     ```
   - **Clean Rollback (if ever needed):**
     ```bash
     sudo ./scripts/linux-lockdown.sh --revert
     ```
3. **Desktop Helper (`--helper`), Automatic Supervision & AT-SPI2 / Wayland Notes**
   - `guard-agent` automatically spawns and supervises `guard-agent --helper` as a session-scoped child subprocess for each active interactive desktop user (dropping to the user's UID/GID with their desktop environment), communicating over `/run/tetherguard/helper.sock` — no separate `/etc/xdg/autostart` desktop entry is required. Pass `--no-helper` only if you want to disable automatic helper supervision.
   - **Accessibility (AT-SPI2):** Ensure `at-spi2-core` is installed and toolkit accessibility is enabled (`org.gnome.desktop.interface toolkit-accessibility true` on GNOME) for local UI text inspection.
   - **Wayland vs X11 Snapshots:** On X11, `guard-agent --helper` captures triggered snapshots via `xcap`. On Wayland compositors (GNOME Mutter, KDE KWin), screen capture uses `xdg-desktop-portal` / PipeWire; grant the one-time portal permission in the kid session or run an X11 session if silent triggered snapshots are required.
   - **Per-User Audio/Hardware Controls:** PipeWire/PulseAudio (`wpctl` / `pactl`) and `v4l2` / `rfkill` rules apply per active `logind` session without restricting `root` (`UID 0`) or `sudo`/`wheel` admin accounts.

---

## 6. macOS Deployment & Lockdown (`launchd`, `pf`, MDM / TCC)

Supported macOS versions: macOS 13 Ventura, macOS 14 Sonoma, macOS 15 Sequoia (`macos-arm64` for Apple Silicon, `macos-x64` for Intel).

1. **Generate & Install Signed macOS Agent**
   - In the Parent Web UI (**Agents → Build Server-Signed Client**), choose **macOS Apple Silicon** (`macos-arm64`) or **macOS Intel x64** (`macos-x64`) and download `guard-agent-<device>-macos-arm64`.
   - Launch the downloaded binary as root (auto-installs to `/Library/Application Support/TetherGuard/guard-agent` and registers `/Library/LaunchDaemons/com.tetherguard.agent.plist`; `--install` is also supported):
     ```bash
     chmod +x ./guard-agent-KIDS-MACBOOK-macos-arm64
     sudo ./guard-agent-KIDS-MACBOOK-macos-arm64
     ```
   - Remove the downloaded copy from `~/Downloads` once installed.
2. **Apply macOS Lockdown (`pf` Anchor, `launchd` Daemon & DoH Profile)**
   - Preview all changes first with `--dry-run`:
     ```bash
     sudo ./scripts/macos-lockdown.sh --dry-run
     ```
   - Apply lockdown:
     ```bash
     sudo ./scripts/macos-lockdown.sh
     ```
     This script:
     - Creates the dedicated service user `_tetherguard` (`UserShell /usr/bin/false`).
     - Installs the PF firewall anchor `/etc/pf.anchors/com.tetherguard` blocking direct outbound UDP/TCP port `53` and `853` for all users **except** `_tetherguard`, loads it from `/etc/pf.conf`, and enables `pfctl`.
     - Installs and loads `/Library/LaunchDaemons/com.tetherguard.agent.plist` (`KeepAlive = true`, `RunAtLoad = true`) for the system daemon.
     - Generates a `.mobileconfig` profile disabling browser DNS-over-HTTPS (install via **System Settings → Privacy & Security → Profiles** or push via MDM).
   - **Per-User Desktop Helper (`--helper`):** `guard-agent` automatically spawns and supervises `guard-agent --helper` inside active Aqua GUI sessions via `launchctl asuser <uid>` — no separate `/Library/LaunchAgents/com.tetherguard.helper.plist` is required.
   - **Clean Rollback (if ever needed):**
     ```bash
     sudo ./scripts/macos-lockdown.sh --revert
     ```
3. **Required macOS TCC Privacy Permissions (Local Setup or MDM PPPC)**
   macOS TCC (Transparency, Consent, and Control) requires explicit parent approval (or an MDM Privacy Preferences Policy Control / PPPC configuration profile) for the helper/agent binary:
   - **Accessibility** (*System Settings → Privacy & Security → Accessibility*): Required for `AXUIElement` active-window and text inspection (`--helper`).
   - **Screen & System Audio Recording** (*System Settings → Privacy & Security → Screen & System Audio Recording*): Required for triggered safety snapshots (`xcap` / CoreGraphics).
   - **Full Disk Access** (*System Settings → Privacy & Security → Full Disk Access*): Required for the system daemon (`guard-agent`) to inspect executable paths and monitor protected locations reliably.
   - **Notifications** (*System Settings → Notifications*): Recommended so kids see screen-time countdown warnings and parent approval notifications.
   - **MDM Deployment Tip:** On supervised Macs (e.g., Apple Configurator + MicroMDM / NanoMDM / Jamf / Kandji), deploy a signed PPPC `.mobileconfig` granting `Accessibility` and `SystemPolicyAllFiles` to the signed `guard-agent` code requirement, and deploy the DoH-blocking `.mobileconfig` silently so standard users cannot remove it. Note that on macOS 11+, Apple requires user/admin interaction for `ScreenCapture` approval unless using `AllowStandardUserToSetSystemService` in PPPC.
   - **Verify `launchd` & `pf`:**
     ```bash
     sudo launchctl print system/com.tetherguard.agent
     sudo pfctl -a com.tetherguard -sr
     dig @127.0.0.1 example.com +short
     ```

---

## 7. Verify Mixed-OS Account Binding & Multi-OS Signed OTA Updates

1. **Verify OS Badges & Account Binding**
   - Open the Parent Web UI → **Agents** tab. Confirm every Windows, Linux, and macOS device appears **Online** with its **Windows / Linux / macOS** OS + architecture badge.
   - Confirm **Admin / Root Exemption**: Windows `Administrators`, Linux `root` (`UID 0`) / `sudo`, and macOS `root` / `admin` accounts are marked **Exempt Admin** and refused binding (`400 Bad Request`).
   - Confirm **Mixed-OS Same-UID Independence**: Standard kid accounts matching `auto_match_usernames` bind automatically; any unmatched standard account appears under **Policies & Rules → Unassigned Accounts** with its machine's OS badge for 1-click binding. Binding `UID 1000` on `KIDS-LINUX-1` never affects `UID 1000` on `KIDS-LINUX-2`.
2. **Publish & Push OS/Arch-Specific Signed Agent Updates**
   - Open **Agents → Ed25519 Signed Agent Updates**.
   - Enter the new version (e.g., `0.2.0`), select the exact **Target OS / Arch** (`windows-x64`, `windows-arm64`, `linux-x64`, `linux-arm64`, `macos-arm64`, or `macos-x64`), upload the matching compiled `guard-agent` binary, and click **Sign & Publish Update**.
   - You can publish the **same version** across multiple OS/arch targets simultaneously; `guard-server` stores each `(version, target)` pair with its own Ed25519-signed manifest.
   - Click **Push Signed Update**:
     - Selecting **All Matching Online Agents (`<target>`)** automatically delivers the update **only** to connected agents matching that OS family and architecture.
     - Selecting an individual machine enforces OS compatibility (pushing a Linux binary to a Windows PC is rejected with `400 Bad Request`).

---

## 8. Test Offline TOTP Unlock & Dead-Man's Switch

1. **Test Offline Parent TOTP Unlock:**
   - Temporarily disconnect the managed device from the LAN/server (or stop `guard-server`).
   - In the kid's session, open the tray menu or run `guard-agent --unlock-code <6-DIGIT-CODE> --unlock-mins 30`.
   - Confirm the unlock succeeds offline and grants +30 minutes.
   - Immediately re-submit the **same** 6-digit TOTP code and confirm **replay rejection** blocks reuse.
2. **Test Dead-Man's Switch Rollback:**
   - Push a valid policy edit from the Web UI while online; confirm the revision increments and `AckPolicyRevision` disarms the rollback timer.
   - Confirm `guard-agent` remains reachable even if a DNS rule changes (`SelfProtectionScope` unconditionally exempts `guard-agent`, its data directory, upstream DNS, and `ServerHost`).

---

## 9. Optional External Adapters (Disabled by Default)

TetherGuard operates 100% standalone with zero external services. When desired, enable adapters individually in `config.toml`:

- **Discord (`[adapters.discord]`):** Set `enabled = true`, export `TETHERGUARD_DISCORD_WEBHOOK` and `TETHERGUARD_DISCORD_PUBLIC_KEY`, and point your Discord Interactions Endpoint URL to `https://<your-host>/api/v1/adapters/discord/interactions` for interactive Approve/Deny buttons.
- **Home Assistant MQTT (`[adapters.home_assistant]`):** Set `enabled = true`, configure `mqtt_host` / `mqtt_port` / `base_topic`, and export `TETHERGUARD_MQTT_PASS` to auto-discover per-kid sensors, lock/mode switches, and `+30m` buttons.
- **AdGuard Home (`[adapters.adguard_home]`):** Set `enabled = true`, set `base_url`, export `TETHERGUARD_AGH_PASS`, and map non-desktop LAN devices (tablets, consoles, smart TVs) in `[[adapters.adguard_home.client_mappings]]`.
- **Push (`[adapters.push]`):** Set `enabled = true` and configure an `ntfy` or UnifiedPush endpoint URL.
