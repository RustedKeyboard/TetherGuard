# TetherGuard Production Deployment & Hardening Checklist

This checklist covers deploying TetherGuard from bare metal / BIOS hardening through single-executable server deployment, server-signed client generation, Windows OS lockdown, auto-SID verification, and offline TOTP recovery testing.

TetherGuard uses the **single-executable-per-platform** model from Tether:
- **Parent Host (Windows / Linux / macOS):** Download and run **one** self-contained `guard-server` executable (which embeds the parent Web UI and pre-built `guard-agent` client templates).
- **Kids' Windows PCs:** Generate and download **one** Ed25519-signed `guard-agent-<device>.exe` directly from the Parent Web UI. It runs both the `LocalSystem` Windows service (`--service`) and the user-session desktop tray/UIA/snapshot companion (`--helper`).

---

## 1. Firmware & Physical Tamper Hardening (Kids' Windows PCs)

Before installing software, close physical/boot-level bypasses on every managed PC:

1. **Set a BIOS / UEFI Supervisor Password**
   - Enter UEFI setup during boot (`F2`, `Del`, `F10`, or `Esc` depending on vendor).
   - Set a strong **Supervisor / Administrator Password** (do not reuse the Windows login password).
   - Store the UEFI password in your family password manager.
2. **Disable External Boot Media & Boot Menu Overrides**
   - Disable **USB Boot**, **External Device Boot**, **Optical/CD Boot**, and **PXE / Network Boot**.
   - Lock the **Boot Order** to the internal OS SSD/NVMe drive only.
   - Disable the one-time **F12 / Boot Menu** key if the firmware offers that toggle.
3. **Enable Secure Boot & TPM 2.0**
   - Keep **Secure Boot = Enabled** and **TPM 2.0 = Enabled**.
   - On Windows Pro/Enterprise, enable **BitLocker** on `C:` and back up the 48-digit recovery key in your password manager (prevents offline registry/SAM edits from a removed SSD).

---

## 2. Windows Local Account Layout

TetherGuard enforces strict safety invariants: Windows Administrators (`S-1-5-32-544`) are **never** auto-bound or restricted.

1. Keep at least **one enabled local Administrator account** for parents (protected with a strong password / PIN that kids do not know).
2. Create **one Standard User account per child** (e.g., `kid1`, `kid2`) — **never** place kid accounts in the local `Administrators` group.
3. Ensure the built-in Windows `Guest` account (`*-501`) is **disabled** (also verified and enforced by `scripts/windows-lockdown.ps1`).
4. Verify local Administrator membership from an elevated PowerShell prompt:
   ```powershell
   Get-LocalGroupMember -SID 'S-1-5-32-544'
   ```
   Confirm **zero** kid usernames appear in this list.

---

## 3. Parent Server Setup (`guard-server` — Single Executable)

Download the single archive for your server OS (`tetherguard-server-windows-x64.zip`, `tetherguard-server-linux-x64.tar.gz`, `tetherguard-server-linux-arm64.tar.gz`, or `tetherguard-server-macos-arm64.tar.gz`) from GitHub Releases, or build from source:

```powershell
# Building guard-server automatically embeds a release guard-agent.exe template on Windows:
cargo build --release -p guard-server
```

1. **Create Server Data Directory & Starter Configs**
   - Copy `config/config.example.toml` → `config.toml`, `config/policy.example.json` → `policy.json`, and `config/rules.example.toml` → `rules.toml` inside your server data directory (e.g., `C:\TetherGuardServer` or `/var/lib/tetherguard`).
   - Edit `config.toml`:
     - Set `server.http_bind` (e.g., `0.0.0.0:8443` behind LAN TLS or reverse proxy, or `127.0.0.1:8443` for local-only).
     - Set `tunnel.bind_addr` (e.g., `0.0.0.0:9443`) to accept outbound mTLS 1.3 agent connections.
     - Keep all optional adapters (`discord`, `home_assistant`, `adguard_home`, `push`) at `enabled = false` until core deployment is verified.
2. **Initialize Cryptographic Keys Automatically on First Boot**
   - Start `guard-server`:
     ```powershell
     .\guard-server.exe --config .\config.toml --data-dir .\data
     ```
   - On first start, `guard-server` automatically generates and persists inside `--data-dir`:
     - **At-rest Master Key** (`master.key`, 256-bit CSPRNG, `0600` / Admin+SYSTEM ACL) encrypting `guard-server.db` and triggered snapshots via ChaCha20-Poly1305.
     - **mTLS 1.3 PKI** (`pki.json` with an Ed25519 Root CA and server TLS certificate).
     - **Parent Ed25519 Signing Key** (`parent-signing.key`, PKCS#8 DER) used to sign `AllowInstalls` tokens and OTA agent updates.
     - **Offline Emergency Override TOTP Secret** (stored encrypted inside SQLite).
3. **Create Primary Parent Account & Scan Offline TOTP**
   - Open `http://<server-host>:8443/` in a browser and complete first-run parent setup (Argon2id password + optional second parent account).
   - Open **Policies & Rules → Offline Emergency Override TOTP**, scan the QR code into your authenticator app (e.g., Aegis / 1Password / Google Authenticator), and verify it generates 6-digit codes.
   - Optionally export an encrypted backup bundle (**Policies & Rules → Export Encrypted Backup**) and store it offline.

---

## 4. Generate & Install Server-Signed Client (`guard-agent.exe`)

1. **Build & Download Signed Client from the Parent Web UI**
   - In the Parent Web UI, go to **Agents → Build Server-Signed Windows Client (Single Executable)**.
   - Enter the PC's **Device Name** (e.g., `KIDS-DESKTOP-01`), **Label**, **Tunnel Address** (e.g., `192.168.1.10:9443`), and select the **Client Target** (`Windows x64` or `Windows ARM64`).
   - Click **Build & Download Signed Client (.exe)**.
   - `guard-server` mints a dedicated revocable mTLS 1.3 client certificate, appends the `TTHCFG01` config trailer, signs it with the server's Ed25519 CA key, and downloads `guard-agent-KIDS-DESKTOP-01-windows-x64.exe` along with its Key ID and SHA-256 hash.

2. **Install on the Kid's Windows PC (Elevated Administrator PowerShell)**
   - Copy the downloaded signed `guard-agent-<device>.exe` onto the kid's PC and run:
     ```powershell
     .\guard-agent-KIDS-DESKTOP-01-windows-x64.exe --install
     ```
   - During `--install`, `guard-agent` automatically:
     1. Verifies its own Ed25519-signed `TTHCFG01` trailer.
     2. Seals the verified mTLS credentials into `C:\ProgramData\TetherGuard\enrolled.tethercfg` (directory ACL restricted to `SYSTEM` + `Administrators`).
     3. Installs a **trailer-stripped** (zero-secret) copy to `C:\Program Files\TetherGuard\guard-agent.exe`.
     4. Registers and starts the `LocalSystem` Windows service `TetherGuardAgent` (`"C:\Program Files\TetherGuard\guard-agent.exe" --service TetherGuardAgent`).
     5. Registers the per-user logon Scheduled Task `\TetherGuard\TetherGuardHelper` (`"C:\Program Files\TetherGuard\guard-agent.exe" --helper`).
   - Delete the temporary downloaded installer `.exe` from your Downloads folder once `--install` succeeds.

3. **Run One-Shot Windows Lockdown Script**
   - Preview all changes first with `-WhatIf` (makes zero system modifications):
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
       -Mode Apply `
       -ServerHost 192.168.1.10 `
       -KidAccounts kid1,kid2 `
       -WhatIf
     ```
   - Apply hardening (re-runnable / idempotent; snapshots original registry state to `C:\ProgramData\TetherGuard\lockdown-backup.json` on first run):
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
       -Mode Apply `
       -ServerHost 192.168.1.10 `
       -KidAccounts kid1,kid2
     ```
   - Verify full compliance:
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
       -Mode Verify `
       -KidAccounts kid1,kid2
     ```
   - **Clean Rollback (if ever needed):**
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 -Revert
     ```
   - Verify `guard-agent.exe` network access remains intact: confirm the PC shows **Online** in the Parent Web UI **Agents** tab and `Resolve-DnsName example.com -Server 127.0.0.1` succeeds.

---

## 5. Verify Auto-SID Binding & Admin Exemption

1. Open the Parent Web UI → **Agents** tab and confirm the PC appears **Online** with its discovered local Windows accounts.
2. Confirm **Admin Exemption**:
   - Your parent Administrator account(s) appear marked as **Admin (Exempt)** and cannot be bound (the API rejects binding any `S-1-5-32-544` / `*-500` account with `400 Bad Request`).
   - Sign into the Windows Administrator account and confirm **zero** transparency banner, **zero** tray enforcement, **zero** UIA scanning, and **zero** DNS/app blocking apply.
3. Confirm **Kid Auto-SID Binding**:
   - Standard User kid accounts matching `auto_bind_usernames` in `policy.json` bind automatically on first discovery; any unmatched Standard User appears under **Policies & Rules → Unassigned Accounts** for 1-click SID binding.
   - Sign into a kid's Standard User account and confirm the desktop tray companion (`guard-agent.exe --helper`) connects to `\\.\pipe\TetherGuardHelper`, displays the remaining time / transparency notice, and live status appears on the Parent Web UI **Overview** tab.

---

## 6. Test Offline TOTP Unlock & Dead-Man's Switch

1. **Test Offline Parent TOTP Unlock:**
   - Temporarily disconnect the kid's PC from the LAN/server (or stop `guard-server`).
   - In the kid's session, open the tray menu (or run `"C:\Program Files\TetherGuard\guard-agent.exe" --unlock-code <6-DIGIT-CODE> --unlock-mins 30`).
   - Confirm the unlock succeeds offline and grants +30 minutes.
   - Immediately re-submit the **same** 6-digit TOTP code and confirm **replay rejection** blocks reuse.
2. **Test Dead-Man's Switch Rollback:**
   - Push a valid policy edit from the Web UI while online; confirm the revision increments and `AckPolicyRevision` disarms the rollback timer.
   - Confirm that `guard-agent` remains reachable even if a DNS rule changes (because `SelfProtectionScope` unconditionally exempts `guard-agent.exe`, its data directory, upstream DNS, and `ServerHost`).

---

## 7. Optional External Adapters (Disabled by Default)

TetherGuard operates 100% standalone with zero external services. When desired, enable adapters individually in `config.toml`:

- **Discord (`[adapters.discord]`):** Set `enabled = true`, export `TETHERGUARD_DISCORD_WEBHOOK_URL` and `TETHERGUARD_DISCORD_PUBLIC_KEY`, and point your Discord Interactions Endpoint URL to `https://<your-host>/api/v1/adapters/discord/interactions` for interactive Approve/Deny buttons.
- **Home Assistant MQTT (`[adapters.home_assistant]`):** Set `enabled = true`, configure `broker_host` / `broker_port` / `base_topic`, and export `TETHERGUARD_MQTT_PASSWORD` to auto-discover per-kid sensors, lock/mode switches, and `+30m` buttons.
- **AdGuard Home (`[adapters.adguard_home]`):** Set `enabled = true`, set `base_url`, export `TETHERGUARD_ADGUARD_PASSWORD`, and map non-Windows LAN devices (tablets, consoles) in `[[adapters.adguard_home.client_mappings]]`.
- **Push (`[adapters.push]`):** Set `enabled = true` and configure an `ntfy` or UnifiedPush endpoint URL.
