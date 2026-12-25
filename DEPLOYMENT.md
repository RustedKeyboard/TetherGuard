# TetherGuard Production Deployment & Hardening Checklist

TetherGuard is a **100% self-contained** Rust parental-control suite. The control-plane server (`guard-server`), embedded parent Web UI, encrypted SQLite storage, mTLS 1.3 reverse tunnel, Windows LocalSystem agent (`guard-agent`), embedded DNS proxy (`hickory-server`), and user-session helper (`guard-helper`) run with **zero required external services**.

This checklist walks through deploying TetherGuard from hardware/firmware lockdown through live verification on a family Windows 10/11 PC.

---

## 1. Hardware, BIOS/UEFI & Windows Account Preparation

Perform these steps physically at each target Windows PC before installing TetherGuard:

### 1.1 BIOS / UEFI Firmware Hardening
1. Reboot into UEFI/BIOS Setup (`F2`, `Del`, `F10`, or **Settings → Recovery → Advanced startup → UEFI Firmware Settings**).
2. Set a strong **UEFI Supervisor / Administrator Password** (store in your parent password manager).
3. **Disable external boot media:**
   - Disable **USB Boot**, **Removable Media Boot**, **Optical Boot**, and **PXE / Network Boot**.
   - Disable the one-time **Boot Menu hotkey** (`F12` / `F8`) or require the Supervisor Password to access it.
4. Confirm **Secure Boot** is **Enabled** and **TPM 2.0** is enabled.
5. Enable **BitLocker / Device Encryption** in Windows (recommended so offline Linux USB/NVMe inspection cannot modify system files even if the case is opened) and save the recovery key outside the kid's reach.

### 1.2 Windows Account Layout (Critical Safety Invariant)
- Create a dedicated **Parent Administrator** account (member of `BUILTIN\Administrators`, `S-1-5-32-544`) with a strong password known only to parents.
- Create a separate **Standard User** account for each child (NOT a member of `Administrators`).
- **Safety Guarantee:** TetherGuard unconditionally exempts Windows Administrator accounts (`S-1-5-32-544`) and `SYSTEM` (`S-1-5-18`) from time budgets, curfews, app blocks, UIA text probes, snapshots, and install restrictions—parents can never accidentally lock themselves out.

---

## 2. Building Release Binaries

Build the three TetherGuard binaries from the workspace root:

```powershell
cargo build --release -p guard-server -p guard-agent -p guard-helper
```

Compiled binaries:
- `target\release\guard-server.exe` (or `target/release/guard-server` on Linux/Raspberry Pi)
- `target\release\guard-agent.exe`
- `target\release\guard-helper.exe`

---

## 3. Deploying `guard-server` & Generating Cryptographic Keys

`guard-server` runs on any always-on home host (Linux mini-PC, Raspberry Pi, NAS, or parent Windows host).

### 3.1 Generate the 32-Byte Master Encryption Key
The master key encrypts SQLite sensitive state, TOTP secrets, alerts, and triggered JPEG snapshots at rest using ChaCha20-Poly1305.

**PowerShell (Windows):**
```powershell
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:TETHERGUARD_MASTER_KEY = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
Write-Output "Save securely: $env:TETHERGUARD_MASTER_KEY"
```

**OpenSSL (Linux/macOS):**
```bash
export TETHERGUARD_MASTER_KEY="$(openssl rand -hex 32)"
```

*(If `TETHERGUARD_MASTER_KEY` is unset, `guard-server` automatically generates and persists a restricted-permission keyfile inside `--data-dir`.)*

### 3.2 Configure `config.toml`
1. Copy [`config/config.example.toml`](./config/config.example.toml) to `./config.toml`.
2. Update `[server]`:
   - `http_bind = "0.0.0.0:8443"` (or `127.0.0.1:8443` behind a TLS reverse proxy / Cloudflare Tunnel / Tailscale)
   - `public_url = "https://guard.yourhome.lan:8443"`
3. Update `[tunnel]`:
   - `bind_addr = "0.0.0.0:9443"`
4. Update `[agent_defaults.dns_proxy]`:
   - Confirm `always_exempt_domains` includes your server hostname and upstream DoH/DoT host (`family.adguard-dns.com`).
5. Leave `[adapters.*]` set to `enabled = false` unless you explicitly opt in (see Section 7).

### 3.3 First Boot (Automatic mTLS 1.3 PKI, Ed25519 & Offline TOTP Initialization)
Start the server:

```powershell
.\target\release\guard-server.exe --config .\config.toml --data-dir .\tetherguard-server-data
```

On first boot, `guard-server` automatically initializes:
- **mTLS 1.3 PKI (`./tetherguard-server-data/pki`):** Root CA + server certificate/key for `tether-core` reverse tunnels.
- **Ed25519 Parent Signing Key:** Persisted encrypted in SQLite; used to sign temporary `AllowInstalls` tokens and agent binary updates (`Signing PubKey: <64-hex>` is printed on startup).
- **RFC 6238 Offline TOTP Secret:** Generated automatically (or loaded from `TETHERGUARD_OFFLINE_TOTP_SECRET` if set in the environment).
- **Starter Policy & Safety Rules:** Seeded from [`config/policy.example.json`](./config/policy.example.json) and [`config/rules.example.toml`](./config/rules.example.toml).

### 3.4 Initial Parent Setup, MFA & Offline TOTP Recovery Sheet
1. Open the embedded Parent Web UI at your `http_bind` / `public_url` address.
2. Complete the **Initial Parent Setup** form with **TOTP MFA enabled** and scan the MFA QR code into your parent authenticator app.
3. Optional: add a second parent account in **Policies & Rules** so multi-parent actions are individually attributed in the hash-chained audit log.
4. Optional: pair your phone via **Policies & Rules → Pair Mobile Device** (uses `POST /api/v1/auth/pair` with single-use QR tokens).
5. Open **Policies & Rules → Offline TOTP**, add the **Offline Unlock TOTP secret** to your parent authenticator app (labeled e.g. `TetherGuard Offline Unlock`), and store a printed backup copy safely.

---

## 4. Installing `guard-agent` & `guard-helper` on Target Windows PCs

Run all steps below from an **elevated Administrator PowerShell** on each child's Windows PC.

### 4.1 Enroll the Machine & Stage Binaries
1. In the Parent Web UI, go to **Agents → Enroll New Machine**, enter the PC name (e.g. `KIDS-PC-01`) and your server's LAN IP/hostname (`<SERVER_IP>:9443`), and download the signed `.tethercfg` enrollment profile.
2. Create the protected directories and copy the binaries + enrollment profile:

```powershell
New-Item -ItemType Directory -Path 'C:\ProgramData\TetherGuard' -Force | Out-Null
New-Item -ItemType Directory -Path 'C:\Program Files\TetherGuard' -Force | Out-Null

Copy-Item .\guard-agent.exe  'C:\ProgramData\TetherGuard\guard-agent.exe' -Force
Copy-Item .\guard-helper.exe 'C:\Program Files\TetherGuard\guard-helper.exe' -Force
Copy-Item .\KIDS-PC-01.tethercfg 'C:\ProgramData\TetherGuard\agent.tethercfg' -Force
```

3. Create `C:\ProgramData\TetherGuard\agent.toml`:

```toml
machine_id = "KIDS-PC-01"
service_name = "TetherGuardAgent"
data_dir = "C:\\ProgramData\\TetherGuard"

[tunnel]
profile_path = "C:\\ProgramData\\TetherGuard\\agent.tethercfg"
server_hostname = "guard.yourhome.lan"
```

*(Note: `guard-server` automatically pushes the Ed25519 parent signing public key over the authenticated mTLS tunnel on first connect via TOFU pinning; you may also pin `parent_signing_pubkey_hex` explicitly under `[tunnel]`.)*

### 4.2 Install and Start the `TetherGuardAgent` Windows Service
```powershell
& 'C:\ProgramData\TetherGuard\guard-agent.exe' --install
Get-Service TetherGuardAgent
```

Confirm the machine appears **Online** in the Parent Web UI under **Agents** (typically within 5–15 seconds).

### 4.3 Run the One-Shot Windows Lockdown Script
Always preview with `-WhatIf` first, supplying the kid Windows usernames in `-KidAccounts` so the script verifies none of them have Administrator privileges:

```powershell
# 1. Dry-run preview (makes zero changes)
powershell -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
    -Mode Apply `
    -ServerHost 192.168.1.10 `
    -KidAccounts Leo,Maya `
    -WhatIf

# 2. Apply hardening (creates one-time baseline backup at C:\ProgramData\TetherGuard\lockdown-backup.json)
powershell -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
    -Mode Apply `
    -ServerHost 192.168.1.10 `
    -KidAccounts Leo,Maya

# 3. Verify compliance (exit code 0 = all checks passed)
powershell -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 `
    -Mode Verify `
    -KidAccounts Leo,Maya
```

What `windows-lockdown.ps1` enforces:
- Verifies an enabled local Administrator (`S-1-5-32-544`) exists and every `-KidAccounts` user is a **Standard User**.
- Disables the built-in Windows **Guest** account (`*-501`) and restricts `SeSystemtimePrivilege` to `Administrators` + `LOCAL SERVICE`.
- Sets `ConsentPromptBehaviorUser = 1` (UAC credential prompt on secure desktop for Standard Users; pass `-AutoDenyStandardUserUac` if you prefer `0`).
- Sets `DisableMSI = 1`, `AlwaysInstallElevated = 0`, and disables Microsoft Store / AppX side-loading.
- Locks browser policies across **Edge**, **Chrome**, and **Firefox**: `DownloadRestrictions`, `DnsOverHttpsMode = off` (Edge/Chrome), `DNSOverHTTPS\Enabled = 0` & `Locked = 1` (Firefox), QUIC off, SafeSearch/Restricted Mode, and Private/Incognito disabled.
- Configures Windows Defender Firewall (`Group: "TetherGuard"`) to block external outbound **UDP/TCP 53** and **UDP/TCP 853** (plus known unfiltered public DoH bypass IPs) while preserving `guard-agent.exe`'s loopback (`127.0.0.1:53`), upstream DoH/DoT, failsafe DNS, and reverse tunnel traffic.
- Locks NTFS ACLs (`C:\ProgramData\TetherGuard` → `SYSTEM` + `Administrators` only; `C:\Program Files\TetherGuard` → `Users` Read/Execute only), configures SCM failure restart + hardened service SDDL, and registers the `\TetherGuard\TetherGuardHelper` logon task.

To cleanly roll back all registry policies, firewall rules, and the helper task at any time:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows-lockdown.ps1 -Revert
```

---

## 5. Verifying Auto-SID Binding & Admin Exemption

1. In the Parent Web UI under **Policies & Rules**, configure each kid profile's `auto_match_usernames` (e.g. `["Leo"]`, `["Maya"]`) and click **Save & Push Policy**.
2. Sign into the Windows PC using a **kid Standard User** account:
   - Confirm the `guard-helper` tray icon appears and displays the **first-login transparency notice** + live remaining budget tooltip.
   - In the Parent Web UI under **Overview**, confirm the kid card updates to **Online** with live remaining minutes and active foreground app.
   - Under **Policies & Rules → Unassigned Accounts** (or `GET /api/v1/accounts`), confirm the kid's Windows account is bound by immutable **Windows SID** (`S-1-5-21-...`) with status `bound`. If the Windows username did not match `auto_match_usernames`, bind it in one click from the Unassigned Accounts table.
3. Sign into the Windows PC using your **Parent Administrator** account:
   - Confirm the account appears as `exempt_admin` in **Agents / Accounts** and experiences zero screen-time, browser, DNS, UIA, or install restrictions.
4. Verify DNS enforcement from the kid session:
   - Confirm normal allowed domains resolve cleanly through `127.0.0.1:53`.
   - Confirm a blocked domain or disabled service resolves to sinkhole / `NXDOMAIN`, and `nslookup example.com 8.8.8.8` is blocked by Windows Firewall while `guard-agent.exe` maintains upstream DoH connectivity.

---

## 6. Testing Offline TOTP Unlock & Recovery

Confirm offline emergency unlocks work **even with the network cable unplugged / Wi-Fi disabled**:

1. Disconnect the target PC from the LAN/internet (or stop `guard-server` briefly).
2. In the kid's Windows session, open the **TetherGuard tray menu → Parent Offline Unlock**, or test directly from a terminal:
   ```powershell
   & 'C:\Program Files\TetherGuard\guard-helper.exe' --status
   & 'C:\Program Files\TetherGuard\guard-helper.exe' --unlock-code 123456 --unlock-mins 30
   ```
   *(Replace `123456` with the live 6-digit code from your `TetherGuard Offline Unlock` authenticator entry.)*
3. Confirm the response reports **unlock granted** for 30 minutes.
4. Immediately re-submit the **exact same 6-digit code** and confirm it is **rejected** (monotonic anti-replay protection).
5. Reconnect the network and confirm the agent automatically reconnects over mTLS and flushes its encrypted local outbox to `guard-server`.
6. **Dead-Man's Switch Recovery:** If a bad policy, DNS, or firewall update ever drops agent-to-server connectivity, `guard-agent` automatically rolls back to the last known-good revision after `dead_mans_switch_ack_secs` (default `60s`) and restores `failsafe_fallback_dns` (`1.1.1.3`, `1.0.0.3`) on clean shutdown or unrecoverable DNS failure.

---

## 7. Optional External Adapters (Strictly Opt-In)

All external integrations are disabled by default (`enabled = false`) and are never required. To enable any adapter in `config.toml`:
- **Discord (`[adapters.discord]`):** Set `enabled = true`, export `TETHERGUARD_DISCORD_WEBHOOK` (and `TETHERGUARD_DISCORD_PUBLIC_KEY` if wiring Discord Interactions to `POST /api/v1/adapters/discord/interactions`).
- **Home Assistant MQTT (`[adapters.home_assistant]`):** Set `enabled = true`, configure `mqtt_host`/`mqtt_port` (and optional `TETHERGUARD_MQTT_USER`/`TETHERGUARD_MQTT_PASS`). Auto-discovery automatically registers 9 entities per kid (`remaining_minutes`, `time_bank_minutes`, `status`, `active_app`, `lock_switch`, `bonus_30m_button`, `install_mode_switch`, `homework_mode_switch`, `holiday_mode_switch`).
- **AdGuard Home LAN Sync (`[adapters.adguard_home]`):** Set `enabled = true`, configure `base_url`, `TETHERGUARD_AGH_USER`/`TETHERGUARD_AGH_PASS`, and optional `[[adapters.adguard_home.client_mappings]]` to mirror per-kid service/domain blocks to consoles, TVs, and tablets while preserving your own custom AdGuard rules outside `# tetherguard:begin`..`# tetherguard:end`.
