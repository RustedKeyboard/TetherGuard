# TetherGuard — Architecture & Phased Build Plan

## Target Workspace Layout
```text
tetherguard/
├── crates/
│   ├── tether-core/          # Shared mTLS/crypto, Ed25519 signing, protocol framing, reverse tunnel, Windows service runner
│   ├── guard-policy/         # SID policy schema, auto-match bindings, schedules, time bank, whitelists, rules.toml scanner, offline TOTP
│   ├── guard-agent/          # Windows LocalSystem service, auto SID discovery, offline SQLite, embedded hickory-server DNS, enforcement
│   ├── guard-helper/         # User-session helper: active window, idle+audio, UIA probe, toasts, TOTP unlock, kid tray UI, snapshots
│   └── guard-server/         # Single self-contained binary: Axum + rust-embed UI, encrypted SQLite, event bus, /api/v1/* API, optional adapters
├── scripts/
│   └── windows-lockdown.ps1  # One-shot SYSTEM hardening script (UAC, MSI, Store, Guest disable, browser DoH/downloads, Firewall)
└── config/
    ├── config.example.toml   # Server & optional adapter config
    ├── rules.example.toml    # Tiered keyword/slang/emoji alert rules
    └── policy.example.json   # Starter per-kid policy template with auto-match usernames
```

---

## Phase 1: Workspace Split & `tether-core` Extraction
**Goal:** Refactor the forked Tether repo into a Cargo workspace without breaking existing networking or crypto guarantees.
- [ ] Convert repo root into a Cargo workspace with `crates/tether-core`, `crates/guard-policy`, `crates/guard-agent`, `crates/guard-helper`, and `crates/guard-server` member skeletons (minimal compilable crates only for future phases).
- [ ] Move Tether's shared transport, mTLS/crypto handshake, Ed25519 signing/verification primitives, protocol framing, and Windows service bootstrap into `tether-core`.
- [ ] Define versioned control-plane message enums in `tether-core` covering:
  - Heartbeats, policy sync, policy ACK, and timed bypass tokens.
  - `AccountInventory { accounts: Vec<DiscoveredAccount> }` (`windows_sid`, `username`, `display_name`, `is_admin`).
  - Action commands (`Lock`, `GrantBonus`, `AllowInstalls`, `ToggleHomework`, `ToggleTrustMode`, `ToggleHoliday`, `RequestSnapshot`, `UpdateHardwareControls`).
  - Kid requests (bonus time, chore claims, blocked app/USB/domain access requests, Flag-to-Parent), telemetry/alert uploads, and signed binary update notifications.
- [ ] **Acceptance:** `cargo check --workspace` and `cargo test --workspace` pass; existing Tether handshake/crypto unit tests pass intact.

---

## Phase 2: `guard-policy` Schema, Rules Scanner & Offline TOTP
**Goal:** Build the pure-Rust, platform-independent policy engine, account matcher, keyword scanner, and offline TOTP verifier.
- [ ] Define versioned JSON policy structs matching `config/policy.example.json`:
  - Profile matching via `auto_match_usernames: Vec<String>` and server-managed multi-PC `bound_accounts: Vec<BoundAccount>` (`agent_id`, `windows_sid`, `username`, `display_name`, `bound_method`, `last_seen`).
  - Global safety flags: `exempt_admin_accounts` (default `true`) and `unassigned_standard_account_mode` (`notify_only` | `restrict_until_assigned`).
  - Weekday vs. weekend budgets, curfews, custom recurrence overrides, **Holiday / School-Break** ranges/toggle, **Rollover Time Bank**, and **Chore-to-Minutes** definitions.
  - App **Category Buckets** (`AlwaysAllowed`, `Budgeted`, `Blocked`), per-app schedules, and allowlist-only **Homework / Focus Mode**.
  - Per-profile **Trust Mode**, unapproved browser blocklist, wildcard path / SHA-256 / Authenticode publisher whitelists, USB hardware ID/serial whitelist, DNS service bundles, and hardware mic/webcam controls.
- [ ] Implement the text safety scanner (`aho-corasick` + optional `regex`) loaded from reloadable `rules.toml`:
  - Normalization pass (lowercase, strip zero-width Unicode chars, collapse obfuscated punctuation/spaces, leetspeak folding).
  - Tiered severities (`Low`, `Medium`, `High`, `Critical`) with plain-English slang/emoji glosses and global/per-rule stopwords.
  - Per-rule alert cooldown/deduplication and **sliding-window escalation scoring** (including late-night microphone bonus score).
- [ ] Implement RFC 6238 **offline TOTP verification** for parent override codes.
- [ ] **Acceptance:** Unit tests pass for schedule evaluation, rollover math, Homework Mode, auto-matching (never binding admins), wildcard path matching, obfuscated keyword normalization, escalation scoring, cooldowns, and TOTP validation.

---

## Phase 3: `guard-agent` Core Service, Auto-SID Discovery & Offline SQLite
**Goal:** Build the resilient `LocalSystem` Windows service with automatic SID reporting, local persistence, session awareness, and rollback safety.
- [ ] Implement local SQLite storage in `guard-agent` for active policy snapshots, daily usage counters per Windows SID, pending alert queue, and previous-good policy rollback snapshot.
- [ ] Connect `guard-agent` to `guard-server` via `tether-core` reverse tunnel; enforce cached SQLite policies seamlessly while offline.
- [ ] Implement **automated local account & SID discovery** (`#[cfg(windows)]`):
  - Enumerate interactive local accounts via `NetUserEnum`, `LookupAccountNameW`, and `ConvertSidToStringSidW`, cross-checked with active WTS logons (`WTSQuerySessionInformation`) to catch Microsoft Accounts.
  - Check built-in Administrators group membership (`S-1-5-32-544`) to set `is_admin`.
  - Send `AccountInventory` on agent connect and whenever a new Windows session logs in; enforce all budgets/rules locally strictly by **SID** once bound.
- [ ] Implement Windows session & power tracking (`WTS_SESSION_LOCK`, `WTS_SESSION_UNLOCK`, `WTS_CONSOLE_CONNECT`, `WTS_CONSOLE_DISCONNECT`, `PBT_APMSUSPEND`, `PBT_APMRESUMEAUTOMATIC`) so Fast User Switching and sleep never skew timers.
- [ ] Implement **clock-tamper detection** using monotonic elapsed time (`std::time::Instant`) cross-checked against server UTC.
- [ ] Implement **60-second dead-man's switch rollback**: require a confirmed server heartbeat ACK within 60 seconds after applying policy/DNS/firewall changes or revert to the previous SQLite policy snapshot.
- [ ] Implement local authenticated IPC (named pipe with strict ACLs) and mutual watchdog supervision between `guard-agent` and `guard-helper`.
- [ ] **Acceptance:** Workspace builds and passes unit tests for offline counter persistence, SID account inventory serialization, monotonic clock drift detection, and dead-man's switch rollback state machine.

---

## Phase 4: Embedded Local DNS Proxy (`hickory-server`)
**Goal:** Make DNS filtering and DNS query logging 100% self-contained inside `guard-agent`.
- [ ] Embed `hickory-server` (UDP/TCP listener on `127.0.0.1:53`) with encrypted upstream forwarding (DoH/DoT) defaulting to a family-filtered upstream (e.g., `family.adguard-dns.com` or `1.1.1.3`).
- [ ] Enforce the active Windows SID's DNS policy per query:
  - Allowlist-only mode when Homework Mode is active.
  - Per-kid service bundle toggles and custom allow/block lists.
  - Return NXDOMAIN / sinkhole response for blocked domains and emit a `DomainBlocked` event.
- [ ] Stream queried domains through the in-memory `guard-policy` `aho-corasick` scanner (logging alerts with active SID and timestamp).
- [ ] Implement Windows adapter DNS binding (`127.0.0.1`), OS resolver cache flush on SID switch or policy update (WMI `MSFT_DNSClientCache::Clear` with `ipconfig /flushdns` fallback), and **fail-safe DNS restore** (revert adapter to `1.1.1.3` on clean shutdown or unrecoverable proxy crash).
- [ ] Always exempt `guard-agent`'s own server domain/tunnel and upstream resolver from sinkholing.
- [ ] **Acceptance:** Integration tests against an ephemeral loopback UDP/TCP port verifying allow, block, Homework allowlist-only mode, `aho-corasick` domain alerting, and fail-safe shutdown behavior.

---

## Phase 5: Process Budgets, Install Blocking, USB Control & Hardware Switches
**Goal:** Enforce per-app time limits, block unapproved software/browsers/USBs, and manage mic/webcam access.
- [ ] Implement process inspection (`sysinfo` + Win32 canonical path, SHA-256 hashing, and Authenticode signer verification via `WinVerifyTrust`):
  - Never rely solely on bare `.exe` filename.
  - Deduct time for `Budgeted` apps only while foreground unless `count_in_background` is true.
- [ ] Implement user-space & portable install blocker:
  - Default-deny executables launching from `C:\Users\*`, `Downloads`, `AppData`, `Temp`, or removable drives unless matched by wildcard path, SHA-256 hash, or valid Authenticode publisher whitelist.
  - Block unapproved/portable browsers (`opera.exe`, `brave.exe`, `tor.exe`, unmanaged `firefox.exe`, etc.).
  - Terminate blocked processes, record path + SHA-256, and emit `InstallBlocked` for one-click parent whitelisting.
- [ ] Implement signed, time-limited **`AllowInstalls` bypass token** verified via `tether-core` Ed25519 keys, automatically re-locking on expiration.
- [ ] Implement **USB removable storage monitor**: detect newly mounted removable drives, read hardware ID/serial number, deny access/execution for non-whitelisted drives, and emit `UsbBlocked` with serial metadata.
- [ ] Implement scheduled/on-demand **microphone & webcam kill-switches** (Windows per-user privacy registry capability toggles) plus mic-in-use logging fed into the escalation engine.
- [ ] **Acceptance:** Unit tests for path/hash/signer policy evaluation, timed bypass expiration, USB whitelist matching, and escalation scoring.

---

## Phase 6: `guard-helper` User-Session Tray App & Scoped Safety Probes
**Goal:** Build the lightweight user-session companion for warnings, kid workflows, smart idle detection, and scoped safety context.
- [ ] Implement **smart idle detection**: session counts as active if keyboard/mouse input occurred within `idle_threshold_secs` (`GetLastInputInfo`) OR system audio peak is greater than 0 (`IAudioMeterInformation`) OR a budgeted app is foreground.
- [ ] Log active foreground window title + owning process (`GetForegroundWindow` / `GetWindowTextW`) periodically and scan via `guard-policy`.
- [ ] Implement graceful budget/curfew UX:
  - Toast notifications at 15 min, 5 min, and 1 min remaining.
  - Enforce `LockWorkStation` on expiry (or reminder-only notification when **Trust Mode** is enabled).
  - Include an **Offline TOTP Parent Override** unlock dialog validated locally against the shared TOTP secret.
- [ ] Add a clean **First-Sign-In Transparency Banner** explaining time limits, blocked apps, and safety alerts.
- [ ] Add kid-side system tray actions:
  - **Request +30 Min** (with optional reason)
  - **Request Access** (for recently blocked app, domain, or USB drive)
  - **Mark Chore Done** (triggers parent approval for Time Bank credit)
  - **Flag Something Weird** (captures immediate screenshot + optional note straight to parent dashboard)
- [ ] Implement **scoped Windows UI Automation (UIA) probe**:
  - Inspect ONLY allowlisted browser/chat processes (`uia_probe.allowlisted_processes`), skipping password fields, with strict execution timeout.
  - Record `uia_unreadable` when a window/canvas exposes no usable tree instead of assuming clean activity.
- [ ] Implement **event-triggered single screenshot capture** (compressed WebP/JPEG) fired ONLY on `High`/`Critical` alerts or kid-initiated Flags—never continuous recording, never raw keylogging.
- [ ] **Acceptance:** Workspace compiles cleanly; tests verify idle state machine, Trust Mode vs. hard-lock behavior, UIA timeout/fallback handling, and TOTP override flow.

---

## Phase 7: Self-Contained `guard-server`, Auto-Binding & Mobile-Ready API
**Goal:** Build the single-binary server with encrypted storage, automated SID binding, retention, event bus, and API ready for both the web UI and a future Android app.
- [x] Set up `guard-server` using `axum` + SQLite with **encryption at rest** for sensitive tables and triggered snapshot files (using `TETHERGUARD_MASTER_KEY`) plus an automatic **retention/pruning job**.
- [x] Implement **automated SID account binding**:
  - Persist `(agent_id, windows_sid, username, display_name, is_admin)` from `AccountInventory` messages.
  - Auto-bind non-admin accounts whose username matches a profile's `auto_match_usernames` (case-insensitive) and immediately push updated policy back to that agent.
  - Track unrecognized non-admin accounts as `unassigned` and expose bind/unbind endpoints.
- [x] Implement internal event bus (`tokio::sync::broadcast`) persisting every event (`AlertTriggered`, `BudgetExpired`, `BonusRequested`, `ChoreSubmitted`, `InstallBlocked`, `UsbBlocked`, `TamperDetected`, `ClientOffline`, `KidFlagged`, `UnassignedAccountDetected`) to SQLite before broadcasting.
- [x] Define the `NotificationSink` trait (ready for future `ntfy`, UnifiedPush, or FCM alongside optional adapters).
- [x] Expose versioned REST + WebSocket API (`/api/v1/*`) for the embedded web UI and future Android app:
  - Device pairing via revocable crypto tokens / QR payload (`/api/v1/auth/pair`).
  - Unified action endpoint (`POST /api/v1/kids/{id}/actions`).
  - **Multi-parent audit log** recording which parent identity executed every override/approval.
  - One-click **policy/database backup export & import** endpoints.
- [x] Implement **Ed25519 signed agent update distribution** so `guard-agent` verifies signature before swapping binaries.
- [x] **Acceptance:** API integration tests covering pairing auth, auto-SID binding (and admin exemption), unified actions, audit logs, encrypted snapshot storage/pruning, backup export/import, and Ed25519 update verification.

---

## Phase 8: Embedded Parent Web UI (`rust-embed`)
**Goal:** Bake a clean, responsive parent dashboard directly into `guard-server` so zero external frontend hosting is required.
- [x] Embed static frontend assets in `guard-server` using `rust-embed` (served alongside `/api/v1/*`).
- [x] Build core views wired to live WebSocket + REST endpoints:
  - **Overview:** Per-kid cards showing active PC(s), remaining budget + Time Bank, active app, mic/cam status, and instant Lock / +30m / Homework / Install Mode buttons.
  - **Approval Queue:** One-click Approve/Deny for kid time requests, chore claims, blocked executables (with SHA-256 + path), blocked USB drives (with serial), and blocked domains.
  - **Safety & Alerts:** Severity-filtered feed with slang/emoji glosses, escalation reasons, triggered/flagged snapshots, and pin/dismiss controls.
  - **Policies & Rules:** Visual editor for schedules, Holiday overrides, Trust Mode, DNS service toggles, **Unassigned Accounts** 1-click SID binding panel, `rules.toml` hot-reload, multi-parent audit log, and backup/restore.
  - **Agents:** Online status, discovered accounts per PC, tamper/offline history, and one-click signed agent update trigger.
- [x] **Acceptance:** `guard-server` runs as a single self-contained binary serving the working UI with zero placeholder handlers or mock data.

---

## Phase 9: Optional External Adapters (Discord, Home Assistant, AdGuard Home)
**Goal:** Wire optional integrations behind `config.toml` feature toggles so they are 100% opt-in.
- [x] **Discord Adapter (Optional):** Implement `NotificationSink` for Discord webhooks (formatted embeds by severity, snippet + slang gloss) plus optional interactive Approve/Deny callbacks wired to the unified action handler.
- [x] **Home Assistant MQTT Adapter (Optional):** Publish MQTT auto-discovery configs and live states per kid (`remaining_minutes`, `time_bank_minutes`, `status`, `active_app`, `lock_switch`, `bonus_30m_button`, `install_mode_switch`, `homework_mode_switch`, `holiday_mode_switch`) and subscribe to command topics.
- [x] **AdGuard Home LAN Sync Adapter (Optional):** Optional API client to mirror per-kid service/domain blocks to an external AdGuard Home instance for non-Windows LAN devices.
- [x] **Acceptance:** Unit/mock tests confirm each adapter formats payloads cleanly when enabled and `guard-server` runs cleanly when all three are disabled.

---

## Phase 10: One-Shot Windows Lockdown Script & Deployment Checklist
**Goal:** Close OS-level bypasses on target Windows machines cleanly and reproducibly.
- [x] Write `scripts/windows-lockdown.ps1` (idempotent, runs as `SYSTEM`, includes `-WhatIf` and `-Revert`):
  - Verify kid accounts are Standard Users and disable the built-in Windows Guest account.
  - Set `ConsentPromptBehaviorUser = 1` (UAC credential prompt for standard users).
  - Set `DisableMSI = 1` for non-admin installs and disable Microsoft Store app installs.
  - Apply browser policies: `DownloadRestrictions` plus DoH lockdown for Chrome (`DnsOverHttpsMode = off`), Edge (`DnsOverHttpsMode = off`), and Firefox (`DNSOverHTTPS\Enabled = 0`, `Locked = 1`).
  - Add Windows Firewall outbound block rules for UDP/TCP ports `53` and `853` for all processes except `guard-agent.exe`.
- [x] Write `DEPLOYMENT.md` covering BIOS/UEFI password + disabling USB boot, generating Ed25519/mTLS/TOTP keys, installing `guard-agent` service, verifying auto-SID binding, and testing offline TOTP unlock.
- [x] **Acceptance:** Script passes PowerShell syntax validation (`PSParser`), supports `-WhatIf` / `-Revert`, and leaves `guard-agent.exe` network access intact.

---

## Phase 11A: Cross-Platform Abstractions & Schema Generalization
**Goal:** Abstract `windows_sid` to `os_user_id` and introduce `PlatformBackend` traits, keeping existing Windows logic intact but ready for Linux/macOS.
- [x] Generalize `windows_sid` to `os_user_id` across protocol messages, policy structs, SQLite schemas, and API responses. Add `#[serde(alias = "windows_sid")]` for backward compatibility.
- [x] Implement an automatic SQLite migration in `guard-agent` and `guard-server` to map old Windows-specific tables to generalized `os_user_id`.
- [x] Add `os_family` (`Windows` | `Linux` | `MacOs`) and `arch` metadata to agent heartbeats, `AccountInventory`, `DiscoveredAccount`, `BoundAccount`, and signed update manifests.
- [x] Generalize path matchers in `guard-policy` to handle OS path separators, case sensitivity, macOS `.app` bundles, and OS-aware defaults (`C:\Users\*`, `/home/*`, `/Users/*`, `/tmp`).
- [x] Abstract daemon lifecycle (`tether-core`) and `guard-agent` <-> `guard-helper` IPC behind generic interfaces. (Windows uses named pipes; prep Unix domain sockets with UID verification).
- [x] Extract OS-specific logic in `guard-agent` and `guard-helper` into `PlatformBackend` trait modules (`account_discovery`, `session_monitor`, `dns_system`, `process_inspector`, `install_blocker`, `usb_monitor`, `hardware_controls`, `idle_audio`, `window_ui_probe`, `screen_capture`, `lock_and_notify`). Move Windows implementation to `platform/windows.rs` behind `#[cfg(target_os = "windows")]`.
- [x] **Acceptance:** Workspace compiles, Windows builds successfully, tests pass without warnings. Existing `guard-policy` behavior is maintained.

---

## Phase 11B: Linux Client Backend & Hardening
**Goal:** Implement the full `PlatformBackend` for Linux (`guard-agent` and `guard-helper`) alongside its OS lockdown script.
- [x] **Account Discovery & Sessions:** Implement user enumeration via `/etc/passwd` (UID >= 1000, `root`/`sudo`/`wheel` check). Monitor session changes via `systemd-logind` D-Bus.
- [x] **Embedded DNS (`hickory-server`):** Bind to `127.0.0.1:53`, manage `systemd-resolved` or `/etc/resolv.conf`, handle cache flush (`resolvectl flush-caches`), and restore `1.1.1.3` on fail.
- [x] **Process Budgets & Install Blocking:** Inspect `/proc/<pid>/exe` + SHA-256. Block user-space (`/home/*/Downloads`, `/tmp`, `/dev/shm`, removable mounts) unapproved executables using `fanotify` fallback to real-time process watcher. Block unapproved browsers.
- [x] **USB Whitelisting:** Monitor removable block devices (`udev`/sysfs), unmount/deny non-whitelisted drives, emit `UsbBlocked`.
- [x] **Hardware Controls & Audio:** Detect idle via D-Bus; active audio/mic via PipeWire/PulseAudio. Implement curfew mic mute and `/dev/video*` restriction.
- [x] **Helper (`guard-helper`):** Probe X11+AT-SPI2 for active window/text (handling `uia_unreadable` gracefully on Wayland). Implement D-Bus notifications, `loginctl lock-session`, system tray + offline TOTP unlock, and triggered screenshots (X11/Wayland portal).
- [x] **Hardening Script:** Create `scripts/linux-lockdown.sh` (`--dry-run`, `--revert`). Install `systemd` units, `nftables` outbound DNS blocks (exempting `guard-agent` UID), and managed browser DoH/download JSON policies.
- [x] **Acceptance:** Linux agent compiles via `cargo build --target x86_64-unknown-linux-gnu` (or similar), unit tests pass, and hardening script handles dry-runs.

---

## Phase 11C: macOS Client Backend & Hardening
**Goal:** Implement the full `PlatformBackend` for macOS (`guard-agent` and `guard-helper`) alongside its OS lockdown profile/script.
- [ ] **Account Discovery & Sessions:** Implement user enumeration (UID >= 501, `admin` group check). Monitor `SCDynamicStore`/`NSWorkspace`/IOKit for lock, switch, and sleep events.
- [ ] **Embedded DNS (`hickory-server`):** Configure active network services via `networksetup`/`scutil`, flush cache (`dscacheutil`), restore `1.1.1.3` on fail.
- [ ] **Process Budgets & Install Blocking:** Inspect canonical paths, Apple code signature/Team ID (`codesign`). Enforce real-time termination of user-space/Downloads unapproved executables and browsers (handling Endpoint Security entitlement constraints without stubs).
- [ ] **USB Whitelisting:** Monitor external volumes via `DiskArbitration`+IOKit, unmount/deny non-whitelisted drives, emit `UsbBlocked`.
- [ ] **Hardware Controls & Audio:** Detect idle via `IOHIDSystem`; CoreAudio streams for video/mic tracking. Report TCC status if MDM is absent for mic muting.
- [ ] **Helper (`guard-helper`):** Probe active window/Accessibility text via `AXUIElement` (recording `uia_unreadable` if TCC fails), macOS notifications, screen lock, menu-bar tray + TOTP unlock, and Screen Recording TCC-aware screenshots.
- [ ] **Hardening Script & Profile:** Create `scripts/macos-lockdown.sh` (`--dry-run`, `--revert`), `launchd` plists, `pf` firewall anchor blocking outbound DNS (exempting `guard-agent` UID), and `.mobileconfig` disabling DoH/risky downloads.
- [ ] **Acceptance:** macOS agent compiles via `cargo build --target aarch64-apple-darwin` (or similar), unit tests pass, and scripts handle dry-runs.

---

## Phase 11D: Server, Web UI Multi-OS Updates & Documentation
**Goal:** Upgrade `guard-server` and the embedded Web UI to handle cross-platform realities seamlessly.
- [x] **Web UI Updates:** Display OS badges (Windows/Linux/Mac), handle `os_user_id` binding across mixed-OS households, and upload/push OS/arch-specific signed agent updates.
- [x] **Config & Docs:** Update `config/config.example.toml`, `rules.example.toml`, and `policy.example.json` with multi-OS examples. Overhaul `DEPLOYMENT.md` to cover Linux (`systemd`, `nftables`) and macOS (MDM/TCC, `launchd`) deployment.
- [x] **Acceptance:** `guard-server` runs perfectly, UI handles cross-platform mocked agents without regressions.

---

## Phase 11E: Cross-Platform CI Verification
**Goal:** Automate build and test pipelines across all target OS platforms to prevent regressions.
- [x] Add/Update `.github/workflows/ci.yml` matrix to run `cargo check` and `cargo test` on `windows-latest`, `ubuntu-latest`, and `macos-latest`.
- [x] Perform final audit confirming Windows compatibility remains 100% intact.
- [x] **Acceptance:** CI pipeline passes completely on all three operating systems.

---

## Phase 12: Cross-Device Pooled Budgets, Scoped Soft-Landing, Generic Launcher Rules & Helper Actions
**Goal:** Close device-hopping budget gaps across multi-PC households, add humane soft-landing enforcement, enable launcher/Java sub-process matching, and complete kid-facing helper actions & snapshot transparency.
- [x] **Cross-Device Pooled Time Budgets:** Add server-authoritative `profile_daily_pool` / `profile_daily_app_usage` / `usage_report_dedup` SQLite ledger in `guard-server`, idempotent `UsageDeltaReport` sync and 10-minute `BudgetPoolSync` leases over mTLS, offline fallback in `guard-agent`, pooled `/api/v1/overview` reporting, and single-credit parent/chore bonus sync (preventing multi-PC double-crediting).
- [x] **Scoped Graceful "Soft Landing" Enforcement:** Add `SoftLandingConfig` (`lock_session_on_budget_exhausted`, `curfew_warning_thresholds_mins`, `graceful_close_secs`, `notify_on_parent_snapshot`), pre-curfew countdown toasts, session-lock-without-killing-open-apps on daily budget exhaustion, and graceful close (`WM_CLOSE` / `SIGTERM`) before forced termination on per-app daily caps and Homework Mode.
- [x] **Generic `cmdline_glob` & `parent_path_glob` App Rules + `count_in_background` Fix:** Extend `AppRule`, `BudgetedAppRule`, `RunningProcess`, and `evaluate_app_launch` to match launcher/Java child processes without brittle title scrapers, and honor `count_in_background: false` using `guard-helper` foreground activity.
- [x] **Snapshot Transparency & Kid Helper Actions:** Show kid-visible `"Parent Safety Check"` toast on `RequestSnapshot`, wire `BonusTimeRequest` / `FlagToParent` / `RequestResult` over helper IPC, add Win32 tray menu actions (`Request +30 Min`, `Flag Something Weird`) and `guard-agent` one-shot CLI flags (`--request-bonus`, `--bonus-reason`, `--flag`).
- [x] **Acceptance:** `cargo check --workspace` and `cargo test --workspace` pass with unit and E2E tests covering cross-device pooled sync, idempotent dedup, single-credit bonuses, soft-landing escalation, `cmdline_glob`/`parent_path_glob`, `count_in_background`, snapshot transparency, and helper actions.

---

## Phase 13: Single-File Download Quarantine, VPN/TUN & Boot Tamper Detection, and Browser Policy Parity
**Goal:** Close remaining endpoint bypass vectors with one-tap SHA-256 download approval, VPN interface & boot/sleep anomaly detection, and hardened browser policy parity across Windows, Linux, and macOS.
- [x] **Single-File Download Quarantine:** Extend `InstallBlocked` with SHA-256 hash & publisher metadata into a one-tap **Approve This File (SHA-256)** parent approval action issuing a single-hash `SignedAllowInstallsToken`.
- [x] **VPN/TUN & Boot/Sleep Tamper Detection:** Detect newly created TUN/TAP/WireGuard/OpenVPN interfaces, unexpected heartbeat/boot gaps (Safe Mode / offline gaps), and unauthorized WSL/VM evasion signals without false-positive lockouts.
- [x] **Enforced Browser Policy Parity:** Extend `scripts/windows-lockdown.ps1` (per-SID `HKU\<SID>` policies for non-admin kids), `scripts/linux-lockdown.sh`, and `scripts/macos-lockdown.sh` (`.mobileconfig`) to lock down DoH/DoQ, Incognito/Guest profiles, extension allowlists, and SafeSearch/YouTube Restricted Mode.
- [x] **Acceptance:** Lockdown scripts pass syntax validation (`PSParser` / `bash -n`) with `-WhatIf`/`--dry-run` & `-Revert`/`--revert`, and E2E tests verify SHA-256 single-file approval and tamper alert generation.

---

## Phase 14: Weekly Family Digests & Age-Tiered Starter Presets
**Goal:** Give parents low-friction weekly visibility and curated starter policies with gradual relaxation into Trust Mode.
- [x] **Weekly Family Digests:** Server-side weekly rollup job summarizing top apps, pooled screen-time & time-bank trends, and top blocked domains/services; display in embedded Web UI and optionally dispatch to enabled notification sinks.
- [x] **Age-Tiered Starter Presets:** Built-in starter policy templates (e.g., Ages 6–9, 10–12, 13–15, 16+ Trust Mode) selectable in the Web UI and onboarding flow without overriding admin exemptions.
- [x] **Acceptance:** Weekly digest calculations and preset validation pass unit/E2E tests cleanly with zero external dependencies.

---

## Phase 15: Optional Adapters — AdGuard Schedule Sync, Router/Firewall Adapters & Local AI Triage
**Goal:** Add strictly opt-in `config.toml` adapters that leave core binaries 100% self-contained when disabled.
- [x] **AdGuard Home Curfew/Homework/Budget Sync:** Extend the optional AdGuard Home adapter to mirror live curfew, Homework Mode, and budget exhaustion states to LAN devices.
- [x] **Router & Firewall Adapters (UniFi / OPNsense / OpenWrt):** Optional per-child MAC/VLAN pause/resume adapter triggered on curfew, Homework Mode, or pooled budget exhaustion.
- [x] **Optional Local AI Alert Triage (Ollama HTTP):** Opt-in server-side triage adapter sending escalated alert snippets to a local Ollama endpoint for false-positive reduction and topic-only summaries without storing raw transcripts.
- [x] **Acceptance:** Mock HTTP adapter tests pass when enabled and `guard-server` runs cleanly with zero external dependencies when all adapters are disabled.