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