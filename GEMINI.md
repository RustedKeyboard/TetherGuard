# TetherGuard (Parental Control Fork) — Agent Operating Rules

You are working on a self-contained Rust parental control fork of Tether (`RustCentralRMM`).
Follow these rules strictly on every turn:

1. **One Phase Per Turn:** Execute `ARCHITECTURE_PLAN.md` strictly in sequential order. NEVER start or scaffold a future phase until the current phase is completed, verified, and checked off.
2. **Plan Before Editing:** At the start of each phase, inspect only the relevant files and produce a concise Implementation Plan Artifact covering ONLY the active phase. Wait for user approval before modifying files.
3. **Zero Stubs or Placeholders:** No `todo!()`, `unimplemented!()`, mock policy engines, fake UI handlers, or hardcoded demo profiles. Every item in the active phase must contain real, working logic.
4. **Preserve Core Plumbing:** Keep Tether's existing mTLS/crypto handshake, revocable key model, and reverse-tunnel transport intact unless the active phase explicitly modifies `tether-core`.
5. **Self-Contained First:** The core server, embedded web UI, encrypted SQLite storage, and local `hickory-server` DNS proxy must run with zero external services. Discord, Home Assistant MQTT, AdGuard Home, and external push sinks are strictly optional adapters.
6. **Windows Safety Invariants:**
   - Never lock out or block the `guard-agent` binary, its service directory, or its own outbound tunnel/upstream DNS traffic.
   - Never auto-bind or enforce kid restrictions on Windows Administrator accounts (`S-1-5-32-544` members).
   - Isolate all Windows-only Win32/WMI/WTS calls behind `#[cfg(windows)]` modules with trait abstractions so `cargo test --workspace` passes on both Windows and Linux.
7. **Verification Gate:** Before finishing any turn, run:
   - `cargo check --workspace`
   - `cargo test --workspace`
   Report the exact command output, summarize changed files, and mark ONLY the completed phase checkboxes in `ARCHITECTURE_PLAN.md`.