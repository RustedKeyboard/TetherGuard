# TetherGuard Android Companion — Antigravity Rules

1. **One Phase Per Turn:** Execute `android/ARCHITECTURE_PLAN.md` strictly in order (`A1` through `A8`). Never scaffold future phases early.
2. **Plan Before Editing:** Produce a concise Implementation Plan Artifact for ONLY the active phase and wait for approval before creating or modifying files.
3. **Stay Out of Legacy Client Folders:** Do NOT read, modify, or reference `tether-android/`, `tether-android-core/`, or `tether-agent/`. All new Android companion app code lives strictly inside `android/`.
4. **Match Live Rust Schemas:** Read the live `/api/v1/*` handlers and DTO structs in `crates/guard-server` and `crates/tether-core` before defining or editing Kotlin DTOs.
5. **Zero Stubs or Placeholders:** No `TODO()`, `NotImplementedError`, mock repositories, or hardcoded demo kids in production code.
6. **Security Invariants:** Never log bearer tokens, pairing codes, TOTP secrets, or decrypted snapshots. Enforce `FLAG_SECURE` on the TOTP and Snapshot screens and keep `usesCleartextTraffic="false"`.
7. **Verification Gate:** Before finishing any phase, run `.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug` inside `android/`, fix all errors, and check off ONLY the completed phase in `android/ARCHITECTURE_PLAN.md`.