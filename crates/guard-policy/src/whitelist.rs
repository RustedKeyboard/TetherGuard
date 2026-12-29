use crate::error::PolicyError;
use crate::schedule::{evaluate_curfew, is_homework_mode_active, LocalDateTime, LocalTime};
use crate::schema::{InstallWhitelist, KidProfile, PolicyDocument};
use serde::{Deserialize, Serialize};
use tether_core::signing::{verify_ed25519_signature_hex, Ed25519SigningKey};

/// Self-protection boundaries ensuring TetherGuard never blocks its own binaries, service directory,
/// or control-plane / upstream DNS endpoints (Windows Safety Invariant #1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfProtectionScope {
    /// Exact absolute paths to trusted TetherGuard binaries (never matched by bare filename).
    pub protected_exe_paths: Vec<String>,
    /// Rooted directory globs for privileged TetherGuard install/data directories.
    pub protected_path_globs: Vec<String>,
    pub always_exempt_domains: Vec<String>,
}

impl Default for SelfProtectionScope {
    fn default() -> Self {
        Self {
            protected_exe_paths: Vec::new(),
            protected_path_globs: vec![
                "C:\\ProgramData\\TetherGuard\\*".to_string(),
                "C:\\Program Files\\TetherGuard\\*".to_string(),
            ],
            always_exempt_domains: Vec::new(),
        }
    }
}

impl SelfProtectionScope {
    pub fn with_protected_exe_path(mut self, path: impl Into<String>) -> Self {
        self.add_protected_exe_path(path);
        self
    }

    pub fn add_protected_exe_path(&mut self, path: impl Into<String>) {
        let candidate = path.into();
        let Some((norm_cand, cand_ci)) = normalize_absolute_path(&candidate) else {
            return;
        };
        let exists = self.protected_exe_paths.iter().any(|existing| {
            normalize_absolute_path(existing).is_some_and(|(norm_ex, ex_ci)| {
                if cand_ci || ex_ci {
                    norm_ex.eq_ignore_ascii_case(&norm_cand)
                } else {
                    norm_ex == norm_cand
                }
            })
        });
        if !exists {
            self.protected_exe_paths.push(candidate);
        }
    }

    pub fn with_protected_path_glob(mut self, glob: impl Into<String>) -> Self {
        self.add_protected_path_glob(glob);
        self
    }

    pub fn add_protected_path_glob(&mut self, glob: impl Into<String>) {
        let candidate = glob.into();
        let Some((norm_cand, cand_ci)) = normalize_protected_glob(&candidate) else {
            return;
        };
        let exists = self.protected_path_globs.iter().any(|existing| {
            normalize_protected_glob(existing).is_some_and(|(norm_ex, ex_ci)| {
                if cand_ci || ex_ci {
                    norm_ex.eq_ignore_ascii_case(&norm_cand)
                } else {
                    norm_ex == norm_cand
                }
            })
        });
        if !exists {
            self.protected_path_globs.push(candidate);
        }
    }

    pub fn with_exempt_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.always_exempt_domains
            .extend(domains.into_iter().map(Into::into));
        self
    }

    pub fn is_protected_process(&self, exe_path: &str) -> bool {
        let Some((norm_exe, exe_ci)) = normalize_absolute_path(exe_path) else {
            return false;
        };

        if self.protected_exe_paths.iter().any(|p| {
            let Some((norm_p, p_ci)) = normalize_absolute_path(p) else {
                return false;
            };
            if exe_ci || p_ci {
                norm_p.eq_ignore_ascii_case(&norm_exe)
            } else {
                norm_p == norm_exe
            }
        }) {
            return true;
        }

        self.protected_path_globs.iter().any(|glob| {
            let Some((norm_glob, glob_ci)) = normalize_protected_glob(glob) else {
                return false;
            };
            if exe_ci || glob_ci {
                wildcard_match(&norm_glob.to_lowercase(), &norm_exe.to_lowercase())
            } else {
                wildcard_match(&norm_glob, &norm_exe)
            }
        })
    }

    pub fn is_exempt_domain(&self, query_domain: &str) -> bool {
        self.always_exempt_domains
            .iter()
            .any(|d| domain_matches(d, query_domain))
    }
}

/// Strip Win32 extended-length path prefixes (`\\?\`, `\\?\UNC\`) after converting `\` to `/`.
fn strip_win_extended_prefix(slashed: &str) -> String {
    if slashed.len() >= 8 && slashed[..8].eq_ignore_ascii_case("//?/unc/") {
        format!("//{}", &slashed[8..])
    } else if let Some(rest) = slashed.strip_prefix("//?/") {
        rest.to_string()
    } else {
        slashed.to_string()
    }
}

/// Split a slash-normalized path into `(root_prefix, rest)` when it has a local absolute root
/// (Windows drive root `X:/` or single-slash POSIX root `/`).
/// Rejects bare filenames, relative paths, drive-relative paths (`C:foo.exe`), and UNC paths (`//...`).
fn split_local_absolute_root(slashed: &str) -> Option<(String, &str)> {
    let bytes = slashed.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        return Some((slashed[..3].to_string(), &slashed[3..]));
    }
    if bytes.starts_with(b"/") && !bytes.starts_with(b"//") {
        return Some(("/".to_string(), &slashed[1..]));
    }
    None
}

/// Strictly normalize an absolute local path for self-protection comparisons.
/// Rejects bare filenames, relative paths, UNC paths, root-only paths, and any `..` segment.
/// Returns `(normalized_path, case_insensitive)`.
fn normalize_absolute_path(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slashed = strip_win_extended_prefix(&trimmed.replace('\\', "/"));
    let (root, rest) = split_local_absolute_root(&slashed)?;
    let mut segments = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return None;
    }
    let mut normalized = format!("{}{}", root, segments.join("/"));
    let case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"))
        || is_windows_style_path(trimmed)
        || is_windows_style_path(&normalized);
    if case_insensitive {
        normalized = normalized.to_lowercase();
    }
    Some((normalized, case_insensitive))
}

/// Strictly normalize a directory glob for `SelfProtectionScope::protected_path_globs`.
/// Requires a local absolute root, no `..` segments, at least 2 segments after root, and a
/// literal (wildcard-free) first directory segment so bare names (`guard-helper.exe`) and
/// overly broad root globs (`*`, `C:\*`, `/*`, `C:\*\*`) are always rejected.
fn normalize_protected_glob(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slashed = strip_win_extended_prefix(&trimmed.replace('\\', "/"));
    let (root, rest) = split_local_absolute_root(&slashed)?;
    let mut segments = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segments.push(seg);
    }
    if segments.len() < 2 || segments[0].contains(['*', '?']) {
        return None;
    }
    let mut normalized = format!("{}{}", root, segments.join("/"));
    let case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"))
        || is_windows_style_path(trimmed)
        || is_windows_style_path(&normalized);
    if case_insensitive {
        normalized = normalized.to_lowercase();
    }
    Some((normalized, case_insensitive))
}

/// Convert `\` to `/`, strip Win32 `\\?\` prefixes, and lexically resolve `.` and `..` segments
/// without popping past the filesystem root.
fn lexically_normalize_slashes(raw: &str) -> String {
    let slashed = strip_win_extended_prefix(&raw.trim().replace('\\', "/"));
    if slashed.is_empty() {
        return String::new();
    }
    let bytes = slashed.as_bytes();
    let (root, rest) = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/'
    {
        (&slashed[..3], &slashed[3..])
    } else if bytes.starts_with(b"//") {
        ("//", &slashed[2..])
    } else if bytes.starts_with(b"/") {
        ("/", &slashed[1..])
    } else {
        ("", slashed.as_str())
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if !stack.is_empty() && *stack.last().unwrap() != ".." {
                stack.pop();
            } else if root.is_empty() {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }
    format!("{}{}", root, stack.join("/"))
}

/// Extract the trailing filename from either a Windows (`\`) or POSIX (`/`) path.
pub fn extract_basename(path: &str) -> &str {
    let trimmed = path.trim();
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
}

fn is_windows_style_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.contains('\\') {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.ends_with(".exe")
        || lower.ends_with(".msi")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".ps1")
}

/// Cross-platform OS-aware path glob matcher (`*` and `?`).
///
/// Normalizes `\` to `/`, handles case sensitivity (case-insensitive on Windows/macOS and for
/// Windows-style paths on any host OS, case-sensitive for POSIX paths on Linux),
/// matches macOS `.app` bundles cleanly, and matches `*` across separators.
/// If `pattern` contains no path separator (e.g. `"msedge.exe"`), it also matches the candidate's basename.
pub fn path_glob_matches(pattern: &str, candidate: &str) -> bool {
    let mut norm_pat = strip_win_extended_prefix(&pattern.trim().replace('\\', "/"));
    let mut norm_path = lexically_normalize_slashes(candidate);

    let case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"))
        || is_windows_style_path(pattern)
        || is_windows_style_path(candidate);
    if case_insensitive {
        norm_pat = norm_pat.to_lowercase();
        norm_path = norm_path.to_lowercase();
    }

    if norm_pat.is_empty() || norm_path.is_empty() {
        return false;
    }
    if wildcard_match(&norm_pat, &norm_path) {
        return true;
    }
    if norm_pat.to_ascii_lowercase().ends_with(".app")
        || norm_pat.to_ascii_lowercase().ends_with(".app/")
    {
        let bundle_pat = format!("{}/*", norm_pat.trim_end_matches('/'));
        if wildcard_match(&bundle_pat, &norm_path) {
            return true;
        }
    }
    if !norm_pat.contains('/') {
        let base = extract_basename(&norm_path);
        return wildcard_match(&norm_pat, base);
    }
    false
}

/// Match a process against an application rule's `path_glob` plus optional `cmdline_glob` and
/// `parent_path_glob` filters.
pub fn app_rule_matches(
    path_glob: &str,
    cmdline_glob: Option<&str>,
    parent_path_glob: Option<&str>,
    exe_path: &str,
    cmdline: Option<&str>,
    parent_exe_path: Option<&str>,
) -> bool {
    if !path_glob_matches(path_glob, exe_path) {
        return false;
    }
    if let Some(cmd_pat) = cmdline_glob.map(str::trim).filter(|s| !s.is_empty()) {
        let Some(actual_cmd) = cmdline.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        if !wildcard_match(&cmd_pat.to_lowercase(), &actual_cmd.to_lowercase()) {
            return false;
        }
    }
    if let Some(parent_pat) = parent_path_glob.map(str::trim).filter(|s| !s.is_empty()) {
        let Some(actual_parent) = parent_exe_path.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        if !path_glob_matches(parent_pat, actual_parent) {
            return false;
        }
    }
    true
}

/// Case-insensitive wildcard (`*` and `?`) glob matcher for interface/process/text patterns.
pub fn text_glob_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.trim().to_lowercase();
    if p.is_empty() {
        return false;
    }
    wildcard_match(&p, &text.trim().to_lowercase())
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Claims embedded in a temporary parent-issued `AllowInstalls` override token.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowInstallsClaims {
    pub token_id: String,
    pub profile_id: String,
    pub machine_id: String,
    pub issued_by: String,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub reason: String,
    #[serde(default)]
    pub allowed_sha256: Option<String>,
}

/// Ed25519-signed temporary override token granting install permission for a profile & machine.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedAllowInstallsToken {
    pub claims_json: String,
    pub signature_hex: String,
}

impl SignedAllowInstallsToken {
    /// Serialize and sign `claims` using the parent server's Ed25519 signing key.
    pub fn sign(
        claims: &AllowInstallsClaims,
        signing_key: &Ed25519SigningKey,
    ) -> Result<Self, PolicyError> {
        if claims.token_id.trim().is_empty() {
            return Err(PolicyError::TokenVerification(
                "token_id must not be empty".to_string(),
            ));
        }
        if claims.expires_at_epoch <= claims.issued_at_epoch {
            return Err(PolicyError::TokenVerification(
                "expires_at_epoch must be greater than issued_at_epoch".to_string(),
            ));
        }
        let claims_json = serde_json::to_string(claims)?;
        let signature_hex = signing_key.sign_hex(claims_json.as_bytes());
        Ok(Self {
            claims_json,
            signature_hex,
        })
    }

    /// Cryptographically verify the Ed25519 signature, time window, profile/machine binding, and optional SHA-256 lock.
    pub fn verify(
        &self,
        public_key_32: &[u8; 32],
        now_epoch: u64,
        profile_id: &str,
        machine_id: &str,
        file_sha256: Option<&str>,
    ) -> Result<AllowInstallsClaims, PolicyError> {
        verify_ed25519_signature_hex(
            public_key_32,
            self.claims_json.as_bytes(),
            &self.signature_hex,
        )
        .map_err(PolicyError::TokenVerification)?;

        let claims: AllowInstallsClaims = serde_json::from_str(&self.claims_json)?;
        if claims.expires_at_epoch <= claims.issued_at_epoch {
            return Err(PolicyError::TokenVerification(
                "token has inverted validity window".to_string(),
            ));
        }
        if now_epoch < claims.issued_at_epoch {
            return Err(PolicyError::TokenVerification(
                "token is not yet valid".to_string(),
            ));
        }
        if now_epoch > claims.expires_at_epoch {
            return Err(PolicyError::TokenVerification(
                "token has expired".to_string(),
            ));
        }
        if claims.profile_id != profile_id {
            return Err(PolicyError::TokenVerification(format!(
                "token profile_id '{}' does not match '{}'",
                claims.profile_id, profile_id
            )));
        }
        if claims.machine_id != machine_id {
            return Err(PolicyError::TokenVerification(format!(
                "token machine_id '{}' does not match '{}'",
                claims.machine_id, machine_id
            )));
        }
        if let Some(expected_hash) = claims.allowed_sha256.as_deref() {
            let actual = file_sha256.ok_or_else(|| {
                PolicyError::TokenVerification(
                    "token requires a matching file SHA-256 hash".to_string(),
                )
            })?;
            if !expected_hash.trim().eq_ignore_ascii_case(actual.trim()) {
                return Err(PolicyError::TokenVerification(
                    "file SHA-256 does not match token allowed_sha256".to_string(),
                ));
            }
        }
        Ok(claims)
    }
}

/// Enforcement action produced by app launch or install policy evaluators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyAction {
    Allow,
    WarnAndLog,
    Block,
}

/// Structured policy evaluation decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDecision {
    pub action: PolicyAction,
    pub reason: String,
    pub matched_rule: Option<String>,
    pub trust_mode_softened: bool,
}

impl PolicyDecision {
    fn allow(reason: impl Into<String>, matched_rule: Option<String>) -> Self {
        Self {
            action: PolicyAction::Allow,
            reason: reason.into(),
            matched_rule,
            trust_mode_softened: false,
        }
    }

    fn block(reason: impl Into<String>, matched_rule: Option<String>) -> Self {
        Self {
            action: PolicyAction::Block,
            reason: reason.into(),
            matched_rule,
            trust_mode_softened: false,
        }
    }

    fn block_or_trust_warn(
        trust_mode: bool,
        reason: impl Into<String>,
        matched_rule: Option<String>,
    ) -> Self {
        if trust_mode {
            Self {
                action: PolicyAction::WarnAndLog,
                reason: reason.into(),
                matched_rule,
                trust_mode_softened: true,
            }
        } else {
            Self::block(reason, matched_rule)
        }
    }
}

/// Inputs for evaluating whether a kid profile may launch or continue running an application.
#[derive(Clone, Copy, Debug)]
pub struct AppLaunchContext<'a> {
    pub exe_path: &'a str,
    pub cmdline: Option<&'a str>,
    pub parent_exe_path: Option<&'a str>,
    pub dt: LocalDateTime,
    pub daily_budget_remaining_mins: u32,
    pub app_used_minutes_today: u32,
}

/// Built-in Windows System32/SysWOW64 core OS executables that must be allowed to run inside
/// user sessions so Homework Mode, curfew, and budget enforcement never destabilize Windows.
/// Strictly path-anchored to `<drive>:\Windows\System32\` or `<drive>:\Windows\SysWOW64\`.
const CORE_WINDOWS_SYSTEM32_EXES: &[&str] = &[
    "sihost.exe",
    "shellhost.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "ctfmon.exe",
    "svchost.exe",
    "taskhostw.exe",
    "backgroundtaskhost.exe",
    "conhost.exe",
    "userinit.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "csrss.exe",
    "winlogon.exe",
    "logonui.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
    "applicationframehost.exe",
    "smartscreen.exe",
    "securityhealthsystray.exe",
    "securityhealthservice.exe",
    "securityhealthhost.exe",
    "wpcmon.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "wmiprvse.exe",
    "wudfhost.exe",
    "dashost.exe",
    "mousocoreworker.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "musnotifyicon.exe",
    "systemsettingsbroker.exe",
    "settingsynchost.exe",
    "comppkgsrv.exe",
    "locationnotificationwindows.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "rtkauduservice64.exe",
    "rtkauduservice32.exe",
    "ravbg64.exe",
    "ravcpl64.exe",
    "igfxem.exe",
    "igfxhk.exe",
    "igfxtray.exe",
    "nvcontainer.exe",
    "nvdisplay.container.exe",
    "amdrsserv.exe",
    "msmpeng.exe",
    "nissrv.exe",
];

/// Returns `true` when `exe_path` is a strictly path-anchored core Windows, Linux, or macOS
/// OS process (shell, input/IME, session infrastructure, SystemApps, DriverStore, Defender,
/// EdgeWebView2) that should not be terminated by Homework Mode, curfew, or budget limits.
///
/// Rejects bare filenames, relative paths, UNC paths, `..` traversal, and third-party user apps.
pub fn is_builtin_os_essential_process(exe_path: &str) -> bool {
    let Some((norm, _)) = normalize_absolute_path(exe_path) else {
        return false;
    };
    let lower = norm.to_ascii_lowercase();

    // Windows drive-rooted paths (`c:/...`)
    let bytes = lower.as_bytes();
    if bytes.len() >= 4 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        let rel = &lower[3..];
        if !rel.ends_with(".exe") {
            return false;
        }
        if rel == "windows/explorer.exe" {
            return true;
        }
        if let Some(name) = rel
            .strip_prefix("windows/system32/")
            .or_else(|| rel.strip_prefix("windows/syswow64/"))
        {
            if !name.contains('/') && CORE_WINDOWS_SYSTEM32_EXES.contains(&name) {
                return true;
            }
        }
        // TrustedInstaller-protected DriverStore hardware/audio/display companions
        if rel.starts_with("windows/system32/driverstore/filerepository/") {
            return true;
        }
        // TrustedInstaller-protected built-in Windows SystemApps (ShellExperienceHost, SearchHost,
        // StartMenuExperienceHost, CrossDeviceResume, SoftLandingTask, LockApp, TextInputHost, etc.)
        if rel.starts_with("windows/systemapps/") {
            return true;
        }
        // Built-in Microsoft Windows shell / widgets / start / WebView2 / Defender components
        if rel.starts_with("program files/windowsapps/microsoft.widgetsplatformruntime_")
            || rel.starts_with("program files/windowsapps/microsoftwindows.client.webexperience_")
            || rel.starts_with("program files/windowsapps/microsoft.startexperiencesapp_")
            || rel.starts_with("program files/windowsapps/microsoftwindows.client.")
        {
            return true;
        }
        if (rel.starts_with("program files (x86)/microsoft/edgewebview/application/")
            || rel.starts_with("program files/microsoft/edgewebview/application/"))
            && rel.ends_with("/msedgewebview2.exe")
        {
            return true;
        }
        if rel.starts_with("program files/windows defender/")
            || rel.starts_with("programdata/microsoft/windows defender/platform/")
        {
            return true;
        }
        return false;
    }

    // POSIX paths (Linux & macOS core OS session / desktop infrastructure)
    if lower.starts_with('/') {
        const CORE_LINUX_PATHS: &[&str] = &[
            "/usr/lib/systemd/systemd",
            "/lib/systemd/systemd",
            "/usr/bin/dbus-daemon",
            "/usr/bin/dbus-broker",
            "/usr/bin/gnome-shell",
            "/usr/bin/plasmashell",
            "/usr/bin/pipewire",
            "/usr/bin/wireplumber",
            "/usr/bin/pulseaudio",
            "/usr/bin/xorg",
            "/usr/lib/xorg/xorg",
            "/usr/bin/xwayland",
        ];
        if CORE_LINUX_PATHS.contains(&lower.as_str())
            || lower.starts_with("/usr/libexec/xdg-")
            || lower.starts_with("/usr/lib/xdg-")
        {
            return true;
        }
        if lower.starts_with("/system/library/coreservices/")
            || lower.starts_with("/system/library/frameworks/")
            || lower.starts_with("/system/library/privateframeworks/")
            || lower.starts_with("/usr/libexec/")
        {
            return true;
        }
    }

    false
}

/// Evaluate application launch/run enforcement for a kid profile.
///
/// Precedence:
/// 1. Self-protection (`guard-agent`, `guard-helper`, service directory) -> `Allow`
/// 2. Unapproved browsers (`defaults.unapproved_browsers_blocked`) -> hard `Block` (even in `trust_mode`)
/// 3. Explicit `app_rules.blocked` -> hard `Block` (even in `trust_mode`)
/// 4. Built-in path-anchored core OS essential processes (`defaults.allow_os_essential_processes`) -> `Allow`
/// 5. Household-wide `defaults.global_allowed_apps` -> `Allow`
/// 6. Curfew window -> `WarnAndLog` if `trust_mode`, else `Block`
/// 7. Homework Mode -> `Allow` if in `homework_mode.allowed_apps`, else `Block`
/// 8. `app_rules.always_allowed` -> `Allow` (does not consume daily budget)
/// 9. `app_rules.budgeted` -> check per-app `allowed_window`, `daily_cap_minutes`, and daily budget (`trust_mode` softens to `WarnAndLog`)
/// 10. Default -> `Allow` if daily budget remaining > 0, else `WarnAndLog` (`trust_mode`) / `Block`
pub fn evaluate_app_launch(
    policy: &PolicyDocument,
    profile: &KidProfile,
    self_protect: &SelfProtectionScope,
    ctx: AppLaunchContext<'_>,
) -> PolicyDecision {
    if self_protect.is_protected_process(ctx.exe_path) {
        return PolicyDecision::allow(
            "Exempt TetherGuard self-protection binary or directory",
            Some("self_protection".to_string()),
        );
    }

    let exe_base = extract_basename(ctx.exe_path);

    // Hard safety control: unapproved browsers are always blocked regardless of trust_mode.
    for browser in &policy.defaults.unapproved_browsers_blocked {
        if browser.trim().eq_ignore_ascii_case(exe_base) {
            return PolicyDecision::block(
                format!("Unapproved browser '{}' is blocked", browser),
                Some(format!("unapproved_browser:{}", browser)),
            );
        }
    }

    // Hard safety control: explicitly blocked apps are always blocked regardless of trust_mode.
    for rule in &profile.app_rules.blocked {
        if app_rule_matches(
            &rule.path_glob,
            rule.cmdline_glob.as_deref(),
            rule.parent_path_glob.as_deref(),
            ctx.exe_path,
            ctx.cmdline,
            ctx.parent_exe_path,
        ) {
            return PolicyDecision::block(
                format!("Application '{}' is explicitly blocked", rule.name),
                Some(format!("blocked:{}", rule.name)),
            );
        }
    }

    // Built-in path-anchored core OS essential processes (never overrides explicit blocks above).
    if policy.defaults.allow_os_essential_processes && is_builtin_os_essential_process(ctx.exe_path)
    {
        return PolicyDecision::allow(
            format!("Core OS essential process '{}' is allowed", exe_base),
            Some("os_essential".to_string()),
        );
    }

    // Household-wide parent-approved executables (never overrides explicit blocks above).
    for pattern in &policy.defaults.global_allowed_apps {
        let trimmed = pattern.trim();
        if !trimmed.is_empty() && path_glob_matches(trimmed, ctx.exe_path) {
            return PolicyDecision::allow(
                format!("Application '{}' is globally allowed", exe_base),
                Some(format!("global_allowed_app:{}", trimmed)),
            );
        }
    }

    // Curfew check (softened to WarnAndLog when trust_mode == true).
    let curfew = evaluate_curfew(profile, ctx.dt);
    if !curfew.allowed {
        return PolicyDecision::block_or_trust_warn(
            profile.trust_mode,
            format!(
                "Curfew active — '{}' blocked (allowed hours {}..{})",
                exe_base, curfew.allow_start, curfew.allow_end
            ),
            Some("curfew".to_string()),
        );
    }

    // Homework Mode allowlist check.
    if is_homework_mode_active(profile, ctx.dt) {
        let allowed_for_hw = profile
            .homework_mode
            .allowed_apps
            .iter()
            .any(|app| path_glob_matches(app, ctx.exe_path));
        if allowed_for_hw {
            return PolicyDecision::allow(
                format!("Allowed '{}' during active Homework Mode", exe_base),
                Some("homework_mode:allowed_app".to_string()),
            );
        }
        return PolicyDecision::block(
            format!("Blocked '{}' while Homework Mode is active", exe_base),
            Some("homework_mode".to_string()),
        );
    }

    // Always-allowed applications bypass daily budget exhaustion.
    for rule in &profile.app_rules.always_allowed {
        if app_rule_matches(
            &rule.path_glob,
            rule.cmdline_glob.as_deref(),
            rule.parent_path_glob.as_deref(),
            ctx.exe_path,
            ctx.cmdline,
            ctx.parent_exe_path,
        ) {
            return PolicyDecision::allow(
                format!("Application '{}' is always allowed", rule.name),
                Some(format!("always_allowed:{}", rule.name)),
            );
        }
    }

    // Budgeted applications: check per-app allowed window, per-app daily cap, and overall daily budget.
    for rule in &profile.app_rules.budgeted {
        if app_rule_matches(
            &rule.path_glob,
            rule.cmdline_glob.as_deref(),
            rule.parent_path_glob.as_deref(),
            ctx.exe_path,
            ctx.cmdline,
            ctx.parent_exe_path,
        ) {
            if let Some(win) = &rule.allowed_window {
                if let (Ok(start), Ok(end)) =
                    (LocalTime::parse(&win.start), LocalTime::parse(&win.end))
                {
                    if !ctx.dt.time.is_in_window(start, end) {
                        return PolicyDecision::block_or_trust_warn(
                            profile.trust_mode,
                            format!(
                                "Application '{}' is outside its allowed window ({}..{})",
                                rule.name, start, end
                            ),
                            Some(format!("budgeted_window:{}", rule.name)),
                        );
                    }
                }
            }
            if let Some(cap) = rule.daily_cap_minutes {
                if ctx.app_used_minutes_today >= cap {
                    return PolicyDecision::block_or_trust_warn(
                        profile.trust_mode,
                        format!(
                            "Application '{}' reached its daily cap ({} min)",
                            rule.name, cap
                        ),
                        Some(format!("budgeted_cap:{}", rule.name)),
                    );
                }
            }
            if ctx.daily_budget_remaining_mins == 0 {
                return PolicyDecision::block_or_trust_warn(
                    profile.trust_mode,
                    format!(
                        "Daily screen-time budget exhausted for '{}'",
                        rule.name
                    ),
                    Some(format!("daily_budget:{}", rule.name)),
                );
            }
            return PolicyDecision::allow(
                format!("Budgeted application '{}' allowed", rule.name),
                Some(format!("budgeted:{}", rule.name)),
            );
        }
    }

    if ctx.daily_budget_remaining_mins == 0 {
        return PolicyDecision::block_or_trust_warn(
            profile.trust_mode,
            format!("Daily screen-time budget exhausted — '{}' blocked", exe_base),
            Some("daily_budget".to_string()),
        );
    }

    PolicyDecision::allow("Allowed by default policy", None)
}

/// Inputs for evaluating whether a binary/installer execution is permitted by the install blocker.
#[derive(Clone, Copy, Debug)]
pub struct InstallCheckContext<'a> {
    pub file_path: &'a str,
    pub file_sha256: Option<&'a str>,
    /// Populated ONLY when the OS has cryptographically verified the binary's Authenticode signature.
    pub verified_publisher: Option<&'a str>,
    pub from_removable_drive: bool,
    pub now_epoch: u64,
    pub machine_id: &'a str,
    pub allow_installs_token: Option<&'a SignedAllowInstallsToken>,
    pub parent_signing_pubkey: Option<&'a [u8; 32]>,
}

fn match_install_whitelist(
    wl: &InstallWhitelist,
    scope: &str,
    ctx: InstallCheckContext<'_>,
) -> Option<PolicyDecision> {
    if let Some(actual_sha) = ctx.file_sha256 {
        let actual_trim = actual_sha.trim();
        if wl
            .sha256_hashes
            .iter()
            .any(|h| h.trim().eq_ignore_ascii_case(actual_trim))
        {
            return Some(PolicyDecision::allow(
                format!("Allowed by {} SHA-256 whitelist", scope),
                Some(format!("{}:sha256", scope)),
            ));
        }
    }

    if let Some(publisher) = ctx.verified_publisher {
        let pub_trim = publisher.trim();
        if !pub_trim.is_empty()
            && wl
                .authenticode_publishers
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(pub_trim))
        {
            return Some(PolicyDecision::allow(
                format!(
                    "Allowed by {} verified Authenticode publisher '{}'",
                    scope, pub_trim
                ),
                Some(format!("{}:publisher:{}", scope, pub_trim)),
            ));
        }
    }

    for glob in &wl.path_globs {
        if path_glob_matches(glob, ctx.file_path) {
            return Some(PolicyDecision::allow(
                format!("Allowed by {} path whitelist '{}'", scope, glob),
                Some(format!("{}:path_glob", scope)),
            ));
        }
    }

    None
}

/// Evaluate anti-side-load install blocker rules (hard enforcement; never softened by `trust_mode`).
pub fn evaluate_install(
    policy: &PolicyDocument,
    profile: &KidProfile,
    self_protect: &SelfProtectionScope,
    ctx: InstallCheckContext<'_>,
) -> PolicyDecision {
    if self_protect.is_protected_process(ctx.file_path) {
        return PolicyDecision::allow(
            "Exempt TetherGuard self-protection binary or directory",
            Some("self_protection".to_string()),
        );
    }

    let blocker = &policy.defaults.install_blocker;
    if !blocker.enabled {
        return PolicyDecision::allow("Install blocker disabled", None);
    }

    // 1. Check signed temporary parent override token first.
    if let (Some(token), Some(pubkey)) = (ctx.allow_installs_token, ctx.parent_signing_pubkey) {
        if let Ok(claims) = token.verify(
            pubkey,
            ctx.now_epoch,
            &profile.profile_id,
            ctx.machine_id,
            ctx.file_sha256,
        ) {
            return PolicyDecision::allow(
                format!(
                    "Allowed by signed AllowInstalls token '{}' ({})",
                    claims.token_id, claims.reason
                ),
                Some(format!("allow_installs_token:{}", claims.token_id)),
            );
        }
    }

    // 2. Check merged global + profile whitelists (SHA-256 -> verified Authenticode publisher -> path glob).
    if let Some(decision) = match_install_whitelist(&blocker.global_whitelist, "global_whitelist", ctx) {
        return decision;
    }
    if let Some(decision) =
        match_install_whitelist(&profile.install_whitelist, "profile_whitelist", ctx)
    {
        return decision;
    }

    // 3. Deny execution from removable drives when configured.
    if ctx.from_removable_drive && blocker.deny_removable_drive_execution {
        return PolicyDecision::block(
            "Execution from removable drive is blocked by install blocker",
            Some("install_blocker:removable_drive".to_string()),
        );
    }

    // 4. Deny matching restricted download/temp/AppData paths.
    for glob in &blocker.deny_path_globs {
        if path_glob_matches(glob, ctx.file_path) {
            return PolicyDecision::block(
                format!("Install/execution blocked by deny path glob '{}'", glob),
                Some(format!("install_blocker:deny_glob:{}", glob)),
            );
        }
    }

    PolicyDecision::allow("Not restricted by install blocker", None)
}

/// Decision returned by USB storage device evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsbDecision {
    Allow { label: String },
    Block { reason: String },
}

/// Evaluate whether a USB mass-storage device matches the profile's `usb_whitelist`.
pub fn evaluate_usb_device(
    profile: &KidProfile,
    hardware_id: &str,
    serial_number: Option<&str>,
) -> UsbDecision {
    let hw_norm = hardware_id.trim().to_ascii_lowercase();
    let serial_norm = serial_number.map(|s| s.trim().to_ascii_lowercase());

    for entry in &profile.usb_whitelist {
        let entry_hw = entry.hardware_id.trim().to_ascii_lowercase();
        if entry_hw.is_empty() {
            continue;
        }
        let hw_matches = hw_norm == entry_hw || hw_norm.starts_with(&entry_hw);
        if !hw_matches {
            continue;
        }
        if let Some(expected_serial) = entry.serial_number.as_deref() {
            let expected_trim = expected_serial.trim().to_ascii_lowercase();
            if !expected_trim.is_empty() {
                if serial_norm.as_deref() != Some(expected_trim.as_str()) {
                    continue;
                }
            }
        }
        return UsbDecision::Allow {
            label: entry.label.clone(),
        };
    }

    UsbDecision::Block {
        reason: format!("USB device '{}' is not in profile usb_whitelist", hardware_id),
    }
}

/// Decision returned by DNS filtering evaluation (consumed by `hickory-server` in `guard-agent`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsDecision {
    Allow {
        reason: String,
    },
    RewriteCname {
        target: &'static str,
        reason: String,
    },
    Block {
        reason: String,
        matched_rule: String,
    },
}

/// Canonical DNS domain suffix matching (exact match or subdomain, case-insensitive, trailing-dot safe).
pub fn domain_matches(rule_domain: &str, query_domain: &str) -> bool {
    let r = rule_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let q = query_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if r.is_empty() || q.is_empty() {
        return false;
    }
    q == r || q.ends_with(&format!(".{}", r))
}

/// Return the SafeSearch / Restricted Mode CNAME target for major search & video engines.
pub fn safesearch_cname_target(query_domain: &str) -> Option<&'static str> {
    let q = query_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if q == "google.com" || q == "www.google.com" {
        return Some("forcesafesearch.google.com");
    }
    if q == "bing.com" || q == "www.bing.com" {
        return Some("strict.bing.com");
    }
    if q == "duckduckgo.com" || q == "www.duckduckgo.com" {
        return Some("safe.duckduckgo.com");
    }
    if q == "youtube.com"
        || q == "www.youtube.com"
        || q == "m.youtube.com"
        || q == "youtubei.googleapis.com"
    {
        return Some("restrict.youtube.com");
    }
    None
}

fn allow_or_safesearch(
    profile: &KidProfile,
    query_domain: &str,
    allow_reason: impl Into<String>,
) -> DnsDecision {
    if profile.dns.safe_search_enforced {
        if let Some(target) = safesearch_cname_target(query_domain) {
            return DnsDecision::RewriteCname {
                target,
                reason: format!("SafeSearch enforced for '{}'", query_domain),
            };
        }
    }
    DnsDecision::Allow {
        reason: allow_reason.into(),
    }
}

/// Evaluate a DNS query against self-protection exemptions, Homework Mode allowlist,
/// custom block/allow lists, service bundles, and SafeSearch enforcement.
pub fn evaluate_dns_query(
    policy: &PolicyDocument,
    profile: &KidProfile,
    self_protect: &SelfProtectionScope,
    dt: LocalDateTime,
    query_domain: &str,
) -> DnsDecision {
    if self_protect.is_exempt_domain(query_domain) {
        return DnsDecision::Allow {
            reason: "Exempt TetherGuard server or upstream DNS domain".to_string(),
        };
    }

    // Homework Mode switches DNS to strict allowlist mode.
    if is_homework_mode_active(profile, dt) {
        if profile
            .homework_mode
            .allowed_domains
            .iter()
            .any(|d| domain_matches(d, query_domain))
        {
            return allow_or_safesearch(
                profile,
                query_domain,
                "Allowed by Homework Mode allowed_domains",
            );
        }
        for bundle_name in &profile.homework_mode.allowed_service_bundles {
            if let Some(domains) = policy.service_bundles.get(bundle_name) {
                if domains.iter().any(|d| domain_matches(d, query_domain)) {
                    return allow_or_safesearch(
                        profile,
                        query_domain,
                        format!("Allowed by Homework Mode bundle '{}'", bundle_name),
                    );
                }
            }
        }
        return DnsDecision::Block {
            reason: format!("Blocked domain '{}' while Homework Mode is active", query_domain),
            matched_rule: "homework_mode".to_string(),
        };
    }

    // Explicit custom_block takes precedence over general rules.
    for blocked in &profile.dns.custom_block {
        if domain_matches(blocked, query_domain) {
            return DnsDecision::Block {
                reason: format!("Blocked by custom_block entry '{}'", blocked),
                matched_rule: format!("custom_block:{}", blocked),
            };
        }
    }

    // Explicit custom_allow bypasses disabled service bundles.
    for allowed in &profile.dns.custom_allow {
        if domain_matches(allowed, query_domain) {
            return allow_or_safesearch(
                profile,
                query_domain,
                format!("Allowed by custom_allow entry '{}'", allowed),
            );
        }
    }

    // Service bundle toggle evaluation.
    for (bundle_name, enabled) in &profile.dns.enabled_services {
        if !*enabled {
            if let Some(domains) = policy.service_bundles.get(bundle_name) {
                if domains.iter().any(|d| domain_matches(d, query_domain)) {
                    return DnsDecision::Block {
                        reason: format!("Blocked by disabled service bundle '{}'", bundle_name),
                        matched_rule: format!("service_bundle:{}", bundle_name),
                    };
                }
            }
        }
    }

    allow_or_safesearch(profile, query_domain, "Allowed by DNS policy")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_path_glob_matching_is_case_insensitive_and_cross_platform() {
        assert!(path_glob_matches(
            "C:\\Users\\*\\Downloads\\*.exe",
            "c:/users/kid1/downloads/FreeRobuxSetup.EXE"
        ));
        assert!(path_glob_matches(
            "*\\RobloxPlayerBeta.exe",
            "C:\\Users\\kid1\\AppData\\Local\\Roblox\\Versions\\version-123\\RobloxPlayerBeta.exe"
        ));
        assert!(path_glob_matches(
            "msedge.exe",
            "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
        ));
        assert!(!path_glob_matches(
            "C:\\Program Files\\*",
            "C:\\Users\\kid1\\Downloads\\app.exe"
        ));
    }

    #[test]
    fn macos_app_bundle_and_posix_globs_match_cross_platform() {
        assert!(path_glob_matches(
            "/Applications/Safari.app",
            "/Applications/Safari.app/Contents/MacOS/Safari"
        ));
        assert!(path_glob_matches(
            "/Applications/Safari.app",
            "/Applications/Safari.app"
        ));
        assert!(path_glob_matches(
            "/home/*/Downloads/*",
            "/home/kid1/Downloads/game.AppImage"
        ));
    }

    #[test]
    fn domain_matching_handles_subdomains_and_trailing_dots() {
        assert!(domain_matches("discord.com", "discord.com"));
        assert!(domain_matches("discord.com", "CDN.DISCORD.COM."));
        assert!(!domain_matches("discord.com", "notdiscord.com"));
    }

    #[test]
    fn signed_allow_installs_token_roundtrip_and_tamper_rejection() {
        let key = Ed25519SigningKey::generate().unwrap();
        let pubkey = key.public_key_bytes();
        let claims = AllowInstallsClaims {
            token_id: "tok-1".to_string(),
            profile_id: "kid_younger".to_string(),
            machine_id: "pc-livingroom".to_string(),
            issued_by: "parent_primary".to_string(),
            issued_at_epoch: 1_700_000_000,
            expires_at_epoch: 1_700_000_900,
            reason: "Install Scratch Desktop".to_string(),
            allowed_sha256: Some("a".repeat(64)),
        };

        let token = SignedAllowInstallsToken::sign(&claims, &key).unwrap();
        let ok = token
            .verify(
                &pubkey,
                1_700_000_100,
                "kid_younger",
                "pc-livingroom",
                Some(&"A".repeat(64)),
            )
            .unwrap();
        assert_eq!(ok.token_id, "tok-1");

        // Expired token rejected.
        assert!(token
            .verify(
                &pubkey,
                1_700_001_000,
                "kid_younger",
                "pc-livingroom",
                Some(&"a".repeat(64)),
            )
            .is_err());

        // Wrong machine rejected.
        assert!(token
            .verify(
                &pubkey,
                1_700_000_100,
                "kid_younger",
                "other-pc",
                Some(&"a".repeat(64)),
            )
            .is_err());

        // Tampered payload rejected.
        let mut tampered = token.clone();
        tampered.claims_json = tampered.claims_json.replace("kid_younger", "kid_older");
        assert!(tampered
            .verify(
                &pubkey,
                1_700_000_100,
                "kid_older",
                "pc-livingroom",
                Some(&"a".repeat(64)),
            )
            .is_err());
    }

    #[test]
    fn self_protection_rejects_renamed_user_binaries_traversal_and_broad_globs() {
        let scope = SelfProtectionScope::default()
            .with_protected_exe_path(r"D:\Installed\TetherGuard\custom-agent.exe")
            .with_protected_path_glob("guard-helper.exe")
            .with_protected_path_glob("*")
            .with_protected_path_glob(r"C:\*")
            .with_protected_path_glob("/*")
            .with_protected_path_glob(r"C:\*\*");

        // Renamed binaries in user-writable or removable folders MUST NOT be protected.
        for evil in [
            r"C:\Users\kid1\Downloads\guard-helper.exe",
            r"C:\Users\kid1\Desktop\guard-agent.exe",
            r"E:\tether-agent.exe",
            "/home/kid1/Downloads/guard-helper",
            "guard-helper.exe",
            "guard-agent.exe",
            r".\guard-helper.exe",
            r"C:guard-helper.exe",
            r"\\server\share\guard-agent.exe",
            r"C:\Program Files\TetherGuard\..\..\Users\kid1\Downloads\guard-helper.exe",
            r"C:\ProgramData\TetherGuard\..\Evil\game.exe",
            r"C:\Program Files\TetherGuardEvil\guard-agent.exe",
            r"C:\ProgramData\TetherGuardEvil\guard-helper.exe",
            r"D:\Installed\TetherGuard\other.exe",
        ] {
            assert!(
                !scope.is_protected_process(evil),
                "Path MUST NOT be protected: {}",
                evil
            );
        }

        // Legitimate installed/data paths and exact protected_exe_paths MUST be protected.
        for legit in [
            r"C:\Program Files\TetherGuard\guard-agent.exe",
            r"\\?\C:\Program Files\TetherGuard\guard-agent.exe",
            r"c:/program files/tetherguard/guard-agent.exe",
            r"C:\ProgramData\TetherGuard\guard-agent.exe",
            r"D:\Installed\TetherGuard\custom-agent.exe",
            r"\\?\d:\installed\tetherguard\custom-agent.exe",
        ] {
            assert!(
                scope.is_protected_process(legit),
                "Path SHOULD be protected: {}",
                legit
            );
        }
    }

    #[test]
    fn path_glob_matches_resolves_parent_traversal_segments() {
        assert!(!path_glob_matches(
            r"C:\Program Files\*",
            r"C:\Program Files\..\Users\kid1\Downloads\evil.exe"
        ));
        assert!(path_glob_matches(
            r"C:\Users\*\Downloads\*.exe",
            r"C:\Program Files\..\Users\kid1\Downloads\evil.exe"
        ));
    }

    #[test]
    fn homework_mode_block_reason_includes_app_basename() {
        let mut policy = crate::schema::PolicyDocument::from_json_str(include_str!(
            "../../../config/policy.example.json"
        ))
        .expect("example policy");
        let prof = policy.profile_mut("kid_younger").expect("kid_younger");
        prof.homework_mode.enabled_manual = true;
        prof.app_rules.blocked.clear();
        let profile = prof.clone();
        let dt = crate::schedule::LocalDateTime::new(
            crate::schedule::LocalDate::parse("2026-12-27").expect("date"),
            LocalTime::parse("16:00").expect("time"),
        );
        let decision = evaluate_app_launch(
            &policy,
            &profile,
            &SelfProtectionScope::default(),
            AppLaunchContext {
                exe_path: r"C:\Games\RobloxPlayerBeta.exe",
                cmdline: None,
                parent_exe_path: None,
                dt,
                daily_budget_remaining_mins: 60,
                app_used_minutes_today: 0,
            },
        );
        assert_eq!(decision.action, PolicyAction::Block);
        assert!(
            decision.reason.contains("RobloxPlayerBeta.exe"),
            "expected app name in reason, got: {}",
            decision.reason
        );
    }

    #[test]
    fn core_windows_os_essential_processes_allowed_in_homework_mode_and_spoofs_blocked() {
        let mut policy = crate::schema::PolicyDocument::from_json_str(include_str!(
            "../../../config/policy.example.json"
        ))
        .expect("example policy");
        assert!(policy.defaults.allow_os_essential_processes);

        let prof = policy.profile_mut("kid_younger").expect("kid_younger");
        prof.homework_mode.enabled_manual = true;
        let profile = prof.clone();
        let dt = crate::schedule::LocalDateTime::new(
            crate::schedule::LocalDate::parse("2026-12-28").expect("date"),
            LocalTime::parse("19:55").expect("time"),
        );

        // Every core Windows OS executable from real Homework Mode traces must be allowed.
        for os_exe in [
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\ShellHost.exe",
            r"C:\Windows\System32\dllhost.exe",
            r"C:\Windows\System32\sihost.exe",
            r"C:\Windows\System32\RuntimeBroker.exe",
            r"C:\Windows\System32\ctfmon.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\System32\backgroundTaskHost.exe",
            r"C:\Windows\System32\taskhostw.exe",
            r"C:\Windows\System32\conhost.exe",
            r"C:\Windows\System32\userinit.exe",
            r"C:\Windows\System32\smartscreen.exe",
            r"C:\Windows\System32\SecurityHealthSystray.exe",
            r"C:\Windows\System32\WpcMon.exe",
            r"C:\Windows\System32\RtkAudUService64.exe",
            r"C:\Windows\System32\DriverStore\FileRepository\wavesapo75de.inf_amd64_5ff36f834a6d461a\WavesSvc64.exe",
            r"C:\Windows\SystemApps\ShellExperienceHost_cw5n1h2txyewy\ShellExperienceHost.exe",
            r"C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe",
            r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe",
            r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\CrossDeviceResume.exe",
            r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SoftLandingTask\SoftLandingTask.exe",
            r"C:\Program Files\WindowsApps\Microsoft.WidgetsPlatformRuntime_1.6.23.0_x64__8wekyb3d8bbwe\WidgetService\WidgetService.exe",
            r"C:\Program Files\WindowsApps\MicrosoftWindows.Client.WebExperience_526.28801.60.0_x64__cw5n1h2txyewy\WidgetBoard.exe",
            r"C:\Program Files\WindowsApps\Microsoft.StartExperiencesApp_1.398.10.0_x64__8wekyb3d8bbwe\MicrosoftStartFeedProvider\MicrosoftStartFeedProvider.exe",
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.4402.78\msedgewebview2.exe",
        ] {
            let dec = evaluate_app_launch(
                &policy,
                &profile,
                &SelfProtectionScope::default(),
                AppLaunchContext {
                    exe_path: os_exe,
                    cmdline: None,
                    parent_exe_path: None,
                    dt,
                    daily_budget_remaining_mins: 60,
                    app_used_minutes_today: 0,
                },
            );
            assert_eq!(
                dec.action, PolicyAction::Allow,
                "Core Windows binary should be allowed in Homework Mode: {} ({:?})",
                os_exe, dec
            );
            assert_eq!(dec.matched_rule.as_deref(), Some("os_essential"));
        }

        // Third-party apps, spoofed user binaries, traversal paths, and blocked system tools MUST stay blocked.
        for blocked_exe in [
            r"C:\Program Files\Malwarebytes\Anti-Malware\Malwarebytes.exe",
            r"C:\Users\kid1\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            r"C:\Users\kid1\Desktop\explorer.exe",
            r"C:\Users\kid1\Downloads\svchost.exe",
            r"C:\Windows\System32\..\..\Users\kid1\Downloads\ctfmon.exe",
            r"explorer.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\cmd.exe",
        ] {
            let dec = evaluate_app_launch(
                &policy,
                &profile,
                &SelfProtectionScope::default(),
                AppLaunchContext {
                    exe_path: blocked_exe,
                    cmdline: None,
                    parent_exe_path: None,
                    dt,
                    daily_budget_remaining_mins: 60,
                    app_used_minutes_today: 0,
                },
            );
            assert_eq!(
                dec.action, PolicyAction::Block,
                "Path MUST stay blocked by default in Homework Mode: {} ({:?})",
                blocked_exe, dec
            );
        }

        // Approving a third-party app via defaults.global_allowed_apps allows it across profiles & Homework Mode.
        policy
            .defaults
            .global_allowed_apps
            .push(r"C:\Program Files\Malwarebytes\Anti-Malware\Malwarebytes.exe".to_string());
        let dec_mb = evaluate_app_launch(
            &policy,
            &profile,
            &SelfProtectionScope::default(),
            AppLaunchContext {
                exe_path: r"C:\Program Files\Malwarebytes\Anti-Malware\Malwarebytes.exe",
                cmdline: None,
                parent_exe_path: None,
                dt,
                daily_budget_remaining_mins: 0,
                app_used_minutes_today: 0,
            },
        );
        assert_eq!(dec_mb.action, PolicyAction::Allow);

        // Disabling allow_os_essential_processes turns off the built-in OS allowlist cleanly.
        policy.defaults.allow_os_essential_processes = false;
        let dec_off = evaluate_app_launch(
            &policy,
            &profile,
            &SelfProtectionScope::default(),
            AppLaunchContext {
                exe_path: r"C:\Windows\explorer.exe",
                cmdline: None,
                parent_exe_path: None,
                dt,
                daily_budget_remaining_mins: 60,
                app_used_minutes_today: 0,
            },
        );
        assert_eq!(dec_off.action, PolicyAction::Block);
    }
}
