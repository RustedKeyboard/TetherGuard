//! Embedded OS lockdown script runner for remote 1-click Verify / Apply / Revert commands.
//!
//! Embeds the host platform's lockdown script (`scripts/windows-lockdown.ps1`,
//! `scripts/linux-lockdown.sh`, or `scripts/macos-lockdown.sh`) directly inside `guard-agent`
//! so parents can trigger compliance checks, hardening, and rollback over the authenticated
//! mTLS tunnel without manually copying scripts to each managed device.

use guard_policy::{LockdownAction, LockdownStatusReport, OsFamily};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tether_core::{set_private_dir_permissions, set_private_file_permissions};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const MAX_OUTPUT_EXCERPT_CHARS: usize = 4096;
const LOCKDOWN_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(target_os = "windows")]
pub const EMBEDDED_LOCKDOWN_SCRIPT: &str = include_str!("../../../scripts/windows-lockdown.ps1");
#[cfg(target_os = "linux")]
pub const EMBEDDED_LOCKDOWN_SCRIPT: &str = include_str!("../../../scripts/linux-lockdown.sh");
#[cfg(target_os = "macos")]
pub const EMBEDDED_LOCKDOWN_SCRIPT: &str = include_str!("../../../scripts/macos-lockdown.sh");
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
pub const EMBEDDED_LOCKDOWN_SCRIPT: &str = "";

#[cfg(target_os = "windows")]
const SCRIPT_FILENAME: &str = "lockdown.ps1";
#[cfg(not(target_os = "windows"))]
const SCRIPT_FILENAME: &str = "lockdown.sh";

const MACOS_MANUAL_PROFILE_NOTE: &str =
    "macOS requires approving /Library/Application Support/TetherGuard/TetherGuard-BrowserLockdown.mobileconfig in System Settings -> Privacy & Security -> Profiles (or deploying via MDM) for browser policies.";

/// Inputs passed to a `LockdownRunner` when handling `GuardServerCommand::RunLockdown`.
#[derive(Clone, Debug)]
pub struct LockdownRequestContext {
    pub machine_id: String,
    pub request_id: String,
    pub action: LockdownAction,
    pub data_dir: PathBuf,
    pub service_name: String,
    pub agent_binary_path: PathBuf,
    pub server_host: Option<String>,
    pub server_tunnel_port: u16,
    pub upstream_dns_ips: Vec<String>,
    pub kid_accounts: Vec<String>,
    pub admin_usernames: Vec<String>,
    pub exempt_admin_accounts: Vec<String>,
    pub allow_lan_dns: bool,
    pub block_all_downloads: bool,
    pub allowed_extension_ids: Vec<String>,
}

/// Pluggable executor trait so unit/E2E tests can substitute `MockLockdownRunner` without
/// mutating host firewall, registry, or browser policies.
pub trait LockdownRunner: Send + Sync {
    fn run(&self, ctx: &LockdownRequestContext) -> LockdownStatusReport;
}

/// Production lockdown runner executing the embedded platform script with a strict timeout.
#[derive(Clone, Debug, Default)]
pub struct NativeLockdownRunner;

/// Deterministic mock runner for unit and E2E tests.
#[derive(Clone, Debug)]
pub struct MockLockdownRunner {
    ok: bool,
    compliant: Option<bool>,
    summary: String,
    output_excerpt: String,
}

impl MockLockdownRunner {
    pub fn new(
        ok: bool,
        compliant: Option<bool>,
        summary: impl Into<String>,
        output_excerpt: impl Into<String>,
    ) -> Self {
        Self {
            ok,
            compliant,
            summary: summary.into(),
            output_excerpt: output_excerpt.into(),
        }
    }
}

impl LockdownRunner for MockLockdownRunner {
    fn run(&self, ctx: &LockdownRequestContext) -> LockdownStatusReport {
        let filtered_kids = sanitize_kid_accounts(&ctx.kid_accounts, &ctx.admin_usernames);
        LockdownStatusReport {
            machine_id: ctx.machine_id.clone(),
            request_id: ctx.request_id.clone(),
            action: ctx.action,
            os_family: OsFamily::current(),
            ok: self.ok,
            compliant: self.compliant,
            summary: self.summary.clone(),
            output_excerpt: truncate_output_excerpt(&self.output_excerpt, MAX_OUTPUT_EXCERPT_CHARS),
            manual_steps_note: None,
            kid_accounts: filtered_kids,
            executed_at_epoch: now_unix_epoch(),
        }
    }
}

/// Strictly filter and sanitize kid account usernames so built-in/discovered Administrators,
/// `root`, `SYSTEM`, and shell/script metacharacters can never be passed into lockdown scripts.
pub fn sanitize_kid_accounts(requested: &[String], admin_usernames: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in requested {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            continue;
        }
        if trimmed.starts_with('-')
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ' ' | '-'))
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if matches!(lower.as_str(), "administrator" | "root" | "system" | "guest") {
            continue;
        }
        if admin_usernames
            .iter()
            .any(|a| a.trim().eq_ignore_ascii_case(trimmed))
        {
            continue;
        }
        if !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Strictly filter and sanitize exempt administrator usernames or SIDs (including
/// Microsoft Account email/name, `DOMAIN\User`, or `S-1-...`) so shell/script metacharacters
/// can never be passed into lockdown scripts.
pub fn sanitize_exempt_admin_accounts(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            continue;
        }
        if trimmed.starts_with('-')
            || !trimmed.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ' ' | '-' | '@' | '\\')
            })
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if matches!(lower.as_str(), "guest" | "defaultaccount" | "wdagutilityaccount") {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Filter and sanitize browser extension IDs (`[A-Za-z0-9._@-]`, max 128 chars).
pub fn sanitize_extension_ids(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            continue;
        }
        if trimmed.starts_with('-')
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'))
        {
            continue;
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Filter upstream DNS IP entries to valid `std::net::IpAddr` strings.
pub fn sanitize_ip_list(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Sanitize a hostname or IP literal for safe inclusion as a CLI argument.
pub fn sanitize_server_host(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    if !trimmed.starts_with('-')
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Truncate script output safely on UTF-8 boundaries, preserving head and tail when over limit.
pub fn truncate_output_excerpt(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let marker = "\n... [output truncated] ...\n";
    let marker_len = marker.chars().count();
    if max_chars <= marker_len + 16 {
        return trimmed.chars().take(max_chars).collect();
    }
    let remaining = max_chars - marker_len;
    let head_len = remaining / 3;
    let tail_len = remaining - head_len;
    let head: String = trimmed.chars().take(head_len).collect();
    let tail_rev: Vec<char> = trimmed.chars().rev().take(tail_len).collect();
    let tail: String = tail_rev.into_iter().rev().collect();
    format!("{}{}{}", head, marker, tail)
}

fn is_running_elevated() -> bool {
    #[cfg(windows)]
    {
        tether_core::win_service::is_elevated() || tether_core::win_service::is_running_as_system()
    }
    #[cfg(unix)]
    {
        crate::config::is_unix_root()
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

fn write_embedded_script(data_dir: &Path) -> Result<PathBuf, String> {
    let scripts_dir = data_dir.join("scripts");
    std::fs::create_dir_all(&scripts_dir)
        .map_err(|e| format!("Failed to create scripts directory: {}", e))?;
    set_private_dir_permissions(&scripts_dir)?;
    let script_path = scripts_dir.join(SCRIPT_FILENAME);
    let tmp_path = scripts_dir.join(format!("{}.tmp", SCRIPT_FILENAME));
    std::fs::write(&tmp_path, EMBEDDED_LOCKDOWN_SCRIPT.as_bytes())
        .map_err(|e| format!("Failed to write embedded lockdown script: {}", e))?;
    set_private_file_permissions(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to chmod embedded lockdown script temp file: {}", e))?;
    }
    let _ = std::fs::remove_file(&script_path);
    std::fs::rename(&tmp_path, &script_path)
        .map_err(|e| format!("Failed to install embedded lockdown script: {}", e))?;
    set_private_file_permissions(&script_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to chmod embedded lockdown script: {}", e))?;
    }
    Ok(script_path)
}

fn build_command(
    script_path: &Path,
    ctx: &LockdownRequestContext,
    kid_accounts: &[String],
    exempt_admin_accounts: &[String],
    upstream_dns_ips: &[String],
    allowed_exts: &[String],
) -> Command {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new(crate::platform::windows::windows_system32_exe(
            r"WindowsPowerShell\v1.0\powershell.exe",
        ));
        let mode_str = match ctx.action {
            LockdownAction::Verify => "Verify",
            LockdownAction::Apply => "Apply",
            LockdownAction::Revert => "Revert",
        };
        cmd.arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-File")
            .arg(script_path)
            .arg("-Mode")
            .arg(mode_str)
            .arg("-DataDir")
            .arg(&ctx.data_dir)
            .arg("-ServiceName")
            .arg(&ctx.service_name)
            .arg("-AgentBinaryPath")
            .arg(&ctx.agent_binary_path)
            .arg("-SkipServiceSetup");

        if let Some(host) = sanitize_server_host(ctx.server_host.as_deref()) {
            cmd.arg("-ServerHost").arg(host);
            cmd.arg("-ServerTunnelPort")
                .arg(ctx.server_tunnel_port.max(1).to_string());
        }
        if !upstream_dns_ips.is_empty() {
            cmd.arg("-UpstreamDnsIps").arg(upstream_dns_ips.join(","));
        }
        if !kid_accounts.is_empty() {
            cmd.arg("-KidAccounts").arg(kid_accounts.join(","));
        }
        if !exempt_admin_accounts.is_empty() {
            cmd.arg("-ExemptAdminAccounts")
                .arg(exempt_admin_accounts.join(","));
        }
        if ctx.allow_lan_dns {
            cmd.arg("-AllowLanDns");
        }
        if ctx.block_all_downloads {
            cmd.arg("-BlockAllDownloads");
        }
        if !allowed_exts.is_empty() {
            cmd.arg("-AllowedExtensionIds").arg(allowed_exts.join(","));
        }
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (kid_accounts, exempt_admin_accounts);
        let mut cmd = Command::new("/bin/bash");
        cmd.arg(script_path).arg("--skip-service");
        match ctx.action {
            LockdownAction::Verify => {
                cmd.arg("--verify");
            }
            LockdownAction::Revert => {
                cmd.arg("--revert");
            }
            LockdownAction::Apply => {}
        }
        if ctx.block_all_downloads {
            cmd.arg("--block-all-downloads");
        }
        if !allowed_exts.is_empty() {
            cmd.arg("--allowed-extensions").arg(allowed_exts.join(","));
        }
        if !upstream_dns_ips.is_empty() {
            cmd.arg("--upstream-dns-ips")
                .arg(upstream_dns_ips.join(","));
        }
        cmd
    }
}

fn classify_outcome(
    action: LockdownAction,
    exit_code: Option<i32>,
    timed_out: bool,
    output: &str,
) -> (bool, Option<bool>, String) {
    if timed_out {
        return (
            false,
            None,
            format!(
                "Lockdown {} timed out after {}s",
                action.as_str(),
                LOCKDOWN_TIMEOUT.as_secs()
            ),
        );
    }
    let code = exit_code.unwrap_or(-1);
    let lower = output.to_ascii_lowercase();
    match action {
        LockdownAction::Verify => {
            if code == 0 {
                (
                    true,
                    Some(true),
                    "All OS lockdown compliance checks passed.".to_string(),
                )
            } else if code == 1
                && (lower.contains("[fail]")
                    || lower.contains("verification failed")
                    || lower.contains("compliance:"))
            {
                let summary = output
                    .lines()
                    .find(|l| {
                        let ll = l.to_ascii_lowercase();
                        ll.contains("compliance:") || ll.contains("verification failed")
                    })
                    .map(|l| l.trim().to_string())
                    .unwrap_or_else(|| {
                        "Lockdown verification found non-compliant settings.".to_string()
                    });
                (true, Some(false), summary)
            } else {
                (
                    false,
                    None,
                    format!("Lockdown verify script failed (exit code {}).", code),
                )
            }
        }
        LockdownAction::Apply => {
            if code == 0 {
                (
                    true,
                    Some(true),
                    "OS lockdown applied successfully.".to_string(),
                )
            } else {
                (
                    false,
                    None,
                    format!("Lockdown apply failed (exit code {}).", code),
                )
            }
        }
        LockdownAction::Revert => {
            if code == 0 {
                (
                    true,
                    Some(false),
                    "OS lockdown reverted successfully.".to_string(),
                )
            } else {
                (
                    false,
                    None,
                    format!("Lockdown revert failed (exit code {}).", code),
                )
            }
        }
    }
}

impl LockdownRunner for NativeLockdownRunner {
    fn run(&self, ctx: &LockdownRequestContext) -> LockdownStatusReport {
        let now = now_unix_epoch();
        let os_family = OsFamily::current();
        let kid_accounts = sanitize_kid_accounts(&ctx.kid_accounts, &ctx.admin_usernames);
        let mut merged_exempt: Vec<String> = ctx.exempt_admin_accounts.clone();
        merged_exempt.extend(ctx.admin_usernames.iter().cloned());
        let exempt_admin_accounts = sanitize_exempt_admin_accounts(&merged_exempt);
        let upstream_dns_ips = sanitize_ip_list(&ctx.upstream_dns_ips);
        let allowed_exts = sanitize_extension_ids(&ctx.allowed_extension_ids);

        if EMBEDDED_LOCKDOWN_SCRIPT.trim().is_empty() {
            return LockdownStatusReport {
                machine_id: ctx.machine_id.clone(),
                request_id: ctx.request_id.clone(),
                action: ctx.action,
                os_family,
                ok: false,
                compliant: None,
                summary: "No embedded lockdown script is available for this platform.".to_string(),
                output_excerpt: String::new(),
                manual_steps_note: None,
                kid_accounts,
                executed_at_epoch: now,
            };
        }

        if !is_running_elevated() {
            return LockdownStatusReport {
                machine_id: ctx.machine_id.clone(),
                request_id: ctx.request_id.clone(),
                action: ctx.action,
                os_family,
                ok: false,
                compliant: None,
                summary: "Lockdown requires Administrator/SYSTEM (Windows) or root (Linux/macOS) privileges; agent is running in unprivileged fallback mode.".to_string(),
                output_excerpt: String::new(),
                manual_steps_note: None,
                kid_accounts,
                executed_at_epoch: now,
            };
        }

        let script_path = match write_embedded_script(&ctx.data_dir) {
            Ok(p) => p,
            Err(e) => {
                return LockdownStatusReport {
                    machine_id: ctx.machine_id.clone(),
                    request_id: ctx.request_id.clone(),
                    action: ctx.action,
                    os_family,
                    ok: false,
                    compliant: None,
                    summary: e,
                    output_excerpt: String::new(),
                    manual_steps_note: None,
                    kid_accounts,
                    executed_at_epoch: now,
                };
            }
        };

        let mut cmd = build_command(
            &script_path,
            ctx,
            &kid_accounts,
            &exempt_admin_accounts,
            &upstream_dns_ips,
            &allowed_exts,
        );
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return LockdownStatusReport {
                    machine_id: ctx.machine_id.clone(),
                    request_id: ctx.request_id.clone(),
                    action: ctx.action,
                    os_family,
                    ok: false,
                    compliant: None,
                    summary: format!("Failed to spawn lockdown script: {}", e),
                    output_excerpt: String::new(),
                    manual_steps_note: None,
                    kid_accounts,
                    executed_at_epoch: now,
                };
            }
        };

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let out_handle = std::thread::spawn(move || {
            let mut buf = String::new();
            if let Some(mut r) = stdout_pipe {
                let _ = r.read_to_string(&mut buf);
            }
            buf
        });
        let err_handle = std::thread::spawn(move || {
            let mut buf = String::new();
            if let Some(mut r) = stderr_pipe {
                let _ = r.read_to_string(&mut buf);
            }
            buf
        });

        let started = Instant::now();
        let mut timed_out = false;
        let exit_code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {
                    if started.elapsed() >= LOCKDOWN_TIMEOUT {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
                Err(_) => break None,
            }
        };

        let stdout_text = out_handle.join().unwrap_or_default();
        let stderr_text = err_handle.join().unwrap_or_default();
        let combined = match (stdout_text.trim().is_empty(), stderr_text.trim().is_empty()) {
            (true, true) => String::new(),
            (false, true) => stdout_text,
            (true, false) => stderr_text,
            (false, false) => format!("{}\n--- stderr ---\n{}", stdout_text.trim(), stderr_text.trim()),
        };

        let (ok, compliant, summary) = classify_outcome(ctx.action, exit_code, timed_out, &combined);
        let manual_steps_note = if cfg!(target_os = "macos") && ctx.action == LockdownAction::Apply && ok {
            Some(MACOS_MANUAL_PROFILE_NOTE.to_string())
        } else {
            None
        };

        LockdownStatusReport {
            machine_id: ctx.machine_id.clone(),
            request_id: ctx.request_id.clone(),
            action: ctx.action,
            os_family,
            ok,
            compliant,
            summary,
            output_excerpt: truncate_output_excerpt(&combined, MAX_OUTPUT_EXCERPT_CHARS),
            manual_steps_note,
            kid_accounts,
            executed_at_epoch: now_unix_epoch(),
        }
    }
}

fn now_unix_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_kid_accounts_excludes_admins_and_injection_chars() {
        let requested = vec![
            "Maya".to_string(),
            "maya".to_string(),
            "Leo".to_string(),
            "ParentAdmin".to_string(),
            "Administrator".to_string(),
            "root".to_string(),
            "SYSTEM".to_string(),
            "Guest".to_string(),
            "kid; rm -rf /".to_string(),
            "bad$name".to_string(),
            "".to_string(),
        ];
        let admins = vec!["parentadmin".to_string()];
        let out = sanitize_kid_accounts(&requested, &admins);
        assert_eq!(out, vec!["Maya".to_string(), "Leo".to_string()]);
    }

    #[test]
    fn sanitize_extension_ids_and_ips_filter_invalid_entries() {
        let exts = sanitize_extension_ids(&[
            "cjpalhdlnbpafiamejdnhcphjbkeiagm".to_string(),
            "ublock@raymondhill.net".to_string(),
            "bad;whoami".to_string(),
            "   ".to_string(),
        ]);
        assert_eq!(
            exts,
            vec![
                "cjpalhdlnbpafiamejdnhcphjbkeiagm".to_string(),
                "ublock@raymondhill.net".to_string(),
            ]
        );

        let ips = sanitize_ip_list(&[
            "1.1.1.3".to_string(),
            "94.140.14.15".to_string(),
            "1.1.1.3".to_string(),
            "not-an-ip".to_string(),
        ]);
        assert_eq!(ips, vec!["1.1.1.3".to_string(), "94.140.14.15".to_string()]);
    }

    #[test]
    fn truncate_output_excerpt_preserves_head_and_tail() {
        let short = "hello world";
        assert_eq!(truncate_output_excerpt(short, 100), short);

        let long = format!("HEAD-{}-TAIL", "x".repeat(500));
        let truncated = truncate_output_excerpt(&long, 120);
        assert!(truncated.starts_with("HEAD-"));
        assert!(truncated.ends_with("-TAIL"));
        assert!(truncated.contains("[output truncated]"));
        assert!(truncated.chars().count() <= 120);
    }

    #[test]
    fn classify_outcome_distinguishes_verify_non_compliance_from_error() {
        let (ok, compliant, summary) = classify_outcome(
            LockdownAction::Verify,
            Some(1),
            false,
            "TetherGuard Lockdown Compliance: 5 / 9 checks passed.\n[FAIL] Missing rule",
        );
        assert!(ok);
        assert_eq!(compliant, Some(false));
        assert!(summary.contains("5 / 9"));

        let (ok2, compliant2, _) =
            classify_outcome(LockdownAction::Verify, Some(2), false, "Syntax error");
        assert!(!ok2);
        assert_eq!(compliant2, None);

        let (ok3, compliant3, _) = classify_outcome(LockdownAction::Apply, Some(0), false, "done");
        assert!(ok3);
        assert_eq!(compliant3, Some(true));

        let (ok4, compliant4, _) = classify_outcome(LockdownAction::Revert, Some(0), false, "done");
        assert!(ok4);
        assert_eq!(compliant4, Some(false));

        let (ok5, compliant5, s5) = classify_outcome(LockdownAction::Apply, None, true, "");
        assert!(!ok5);
        assert_eq!(compliant5, None);
        assert!(s5.contains("timed out"));
    }

    #[test]
    fn mock_lockdown_runner_filters_admin_accounts() {
        let runner = MockLockdownRunner::new(true, Some(true), "Verified OK", "[PASS] all");
        let ctx = LockdownRequestContext {
            machine_id: "kids-pc".to_string(),
            request_id: "ld-1".to_string(),
            action: LockdownAction::Verify,
            data_dir: PathBuf::from("."),
            service_name: "TetherGuardAgent".to_string(),
            agent_binary_path: PathBuf::from("guard-agent"),
            server_host: Some("guard.example.com".to_string()),
            server_tunnel_port: 443,
            upstream_dns_ips: vec!["1.1.1.3".to_string()],
            kid_accounts: vec!["Leo".to_string(), "Dad".to_string()],
            admin_usernames: vec!["Dad".to_string()],
            exempt_admin_accounts: vec!["parent@example.com".to_string()],
            allow_lan_dns: false,
            block_all_downloads: false,
            allowed_extension_ids: vec![],
        };
        let report = runner.run(&ctx);
        assert!(report.ok);
        assert_eq!(report.compliant, Some(true));
        assert_eq!(report.kid_accounts, vec!["Leo".to_string()]);
    }

    #[test]
    fn sanitizers_reject_leading_dash_arguments() {
        assert!(
            sanitize_kid_accounts(&["-Mode".to_string(), "kid1".to_string()], &[]) == vec!["kid1"]
        );
        assert!(
            sanitize_exempt_admin_accounts(&["-Bypass".to_string(), "parent@example.com".to_string()])
                == vec!["parent@example.com"]
        );
        assert!(sanitize_extension_ids(&["-ext".to_string(), "cjpalhdlnbpafiamejdnhcphjbkeiagm".to_string()])
            == vec!["cjpalhdlnbpafiamejdnhcphjbkeiagm"]);
        assert!(sanitize_server_host(Some("-host.example.com")).is_none());
        assert_eq!(
            sanitize_server_host(Some("guard.example.com")).as_deref(),
            Some("guard.example.com")
        );
    }
}
