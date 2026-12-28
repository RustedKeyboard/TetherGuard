use crate::error::PolicyError;
use crate::schema::{
    AccountOverride, AccountOverrideMode, BindingSource, BoundAccount, PolicyDocument,
    UnassignedAccountMode,
};

/// Well-known Windows Administrators local group SID (`BUILTIN\Administrators`).
pub const ADMIN_GROUP_SID: &str = "S-1-5-32-544";
/// Well-known Windows LocalSystem SID.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
/// Well-known Windows LocalService SID.
pub const LOCAL_SERVICE_SID: &str = "S-1-5-19";
/// Well-known Windows NetworkService SID.
pub const NETWORK_SERVICE_SID: &str = "S-1-5-20";

/// A local Windows account discovered on an endpoint by `guard-agent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredAccount {
    pub sid: String,
    pub username: String,
    pub machine_id: String,
    pub is_admin: bool,
    pub group_sids: Vec<String>,
}

/// Result of resolving a discovered Windows account against a `PolicyDocument`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountResolution {
    /// Windows Administrator or system/service account — unconditionally exempt from all kid restrictions.
    ExemptAdmin { reason: &'static str },
    /// Built-in default Windows account or manually ignored account — skipped by binding, alerts, and enforcement.
    Ignored { reason: &'static str },
    /// Matched an explicitly bound immutable SID in a `KidProfile`.
    MatchedBound { profile_id: String },
    /// Matched a profile's `auto_match_usernames` list (eligible for persistent SID binding).
    AutoMatched {
        profile_id: String,
        matched_username: String,
    },
    /// Standard non-admin account that does not match any profile yet.
    Unassigned { mode: UnassignedAccountMode },
}

/// Outcome of attempting to persist a discovered account's SID into `PolicyDocument`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindOutcome {
    AlreadyBound { profile_id: String },
    NewlyBound {
        profile_id: String,
        matched_username: String,
    },
    Ignored { reason: &'static str },
    Unassigned { mode: UnassignedAccountMode },
}

/// Normalize a Windows SID string for canonical comparison (`S-1-5-21-...`).
pub fn normalize_sid(sid: &str) -> String {
    sid.trim().to_ascii_uppercase()
}

/// Normalize a Windows username for case-insensitive matching.
/// Strips any `DOMAIN\` or `.\` prefix, trims whitespace, and lowercases.
pub fn normalize_windows_username(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_domain = match trimmed.rsplit_once('\\') {
        Some((_, user)) => user,
        None => trimmed,
    };
    without_domain.trim().to_ascii_lowercase()
}

/// Check whether a normalized OS user ID itself identifies a built-in Administrator/root or system account.
pub fn is_builtin_admin_or_system_sid(normalized_sid: &str) -> Option<&'static str> {
    match normalized_sid {
        ADMIN_GROUP_SID => return Some("Windows Administrators group SID (S-1-5-32-544)"),
        LOCAL_SYSTEM_SID => return Some("Windows LocalSystem account (S-1-5-18)"),
        LOCAL_SERVICE_SID => return Some("Windows LocalService account (S-1-5-19)"),
        NETWORK_SERVICE_SID => return Some("Windows NetworkService account (S-1-5-20)"),
        "0" | "UID:0" => return Some("Unix/Linux/macOS root account (UID 0)"),
        _ => {}
    }
    if normalized_sid.starts_with("S-1-5-21-") {
        if normalized_sid.ends_with("-500") {
            return Some("Built-in Windows Administrator account (RID -500)");
        }
        if normalized_sid.ends_with("-512") || normalized_sid.ends_with("-519") {
            return Some("Windows Domain/Enterprise Administrators group SID");
        }
    }
    None
}

/// Check whether a normalized OS user ID or username identifies a built-in default Windows
/// service, virtual, or non-interactive account that should be ignored by account binding.
pub fn is_default_windows_account_sid_or_name(
    sid: &str,
    username: &str,
) -> Option<&'static str> {
    let norm_sid = normalize_sid(sid);
    if norm_sid.starts_with("S-1-5-21-") {
        if norm_sid.ends_with("-501") {
            return Some("Built-in Windows Guest account (RID -501)");
        }
        if norm_sid.ends_with("-502") {
            return Some("Built-in Windows KRBTGT account (RID -502)");
        }
        if norm_sid.ends_with("-503") {
            return Some("Built-in Windows DefaultAccount (RID -503)");
        }
        if norm_sid.ends_with("-504") {
            return Some("Built-in Windows WDAGUtilityAccount (RID -504)");
        }
    }
    if norm_sid.starts_with("S-1-5-80-") {
        return Some("Windows NT Service virtual account (S-1-5-80-*)");
    }
    if norm_sid.starts_with("S-1-5-82-") {
        return Some("Windows IIS AppPool virtual account (S-1-5-82-*)");
    }
    if norm_sid.starts_with("S-1-5-83-") {
        return Some("Windows Hyper-V virtual machine account (S-1-5-83-*)");
    }
    if norm_sid.starts_with("S-1-5-90-") {
        return Some("Windows Desktop Window Manager account (S-1-5-90-*)");
    }
    if norm_sid.starts_with("S-1-5-96-") {
        return Some("Windows User-Mode Font Driver account (S-1-5-96-*)");
    }

    let norm_user = normalize_windows_username(username);
    match norm_user.as_str() {
        "guest" => return Some("Built-in Windows Guest account"),
        "defaultaccount" => return Some("Built-in Windows DefaultAccount"),
        "wdagutilityaccount" => return Some("Built-in Windows WDAGUtilityAccount"),
        "homegroupuser$" => return Some("Built-in Windows HomeGroupUser$ account"),
        "krbtgt" => return Some("Built-in Windows KRBTGT account"),
        "iusr" => return Some("Built-in IIS IUSR account"),
        "aspnet" => return Some("Built-in ASP.NET account"),
        "helpassistant" => return Some("Built-in Windows HelpAssistant account"),
        "__vmware_user__" => return Some("VMware helper service account"),
        "sshd" => return Some("OpenSSH service account"),
        _ => {}
    }

    if let Some(rest) = norm_user.strip_prefix("defaultuser") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some("Windows OOBE defaultuser account");
        }
    }
    if let Some(rest) = norm_user.strip_prefix("dwm-") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some("Windows Desktop Window Manager account");
        }
    }
    if let Some(rest) = norm_user.strip_prefix("umfd-") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some("Windows User-Mode Font Driver account");
        }
    }
    if norm_user.starts_with("support_") {
        return Some("Windows Support service account");
    }

    None
}

/// Check whether a discovered account is a built-in default Windows account.
pub fn is_default_windows_system_or_builtin_account(
    account: &DiscoveredAccount,
) -> Option<&'static str> {
    is_default_windows_account_sid_or_name(&account.sid, &account.username)
}

/// Check whether an `AccountOverride` matches a given `(machine_id, normalized_os_user_id)` pair.
pub fn account_override_matches(
    ov: &AccountOverride,
    machine_id: &str,
    normalized_os_user_id: &str,
) -> bool {
    if normalize_sid(&ov.sid) != normalized_os_user_id {
        return false;
    }
    if normalized_os_user_id.starts_with("S-1-") {
        return true;
    }
    let bm = ov.machine_id.trim();
    let m = machine_id.trim();
    if bm.is_empty() || m.is_empty() {
        return true;
    }
    bm.eq_ignore_ascii_case(m)
}

/// Find any manual `AccountOverride` matching `(machine_id, sid)`.
pub fn find_account_override<'a>(
    policy: &'a PolicyDocument,
    machine_id: &str,
    sid: &str,
) -> Option<&'a AccountOverride> {
    let norm_sid = normalize_sid(sid);
    if norm_sid.is_empty() {
        return None;
    }
    policy
        .account_overrides
        .iter()
        .find(|ov| account_override_matches(ov, machine_id, &norm_sid))
}

/// Check whether a `BoundAccount` matches a given `(machine_id, normalized_os_user_id)` pair.
///
/// - Windows SIDs (`S-1-...`) embed a 96-bit machine/domain authority and are globally unique, so
///   they match by normalized SID regardless of hostname renames or domain roaming.
/// - Unix/Linux/macOS numeric UIDs (`1000`, `501`, `UID:1000`) are machine-local and routinely
///   collide across different devices in mixed-OS households, so when both `bound.machine_id` and
///   `machine_id` are non-empty they must match (case-insensitively).
pub fn bound_account_matches(
    bound: &BoundAccount,
    machine_id: &str,
    normalized_os_user_id: &str,
) -> bool {
    if normalize_sid(&bound.sid) != normalized_os_user_id {
        return false;
    }
    if normalized_os_user_id.starts_with("S-1-") {
        return true;
    }
    let bm = bound.machine_id.trim();
    let m = machine_id.trim();
    if bm.is_empty() || m.is_empty() {
        return true;
    }
    bm.eq_ignore_ascii_case(m)
}

/// Windows safety invariant: check if a discovered account is an Administrator or system account.
/// Returns `Some(reason)` when the account MUST be unconditionally exempt from binding & enforcement.
pub fn is_exempt_admin_or_system(account: &DiscoveredAccount) -> Option<&'static str> {
    let norm_sid = normalize_sid(&account.sid);
    if let Some(reason) = is_builtin_admin_or_system_sid(&norm_sid) {
        return Some(reason);
    }
    if account.is_admin {
        return Some("Account is flagged as a Windows Administrator");
    }
    if account
        .group_sids
        .iter()
        .any(|g| normalize_sid(g) == ADMIN_GROUP_SID)
    {
        return Some("Account is a member of Windows Administrators group (S-1-5-32-544)");
    }
    None
}

/// Resolve a discovered Windows account against the active policy.
///
/// Precedence:
/// 1. OS Administrator / system exemption (unconditional, even if a SID or username appears elsewhere)
/// 2. Parent-configured manual `AccountOverride` (`ExemptAdmin` or `Ignored`)
/// 3. Built-in default Windows service/virtual account (ignored)
/// 4. Explicit SID match in `profile.bound_accounts`
/// 5. Case-insensitive username match in `profile.auto_match_usernames`
/// 6. Fallback `Unassigned { mode }`
pub fn resolve_account(policy: &PolicyDocument, account: &DiscoveredAccount) -> AccountResolution {
    if let Some(reason) = is_exempt_admin_or_system(account) {
        return AccountResolution::ExemptAdmin { reason };
    }

    if let Some(ov) = find_account_override(policy, &account.machine_id, &account.sid) {
        return match ov.mode {
            AccountOverrideMode::ExemptAdmin => AccountResolution::ExemptAdmin {
                reason: "Manually marked as Exempt Admin by parent",
            },
            AccountOverrideMode::Ignored => AccountResolution::Ignored {
                reason: "Manually ignored by parent",
            },
        };
    }

    if let Some(reason) = is_default_windows_system_or_builtin_account(account) {
        return AccountResolution::Ignored { reason };
    }

    let norm_sid = normalize_sid(&account.sid);
    if !norm_sid.is_empty() {
        for profile in &policy.profiles {
            if profile
                .bound_accounts
                .iter()
                .any(|b| bound_account_matches(b, &account.machine_id, &norm_sid))
            {
                return AccountResolution::MatchedBound {
                    profile_id: profile.profile_id.clone(),
                };
            }
        }
    }

    let norm_user = normalize_windows_username(&account.username);
    if !norm_user.is_empty() {
        for profile in &policy.profiles {
            for candidate in &profile.auto_match_usernames {
                if normalize_windows_username(candidate) == norm_user {
                    return AccountResolution::AutoMatched {
                        profile_id: profile.profile_id.clone(),
                        matched_username: candidate.clone(),
                    };
                }
            }
        }
    }

    AccountResolution::Unassigned {
        mode: policy.defaults.unassigned_standard_account_mode,
    }
}

/// Idempotently bind a discovered standard Windows account's immutable SID into the matching `KidProfile`.
///
/// Refuses with `PolicyError::ExemptAccountBindingRefused` if the account is a Windows Administrator
/// (`S-1-5-32-544` member, `is_admin == true`, RID `-500`), built-in system account, or manually
/// marked as `ExemptAdmin`. Returns `BindOutcome::Ignored` for manually ignored or built-in default
/// Windows accounts.
pub fn bind_discovered_account(
    policy: &mut PolicyDocument,
    account: &DiscoveredAccount,
    bound_at: &str,
) -> Result<BindOutcome, PolicyError> {
    if let Some(reason) = is_exempt_admin_or_system(account) {
        return Err(PolicyError::ExemptAccountBindingRefused {
            sid: account.sid.clone(),
            reason: reason.to_string(),
        });
    }

    if let Some(ov) = find_account_override(policy, &account.machine_id, &account.sid) {
        return match ov.mode {
            AccountOverrideMode::ExemptAdmin => Err(PolicyError::ExemptAccountBindingRefused {
                sid: account.sid.clone(),
                reason: "Manually marked as Exempt Admin by parent".to_string(),
            }),
            AccountOverrideMode::Ignored => Ok(BindOutcome::Ignored {
                reason: "Manually ignored by parent",
            }),
        };
    }

    if let Some(reason) = is_default_windows_system_or_builtin_account(account) {
        return Ok(BindOutcome::Ignored { reason });
    }

    let norm_sid = normalize_sid(&account.sid);
    if norm_sid.is_empty() {
        return Err(PolicyError::Validation {
            field: "account.sid".to_string(),
            reason: "SID must not be empty".to_string(),
        });
    }

    // Already bound? Keep the immutable OS user ID binding and refresh cached username/machine if needed.
    for profile in &mut policy.profiles {
        if let Some(existing) = profile
            .bound_accounts
            .iter_mut()
            .find(|b| bound_account_matches(b, &account.machine_id, &norm_sid))
        {
            if !account.username.trim().is_empty() {
                existing.username = account.username.clone();
            }
            if !account.machine_id.trim().is_empty() {
                existing.machine_id = account.machine_id.clone();
            }
            return Ok(BindOutcome::AlreadyBound {
                profile_id: profile.profile_id.clone(),
            });
        }
    }

    // Otherwise attempt auto-match by username.
    let norm_user = normalize_windows_username(&account.username);
    if !norm_user.is_empty() {
        for profile in &mut policy.profiles {
            if let Some(matched) = profile
                .auto_match_usernames
                .iter()
                .find(|u| normalize_windows_username(u) == norm_user)
                .cloned()
            {
                profile.bound_accounts.push(BoundAccount {
                    sid: norm_sid,
                    username: account.username.clone(),
                    machine_id: account.machine_id.clone(),
                    bound_at: bound_at.to_string(),
                    source: BindingSource::AutoMatch,
                });
                return Ok(BindOutcome::NewlyBound {
                    profile_id: profile.profile_id.clone(),
                    matched_username: matched,
                });
            }
        }
    }

    Ok(BindOutcome::Unassigned {
        mode: policy.defaults.unassigned_standard_account_mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_sids_and_domain_usernames() {
        assert_eq!(
            normalize_sid("  s-1-5-21-100-200-300-1001 "),
            "S-1-5-21-100-200-300-1001"
        );
        assert_eq!(normalize_windows_username("DESKTOP-HOME\\Kid1"), "kid1");
        assert_eq!(normalize_windows_username(".\\Kid1_Local "), "kid1_local");
        assert_eq!(normalize_windows_username("KID2"), "kid2");
    }

    #[test]
    fn exempts_all_admin_and_system_variants() {
        let admin_by_group = DiscoveredAccount {
            sid: "S-1-5-21-123-456-789-1001".to_string(),
            username: "kid1".to_string(),
            machine_id: "pc-1".to_string(),
            is_admin: false,
            group_sids: vec!["S-1-5-32-545".to_string(), "s-1-5-32-544".to_string()],
        };
        assert!(is_exempt_admin_or_system(&admin_by_group).is_some());

        let builtin_500 = DiscoveredAccount {
            sid: "S-1-5-21-123-456-789-500".to_string(),
            username: "Administrator".to_string(),
            machine_id: "pc-1".to_string(),
            is_admin: false,
            group_sids: vec![],
        };
        assert!(is_exempt_admin_or_system(&builtin_500).is_some());

        let local_system = DiscoveredAccount {
            sid: "S-1-5-18".to_string(),
            username: "SYSTEM".to_string(),
            machine_id: "pc-1".to_string(),
            is_admin: false,
            group_sids: vec![],
        };
        assert!(is_exempt_admin_or_system(&local_system).is_some());

        let standard_kid = DiscoveredAccount {
            sid: "S-1-5-21-123-456-789-1002".to_string(),
            username: "DESKTOP\\kid1".to_string(),
            machine_id: "pc-1".to_string(),
            is_admin: false,
            group_sids: vec!["S-1-5-32-545".to_string()],
        };
        assert!(is_exempt_admin_or_system(&standard_kid).is_none());

        let unix_root = DiscoveredAccount {
            sid: "0".to_string(),
            username: "root".to_string(),
            machine_id: "linux-pc".to_string(),
            is_admin: false,
            group_sids: vec![],
        };
        assert!(is_exempt_admin_or_system(&unix_root).is_some());
    }

    #[test]
    fn mixed_os_same_uid_binds_independently_per_machine() {
        let mut policy = PolicyDocument::from_json_str(include_str!(
            "../../../config/policy.example.json"
        ))
        .expect("example policy");
        for p in &mut policy.profiles {
            p.bound_accounts.clear();
        }

        let linux_kid1 = DiscoveredAccount {
            sid: "1000".to_string(),
            username: "kid1".to_string(),
            machine_id: "kids-linux-1".to_string(),
            is_admin: false,
            group_sids: vec![],
        };
        let linux_kid2 = DiscoveredAccount {
            sid: "1000".to_string(),
            username: "kid2".to_string(),
            machine_id: "kids-linux-2".to_string(),
            is_admin: false,
            group_sids: vec![],
        };

        assert!(matches!(
            bind_discovered_account(&mut policy, &linux_kid1, "2026-12-24T12:00:00Z").unwrap(),
            BindOutcome::NewlyBound { ref profile_id, .. } if profile_id == "kid_younger"
        ));
        assert!(matches!(
            bind_discovered_account(&mut policy, &linux_kid2, "2026-12-24T12:00:00Z").unwrap(),
            BindOutcome::NewlyBound { ref profile_id, .. } if profile_id == "kid_older"
        ));
        assert!(policy.validate().is_ok());

        assert_eq!(
            resolve_account(&policy, &linux_kid1),
            AccountResolution::MatchedBound {
                profile_id: "kid_younger".to_string(),
            }
        );
        assert_eq!(
            resolve_account(&policy, &linux_kid2),
            AccountResolution::MatchedBound {
                profile_id: "kid_older".to_string(),
            }
        );
    }

    #[test]
    fn default_windows_accounts_are_ignored_and_manual_overrides_take_precedence() {
        let mut policy = PolicyDocument::from_json_str(include_str!(
            "../../../config/policy.example.json"
        ))
        .expect("example policy");
        for p in &mut policy.profiles {
            p.bound_accounts.clear();
        }

        let defaults = vec![
            ("S-1-5-21-1-2-3-501", "Guest"),
            ("S-1-5-21-1-2-3-502", "krbtgt"),
            ("S-1-5-21-1-2-3-503", "DefaultAccount"),
            ("S-1-5-21-1-2-3-504", "WDAGUtilityAccount"),
            ("S-1-5-80-12345", "NT SERVICE\\TestSvc"),
            ("S-1-5-90-0-1", "DWM-1"),
            ("S-1-5-96-0-1", "UMFD-0"),
            ("S-1-5-21-1-2-3-1010", "defaultuser0"),
        ];
        for (sid, name) in defaults {
            let acct = DiscoveredAccount {
                sid: sid.to_string(),
                username: name.to_string(),
                machine_id: "pc-win".to_string(),
                is_admin: false,
                group_sids: vec![],
            };
            assert!(
                matches!(resolve_account(&policy, &acct), AccountResolution::Ignored { .. }),
                "expected Ignored for {} ({})",
                name,
                sid
            );
            assert!(matches!(
                bind_discovered_account(&mut policy, &acct, "2026-12-27T00:00:00Z").unwrap(),
                BindOutcome::Ignored { .. }
            ));
        }

        // Manual ExemptAdmin overrides auto-match username and blocks binding.
        let manual_admin = DiscoveredAccount {
            sid: "S-1-5-21-1-2-3-1050".to_string(),
            username: "kid1".to_string(),
            machine_id: "pc-win".to_string(),
            is_admin: false,
            group_sids: vec![],
        };
        policy.account_overrides.push(AccountOverride {
            sid: manual_admin.sid.clone(),
            username: manual_admin.username.clone(),
            machine_id: manual_admin.machine_id.clone(),
            mode: AccountOverrideMode::ExemptAdmin,
            updated_at: "2026-12-27T00:00:00Z".to_string(),
            updated_by: "Parent".to_string(),
        });
        assert!(policy.validate().is_ok());
        assert!(matches!(
            resolve_account(&policy, &manual_admin),
            AccountResolution::ExemptAdmin { .. }
        ));
        assert!(bind_discovered_account(&mut policy, &manual_admin, "2026-12-27T00:00:00Z").is_err());

        // Manual Ignored overrides auto-match username and skips binding.
        let manual_ignored = DiscoveredAccount {
            sid: "S-1-5-21-1-2-3-1051".to_string(),
            username: "kid2".to_string(),
            machine_id: "pc-win".to_string(),
            is_admin: false,
            group_sids: vec![],
        };
        policy.account_overrides.push(AccountOverride {
            sid: manual_ignored.sid.clone(),
            username: manual_ignored.username.clone(),
            machine_id: manual_ignored.machine_id.clone(),
            mode: AccountOverrideMode::Ignored,
            updated_at: "2026-12-27T00:00:00Z".to_string(),
            updated_by: "Parent".to_string(),
        });
        assert!(policy.validate().is_ok());
        assert!(matches!(
            resolve_account(&policy, &manual_ignored),
            AccountResolution::Ignored { .. }
        ));
        assert!(matches!(
            bind_discovered_account(&mut policy, &manual_ignored, "2026-12-27T00:00:00Z").unwrap(),
            BindOutcome::Ignored { .. }
        ));

        // Overlap between bound_accounts and account_overrides is rejected by validate().
        policy.profiles[0].bound_accounts.push(BoundAccount {
            sid: manual_admin.sid.clone(),
            username: manual_admin.username.clone(),
            machine_id: manual_admin.machine_id.clone(),
            bound_at: "2026-12-27T00:00:00Z".to_string(),
            source: BindingSource::Manual,
        });
        assert!(policy.validate().is_err());
    }
}
