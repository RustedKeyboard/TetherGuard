use crate::error::PolicyError;
use crate::schema::{BindingSource, BoundAccount, PolicyDocument, UnassignedAccountMode};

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

/// Check whether a normalized SID itself identifies a built-in Windows Administrator or system account.
pub fn is_builtin_admin_or_system_sid(normalized_sid: &str) -> Option<&'static str> {
    match normalized_sid {
        ADMIN_GROUP_SID => return Some("Windows Administrators group SID (S-1-5-32-544)"),
        LOCAL_SYSTEM_SID => return Some("Windows LocalSystem account (S-1-5-18)"),
        LOCAL_SERVICE_SID => return Some("Windows LocalService account (S-1-5-19)"),
        NETWORK_SERVICE_SID => return Some("Windows NetworkService account (S-1-5-20)"),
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
/// 1. Administrator / system exemption (unconditional, even if a SID or username appears elsewhere)
/// 2. Explicit SID match in `profile.bound_accounts`
/// 3. Case-insensitive username match in `profile.auto_match_usernames`
/// 4. Fallback `Unassigned { mode }`
pub fn resolve_account(policy: &PolicyDocument, account: &DiscoveredAccount) -> AccountResolution {
    if let Some(reason) = is_exempt_admin_or_system(account) {
        return AccountResolution::ExemptAdmin { reason };
    }

    let norm_sid = normalize_sid(&account.sid);
    if !norm_sid.is_empty() {
        for profile in &policy.profiles {
            if profile
                .bound_accounts
                .iter()
                .any(|b| normalize_sid(&b.sid) == norm_sid)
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
/// (`S-1-5-32-544` member, `is_admin == true`, RID `-500`) or built-in system account.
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

    let norm_sid = normalize_sid(&account.sid);
    if norm_sid.is_empty() {
        return Err(PolicyError::Validation {
            field: "account.sid".to_string(),
            reason: "SID must not be empty".to_string(),
        });
    }

    // Already bound? Keep the immutable SID binding and refresh cached username/machine if needed.
    for profile in &mut policy.profiles {
        if let Some(existing) = profile
            .bound_accounts
            .iter_mut()
            .find(|b| normalize_sid(&b.sid) == norm_sid)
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
    }
}
