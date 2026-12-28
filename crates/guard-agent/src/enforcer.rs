use crate::config::{AgentConfig, DnsProxyConfig};
use crate::dns_proxy::{DnsProxyEvent, DnsRuntimeState};
use crate::error::AgentError;
use crate::helper_ipc::{AgentToHelper, HelperToAgent, VerifiedIpcPeer};
use crate::platform::{ActiveSession, HostPlatform, RunningProcess};
use crate::storage::AgentStore;
use crate::updater::{
    current_unix_epoch_secs, verify_and_apply_signed_update, verify_update_freshness_and_version,
    verify_update_target_matches_host, PendingChunkedUpdate, UpdateApplyResult,
};

const TOTP_MAX_FAILURES_BEFORE_LOCKOUT: u32 = 5;
const TOTP_BASE_LOCKOUT_SECS: u64 = 900;
const TOTP_MAX_LOCKOUT_SECS: u64 = 3600;
const SESSION_ACTIVITY_STALE_SECS: u64 = 60;

#[derive(Clone, Debug, Default)]
struct TotpAttemptState {
    consecutive_failures: u32,
    locked_until_epoch: u64,
}
use guard_policy::{
    app_rule_matches, apply_chore_reward, bind_discovered_account, compute_end_of_day_rollover,
    evaluate_app_launch, evaluate_budget, evaluate_curfew, evaluate_install, extract_basename,
    is_default_windows_system_or_builtin_account, is_homework_mode_active, normalize_sid,
    resolve_account, text_glob_matches, AccountResolution, AlertEscalationEngine, AppLaunchContext,
    BindOutcome, BudgetState, BudgetedAppRule, DiscoveredAccount, EscalationConfig, EvaluatedAlert,
    GuardAgentEvent, HardwareControlsConfig, InstallCheckContext, KidLiveStatus, KidProfile,
    LocalDate, LocalDateTime, OfflineTotpConfig, OfflineTotpVerifier, PolicyAction, PolicyDocument,
    ReportedAccount, RuleScanner, RuleSource, RulesDocument, SelfProtectionScope, Severity,
    SeverityScores, SignedAgentUpdate, SignedAllowInstallsToken, UnassignedAccountMode,
    ADMIN_GROUP_SID,
};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock};
use uuid::Uuid;

/// Latest user-session activity snapshot reported by `guard-helper`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionActivity {
    pub active_window_title: String,
    pub active_process_name: String,
    pub idle_secs: u64,
    pub audio_playing: bool,
    pub updated_at_epoch: u64,
}

/// Summary of actions taken during a single `EnforcementEngine::run_enforcement_tick` cycle.
#[derive(Clone, Debug, Default)]
pub struct TickReport {
    pub graceful_closed_pids: Vec<u32>,
    pub terminated_pids: Vec<u32>,
    pub locked_sessions: Vec<u32>,
    pub toasts_by_session: HashMap<u32, Vec<AgentToHelper>>,
    pub rolled_back_revision: Option<String>,
    pub active_console_sid: Option<String>,
    pub newly_bound_accounts: Vec<(String, String)>,
}

/// Core stateful parental-control enforcement coordinator running inside `guard-agent`.
pub struct EnforcementEngine {
    config: AgentConfig,
    store: AgentStore,
    platform: Arc<dyn HostPlatform>,
    policy: PolicyDocument,
    dns_config: DnsProxyConfig,
    self_protect: SelfProtectionScope,
    rules_doc: Option<RulesDocument>,
    scanner: Option<RuleScanner>,
    escalation: AlertEscalationEngine,
    totp_verifier: Option<OfflineTotpVerifier>,
    parent_signing_pubkey: Option<[u8; 32]>,
    dns_state: Arc<RwLock<DnsRuntimeState>>,
    session_activity: HashMap<u32, SessionActivity>,
    active_console_sid: Option<String>,
    notified_unassigned_sids: HashSet<String>,
    totp_unlock_until: HashMap<String, u64>,
    totp_failures: HashMap<String, TotpAttemptState>,
    claimed_chores_today: HashMap<(String, String, String), u32>,
    rolled_over_dates: HashSet<(String, String)>,
    emitted_curfew_warnings: HashSet<(String, String, u32)>,
    pending_graceful_closes: HashMap<u32, u64>,
    pool_lease_expires_at: HashMap<String, u64>,
    seen_quarantined_downloads: HashSet<(String, String, String)>,
    active_vpn_alerted: HashSet<String>,
    safe_mode_alerted: bool,
    vm_wsl_alert_cooldown: HashMap<(String, String), u64>,
    seen_transparency_sessions: HashSet<u32>,
    pending_toasts: HashMap<u32, Vec<AgentToHelper>>,
    pending_chunked_update: Option<PendingChunkedUpdate>,
    pending_update_restart: Option<UpdateApplyResult>,
}

impl EnforcementEngine {
    /// Construct a new `EnforcementEngine` backed by an encrypted `AgentStore`, a `HostPlatform`,
    /// an active `PolicyDocument`, optional `RulesDocument`, and shared `DnsRuntimeState`.
    pub fn new(
        config: AgentConfig,
        store: AgentStore,
        platform: Arc<dyn HostPlatform>,
        policy: PolicyDocument,
        rules: Option<RulesDocument>,
        dns_state: Arc<RwLock<DnsRuntimeState>>,
    ) -> Result<Self, AgentError> {
        config.validate()?;
        policy.validate()?;

        let dns_config = store
            .load_dns_config()?
            .unwrap_or_else(|| config.dns_proxy.clone());
        let mut effective_cfg = config.clone();
        effective_cfg.dns_proxy = dns_config.clone();
        let self_protect = effective_cfg.self_protection_scope();

        let parent_signing_pubkey = match config.parent_signing_pubkey()? {
            Some(pk) => Some(pk),
            None => match store.load_parent_signing_pubkey_hex()? {
                Some(hex_pk) => {
                    let bytes = hex::decode(hex_pk.trim()).map_err(|e| {
                        AgentError::Config(format!("invalid persisted parent pubkey: {}", e))
                    })?;
                    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                        AgentError::Config("persisted parent pubkey must be 32 bytes".to_string())
                    })?;
                    Some(arr)
                }
                None => None,
            },
        };

        let totp_verifier = match store.load_offline_totp_secret()? {
            Some(secret) => {
                let mut v =
                    OfflineTotpVerifier::from_base32_secret(&secret, OfflineTotpConfig::default())?;
                v.set_last_used_step(store.load_totp_last_used_step()?);
                Some(v)
            }
            None => None,
        };

        let (scanner, escalation) = match &rules {
            Some(doc) => (
                Some(RuleScanner::new(doc)?),
                AlertEscalationEngine::new(doc.escalation.clone()),
            ),
            None => (None, AlertEscalationEngine::new(default_escalation_config())),
        };

        // Synchronize shared DNS runtime state immediately.
        {
            let mut guard = dns_state.write().expect("dns runtime state lock");
            guard.policy = policy.clone();
            guard.self_protect = self_protect.clone();
            guard.sinkhole_mode = dns_config.sinkhole_mode;
            guard.scanner = match &rules {
                Some(doc) => Some(RuleScanner::new(doc)?),
                None => None,
            };
        }

        if let Ok(mut guard) = dns_state.write() {
            if guard.machine_id.is_empty() {
                guard.set_machine_id(effective_cfg.machine_id.clone());
            }
        }

        Ok(Self {
            config: effective_cfg,
            store,
            platform,
            policy,
            dns_config,
            self_protect,
            rules_doc: rules,
            scanner,
            escalation,
            totp_verifier,
            parent_signing_pubkey,
            dns_state,
            session_activity: HashMap::new(),
            active_console_sid: None,
            notified_unassigned_sids: HashSet::new(),
            totp_unlock_until: HashMap::new(),
            totp_failures: HashMap::new(),
            claimed_chores_today: HashMap::new(),
            rolled_over_dates: HashSet::new(),
            emitted_curfew_warnings: HashSet::new(),
            pending_graceful_closes: HashMap::new(),
            pool_lease_expires_at: HashMap::new(),
            seen_quarantined_downloads: HashSet::new(),
            active_vpn_alerted: HashSet::new(),
            safe_mode_alerted: false,
            vm_wsl_alert_cooldown: HashMap::new(),
            seen_transparency_sessions: HashSet::new(),
            pending_toasts: HashMap::new(),
            pending_chunked_update: None,
            pending_update_restart: None,
        })
    }

    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    pub fn set_machine_id(&mut self, machine_id: String) {
        let trimmed = machine_id.trim();
        if !trimmed.is_empty() {
            self.config.machine_id = trimmed.to_string();
            if let Ok(mut guard) = self.dns_state.write() {
                guard.set_machine_id(trimmed.to_string());
            }
        }
    }

    pub fn store(&self) -> &AgentStore {
        &self.store
    }

    pub fn policy(&self) -> &PolicyDocument {
        &self.policy
    }

    pub fn dns_config(&self) -> &DnsProxyConfig {
        &self.dns_config
    }

    pub fn rules(&self) -> Option<&RulesDocument> {
        self.rules_doc.as_ref()
    }

    pub fn dns_state(&self) -> Arc<RwLock<DnsRuntimeState>> {
        Arc::clone(&self.dns_state)
    }

    /// Configure and persist the shared RFC 6238 offline parent-unlock TOTP secret.
    pub fn set_offline_totp_secret(
        &mut self,
        secret_base32: &str,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        let mut verifier =
            OfflineTotpVerifier::from_base32_secret(secret_base32, OfflineTotpConfig::default())?;
        verifier.set_last_used_step(self.store.load_totp_last_used_step()?);
        self.store
            .save_offline_totp_secret(verifier.secret_base32(), now_epoch)?;
        self.totp_verifier = Some(verifier);
        Ok(())
    }

    /// Configure and persist the 32-byte Ed25519 parent public key for verifying `SignedAllowInstallsToken`s
    /// and signed agent updates.
    pub fn set_parent_signing_pubkey(
        &mut self,
        pubkey: [u8; 32],
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        let hex_pk = hex::encode(pubkey);
        self.store
            .save_parent_signing_pubkey_hex(&hex_pk, now_epoch)?;
        self.parent_signing_pubkey = Some(pubkey);
        Ok(())
    }

    /// Trust-On-First-Use over pinned mTLS 1.3: persist the parent Ed25519 signing public key
    /// ONLY if no signing public key is already pinned locally (never overwrites an existing key).
    pub fn pin_parent_signing_pubkey_if_unset(
        &mut self,
        pubkey: [u8; 32],
        now_epoch: u64,
    ) -> Result<bool, AgentError> {
        if self.parent_signing_pubkey.is_some() {
            return Ok(false);
        }
        self.set_parent_signing_pubkey(pubkey, now_epoch)?;
        Ok(true)
    }

    /// Verify a signed agent update against the pinned Ed25519 parent public key and apply it
    /// atomically to `target_exe_path`.
    pub fn verify_and_apply_update(
        &self,
        update: &SignedAgentUpdate,
        payload_bytes: &[u8],
        target_exe_path: &Path,
    ) -> Result<UpdateApplyResult, AgentError> {
        let pubkey = self.parent_signing_pubkey.ok_or_else(|| {
            AgentError::Config(
                "No pinned Ed25519 parent signing public key configured for update verification"
                    .to_string(),
            )
        })?;
        verify_and_apply_signed_update(update, payload_bytes, &pubkey, target_exe_path)
    }

    /// Verify a signed inline update (signature, host OS/arch, size, SHA-256), atomically swap
    /// the configured/running agent executable, and arm clean restart.
    pub fn apply_inline_update(
        &mut self,
        update: &SignedAgentUpdate,
        payload_bytes: &[u8],
    ) -> Result<UpdateApplyResult, AgentError> {
        let pubkey = self.parent_signing_pubkey.ok_or_else(|| {
            AgentError::Config(
                "No pinned Ed25519 parent signing public key configured for update verification"
                    .to_string(),
            )
        })?;
        let manifest = update.verify(&pubkey).map_err(|e| {
            AgentError::Crypto(format!("Signed agent update verification failed: {}", e))
        })?;
        verify_update_target_matches_host(&manifest)?;
        verify_update_freshness_and_version(
            &manifest,
            env!("CARGO_PKG_VERSION"),
            current_unix_epoch_secs(),
        )?;
        let target_exe = self.config.resolve_update_target_exe()?;
        let res = verify_and_apply_signed_update(update, payload_bytes, &pubkey, &target_exe)?;
        self.pending_update_restart = Some(res.clone());
        Ok(res)
    }

    /// Begin receiving a multi-chunk signed agent update after verifying its signature and target.
    pub fn begin_chunked_update(
        &mut self,
        update: SignedAgentUpdate,
    ) -> Result<guard_policy::AgentUpdateManifest, AgentError> {
        let pubkey = self.parent_signing_pubkey.ok_or_else(|| {
            AgentError::Config(
                "No pinned Ed25519 parent signing public key configured for update verification"
                    .to_string(),
            )
        })?;
        // Clear any superseded transfer before starting a new one.
        self.pending_chunked_update = None;
        let pending = PendingChunkedUpdate::start_checked(
            &self.config.data_dir,
            update,
            &pubkey,
            env!("CARGO_PKG_VERSION"),
            current_unix_epoch_secs(),
        )?;
        let manifest = pending.manifest().clone();
        self.pending_chunked_update = Some(pending);
        Ok(manifest)
    }

    /// Append a chunk to an active chunked update; when `eof` is true, verify SHA-256,
    /// atomically swap the target executable, and arm clean restart.
    pub fn append_update_chunk(
        &mut self,
        version: &str,
        offset: u64,
        data: &[u8],
        eof: bool,
    ) -> Result<Option<UpdateApplyResult>, AgentError> {
        let Some(ref mut pending) = self.pending_chunked_update else {
            return Err(AgentError::Crypto(format!(
                "Received update chunk for '{}' with no active update transfer",
                version
            )));
        };
        if let Err(e) = pending.write_chunk(version, offset, data) {
            self.pending_chunked_update = None;
            return Err(e);
        }
        if !eof {
            return Ok(None);
        }
        let pubkey = match self.parent_signing_pubkey {
            Some(pk) => pk,
            None => {
                self.pending_chunked_update = None;
                return Err(AgentError::Config(
                    "No pinned Ed25519 parent signing public key configured for update verification"
                        .to_string(),
                ));
            }
        };
        let target_exe = match self.config.resolve_update_target_exe() {
            Ok(p) => p,
            Err(e) => {
                self.pending_chunked_update = None;
                return Err(e);
            }
        };
        let pending = self.pending_chunked_update.take().unwrap();
        let res = pending.finish_and_apply(&pubkey, &target_exe)?;
        self.pending_update_restart = Some(res.clone());
        Ok(Some(res))
    }

    pub fn pending_update_restart(&self) -> Option<&UpdateApplyResult> {
        self.pending_update_restart.as_ref()
    }

    pub fn take_pending_update_restart(&mut self) -> Option<UpdateApplyResult> {
        self.pending_update_restart.take()
    }

    /// Enumerate all local and active-session Windows accounts for `GuardAgentEvent::AccountInventory`.
    pub fn collect_account_inventory(&self) -> Result<Vec<ReportedAccount>, AgentError> {
        let mut all_accounts = self.platform.list_local_accounts()?;
        let active_sessions = self.platform.list_active_sessions()?;
        for sess in &active_sessions {
            if !all_accounts
                .iter()
                .any(|a| normalize_sid(&a.sid) == normalize_sid(&sess.account.sid))
            {
                all_accounts.push(sess.account.clone());
            }
        }
        Ok(all_accounts
            .iter()
            .filter(|a| is_default_windows_system_or_builtin_account(a).is_none())
            .map(|a| ReportedAccount::from_discovered_account(a, None))
            .collect())
    }

    /// Verify and cache a parent-signed `SignedAllowInstallsToken` in the offline SQLite store.
    pub fn install_allow_token(
        &self,
        token: SignedAllowInstallsToken,
        now_epoch: u64,
    ) -> Result<String, AgentError> {
        let pubkey = self.parent_signing_pubkey.ok_or_else(|| {
            AgentError::Config("No parent Ed25519 signing public key configured".to_string())
        })?;
        // Verify signature, validity window, and machine binding without requiring a specific file yet.
        tether_core::verify_ed25519_signature_hex(
            &pubkey,
            token.claims_json.as_bytes(),
            &token.signature_hex,
        )
        .map_err(AgentError::Crypto)?;
        let claims: guard_policy::AllowInstallsClaims = serde_json::from_str(&token.claims_json)?;
        if claims.machine_id != self.config.machine_id {
            return Err(AgentError::Config(format!(
                "AllowInstalls token machine_id '{}' does not match '{}'",
                claims.machine_id, self.config.machine_id
            )));
        }
        if claims.expires_at_epoch <= now_epoch {
            return Err(AgentError::Config(
                "AllowInstalls token is already expired".to_string(),
            ));
        }
        self.store.store_install_token(
            &claims.token_id,
            &claims.profile_id,
            claims.expires_at_epoch,
            &token,
        )?;
        Ok(claims.token_id)
    }

    /// Discover local accounts & active sessions, auto-bind matching standard accounts by immutable SID,
    /// exempt all Windows Administrators unconditionally, and synchronize active-session DNS state.
    pub fn sync_accounts_and_sessions(
        &mut self,
        now_epoch: u64,
    ) -> Result<(Vec<ActiveSession>, Vec<(String, String)>), AgentError> {
        let local_accounts = self.platform.list_local_accounts()?;
        let active_sessions = self.platform.list_active_sessions()?;

        let mut all_accounts = local_accounts;
        for sess in &active_sessions {
            if !all_accounts
                .iter()
                .any(|a| normalize_sid(&a.sid) == normalize_sid(&sess.account.sid))
            {
                all_accounts.push(sess.account.clone());
            }
        }

        let mut policy_changed = false;
        let mut newly_bound = Vec::new();
        let bound_at = format_utc_iso8601(now_epoch);

        for acct in &all_accounts {
            match resolve_account(&self.policy, acct) {
                AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. } => {
                    // Windows Safety Invariant: NEVER bind or restrict Administrators, default Windows, or ignored accounts.
                }
                AccountResolution::AutoMatched { .. } => {
                    match bind_discovered_account(&mut self.policy, acct, &bound_at) {
                        Ok(BindOutcome::NewlyBound {
                            profile_id,
                            matched_username,
                        }) => {
                            policy_changed = true;
                            newly_bound.push((acct.sid.clone(), profile_id.clone()));
                            let _ = self.store.enqueue_outbox(
                                now_epoch,
                                "AccountBound",
                                &json!({
                                    "sid": acct.sid,
                                    "username": acct.username,
                                    "machine_id": acct.machine_id,
                                    "profile_id": profile_id,
                                    "matched_username": matched_username,
                                }),
                            );
                        }
                        Ok(BindOutcome::AlreadyBound { .. })
                        | Ok(BindOutcome::Ignored { .. })
                        | Ok(BindOutcome::Unassigned { .. }) => {}
                        Err(e) => {
                            tracing::warn!(sid = %acct.sid, error = %e, "Refused to bind account");
                        }
                    }
                }
                AccountResolution::MatchedBound { .. } => {}
                AccountResolution::Unassigned { mode } => {
                    let norm_sid = normalize_sid(&acct.sid);
                    if !norm_sid.is_empty() && self.notified_unassigned_sids.insert(norm_sid) {
                        let _ = self.store.enqueue_outbox(
                            now_epoch,
                            "UnassignedAccountDiscovered",
                            &json!({
                                "sid": acct.sid,
                                "username": acct.username,
                                "machine_id": acct.machine_id,
                                "mode": mode,
                            }),
                        );
                    }
                }
            }
        }

        if policy_changed {
            self.store.save_policy(&self.policy, now_epoch)?;
        }

        // Resolve the active console session for the local DNS proxy.
        let active_console = active_sessions.iter().find(|s| s.is_console_active);
        let new_console_sid = active_console.map(|s| normalize_sid(&s.account.sid));
        let console_resolution = match active_console {
            Some(sess) => resolve_account(&self.policy, &sess.account),
            None => AccountResolution::ExemptAdmin {
                reason: "No interactive console session active",
            },
        };

        {
            let mut dns_guard = self.dns_state.write().expect("dns runtime state lock");
            if policy_changed {
                dns_guard.policy = self.policy.clone();
            }
            dns_guard.active_console_resolution = console_resolution;
        }

        if new_console_sid != self.active_console_sid {
            self.active_console_sid = new_console_sid;
            if let Err(e) = self.platform.flush_dns_cache() {
                tracing::warn!(error = %e, "Failed to flush Windows DNS cache on session switch");
            }
        }

        Ok((active_sessions, newly_bound))
    }

    /// Execute one periodic enforcement tick across all active user sessions and processes.
    pub fn run_enforcement_tick(
        &mut self,
        now_dt: LocalDateTime,
        now_epoch: u64,
        elapsed_secs: u64,
    ) -> Result<TickReport, AgentError> {
        let mut report = TickReport::default();

        // 1. Dead-Man's Switch check before applying any enforcement decisions.
        report.rolled_back_revision = self.check_dead_mans_switch(now_epoch)?;

        // 2. Discover accounts, auto-bind standard accounts, and refresh active-console DNS state.
        let (active_sessions, newly_bound) = self.sync_accounts_and_sessions(now_epoch)?;
        report.newly_bound_accounts = newly_bound;
        report.active_console_sid = self.active_console_sid.clone();

        // 3. Snapshot running processes once for this tick.
        let processes = self.platform.list_processes()?;
        let live_pids: HashSet<u32> = processes.iter().map(|p| p.pid).collect();
        self.pending_graceful_closes
            .retain(|pid, _| live_pids.contains(pid));
        let date_str = now_dt.date.to_string();
        let soft_landing = self.policy.defaults.soft_landing.clone();
        let tamper_cfg = self.policy.defaults.tamper_detection.clone();
        let mut active_kid_profile_for_host: Option<String> = None;

        for session in &active_sessions {
            let resolution = resolve_account(&self.policy, &session.account);
            let profile_id = match resolution {
                AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. } => {
                    // Windows Safety Invariant: NEVER enforce kid restrictions on Administrators, default, or ignored accounts.
                    continue;
                }
                AccountResolution::MatchedBound { profile_id }
                | AccountResolution::AutoMatched { profile_id, .. } => profile_id,
                AccountResolution::Unassigned { mode } => {
                    if mode == UnassignedAccountMode::Block && !session.is_locked {
                        self.platform.lock_session(session.session_id)?;
                        report.locked_sessions.push(session.session_id);
                        let _ = self.store.enqueue_outbox(
                            now_epoch,
                            "UnassignedSessionLocked",
                            &json!({
                                "sid": session.account.sid,
                                "username": session.account.username,
                                "session_id": session.session_id,
                            }),
                        );
                    }
                    continue;
                }
            };

            let Some(profile) = self
                .policy
                .effective_profile_for_machine(&profile_id, &self.config.machine_id)
            else {
                continue;
            };
            if active_kid_profile_for_host.is_none() {
                active_kid_profile_for_host = Some(profile.profile_id.clone());
            }

            let norm_sid = normalize_sid(&session.account.sid);
            let unlocked = self.is_totp_unlocked(&norm_sid, now_epoch);

            // 4. Evaluate curfew, pre-curfew soft-landing warnings & hardware controls.
            let curfew = evaluate_curfew(&profile, now_dt);
            if curfew.allowed && !unlocked && !session.is_locked {
                if let Some(mins_until) = curfew.minutes_until_curfew {
                    let mut thresholds = soft_landing.curfew_warning_thresholds_mins.clone();
                    thresholds.sort_unstable_by(|a, b| b.cmp(a));
                    thresholds.dedup();
                    for t in thresholds {
                        if u32::from(mins_until) <= t
                            && self
                                .emitted_curfew_warnings
                                .insert((norm_sid.clone(), date_str.clone(), t))
                        {
                            let sev = if t <= 1 {
                                Severity::High
                            } else {
                                Severity::Medium
                            };
                            let toast = AgentToHelper::ToastNotification {
                                title: "Curfew Approaching".to_string(),
                                body: format!(
                                    "Curfew begins in {} minute(s) — please save your work.",
                                    mins_until
                                ),
                                severity: sev,
                            };
                            self.push_toast(session.session_id, toast, &mut report);
                            let _ = self.store.enqueue_outbox(
                                now_epoch,
                                "CurfewWarning",
                                &json!({
                                    "profile_id": profile.profile_id,
                                    "sid": session.account.sid,
                                    "threshold_minutes": t,
                                    "minutes_until_curfew": mins_until,
                                }),
                            );
                        }
                    }
                }
            }
            if !curfew.allowed && !unlocked {
                let hw = curfew.hardware_actions;
                if hw.disable_mic || hw.disable_webcam || hw.mute_audio {
                    let _ = self.platform.apply_hardware_curfew(session.session_id, hw);
                }
                if !profile.trust_mode && !session.is_locked {
                    self.platform.lock_session(session.session_id)?;
                    report.locked_sessions.push(session.session_id);
                    let _ = self.store.enqueue_outbox(
                        now_epoch,
                        "SessionLocked",
                        &json!({
                            "profile_id": profile.profile_id,
                            "sid": session.account.sid,
                            "session_id": session.session_id,
                            "reason": format!(
                                "Curfew active (allowed hours {}..{})",
                                curfew.allow_start, curfew.allow_end
                            ),
                        }),
                    );
                }
            }

            // 5. Daily screen-time budget tracking, cross-device pool delta recording & warning thresholds.
            let (mut budget_state, mut used_secs) =
                self.ensure_daily_budget(&session.account.sid, &profile, now_dt.date)?;

            let is_active = self.is_session_active(session, now_epoch);
            if !session.is_locked && is_active && elapsed_secs > 0 {
                used_secs = used_secs.saturating_add(elapsed_secs);
                budget_state.used_minutes = (used_secs / 60) as u32;
                let report_id = Uuid::new_v4().to_string();
                let _ = self.store.add_pending_pool_delta(
                    &profile.profile_id,
                    &session.account.sid,
                    &date_str,
                    elapsed_secs,
                    None,
                    &report_id,
                );
            }

            let budget_eval = evaluate_budget(
                &self.policy.defaults,
                &profile,
                now_dt.date,
                &budget_state,
            );
            for warn_min in &budget_eval.newly_triggered_warnings {
                budget_state.emitted_warnings.push(*warn_min);
                let sev = if *warn_min <= 1 {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let toast = AgentToHelper::ToastNotification {
                    title: "Screen Time Warning".to_string(),
                    body: format!("{} minutes of screen time remaining today.", warn_min),
                    severity: sev,
                };
                self.push_toast(session.session_id, toast.clone(), &mut report);
                let _ = self.store.enqueue_outbox(
                    now_epoch,
                    "BudgetWarning",
                    &json!({
                        "profile_id": profile.profile_id,
                        "sid": session.account.sid,
                        "threshold_minutes": warn_min,
                        "remaining_minutes": budget_eval.remaining_minutes,
                    }),
                );
            }
            self.store.save_budget_state(
                &session.account.sid,
                &date_str,
                &budget_state,
                used_secs,
            )?;

            // Soft-landing on daily budget exhaustion: lock session to preserve open work
            // instead of hard-killing every user application.
            let mut locked_for_budget = false;
            if budget_eval.exhausted
                && !unlocked
                && !profile.trust_mode
                && soft_landing.lock_session_on_budget_exhausted
            {
                locked_for_budget = true;
                if !session.is_locked && !report.locked_sessions.contains(&session.session_id) {
                    let toast = AgentToHelper::ToastNotification {
                        title: "Screen Time Finished".to_string(),
                        body: "Daily screen-time budget reached. Locking session to preserve your work.".to_string(),
                        severity: Severity::High,
                    };
                    self.push_toast(session.session_id, toast, &mut report);
                    self.platform.lock_session(session.session_id)?;
                    report.locked_sessions.push(session.session_id);
                    let _ = self.store.enqueue_outbox(
                        now_epoch,
                        "BudgetExpired",
                        &json!({
                            "profile_id": profile.profile_id,
                            "sid": session.account.sid,
                            "session_id": session.session_id,
                            "reason": "Daily screen-time budget exhausted (soft-landing session lock)",
                        }),
                    );
                }
            }

            // 6. Inspect all processes belonging to this user session / SID.
            let active_tokens = self
                .store
                .load_active_install_tokens(&profile.profile_id, now_epoch)?;

            for proc_info in &processes {
                if !process_belongs_to_session(proc_info, session, &norm_sid) {
                    continue;
                }

                // Windows Safety Invariant: NEVER terminate guard-agent, guard-helper, or service dir.
                if proc_info.pid == std::process::id()
                    || self.self_protect.is_protected_process(&proc_info.exe_path)
                {
                    continue;
                }

                // Scan process name/path against rules.toml (`RuleSource::Process`).
                self.scan_and_enqueue_alerts(
                    &norm_sid,
                    Some(&profile.profile_id),
                    RuleSource::Process,
                    &proc_info.exe_path,
                    now_epoch,
                    false,
                    json!({
                        "pid": proc_info.pid,
                        "exe_path": proc_info.exe_path,
                    }),
                )?;

                // 6a. Anti-side-load install blocker (hard enforcement — never softened by trust_mode).
                if !unlocked {
                    let (install_decision, file_sha256, verified_publisher, file_size_bytes) = self
                        .evaluate_process_install(
                            &profile,
                            proc_info,
                            &active_tokens,
                            now_epoch,
                        )?;
                    if install_decision.action == PolicyAction::Block {
                        self.platform.terminate_process(proc_info.pid)?;
                        report.terminated_pids.push(proc_info.pid);
                        let file_name = extract_basename(&proc_info.exe_path).to_string();
                        let toast = AgentToHelper::ToastNotification {
                            title: "Installer Blocked".to_string(),
                            body: install_decision.reason.clone(),
                            severity: Severity::High,
                        };
                        self.push_toast(session.session_id, toast, &mut report);
                        let _ = self.store.enqueue_outbox(
                            now_epoch,
                            "InstallBlocked",
                            &json!({
                                "profile_id": profile.profile_id,
                                "sid": session.account.sid,
                                "pid": proc_info.pid,
                                "exe_path": proc_info.exe_path,
                                "file_name": file_name,
                                "sha256": file_sha256,
                                "verified_publisher": verified_publisher,
                                "file_size_bytes": file_size_bytes,
                                "quarantine_scope": "single_sha256",
                                "source": "process_launch",
                                "reason": install_decision.reason,
                                "matched_rule": install_decision.matched_rule,
                            }),
                        );
                        continue;
                    }
                }

                // 6a-bis. VM / WSL / Tor evasion detection for non-admin kid sessions.
                if tamper_cfg.enabled && tamper_cfg.detect_vm_and_wsl_processes && !unlocked {
                    let base_lower = extract_basename(&proc_info.exe_path).to_ascii_lowercase();
                    if is_vm_wsl_or_tor_process(&base_lower) {
                        let cd_key = (norm_sid.clone(), base_lower.clone());
                        let last = self.vm_wsl_alert_cooldown.get(&cd_key).copied().unwrap_or(0);
                        let blocked_proc = tamper_cfg.block_unauthorized_vm_wsl;
                        if blocked_proc {
                            self.platform.terminate_process(proc_info.pid)?;
                            report.terminated_pids.push(proc_info.pid);
                        }
                        if now_epoch.saturating_sub(last) >= 900 || last == 0 {
                            self.vm_wsl_alert_cooldown.insert(cd_key, now_epoch);
                            let _ = self.store.enqueue_outbox(
                                now_epoch,
                                "VmWslEvasion",
                                &json!({
                                    "severity": Severity::High,
                                    "rule_id": "vm_wsl_tor_evasion",
                                    "profile_id": profile.profile_id,
                                    "sid": session.account.sid,
                                    "pid": proc_info.pid,
                                    "exe_path": proc_info.exe_path,
                                    "process_name": base_lower,
                                    "terminated": blocked_proc,
                                    "summary": format!(
                                        "Unauthorized VM/WSL/Tor process '{}' detected in kid session{}",
                                        base_lower,
                                        if blocked_proc { " (terminated)" } else { "" }
                                    ),
                                }),
                            );
                        }
                        if blocked_proc {
                            continue;
                        }
                    }
                }

                // 6b. Application allow/budget/curfew/unapproved-browser enforcement.
                let matched_budgeted_rule = find_matching_budgeted_app(&profile, proc_info);
                let app_used_minutes_today = match matched_budgeted_rule {
                    Some(rule) => self.store.get_app_usage_minutes(
                        &session.account.sid,
                        &date_str,
                        &rule.name,
                    )?,
                    None => 0,
                };

                let decision = evaluate_app_launch(
                    &self.policy,
                    &profile,
                    &self.self_protect,
                    AppLaunchContext {
                        exe_path: &proc_info.exe_path,
                        cmdline: proc_info.cmdline.as_deref(),
                        parent_exe_path: proc_info.parent_exe_path.as_deref(),
                        dt: now_dt,
                        daily_budget_remaining_mins: budget_eval.remaining_minutes,
                        app_used_minutes_today,
                    },
                );

                match decision.action {
                    PolicyAction::Block if !unlocked => {
                        let rule_tag = decision.matched_rule.as_deref().unwrap_or("");
                        // Soft-landing: when daily budget exhaustion locks the session, preserve open user apps.
                        if locked_for_budget
                            && (rule_tag == "daily_budget"
                                || rule_tag.starts_with("daily_budget:"))
                        {
                            continue;
                        }
                        // Soft-landing: for per-app daily caps & Homework Mode, send graceful close first
                        // and escalate to hard terminate only after `graceful_close_secs`.
                        let supports_graceful = soft_landing.graceful_close_secs > 0
                            && (rule_tag.starts_with("budgeted_cap:")
                                || rule_tag == "homework_mode");
                        if supports_graceful {
                            if let Some(&deadline) = self.pending_graceful_closes.get(&proc_info.pid)
                            {
                                if now_epoch < deadline {
                                    continue;
                                }
                                self.pending_graceful_closes.remove(&proc_info.pid);
                            } else {
                                let _ = self.platform.request_graceful_close(proc_info.pid);
                                report.graceful_closed_pids.push(proc_info.pid);
                                self.pending_graceful_closes.insert(
                                    proc_info.pid,
                                    now_epoch.saturating_add(soft_landing.graceful_close_secs),
                                );
                                let toast = AgentToHelper::ToastNotification {
                                    title: "Closing Application".to_string(),
                                    body: format!(
                                        "{} Closing in {}s — please save your work.",
                                        decision.reason, soft_landing.graceful_close_secs
                                    ),
                                    severity: Severity::Medium,
                                };
                                self.push_toast(session.session_id, toast, &mut report);
                                continue;
                            }
                        }

                        self.platform.terminate_process(proc_info.pid)?;
                        report.terminated_pids.push(proc_info.pid);
                        let app_name = extract_basename(&proc_info.exe_path).to_string();
                        let summary = format!("{} — {}", app_name, decision.reason);
                        let toast = AgentToHelper::ToastNotification {
                            title: "Application Blocked".to_string(),
                            body: summary.clone(),
                            severity: Severity::Medium,
                        };
                        self.push_toast(session.session_id, toast, &mut report);
                        let _ = self.store.enqueue_outbox(
                            now_epoch,
                            "AppBlocked",
                            &json!({
                                "profile_id": profile.profile_id,
                                "sid": session.account.sid,
                                "pid": proc_info.pid,
                                "app_name": app_name,
                                "exe_path": proc_info.exe_path,
                                "reason": decision.reason,
                                "summary": summary,
                                "matched_rule": decision.matched_rule,
                            }),
                        );
                    }
                    PolicyAction::WarnAndLog if !unlocked => {
                        let app_name = extract_basename(&proc_info.exe_path).to_string();
                        let summary = format!("{} — {}", app_name, decision.reason);
                        let toast = AgentToHelper::ToastNotification {
                            title: "Trust Mode Reminder".to_string(),
                            body: summary.clone(),
                            severity: Severity::Low,
                        };
                        self.push_toast(session.session_id, toast, &mut report);
                        let _ = self.store.enqueue_outbox(
                            now_epoch,
                            "AppSoftWarn",
                            &json!({
                                "profile_id": profile.profile_id,
                                "sid": session.account.sid,
                                "pid": proc_info.pid,
                                "app_name": app_name,
                                "exe_path": proc_info.exe_path,
                                "reason": decision.reason,
                                "summary": summary,
                                "matched_rule": decision.matched_rule,
                                "trust_mode_softened": decision.trust_mode_softened,
                            }),
                        );
                    }
                    PolicyAction::Allow | PolicyAction::Block | PolicyAction::WarnAndLog => {
                        if let Some(rule) = matched_budgeted_rule {
                            let is_fg_or_bg_allowed = rule.count_in_background
                                || is_process_foreground_for_session(
                                    self.session_activity.get(&session.session_id),
                                    &proc_info.exe_path,
                                );
                            if !session.is_locked
                                && is_active
                                && elapsed_secs > 0
                                && is_fg_or_bg_allowed
                            {
                                self.store.add_app_usage_seconds(
                                    &session.account.sid,
                                    &date_str,
                                    &rule.name,
                                    elapsed_secs,
                                )?;
                                let report_id = Uuid::new_v4().to_string();
                                let _ = self.store.add_pending_pool_delta(
                                    &profile.profile_id,
                                    &session.account.sid,
                                    &date_str,
                                    0,
                                    Some((&rule.name, elapsed_secs)),
                                    &report_id,
                                );
                            }
                        }
                    }
                }
            }
            // 6c. Single-file Downloads quarantine watcher for non-admin kid sessions.
            if !unlocked
                && self.policy.defaults.install_blocker.enabled
                && self.policy.defaults.install_blocker.watch_downloads_quarantine
            {
                self.scan_kid_downloads_quarantine(
                    session,
                    &profile,
                    &norm_sid,
                    &active_tokens,
                    now_epoch,
                    &mut report,
                )?;
            }
        }

        // 7. Host-level tamper & boot/sleep/VPN anomaly detection (VPN alerts only fire when a non-admin kid session is active).
        if tamper_cfg.enabled {
            self.check_tamper_and_boot_anomalies(
                &tamper_cfg,
                now_epoch,
                active_kid_profile_for_host.as_deref(),
            )?;
        }

        Ok(report)
    }

    /// Process an event emitted by the embedded `hickory-server` DNS proxy.
    pub fn handle_dns_event(
        &mut self,
        event: DnsProxyEvent,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        match event {
            DnsProxyEvent::Blocked {
                profile_id,
                domain,
                matched_rule,
                reason,
            } => {
                self.store.enqueue_outbox(
                    now_epoch,
                    "DnsBlocked",
                    &json!({
                        "profile_id": profile_id,
                        "domain": domain,
                        "matched_rule": matched_rule,
                        "reason": reason,
                    }),
                )?;
            }
            DnsProxyEvent::SafeSearchRewrite {
                profile_id,
                domain,
                target,
            } => {
                self.store.enqueue_outbox(
                    now_epoch,
                    "SafeSearchRewrite",
                    &json!({
                        "profile_id": profile_id,
                        "domain": domain,
                        "target": target,
                    }),
                )?;
            }
            DnsProxyEvent::RuleAlerts {
                profile_id,
                domain,
                matches,
            } => {
                let account_key = profile_id
                    .clone()
                    .or_else(|| self.active_console_sid.clone())
                    .unwrap_or_else(|| "host".to_string());
                let alerts =
                    self.escalation
                        .evaluate_matches(&account_key, now_epoch, matches, false);
                for alert in alerts {
                    self.enqueue_evaluated_alert(
                        &account_key,
                        profile_id.as_deref(),
                        &alert,
                        now_epoch,
                        json!({ "domain": domain }),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Stage a new policy (and optional DNS config) armed by the Dead-Man's Switch.
    /// If the server does not acknowledge `revision_id` before the deadline, `check_dead_mans_switch`
    /// automatically rolls back to the last-known-good snapshot.
    pub fn stage_policy_update(
        &mut self,
        revision_id: &str,
        new_policy: PolicyDocument,
        new_dns: Option<DnsProxyConfig>,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        new_policy.validate()?;
        let ack_window = self.config.dead_mans_switch_ack_secs.max(1);
        let deadline = now_epoch.saturating_add(ack_window);

        self.store.arm_rollback_snapshot(
            revision_id,
            now_epoch,
            deadline,
            &self.policy,
            &self.dns_config,
        )?;

        self.store.save_policy(&new_policy, now_epoch)?;
        let next_dns = new_dns.unwrap_or_else(|| self.dns_config.clone());
        self.store.save_dns_config(&next_dns, now_epoch)?;
        self.store.save_active_revision_id(revision_id, now_epoch)?;

        self.policy = new_policy;
        self.dns_config = next_dns.clone();
        self.config.dns_proxy = next_dns;
        self.self_protect = self.config.self_protection_scope();
        self.refresh_dns_runtime_state();
        let _ = self.platform.flush_dns_cache();
        Ok(())
    }

    /// Acknowledge an armed policy revision, disarming the Dead-Man's Switch rollback timer.
    pub fn ack_policy_update(
        &mut self,
        revision_id: &str,
        now_epoch: u64,
    ) -> Result<bool, AgentError> {
        if let Some(snap) = self.store.load_rollback_snapshot()? {
            if snap.revision_id == revision_id {
                self.store.clear_rollback_snapshot()?;
                self.store.save_active_revision_id(revision_id, now_epoch)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Check whether an armed Dead-Man's Switch rollback deadline has expired; if so, revert
    /// atomically to the last-known-good `(PolicyDocument, DnsProxyConfig)` and emit `RollbackOccurred`.
    pub fn check_dead_mans_switch(
        &mut self,
        now_epoch: u64,
    ) -> Result<Option<String>, AgentError> {
        let Some(snap) = self.store.load_rollback_snapshot()? else {
            return Ok(None);
        };
        if now_epoch < snap.deadline_epoch {
            return Ok(None);
        }

        self.store.save_policy(&snap.previous_policy, now_epoch)?;
        self.store
            .save_dns_config(&snap.previous_dns_config, now_epoch)?;
        self.store.clear_rollback_snapshot()?;

        self.policy = snap.previous_policy;
        self.dns_config = snap.previous_dns_config.clone();
        self.config.dns_proxy = snap.previous_dns_config;
        self.self_protect = self.config.self_protection_scope();
        self.refresh_dns_runtime_state();
        let _ = self.platform.flush_dns_cache();

        self.store.enqueue_outbox(
            now_epoch,
            "RollbackOccurred",
            &json!({
                "reverted_revision_id": snap.revision_id,
                "armed_at_epoch": snap.armed_at_epoch,
                "deadline_epoch": snap.deadline_epoch,
                "rolled_back_at_epoch": now_epoch,
            }),
        )?;

        Ok(Some(snap.revision_id))
    }

    /// Hot-reload `rules.toml`, persisting it encrypted in SQLite and updating both the engine and DNS proxy scanners.
    pub fn update_rules(&mut self, rules_toml: &str, now_epoch: u64) -> Result<(), AgentError> {
        let doc = RulesDocument::from_toml_str(rules_toml)?;
        let engine_scanner = RuleScanner::new(&doc)?;
        let dns_scanner = RuleScanner::new(&doc)?;

        self.store.save_rules_toml(rules_toml, now_epoch)?;
        self.escalation = AlertEscalationEngine::new(doc.escalation.clone());
        self.scanner = Some(engine_scanner);
        self.rules_doc = Some(doc);

        {
            let mut guard = self.dns_state.write().expect("dns runtime state lock");
            guard.scanner = Some(dns_scanner);
        }
        Ok(())
    }

    /// Compare server UTC timestamp against local host clock and emit a `High` `ClockDriftTamper`
    /// alert if drift exceeds `config.max_clock_drift_secs`.
    pub fn handle_server_time_sync(
        &self,
        server_utc_epoch: u64,
        local_utc_epoch: u64,
    ) -> Result<bool, AgentError> {
        let drift_secs = server_utc_epoch.abs_diff(local_utc_epoch);
        if drift_secs > self.config.max_clock_drift_secs {
            self.store.enqueue_outbox(
                server_utc_epoch,
                "ClockDriftTamper",
                &json!({
                    "severity": Severity::High,
                    "server_utc_epoch": server_utc_epoch,
                    "local_utc_epoch": local_utc_epoch,
                    "drift_secs": drift_secs,
                    "max_clock_drift_secs": self.config.max_clock_drift_secs,
                }),
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Reconcile authoritative cross-device pooled budget state from `guard-server` into local SQLite.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_budget_pool_sync(
        &mut self,
        profile_id: &str,
        local_date: &str,
        pooled_used_seconds: u64,
        banked_minutes: u32,
        chore_bonus_minutes: u32,
        parent_bonus_minutes: u32,
        lease_expires_at_epoch: u64,
        pooled_app_used_seconds: &BTreeMap<String, u64>,
    ) -> Result<bool, AgentError> {
        let Some(profile) = self.policy.profile(profile_id).cloned() else {
            return Ok(false);
        };
        let Ok(parsed_date) = LocalDate::parse(local_date) else {
            return Ok(false);
        };
        self.pool_lease_expires_at
            .insert(profile_id.to_string(), lease_expires_at_epoch);

        let mut target_sids: Vec<String> = Vec::new();
        for acct in &profile.bound_accounts {
            if !acct.machine_id.trim().is_empty()
                && !acct.machine_id.eq_ignore_ascii_case(&self.config.machine_id)
            {
                continue;
            }
            if !target_sids.iter().any(|s| s == &acct.sid) {
                target_sids.push(acct.sid.clone());
            }
        }
        // Fallback if `BudgetPoolSync` arrived in-flight before `PolicyPush` echoed a newly auto-matched local account.
        if target_sids.is_empty() {
            if let Ok(local_accts) = self.platform.list_local_accounts() {
                for acct in local_accts {
                    match resolve_account(&self.policy, &acct) {
                        AccountResolution::MatchedBound { profile_id: pid }
                        | AccountResolution::AutoMatched {
                            profile_id: pid, ..
                        } if pid == profile_id =>
                        {
                            if !target_sids.iter().any(|s| s == &acct.sid) {
                                target_sids.push(acct.sid);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        for sid in &target_sids {
            let (mut state, local_used_secs) =
                self.ensure_daily_budget(sid, &profile, parsed_date)?;
            let reconciled_used_secs = local_used_secs.max(pooled_used_seconds);
            state.used_minutes = (reconciled_used_secs / 60) as u32;
            state.banked_minutes = banked_minutes;
            state.chore_bonus_minutes = state.chore_bonus_minutes.max(chore_bonus_minutes);
            state.parent_bonus_minutes = parent_bonus_minutes;
            self.store
                .save_budget_state(sid, local_date, &state, reconciled_used_secs)?;

            for (app_name, &secs) in pooled_app_used_seconds {
                self.store
                    .ensure_min_app_usage_seconds(sid, local_date, app_name, secs)?;
            }
        }
        Ok(true)
    }

    /// Drain unsynced screen-time & per-app usage deltas as idempotent `GuardAgentEvent::UsageDeltaReport`s.
    pub fn drain_usage_delta_reports(&self) -> Result<Vec<GuardAgentEvent>, AgentError> {
        let machine_id = self.config.machine_id.clone();
        let rows = self.store.take_pending_pool_deltas()?;
        Ok(rows
            .into_iter()
            .map(
                |(profile_id, os_user_id, local_date, delta_used_seconds, app_usage_deltas, report_id)| {
                    GuardAgentEvent::UsageDeltaReport {
                        machine_id: machine_id.clone(),
                        profile_id,
                        os_user_id,
                        local_date,
                        delta_used_seconds,
                        app_usage_deltas,
                        report_id,
                    }
                },
            )
            .collect())
    }

    /// Return the current server pool lease expiration epoch for `profile_id` (if synced).
    pub fn pool_lease_expires_at(&self, profile_id: &str) -> Option<u64> {
        self.pool_lease_expires_at.get(profile_id).copied()
    }

    /// Grant parent bonus screen-time minutes to all bound SIDs of `profile_id` for `date`.
    pub fn grant_parent_bonus_minutes(
        &mut self,
        profile_id: &str,
        minutes: u32,
        date: LocalDate,
    ) -> Result<bool, AgentError> {
        let Some(profile) = self.policy.profile(profile_id).cloned() else {
            return Ok(false);
        };
        let date_str = date.to_string();
        for acct in &profile.bound_accounts {
            let (mut state, used_secs) = self.ensure_daily_budget(&acct.sid, &profile, date)?;
            state.parent_bonus_minutes = state.parent_bonus_minutes.saturating_add(minutes);
            self.store
                .save_budget_state(&acct.sid, &date_str, &state, used_secs)?;
        }
        Ok(true)
    }

    /// Manually enable or disable Homework Mode on a profile and flush DNS immediately.
    pub fn set_homework_mode(
        &mut self,
        profile_id: &str,
        enabled: bool,
        now_epoch: u64,
    ) -> Result<bool, AgentError> {
        let machine_id = self.config.machine_id.clone();
        let Some(profile) = self.policy.profile_mut(profile_id) else {
            return Ok(false);
        };
        profile.homework_mode.enabled_manual = enabled;
        if let Some(ov) = profile
            .machine_overrides
            .iter_mut()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(machine_id.trim()))
            .map(|(_, v)| v)
        {
            if let Some(ref mut hw) = ov.homework_mode {
                hw.enabled_manual = enabled;
            }
        }
        self.store.save_policy(&self.policy, now_epoch)?;
        self.refresh_dns_runtime_state();
        let _ = self.platform.flush_dns_cache();
        Ok(true)
    }

    /// Toggle `trust_mode` for `profile_id` and persist the updated policy.
    pub fn set_trust_mode(
        &mut self,
        profile_id: &str,
        enabled: bool,
        now_epoch: u64,
    ) -> Result<bool, AgentError> {
        let machine_id = self.config.machine_id.clone();
        let Some(profile) = self.policy.profile_mut(profile_id) else {
            return Ok(false);
        };
        profile.trust_mode = enabled;
        if let Some(ov) = profile
            .machine_overrides
            .iter_mut()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(machine_id.trim()))
            .map(|(_, v)| v)
        {
            if ov.trust_mode.is_some() {
                ov.trust_mode = Some(enabled);
            }
        }
        self.store.save_policy(&self.policy, now_epoch)?;
        Ok(true)
    }

    /// Toggle `holiday_override_active` for `profile_id` and persist the updated policy.
    pub fn set_holiday_override(
        &mut self,
        profile_id: &str,
        enabled: bool,
        now_epoch: u64,
    ) -> Result<bool, AgentError> {
        let Some(profile) = self.policy.profile_mut(profile_id) else {
            return Ok(false);
        };
        profile.holiday_override_active = enabled;
        self.store.save_policy(&self.policy, now_epoch)?;
        Ok(true)
    }

    /// Update hardware curfew controls on `profile_id` and persist the updated policy.
    pub fn update_hardware_controls(
        &mut self,
        profile_id: &str,
        controls: HardwareControlsConfig,
        now_epoch: u64,
    ) -> Result<bool, AgentError> {
        let machine_id = self.config.machine_id.clone();
        let Some(profile) = self.policy.profile_mut(profile_id) else {
            return Ok(false);
        };
        profile.hardware_controls = controls.clone();
        if let Some(ov) = profile
            .machine_overrides
            .iter_mut()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(machine_id.trim()))
            .map(|(_, v)| v)
        {
            if ov.hardware_controls.is_some() {
                ov.hardware_controls = Some(controls);
            }
        }
        self.store.save_policy(&self.policy, now_epoch)?;
        Ok(true)
    }

    /// Immediately lock all active non-admin sessions bound to `profile_id`.
    /// Windows Safety Invariant: Administrator sessions are NEVER locked.
    pub fn lock_profile_sessions(
        &mut self,
        profile_id: &str,
        reason: &str,
        now_epoch: u64,
    ) -> Result<usize, AgentError> {
        let sessions = self.platform.list_active_sessions()?;
        let mut locked = 0usize;
        for sess in sessions {
            match resolve_account(&self.policy, &sess.account) {
                AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. } => continue,
                AccountResolution::MatchedBound { profile_id: pid }
                | AccountResolution::AutoMatched {
                    profile_id: pid, ..
                } if pid == profile_id => {
                    if !sess.is_locked {
                        self.platform.lock_session(sess.session_id)?;
                        locked += 1;
                        let _ = self.store.enqueue_outbox(
                            now_epoch,
                            "SessionLocked",
                            &json!({
                                "sid": sess.account.sid,
                                "profile_id": profile_id,
                                "session_id": sess.session_id,
                                "reason": if reason.trim().is_empty() { "Parent remote lock" } else { reason.trim() },
                            }),
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(locked)
    }

    /// Queue a kid-visible transparency toast on active non-admin sessions when a parent starts
    /// or ends a live remote assistance session (controlled by `soft_landing.notify_on_parent_snapshot`).
    pub fn notify_remote_assistance_toast(&mut self, active: bool) -> Result<usize, AgentError> {
        if !self.policy.defaults.soft_landing.notify_on_parent_snapshot {
            return Ok(0);
        }
        let sessions = self.platform.list_active_sessions()?;
        let (title, body) = if active {
            (
                "Parent Remote Assistance Active",
                "A parent started a live remote assistance session on this device.",
            )
        } else {
            (
                "Remote Assistance Ended",
                "The parent remote assistance session has ended.",
            )
        };
        let mut queued = 0usize;
        for sess in sessions {
            match resolve_account(&self.policy, &sess.account) {
                AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. } => {
                    continue
                }
                AccountResolution::MatchedBound { .. } | AccountResolution::AutoMatched { .. } => {
                    self.pending_toasts.entry(sess.session_id).or_default().push(
                        AgentToHelper::ToastNotification {
                            title: title.to_string(),
                            body: body.to_string(),
                            severity: Severity::Low,
                        },
                    );
                    queued += 1;
                }
                AccountResolution::Unassigned { .. } => {}
            }
        }
        Ok(queued)
    }

    /// Queue an on-demand `SnapshotTrigger` to all active non-admin sessions bound to `profile_id`.
    pub fn request_profile_snapshot(
        &mut self,
        profile_id: &str,
        reason: &str,
        _now_epoch: u64,
    ) -> Result<usize, AgentError> {
        let sessions = self.platform.list_active_sessions()?;
        let mut queued = 0usize;
        let clean_reason = if reason.trim().is_empty() {
            "Parent requested snapshot".to_string()
        } else {
            reason.trim().to_string()
        };
        for sess in sessions {
            match resolve_account(&self.policy, &sess.account) {
                AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. } => continue,
                AccountResolution::MatchedBound { profile_id: pid }
                | AccountResolution::AutoMatched {
                    profile_id: pid, ..
                } if pid == profile_id => {
                    if self.policy.defaults.soft_landing.notify_on_parent_snapshot {
                        self.pending_toasts.entry(sess.session_id).or_default().push(
                            AgentToHelper::ToastNotification {
                                title: "Parent Safety Check".to_string(),
                                body: "A parent requested a one-time screen snapshot.".to_string(),
                                severity: Severity::Low,
                            },
                        );
                    }
                    self.pending_toasts.entry(sess.session_id).or_default().push(
                        AgentToHelper::SnapshotTrigger {
                            alert_id: format!("parent-snap-{}", Uuid::new_v4().simple()),
                            rule_id: "parent_request_snapshot".to_string(),
                            reason: clean_reason.clone(),
                        },
                    );
                    queued += 1;
                }
                _ => {}
            }
        }
        Ok(queued)
    }

    /// Collect real-time per-kid live session status for `GuardAgentEvent::Heartbeat`.
    /// Windows Safety Invariant: Administrator sessions are always excluded.
    pub fn collect_kid_live_statuses(
        &mut self,
        now_dt: LocalDateTime,
        now_epoch: u64,
    ) -> Result<Vec<KidLiveStatus>, AgentError> {
        let sessions = self.platform.list_active_sessions()?;
        let processes = self.platform.list_processes().unwrap_or_default();
        let mut statuses = Vec::new();

        for sess in sessions {
            let profile_id = match resolve_account(&self.policy, &sess.account) {
                AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. } => continue,
                AccountResolution::MatchedBound { profile_id }
                | AccountResolution::AutoMatched { profile_id, .. } => profile_id,
                AccountResolution::Unassigned { .. } => continue,
            };
            let Some(profile) = self
                .policy
                .effective_profile_for_machine(&profile_id, &self.config.machine_id)
            else {
                continue;
            };
            let norm_sid = normalize_sid(&sess.account.sid);
            let unlocked = self.is_totp_unlocked(&norm_sid, now_epoch);
            let (budget_state, _) = self.ensure_daily_budget(&sess.account.sid, &profile, now_dt.date)?;
            let budget_eval = evaluate_budget(
                &self.policy.defaults,
                &profile,
                now_dt.date,
                &budget_state,
            );
            let curfew = evaluate_curfew(&profile, now_dt);
            let homework_active = is_homework_mode_active(&profile, now_dt);

            let active_app = self
                .session_activity
                .get(&sess.session_id)
                .map(|a| a.active_process_name.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    processes
                        .iter()
                        .find(|p| {
                            process_belongs_to_session(p, &sess, &norm_sid)
                                && p.pid != std::process::id()
                                && !self.self_protect.is_protected_process(&p.exe_path)
                        })
                        .map(|p| extract_basename(&p.exe_path).to_string())
                });

            let mic_active = self
                .session_activity
                .get(&sess.session_id)
                .map(|a| a.audio_playing && !curfew.hardware_actions.disable_mic)
                .unwrap_or(false);

            statuses.push(KidLiveStatus {
                profile_id,
                os_user_id: norm_sid,
                remaining_minutes: budget_eval.remaining_minutes,
                time_bank_minutes: budget_state.banked_minutes,
                used_minutes: budget_state.used_minutes,
                active_app,
                mic_active,
                cam_active: false,
                is_locked: sess.is_locked,
                curfew_active: !curfew.allowed && !unlocked,
                homework_mode_active: homework_active,
            });
        }

        Ok(statuses)
    }

    /// Handle an authenticated message received from user-session `guard-helper` over IPC.
    ///
    /// Peer identity (`peer.user_sid`, `peer.group_sids`, `peer.session_id`) is derived from OS
    /// kernel metadata and is never trusted from user-supplied JSON payloads.
    pub fn handle_helper_message(
        &mut self,
        peer: VerifiedIpcPeer,
        msg: HelperToAgent,
        now_dt: LocalDateTime,
        now_epoch: u64,
    ) -> Result<Vec<AgentToHelper>, AgentError> {
        let is_admin = peer
            .group_sids
            .iter()
            .any(|g| normalize_sid(g) == ADMIN_GROUP_SID);
        let acct = DiscoveredAccount {
            sid: peer.user_sid.clone(),
            username: String::new(),
            machine_id: self.config.machine_id.clone(),
            is_admin,
            group_sids: peer.group_sids.clone(),
        };

        let resolution = resolve_account(&self.policy, &acct);
        let profile = match resolution {
            AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. } => {
                // Administrators are never monitored or restricted; respond cleanly to status requests.
                return Ok(match msg {
                    HelperToAgent::Hello { .. } | HelperToAgent::StatusRequest => {
                        vec![AgentToHelper::StatusUpdate {
                            profile_id: None,
                            display_name: "Administrator (Exempt)".to_string(),
                            remaining_minutes: u32::MAX,
                            curfew_active: false,
                            homework_mode_active: false,
                            trust_mode: false,
                            transparency_banner_required: false,
                            uia_probe: None,
                            chores: Vec::new(),
                        }]
                    }
                    HelperToAgent::OfflineTotpUnlockRequest { .. } => {
                        vec![AgentToHelper::UnlockResult {
                            granted: true,
                            expires_at_epoch: None,
                            message: "Administrator accounts are always exempt.".to_string(),
                        }]
                    }
                    _ => Vec::new(),
                });
            }
            AccountResolution::MatchedBound { profile_id }
            | AccountResolution::AutoMatched { profile_id, .. } => self
                .policy
                .effective_profile_for_machine(&profile_id, &self.config.machine_id),
            AccountResolution::Unassigned { .. } => None,
        };

        let norm_sid = normalize_sid(&peer.user_sid);
        let mut replies = Vec::new();

        match msg {
            HelperToAgent::Hello { .. } | HelperToAgent::StatusRequest => {
                let first_banner = self.policy.defaults.first_login_transparency_banner
                    && self.seen_transparency_sessions.insert(peer.session_id);
                replies.push(self.build_status_update(
                    &peer.user_sid,
                    profile.as_ref(),
                    now_dt,
                    now_epoch,
                    first_banner,
                )?);
                replies.extend(self.drain_pending_toasts(peer.session_id));
            }
            HelperToAgent::ActivityReport {
                active_window_title,
                active_process_name,
                idle_secs,
                audio_playing,
            } => {
                // Anti-spoof clamping for kid-session idle_secs (K3):
                // - A freshly changed active window/process cannot simultaneously be idle.
                // - Idle time cannot jump faster than real elapsed wall time + 15s jitter.
                // - An uncorroborated first report cannot jump straight to >= idle_threshold_secs.
                let idle_threshold = self.policy.defaults.idle_threshold_secs;
                let sanitized_idle_secs = if let Some(prev) =
                    self.session_activity.get(&peer.session_id)
                {
                    let dt = now_epoch.saturating_sub(prev.updated_at_epoch);
                    let max_plausible = prev.idle_secs.saturating_add(dt).saturating_add(15);
                    let window_changed = (!active_window_title.is_empty()
                        && active_window_title != prev.active_window_title)
                        || (!active_process_name.is_empty()
                            && !active_process_name.eq_ignore_ascii_case(&prev.active_process_name));
                    if window_changed && idle_secs >= idle_threshold {
                        0
                    } else {
                        idle_secs.min(max_plausible)
                    }
                } else if idle_secs >= idle_threshold {
                    0
                } else {
                    idle_secs
                };

                self.session_activity.insert(
                    peer.session_id,
                    SessionActivity {
                        active_window_title: active_window_title.clone(),
                        active_process_name: active_process_name.clone(),
                        idle_secs: sanitized_idle_secs,
                        audio_playing,
                        updated_at_epoch: now_epoch,
                    },
                );

                let late_night_mic = profile
                    .as_ref()
                    .map(|p| {
                        let c = evaluate_curfew(p, now_dt);
                        !c.allowed && c.hardware_actions.alert_mic_after_curfew && audio_playing
                    })
                    .unwrap_or(false);

                let emitted = self.scan_and_enqueue_alerts(
                    &norm_sid,
                    profile.as_ref().map(|p| p.profile_id.as_str()),
                    RuleSource::WindowTitle,
                    &active_window_title,
                    now_epoch,
                    late_night_mic,
                    json!({
                        "session_id": peer.session_id,
                        "process_name": active_process_name,
                        "window_title": active_window_title,
                    }),
                )?;
                for (alert_id, alert) in emitted {
                    if alert.trigger_snapshot {
                        replies.push(AgentToHelper::SnapshotTrigger {
                            alert_id,
                            rule_id: alert.rule_id,
                            reason: format!(
                                "{} ({:?})",
                                alert.category, alert.effective_severity
                            ),
                        });
                    }
                }
                replies.extend(self.drain_pending_toasts(peer.session_id));
            }
            HelperToAgent::UiaTextSample {
                process_name,
                window_title,
                text,
            } => {
                let emitted = self.scan_and_enqueue_alerts(
                    &norm_sid,
                    profile.as_ref().map(|p| p.profile_id.as_str()),
                    RuleSource::Uia,
                    &text,
                    now_epoch,
                    false,
                    json!({
                        "session_id": peer.session_id,
                        "process_name": process_name,
                        "window_title": window_title,
                    }),
                )?;
                for (alert_id, alert) in emitted {
                    if alert.trigger_snapshot {
                        replies.push(AgentToHelper::SnapshotTrigger {
                            alert_id,
                            rule_id: alert.rule_id,
                            reason: format!(
                                "{} ({:?})",
                                alert.category, alert.effective_severity
                            ),
                        });
                    }
                }
            }
            HelperToAgent::OfflineTotpUnlockRequest {
                code,
                duration_minutes,
            } => {
                if let Some(fail_state) = self.totp_failures.get(&norm_sid) {
                    if fail_state.locked_until_epoch > now_epoch {
                        let remaining = fail_state.locked_until_epoch - now_epoch;
                        replies.push(AgentToHelper::UnlockResult {
                            granted: false,
                            expires_at_epoch: None,
                            message: format!(
                                "Too many failed TOTP attempts. Try again in {}s.",
                                remaining
                            ),
                        });
                        return Ok(replies);
                    }
                }

                let Some(ref mut verifier) = self.totp_verifier else {
                    replies.push(AgentToHelper::UnlockResult {
                        granted: false,
                        expires_at_epoch: None,
                        message: "Offline TOTP secret is not configured on this device."
                            .to_string(),
                    });
                    return Ok(replies);
                };

                let ok = verifier.verify_at(&code, now_epoch)?;
                if ok {
                    self.totp_failures.remove(&norm_sid);
                    if let Some(step) = verifier.last_used_step() {
                        self.store.save_totp_last_used_step(step, now_epoch)?;
                    }
                    let mins = duration_minutes.clamp(1, 240);
                    let expires = now_epoch.saturating_add(u64::from(mins) * 60);
                    self.totp_unlock_until.insert(norm_sid.clone(), expires);
                    self.store.enqueue_outbox(
                        now_epoch,
                        "OfflineTotpUnlock",
                        &json!({
                            "sid": peer.user_sid,
                            "profile_id": profile.as_ref().map(|p| &p.profile_id),
                            "duration_minutes": mins,
                            "expires_at_epoch": expires,
                        }),
                    )?;
                    replies.push(AgentToHelper::UnlockResult {
                        granted: true,
                        expires_at_epoch: Some(expires),
                        message: format!("Unlocked for {} minutes.", mins),
                    });
                } else {
                    let entry = self.totp_failures.entry(norm_sid.clone()).or_default();
                    entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                    let locked_secs = if entry.consecutive_failures >= TOTP_MAX_FAILURES_BEFORE_LOCKOUT {
                        let shift = (entry.consecutive_failures - TOTP_MAX_FAILURES_BEFORE_LOCKOUT).min(2);
                        let dur = (TOTP_BASE_LOCKOUT_SECS << shift).min(TOTP_MAX_LOCKOUT_SECS);
                        entry.locked_until_epoch = now_epoch.saturating_add(dur);
                        Some(dur)
                    } else {
                        None
                    };
                    self.store.enqueue_outbox(
                        now_epoch,
                        "OfflineTotpFailed",
                        &json!({
                            "sid": peer.user_sid,
                            "profile_id": profile.as_ref().map(|p| &p.profile_id),
                            "consecutive_failures": entry.consecutive_failures,
                            "locked_out_secs": locked_secs,
                        }),
                    )?;
                    let msg = match locked_secs {
                        Some(secs) => format!(
                            "Invalid TOTP code. Locked out for {} minutes.",
                            secs / 60
                        ),
                        None => "Invalid or already-used TOTP code.".to_string(),
                    };
                    replies.push(AgentToHelper::UnlockResult {
                        granted: false,
                        expires_at_epoch: None,
                        message: msg,
                    });
                }
            }
            HelperToAgent::ChoreCompletedRequest { chore_id } => {
                let Some(prof) = profile else {
                    replies.push(AgentToHelper::ChoreResult {
                        granted: false,
                        reward_minutes: 0,
                        message: "No kid profile bound to this account.".to_string(),
                    });
                    return Ok(replies);
                };
                let date_str = now_dt.date.to_string();
                let (mut state, used_secs) =
                    self.ensure_daily_budget(&peer.user_sid, &prof, now_dt.date)?;
                let Some(chore) = prof
                    .chores
                    .iter()
                    .find(|c| c.id.eq_ignore_ascii_case(chore_id.trim()))
                    .cloned()
                else {
                    replies.push(AgentToHelper::ChoreResult {
                        granted: false,
                        reward_minutes: 0,
                        message: format!("Unknown chore '{}'.", chore_id),
                    });
                    return Ok(replies);
                };

                let claim_key = (
                    norm_sid.clone(),
                    date_str.clone(),
                    chore.id.to_ascii_lowercase(),
                );
                let approved_today = state.completed_chores.get(&chore.id).copied().unwrap_or(0);
                let submitted_today = self.claimed_chores_today.get(&claim_key).copied().unwrap_or(0);
                if approved_today.saturating_add(submitted_today) >= chore.max_per_day {
                    replies.push(AgentToHelper::ChoreResult {
                        granted: false,
                        reward_minutes: 0,
                        message: "Chore daily limit already reached.".to_string(),
                    });
                    return Ok(replies);
                }

                if chore.auto_approve {
                    match apply_chore_reward(&prof, &mut state, &chore.id) {
                        Ok(reward) => {
                            self.store
                                .save_budget_state(&peer.user_sid, &date_str, &state, used_secs)?;
                            self.store.enqueue_outbox(
                                now_epoch,
                                "ChoreCompleted",
                                &json!({
                                    "sid": peer.user_sid,
                                    "profile_id": prof.profile_id,
                                    "chore_id": chore.id,
                                    "reward_minutes": reward,
                                }),
                            )?;
                            replies.push(AgentToHelper::ChoreResult {
                                granted: true,
                                reward_minutes: reward,
                                message: format!("Awarded +{} bonus minutes!", reward),
                            });
                        }
                        Err(e) => {
                            replies.push(AgentToHelper::ChoreResult {
                                granted: false,
                                reward_minutes: 0,
                                message: e.to_string(),
                            });
                        }
                    }
                } else {
                    *self.claimed_chores_today.entry(claim_key).or_insert(0) += 1;
                    self.store.enqueue_outbox(
                        now_epoch,
                        "ChoreSubmitted",
                        &json!({
                            "sid": peer.user_sid,
                            "profile_id": prof.profile_id,
                            "chore_id": chore.id,
                            "label": chore.label,
                            "reward_minutes": chore.reward_minutes,
                        }),
                    )?;
                    replies.push(AgentToHelper::ChoreResult {
                        granted: false,
                        reward_minutes: 0,
                        message: format!(
                            "Submitted '{}' (+{}m) for parent approval.",
                            chore.label, chore.reward_minutes
                        ),
                    });
                }
            }
            HelperToAgent::SnapshotCaptured {
                alert_id,
                rule_id,
                jpeg_base64,
                width,
                height,
            } => {
                if jpeg_base64.is_empty()
                    || jpeg_base64.len() > guard_policy::MAX_SNAPSHOT_BASE64_BYTES
                {
                    replies.push(AgentToHelper::Error {
                        message: format!(
                            "Rejected snapshot for alert '{}': invalid encoded size ({} bytes)",
                            alert_id,
                            jpeg_base64.len()
                        ),
                    });
                } else {
                    self.store.enqueue_outbox(
                        now_epoch,
                        "AlertSnapshot",
                        &json!({
                            "alert_id": alert_id,
                            "rule_id": rule_id,
                            "sid": peer.user_sid,
                            "session_id": peer.session_id,
                            "profile_id": profile.as_ref().map(|p| &p.profile_id),
                            "width": width,
                            "height": height,
                            "mime_type": "image/jpeg",
                            "jpeg_base64": jpeg_base64,
                        }),
                    )?;
                }
            }
            HelperToAgent::BonusTimeRequest {
                requested_minutes,
                reason,
            } => {
                let Some(prof) = profile else {
                    replies.push(AgentToHelper::RequestResult {
                        ok: false,
                        message: "No kid profile bound to this account.".to_string(),
                    });
                    return Ok(replies);
                };
                let mins = requested_minutes.clamp(1, 240);
                let clean_reason = if reason.trim().is_empty() {
                    "Kid requested extra screen time".to_string()
                } else {
                    reason.trim().to_string()
                };
                self.store.enqueue_outbox(
                    now_epoch,
                    "BonusRequested",
                    &json!({
                        "sid": peer.user_sid,
                        "profile_id": prof.profile_id,
                        "requested_minutes": mins,
                        "reason": clean_reason,
                    }),
                )?;
                replies.push(AgentToHelper::RequestResult {
                    ok: true,
                    message: format!("Requested +{} min from parent.", mins),
                });
            }
            HelperToAgent::FlagToParent {
                note,
                jpeg_base64,
                width,
                height,
            } => {
                let alert_id = format!("kid-flag-{}", Uuid::new_v4().simple());
                let clean_note = if note.trim().is_empty() {
                    "Kid flagged something weird on screen".to_string()
                } else {
                    note.trim().to_string()
                };
                self.store.enqueue_outbox(
                    now_epoch,
                    "KidFlagged",
                    &json!({
                        "alert_id": alert_id,
                        "rule_id": "kid_flagged",
                        "severity": Severity::High,
                        "sid": peer.user_sid,
                        "session_id": peer.session_id,
                        "profile_id": profile.as_ref().map(|p| &p.profile_id),
                        "summary": clean_note,
                        "note": clean_note,
                    }),
                )?;
                if let Some(b64) = jpeg_base64
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.len() <= guard_policy::MAX_SNAPSHOT_BASE64_BYTES)
                {
                    self.store.enqueue_outbox(
                        now_epoch,
                        "AlertSnapshot",
                        &json!({
                            "alert_id": alert_id,
                            "rule_id": "kid_flagged",
                            "sid": peer.user_sid,
                            "session_id": peer.session_id,
                            "profile_id": profile.as_ref().map(|p| &p.profile_id),
                            "width": width,
                            "height": height,
                            "mime_type": "image/jpeg",
                            "jpeg_base64": b64,
                        }),
                    )?;
                }
                replies.push(AgentToHelper::RequestResult {
                    ok: true,
                    message: "Sent report to parent.".to_string(),
                });
            }
        }

        Ok(replies)
    }

    // ------------------------------------------------------------------------
    // Internal Helpers
    // ------------------------------------------------------------------------

    fn refresh_dns_runtime_state(&self) {
        let mut guard = self.dns_state.write().expect("dns runtime state lock");
        guard.policy = self.policy.clone();
        guard.self_protect = self.self_protect.clone();
        guard.sinkhole_mode = self.dns_config.sinkhole_mode;
    }

    fn is_totp_unlocked(&self, norm_sid: &str, now_epoch: u64) -> bool {
        self.totp_unlock_until
            .get(norm_sid)
            .is_some_and(|&exp| exp > now_epoch)
    }

    fn is_session_active(&self, session: &ActiveSession, now_epoch: u64) -> bool {
        if session.is_locked {
            return false;
        }
        if let Some(act) = self.session_activity.get(&session.session_id) {
            if now_epoch.saturating_sub(act.updated_at_epoch) > SESSION_ACTIVITY_STALE_SECS {
                return session.is_console_active;
            }
            act.idle_secs < self.policy.defaults.idle_threshold_secs
                || (act.audio_playing && self.policy.defaults.count_audio_playback_as_active)
        } else {
            session.is_console_active
        }
    }

    fn ensure_daily_budget(
        &mut self,
        sid: &str,
        profile: &KidProfile,
        date: LocalDate,
    ) -> Result<(BudgetState, u64), AgentError> {
        let date_str = date.to_string();
        let norm_sid = normalize_sid(sid);
        let (mut state, used_secs) = self.store.load_budget_state(sid, &date_str)?;

        let key = (norm_sid, date_str.clone());
        if self.rolled_over_dates.insert(key)
            && used_secs == 0
            && state.banked_minutes == 0
            && state.chore_bonus_minutes == 0
            && state.parent_bonus_minutes == 0
        {
            if let Some((prior_date_str, prior_state)) =
                self.store.load_latest_prior_budget(sid, &date_str)?
            {
                if let Ok(prior_date) = LocalDate::parse(&prior_date_str) {
                    let rolled = compute_end_of_day_rollover(profile, prior_date, &prior_state);
                    if rolled > 0 {
                        state.banked_minutes = rolled;
                        self.store
                            .save_budget_state(sid, &date_str, &state, used_secs)?;
                    }
                }
            }
        }
        Ok((state, used_secs))
    }

    #[allow(clippy::type_complexity)]
    fn evaluate_process_install(
        &self,
        profile: &KidProfile,
        proc_info: &RunningProcess,
        active_tokens: &[SignedAllowInstallsToken],
        now_epoch: u64,
    ) -> Result<
        (
            guard_policy::PolicyDecision,
            Option<String>,
            Option<String>,
            Option<u64>,
        ),
        AgentError,
    > {
        let path = Path::new(&proc_info.exe_path);
        let file_sha256 = self.platform.compute_file_sha256(path)?;
        let verified_publisher = self.platform.verify_authenticode_publisher(path);
        let file_size_bytes = self.platform.file_size_bytes(path);

        let decision = self.evaluate_file_install(
            profile,
            &proc_info.exe_path,
            file_sha256.as_deref(),
            verified_publisher.as_deref(),
            proc_info.is_removable_drive,
            active_tokens,
            now_epoch,
        );
        Ok((decision, file_sha256, verified_publisher, file_size_bytes))
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_file_install(
        &self,
        profile: &KidProfile,
        file_path: &str,
        file_sha256: Option<&str>,
        verified_publisher: Option<&str>,
        from_removable_drive: bool,
        active_tokens: &[SignedAllowInstallsToken],
        now_epoch: u64,
    ) -> guard_policy::PolicyDecision {
        let base_decision = evaluate_install(
            &self.policy,
            profile,
            &self.self_protect,
            InstallCheckContext {
                file_path,
                file_sha256,
                verified_publisher,
                from_removable_drive,
                now_epoch,
                machine_id: &self.config.machine_id,
                allow_installs_token: None,
                parent_signing_pubkey: self.parent_signing_pubkey.as_ref(),
            },
        );

        if base_decision.action != PolicyAction::Block
            || active_tokens.is_empty()
            || self.parent_signing_pubkey.is_none()
        {
            return base_decision;
        }

        // Check whether any cached parent-signed AllowInstallsToken authorizes this executable.
        for token in active_tokens {
            let decision = evaluate_install(
                &self.policy,
                profile,
                &self.self_protect,
                InstallCheckContext {
                    file_path,
                    file_sha256,
                    verified_publisher,
                    from_removable_drive,
                    now_epoch,
                    machine_id: &self.config.machine_id,
                    allow_installs_token: Some(token),
                    parent_signing_pubkey: self.parent_signing_pubkey.as_ref(),
                },
            );
            if decision.action == PolicyAction::Allow {
                return decision;
            }
        }

        base_decision
    }

    fn scan_kid_downloads_quarantine(
        &mut self,
        session: &ActiveSession,
        profile: &KidProfile,
        norm_sid: &str,
        active_tokens: &[SignedAllowInstallsToken],
        now_epoch: u64,
        report: &mut TickReport,
    ) -> Result<(), AgentError> {
        let exts = &self.policy.defaults.install_blocker.quarantine_extensions;
        let files = self
            .platform
            .list_user_downloads(&session.account.sid, &session.account.username, exts)?;
        for file in files {
            let path = Path::new(&file.path);
            let file_sha256 = self.platform.compute_file_sha256(path)?;
            let verified_publisher = self.platform.verify_authenticode_publisher(path);
            let decision = self.evaluate_file_install(
                profile,
                &file.path,
                file_sha256.as_deref(),
                verified_publisher.as_deref(),
                false,
                active_tokens,
                now_epoch,
            );
            if decision.action != PolicyAction::Block {
                continue;
            }
            let dedup_key = (
                norm_sid.to_string(),
                file.path.to_ascii_lowercase(),
                file_sha256.clone().unwrap_or_default(),
            );
            if !self.seen_quarantined_downloads.insert(dedup_key) {
                continue;
            }
            let toast = AgentToHelper::ToastNotification {
                title: "Download Held for Parent Approval".to_string(),
                body: format!(
                    "'{}' requires parent approval before running. A request was sent.",
                    file.file_name
                ),
                severity: Severity::Medium,
            };
            self.push_toast(session.session_id, toast, report);
            let _ = self.store.enqueue_outbox(
                now_epoch,
                "InstallBlocked",
                &json!({
                    "profile_id": profile.profile_id,
                    "sid": session.account.sid,
                    "exe_path": file.path,
                    "file_name": file.file_name,
                    "sha256": file_sha256,
                    "verified_publisher": verified_publisher,
                    "file_size_bytes": file.size_bytes,
                    "quarantine_scope": "single_sha256",
                    "source": "downloads_quarantine",
                    "reason": decision.reason,
                    "matched_rule": decision.matched_rule,
                }),
            );
        }
        Ok(())
    }

    fn check_tamper_and_boot_anomalies(
        &mut self,
        tamper_cfg: &guard_policy::TamperDetectionConfig,
        now_epoch: u64,
        active_kid_profile_id: Option<&str>,
    ) -> Result<(), AgentError> {
        if tamper_cfg.detect_boot_and_sleep_gaps {
            let boot = self.platform.host_boot_info()?;
            if boot.safe_mode && !self.safe_mode_alerted {
                self.safe_mode_alerted = true;
                let detail = boot
                    .safe_mode_detail
                    .clone()
                    .unwrap_or_else(|| "OS booted into Safe Mode / rescue mode".to_string());
                let _ = self.store.enqueue_outbox(
                    now_epoch,
                    "SafeModeBoot",
                    &json!({
                        "severity": Severity::Critical,
                        "rule_id": "safe_mode_boot",
                        "profile_id": active_kid_profile_id,
                        "detail": detail,
                        "uptime_secs": boot.uptime_secs,
                        "summary": format!("Safe Mode / rescue boot detected: {}", detail),
                    }),
                );
            }

            if let Some((prev_epoch, prev_uptime)) = self.store.load_last_tick_state()? {
                if now_epoch > prev_epoch {
                    let wall_gap = now_epoch - prev_epoch;
                    // Only alert when uptime advanced continuously across the gap (machine stayed running
                    // while guard-agent was stopped/paused — avoids false alerts on normal powered-off sleep).
                    if wall_gap >= tamper_cfg.heartbeat_gap_alert_secs
                        && boot.uptime_secs > prev_uptime
                    {
                        let _ = self.store.enqueue_outbox(
                            now_epoch,
                            "UnexplainedAgentGap",
                            &json!({
                                "severity": Severity::High,
                                "rule_id": "unexplained_agent_gap",
                                "profile_id": active_kid_profile_id,
                                "gap_secs": wall_gap,
                                "previous_epoch": prev_epoch,
                                "current_epoch": now_epoch,
                                "previous_uptime_secs": prev_uptime,
                                "current_uptime_secs": boot.uptime_secs,
                                "summary": format!(
                                    "Unexplained {}s agent enforcement gap while host remained running",
                                    wall_gap
                                ),
                            }),
                        );
                    }
                }
            }
            self.store.save_last_tick_state(now_epoch, boot.uptime_secs)?;
        }

        // VPN/TUN detection ONLY alerts while a non-admin kid session is active (never on Admin-only sessions).
        if tamper_cfg.detect_vpn_interfaces {
            if let Some(kid_profile_id) = active_kid_profile_id {
                let interfaces = self.platform.list_network_interfaces()?;
                let mut currently_up_vpns: HashSet<String> = HashSet::new();
                for iface in interfaces {
                    if !iface.is_up || !iface.is_vpn_or_tunnel {
                        continue;
                    }
                    let allowed = tamper_cfg.allowed_vpn_interfaces.iter().any(|pat| {
                        text_glob_matches(pat, &iface.name)
                            || text_glob_matches(pat, &iface.description)
                    });
                    if allowed {
                        continue;
                    }
                    let key = iface.name.to_ascii_lowercase();
                    currently_up_vpns.insert(key.clone());
                    if self.active_vpn_alerted.insert(key) {
                        let _ = self.store.enqueue_outbox(
                            now_epoch,
                            "VpnInterfaceDetected",
                            &json!({
                                "severity": Severity::High,
                                "rule_id": "vpn_interface_detected",
                                "profile_id": kid_profile_id,
                                "interface_name": iface.name,
                                "interface_description": iface.description,
                                "summary": format!(
                                    "Unauthorized VPN/TUN network interface '{}' active during kid session",
                                    iface.name
                                ),
                            }),
                        );
                    }
                }
                self.active_vpn_alerted
                    .retain(|k| currently_up_vpns.contains(k));
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_and_enqueue_alerts(
        &mut self,
        account_key: &str,
        profile_id: Option<&str>,
        source: RuleSource,
        text: &str,
        now_epoch: u64,
        late_night_mic_active: bool,
        context: serde_json::Value,
    ) -> Result<Vec<(String, EvaluatedAlert)>, AgentError> {
        let Some(ref scanner) = self.scanner else {
            return Ok(Vec::new());
        };
        let raw_hits = scanner.scan(source, text);
        if raw_hits.is_empty() {
            return Ok(Vec::new());
        }
        let evaluated = self.escalation.evaluate_matches(
            account_key,
            now_epoch,
            raw_hits,
            late_night_mic_active,
        );
        let mut emitted = Vec::with_capacity(evaluated.len());
        for alert in evaluated {
            let alert_id = self.enqueue_evaluated_alert(
                account_key,
                profile_id,
                &alert,
                now_epoch,
                context.clone(),
            )?;
            emitted.push((alert_id, alert));
        }
        Ok(emitted)
    }

    fn enqueue_evaluated_alert(
        &self,
        account_key: &str,
        profile_id: Option<&str>,
        alert: &EvaluatedAlert,
        now_epoch: u64,
        context: serde_json::Value,
    ) -> Result<String, AgentError> {
        let alert_id = Uuid::new_v4().to_string();
        self.store.enqueue_outbox(
            now_epoch,
            "Alert",
            &json!({
                "alert_id": alert_id,
                "account_key": account_key,
                "profile_id": profile_id,
                "rule_id": alert.rule_id,
                "category": alert.category,
                "base_severity": alert.base_severity,
                "effective_severity": alert.effective_severity,
                "escalated": alert.escalated,
                "window_score": alert.window_score,
                "trigger_snapshot": alert.trigger_snapshot,
                "matched_term": alert.matched_term,
                "source": alert.source,
                "gloss": alert.gloss,
                "context": context,
            }),
        )?;
        Ok(alert_id)
    }

    fn build_status_update(
        &mut self,
        sid: &str,
        profile: Option<&KidProfile>,
        now_dt: LocalDateTime,
        now_epoch: u64,
        transparency_banner_required: bool,
    ) -> Result<AgentToHelper, AgentError> {
        let Some(prof) = profile else {
            return Ok(AgentToHelper::StatusUpdate {
                profile_id: None,
                display_name: "Unassigned Account".to_string(),
                remaining_minutes: u32::MAX,
                curfew_active: false,
                homework_mode_active: false,
                trust_mode: false,
                transparency_banner_required: false,
                uia_probe: None,
                chores: Vec::new(),
            });
        };
        let norm_sid = normalize_sid(sid);
        let unlocked = self.is_totp_unlocked(&norm_sid, now_epoch);
        let (budget_state, _) = self.ensure_daily_budget(sid, prof, now_dt.date)?;
        let budget_eval = evaluate_budget(
            &self.policy.defaults,
            prof,
            now_dt.date,
            &budget_state,
        );
        let curfew = evaluate_curfew(prof, now_dt);
        let homework_active = is_homework_mode_active(prof, now_dt);

        Ok(AgentToHelper::StatusUpdate {
            profile_id: Some(prof.profile_id.clone()),
            display_name: prof.display_name.clone(),
            remaining_minutes: budget_eval.remaining_minutes,
            curfew_active: !curfew.allowed && !unlocked,
            homework_mode_active: homework_active,
            trust_mode: prof.trust_mode,
            transparency_banner_required,
            uia_probe: Some(self.policy.defaults.uia_probe.clone()),
            chores: prof.chores.clone(),
        })
    }

    fn push_toast(
        &mut self,
        session_id: u32,
        toast: AgentToHelper,
        report: &mut TickReport,
    ) {
        report
            .toasts_by_session
            .entry(session_id)
            .or_default()
            .push(toast.clone());
        self.pending_toasts
            .entry(session_id)
            .or_default()
            .push(toast);
    }

    fn drain_pending_toasts(&mut self, session_id: u32) -> Vec<AgentToHelper> {
        self.pending_toasts
            .remove(&session_id)
            .unwrap_or_default()
    }
}

fn process_belongs_to_session(
    proc_info: &RunningProcess,
    session: &ActiveSession,
    norm_session_sid: &str,
) -> bool {
    if let Some(ref owner) = proc_info.owner_sid {
        return normalize_sid(owner) == norm_session_sid;
    }
    proc_info.session_id == session.session_id && proc_info.session_id != 0
}

fn find_matching_budgeted_app<'a>(
    profile: &'a KidProfile,
    proc_info: &RunningProcess,
) -> Option<&'a BudgetedAppRule> {
    for rule in &profile.app_rules.budgeted {
        if app_rule_matches(
            &rule.path_glob,
            rule.cmdline_glob.as_deref(),
            rule.parent_path_glob.as_deref(),
            &proc_info.exe_path,
            proc_info.cmdline.as_deref(),
            proc_info.parent_exe_path.as_deref(),
        ) {
            return Some(rule);
        }
    }
    None
}

fn is_process_foreground_for_session(
    activity: Option<&SessionActivity>,
    exe_path: &str,
) -> bool {
    let Some(act) = activity else {
        return true;
    };
    let active_base = extract_basename(&act.active_process_name);
    if active_base.is_empty() {
        return true;
    }
    let proc_base = extract_basename(exe_path);
    proc_base.eq_ignore_ascii_case(active_base)
}

fn default_escalation_config() -> EscalationConfig {
    EscalationConfig {
        window_minutes: 30,
        escalate_to_high_threshold: 100,
        default_cooldown_secs: 300,
        late_night_mic_bonus_score: 25,
        severity_scores: SeverityScores {
            low: 15,
            medium: 40,
            high: 75,
            critical: 100,
        },
    }
}

fn is_vm_wsl_or_tor_process(basename_lower: &str) -> bool {
    const EXACT_NAMES: &[&str] = &[
        "wsl.exe",
        "wslhost.exe",
        "vmmem",
        "vmmemwsl",
        "vmware-vmx.exe",
        "vmware-vmx",
        "virtualboxvm.exe",
        "virtualboxvm",
        "vboxheadless.exe",
        "vboxheadless",
        "tor.exe",
        "tor",
    ];
    EXACT_NAMES.contains(&basename_lower) || basename_lower.starts_with("qemu-system-")
}

fn format_utc_iso8601(epoch_secs: u64) -> String {
    let dt = time::OffsetDateTime::from_unix_timestamp(epoch_secs as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}
