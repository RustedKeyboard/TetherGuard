use crate::acme::AcmeManager;
use crate::auth::{now_unix_epoch, LoginRateLimiter};
use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::event_bus::{DomainEventKind, EventBus, ServerEvent};
use crate::persistence::{NativeServerPersistence, ServerPersistenceBackend, ServerRuntimeSpec};
use crate::storage::{AuditEntry, ServerStore};
use crate::tunnel_server::AgentRegistry;
use crate::web_tls::ReloadableWebTls;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use guard_policy::{
    DnsProxyConfig, KidLiveStatus, LockdownStatusReport, OfflineTotpConfig, OfflineTotpVerifier,
    PolicyDocument, RulesDocument, Severity,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use ring::rand::{SecureRandom, SystemRandom};
use tether_core::{write_private_file_atomic, Ed25519SigningKey, MasterKey, PkiStore};
use tokio::sync::Notify;

pub use crate::bundled_assets::{DEFAULT_POLICY_JSON, DEFAULT_RULES_TOML};
pub const DEFAULT_GROUP_NAME: &str = "TetherGuard";

/// Live status of an in-flight or recently completed/failed signed agent self-update.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AgentUpdateStatusView {
    pub machine_id: String,
    pub version: Option<String>,
    pub stage: String,
    pub ok: bool,
    pub detail: String,
    pub updated_at: u64,
}

/// Shared runtime state injected into Axum handlers, the mTLS tunnel server, and optional adapters.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub store: ServerStore,
    pub pki: Arc<Mutex<PkiStore>>,
    pub signing_key: Arc<Ed25519SigningKey>,
    pub event_bus: EventBus,
    pub agents: AgentRegistry,
    pub pending_revisions: Arc<Mutex<HashMap<String, String>>>,
    pub live_kid_statuses: Arc<tokio::sync::RwLock<HashMap<String, Vec<KidLiveStatus>>>>,
    pub lockdown_statuses: Arc<tokio::sync::RwLock<HashMap<String, LockdownStatusReport>>>,
    pub agent_update_statuses: Arc<tokio::sync::RwLock<HashMap<String, AgentUpdateStatusView>>>,
    pub auto_update_cooldowns: Arc<Mutex<HashMap<String, (String, u64)>>>,
    pub install_mode_until: Arc<Mutex<HashMap<String, u64>>>,
    pub remote_lock_active: Arc<Mutex<HashMap<String, bool>>>,
    pub data_dir: PathBuf,
    pub runtime_spec: ServerRuntimeSpec,
    pub persistence: Arc<dyn ServerPersistenceBackend>,
    pub offline_totp_config: OfflineTotpConfig,
    pub login_limiter: Arc<Mutex<LoginRateLimiter>>,
    pub revoked_sessions_tx: tokio::sync::broadcast::Sender<String>,
    pub setup_token: Arc<Mutex<Option<String>>>,
    pub discord_replay_cache: Arc<Mutex<HashMap<String, u64>>>,
    pub web_tls: Option<Arc<ReloadableWebTls>>,
    pub acme: Option<Arc<AcmeManager>>,
    pub restart_requested: Arc<AtomicBool>,
    pub restart_notify: Arc<Notify>,
}

impl AppState {
    /// Bootstrap a fully self-contained `guard-server` state directory:
    /// MasterKey -> encrypted SQLite + snapshots -> `tether-core` PKI store -> Ed25519 signing key ->
    /// starter `PolicyDocument`, `rules.toml`, `DnsProxyConfig`, and offline TOTP secret.
    pub fn bootstrap(config: ServerConfig, data_dir: PathBuf) -> Result<Self, ServerError> {
        let runtime_spec = ServerRuntimeSpec::from_defaults(
            data_dir.clone(),
            config.server.http_bind.clone(),
            config.tunnel.bind_addr.clone(),
        );
        Self::bootstrap_with_options(
            config,
            data_dir,
            runtime_spec,
            Arc::new(NativeServerPersistence),
        )
    }

    pub fn bootstrap_with_options(
        config: ServerConfig,
        data_dir: PathBuf,
        runtime_spec: ServerRuntimeSpec,
        persistence: Arc<dyn ServerPersistenceBackend>,
    ) -> Result<Self, ServerError> {
        config.validate()?;
        std::fs::create_dir_all(&data_dir)?;
        crate::bundled_assets::materialize_bundled_files(&data_dir)?;

        let master_key = MasterKey::load_or_create_with_env(
            &data_dir,
            &config.storage.encryption_key_env,
        )
        .map_err(ServerError::Crypto)?;

        let sqlite_path = resolve_path(&data_dir, &config.storage.sqlite_path);
        let snapshots_dir = resolve_path(&data_dir, &config.storage.snapshots_dir);
        let store = ServerStore::open(&sqlite_path, &snapshots_dir, master_key.clone())?;

        let pki_dir = data_dir.join("pki");
        let mut pki_store =
            PkiStore::load_or_create(&pki_dir, Arc::new(master_key)).map_err(ServerError::Crypto)?;
        if pki_store.groups().is_empty() {
            pki_store
                .create_group(
                    DEFAULT_GROUP_NAME.to_string(),
                    "Default TetherGuard Windows agents group".to_string(),
                    None,
                )
                .map_err(ServerError::Crypto)?;
        }

        let now = now_unix_epoch();

        // Load or generate the parent Ed25519 signing key (used for AllowInstalls tokens).
        let signing_key = if let Some(b64) = store.load_signing_key_pkcs8_b64()? {
            let der = BASE64
                .decode(b64.trim())
                .map_err(|e| ServerError::Crypto(format!("Corrupt stored Ed25519 key: {}", e)))?;
            Ed25519SigningKey::from_pkcs8_der(&der).map_err(ServerError::Crypto)?
        } else {
            let file_path = resolve_path(&data_dir, &config.tunnel.signing_key_path);
            let key = if file_path.exists() {
                let pem = std::fs::read_to_string(&file_path)?;
                Ed25519SigningKey::from_pkcs8_pem(&pem).map_err(ServerError::Crypto)?
            } else {
                Ed25519SigningKey::generate().map_err(ServerError::Crypto)?
            };
            let b64 = BASE64.encode(key.to_pkcs8_der());
            store.save_signing_key_pkcs8_b64(&b64, now)?;
            key
        };

        // Ensure starter PolicyDocument exists in encrypted storage.
        if store.load_policy()?.is_none() {
            let policy_path = resolve_path(&data_dir, &config.policy.policy_file);
            let raw_json = if policy_path.exists() {
                std::fs::read_to_string(&policy_path)?
            } else {
                DEFAULT_POLICY_JSON.to_string()
            };
            let policy = PolicyDocument::from_json_str(&raw_json)?;
            store.save_policy(&policy, "rev-initial", now)?;
        }

        // Ensure starter rules.toml exists in encrypted storage.
        if store.load_rules_toml()?.is_none() {
            let rules_path = resolve_path(&data_dir, &config.policy.rules_file);
            let raw_toml = if rules_path.exists() {
                std::fs::read_to_string(&rules_path)?
            } else {
                DEFAULT_RULES_TOML.to_string()
            };
            let _ = RulesDocument::from_toml_str(&raw_toml)?;
            store.save_rules_toml(&raw_toml, now)?;
        }

        // Ensure DnsProxyConfig exists in encrypted storage.
        if store.load_dns_config()?.is_none() {
            store.save_dns_config(&config.agent_defaults.dns_proxy, now)?;
        }

        // Ensure offline TOTP secret exists (env var overrides stored secret if present).
        let env_totp = std::env::var(&config.auth.offline_totp.secret_env)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(secret) = env_totp {
            store.save_offline_totp_secret(&secret, now)?;
        } else if store.load_offline_totp_secret()?.is_none() {
            let secret = OfflineTotpVerifier::generate_secret_base32()?;
            store.save_offline_totp_secret(&secret, now)?;
        }

        let offline_totp_config = OfflineTotpConfig {
            digits: config.auth.offline_totp.digits,
            step_secs: config.auth.offline_totp.step_secs,
            allowed_skew_steps: config.auth.offline_totp.allowed_skew_steps,
        };

        let login_limiter = Arc::new(Mutex::new(LoginRateLimiter::new(
            config.auth.login_max_failures,
            Duration::from_secs(config.auth.login_window_secs),
            Duration::from_secs(30),
        )));

        let lockdown_statuses = store.load_lockdown_statuses().unwrap_or_default();
        let (revoked_sessions_tx, _) = tokio::sync::broadcast::channel(64);
        let setup_token_path = data_dir.join("setup.token");
        let setup_token_val = if store.count_parents()? == 0 {
            let env_tok = std::env::var("TETHERGUARD_SETUP_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let token = match env_tok {
                Some(t) => t,
                None => {
                    let rng = SystemRandom::new();
                    let mut buf = [0u8; 16];
                    rng.fill(&mut buf).map_err(|_| {
                        ServerError::Crypto("CSPRNG failure generating setup token".to_string())
                    })?;
                    hex::encode(buf)
                }
            };
            write_private_file_atomic(&setup_token_path, format!("{}\n", token).as_bytes())
                .map_err(ServerError::Crypto)?;
            tracing::warn!(
                token_file = %setup_token_path.display(),
                setup_token = %token,
                "First-run setup required; use this one-time token for non-loopback setup"
            );
            Some(token)
        } else {
            let _ = std::fs::remove_file(&setup_token_path);
            None
        };

        Ok(Self {
            config: Arc::new(config),
            store,
            pki: Arc::new(Mutex::new(pki_store)),
            signing_key: Arc::new(signing_key),
            event_bus: EventBus::default(),
            agents: AgentRegistry::default(),
            pending_revisions: Arc::new(Mutex::new(HashMap::new())),
            live_kid_statuses: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            lockdown_statuses: Arc::new(tokio::sync::RwLock::new(lockdown_statuses)),
            agent_update_statuses: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            auto_update_cooldowns: Arc::new(Mutex::new(HashMap::new())),
            install_mode_until: Arc::new(Mutex::new(HashMap::new())),
            remote_lock_active: Arc::new(Mutex::new(HashMap::new())),
            data_dir,
            runtime_spec,
            persistence,
            offline_totp_config,
            login_limiter,
            revoked_sessions_tx,
            setup_token: Arc::new(Mutex::new(setup_token_val)),
            discord_replay_cache: Arc::new(Mutex::new(HashMap::new())),
            web_tls: None,
            acme: None,
            restart_requested: Arc::new(AtomicBool::new(false)),
            restart_notify: Arc::new(Notify::new()),
        })
    }

    pub fn with_tls(
        mut self,
        web_tls: Option<Arc<ReloadableWebTls>>,
        acme: Option<Arc<AcmeManager>>,
    ) -> Self {
        self.web_tls = web_tls;
        self.acme = acme;
        self
    }

    pub fn default_group_id(&self) -> Result<String, ServerError> {
        let pki = self
            .pki
            .lock()
            .map_err(|_| ServerError::Internal("PKI mutex poisoned".to_string()))?;
        pki.groups()
            .first()
            .map(|g| g.id.clone())
            .ok_or_else(|| ServerError::Internal("No PKI group initialized".to_string()))
    }

    pub fn current_policy(&self) -> Result<(PolicyDocument, String), ServerError> {
        self.store
            .load_policy()?
            .ok_or_else(|| ServerError::Internal("No policy loaded in store".to_string()))
    }

    pub fn current_rules_toml(&self) -> Result<String, ServerError> {
        self.store
            .load_rules_toml()?
            .ok_or_else(|| ServerError::Internal("No rules loaded in store".to_string()))
    }

    pub fn current_dns_config(&self) -> Result<DnsProxyConfig, ServerError> {
        Ok(self
            .store
            .load_dns_config()?
            .unwrap_or_else(|| self.config.agent_defaults.dns_proxy.clone()))
    }

    pub fn current_offline_totp_secret(&self) -> Result<String, ServerError> {
        self.store
            .load_offline_totp_secret()?
            .ok_or_else(|| ServerError::Internal("No offline TOTP secret initialized".to_string()))
    }

    pub fn record_audit(
        &self,
        actor_parent_id: &str,
        actor_name: &str,
        action: &str,
        target: &str,
        detail: serde_json::Value,
    ) -> Result<AuditEntry, ServerError> {
        let entry = self.store.append_audit(
            now_unix_epoch(),
            actor_parent_id,
            actor_name,
            action,
            target,
            &detail,
        )?;
        self.event_bus.publish(ServerEvent::AuditEntryAdded {
            seq: entry.seq,
            actor_name: entry.actor_name.clone(),
            action: entry.action.clone(),
            target: entry.target.clone(),
            ts_epoch: entry.ts_epoch,
        });
        Ok(entry)
    }

    /// Persist a canonical `DomainEventKind` to encrypted SQLite BEFORE broadcasting it on `EventBus`.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_persisted_event(
        &self,
        kind: DomainEventKind,
        machine_id: &str,
        profile_id: Option<&str>,
        severity_override: Option<Severity>,
        rule_id: Option<&str>,
        alert_id: Option<&str>,
        created_at: u64,
        summary: String,
        payload: &serde_json::Value,
    ) -> Result<i64, ServerError> {
        let severity = severity_override.unwrap_or_else(|| kind.default_severity());
        let event_kind = kind.as_str();
        let id = self.store.insert_alert_event(
            machine_id,
            profile_id,
            event_kind,
            severity,
            rule_id,
            alert_id,
            created_at,
            payload,
        )?;
        self.event_bus.publish(ServerEvent::AlertRaised {
            id,
            machine_id: machine_id.to_string(),
            profile_id: profile_id.map(str::to_string),
            event_kind: event_kind.to_string(),
            severity,
            rule_id: rule_id.map(str::to_string),
            alert_id: alert_id.map(str::to_string),
            summary,
            created_at,
        });
        Ok(id)
    }

    pub fn mark_pending_revision(&self, machine_id: &str, revision_id: &str) {
        if let Ok(mut map) = self.pending_revisions.lock() {
            map.insert(machine_id.to_string(), revision_id.to_string());
        }
    }

    pub fn take_matching_pending_revision(&self, machine_id: &str, active_rev: &str) -> bool {
        if let Ok(mut map) = self.pending_revisions.lock() {
            if map.get(machine_id).map(String::as_str) == Some(active_rev) {
                map.remove(machine_id);
                return true;
            }
        }
        false
    }

    pub fn set_install_mode_until(&self, profile_id: &str, expires_epoch: u64) {
        if let Ok(mut map) = self.install_mode_until.lock() {
            map.insert(profile_id.to_string(), expires_epoch);
        }
    }

    pub fn clear_install_mode(&self, profile_id: &str) {
        if let Ok(mut map) = self.install_mode_until.lock() {
            map.remove(profile_id);
        }
    }

    pub fn is_install_mode_active(&self, profile_id: &str, now_epoch: u64) -> bool {
        if let Ok(mut map) = self.install_mode_until.lock() {
            if let Some(&exp) = map.get(profile_id) {
                if exp > now_epoch {
                    return true;
                }
                map.remove(profile_id);
            }
        }
        false
    }

    pub fn set_remote_lock(&self, profile_id: &str, locked: bool) {
        if let Ok(mut map) = self.remote_lock_active.lock() {
            if locked {
                map.insert(profile_id.to_string(), true);
            } else {
                map.remove(profile_id);
            }
        }
    }

    pub fn is_remote_lock_active(&self, profile_id: &str) -> bool {
        self.remote_lock_active
            .lock()
            .ok()
            .and_then(|map| map.get(profile_id).copied())
            .unwrap_or(false)
    }

    pub fn active_config_path(&self) -> PathBuf {
        self.runtime_spec
            .config_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("config.toml"))
    }

    pub fn request_restart(&self) {
        self.restart_requested.store(true, Ordering::SeqCst);
        self.restart_notify.notify_waiters();
    }

    pub fn is_restart_requested(&self) -> bool {
        self.restart_requested.load(Ordering::SeqCst)
    }
}

fn resolve_path(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}
