use crate::config::RetentionConfig;
use crate::error::ServerError;
use argon2::Argon2;
use guard_policy::{
    compute_end_of_day_rollover, normalize_sid, AgentUpdateManifest, BudgetState, DnsProxyConfig,
    KidProfile, LocalDate, LockdownStatusReport, OsFamily, PolicyDocument, RulesDocument,
    Severity, SignedAgentUpdate,
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tether_core::{sha256_hex, EncryptedEnvelope, MasterKey, MasterKeySource};

const AAD_KV: &[u8] = b"tetherguard:server:kv:v1";
const AAD_PARENT: &[u8] = b"tetherguard:server:parent:v1";
const AAD_EVENT: &[u8] = b"tetherguard:server:event:v1";
const AAD_AUDIT: &[u8] = b"tetherguard:server:audit:v1";
const AAD_BACKUP: &[u8] = b"tetherguard:server:backup:v1";
pub const BACKUP_FORMAT_V1: &str = "tetherguard-backup-v1";

const KEY_POLICY_JSON: &str = "policy_json";
const KEY_POLICY_REV: &str = "policy_revision_id";
const KEY_RULES_TOML: &str = "rules_toml";
const KEY_DNS_CONFIG: &str = "dns_config_json";
const KEY_OFFLINE_TOTP: &str = "offline_totp_secret";
const KEY_SIGNING_KEY_PKCS8: &str = "parent_ed25519_pkcs8_b64";
const KEY_LAST_WEEKLY_DIGEST_EPOCH: &str = "weekly_digest_last_sent_epoch";
const KEY_LOCKDOWN_STATUSES: &str = "machine_lockdown_statuses_json";
const KEY_AUTO_UPDATE_ON_CONNECT: &str = "auto_update_agents_on_connect";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParentRecord {
    pub id: String,
    pub display_name: String,
    pub role: String,
    pub password_hash: String,
    pub totp_secret_base32: Option<String>,
    pub totp_last_step: Option<u64>,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionRecord {
    pub token_sha256: String,
    pub parent_id: String,
    pub device_label: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PushTokenRecord {
    pub token_sha256: String,
    pub parent_id: String,
    pub provider: String,
    pub endpoint: String,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MachineRecord {
    pub machine_id: String,
    pub group_id: String,
    pub cert_sha256: String,
    pub agent_version: String,
    pub active_revision_id: Option<String>,
    pub last_seen_epoch: u64,
    pub online: bool,
    pub offline_alerted: bool,
    #[serde(default)]
    pub os_family: Option<OsFamily>,
    #[serde(default)]
    pub arch: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertEventRecord {
    pub id: i64,
    pub machine_id: String,
    pub profile_id: Option<String>,
    pub event_kind: String,
    pub severity: Severity,
    pub rule_id: Option<String>,
    pub alert_id: Option<String>,
    pub created_at: u64,
    pub acknowledged: bool,
    pub acked_by: Option<String>,
    pub payload_json: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub alert_id: String,
    pub machine_id: String,
    pub profile_id: Option<String>,
    pub rule_id: String,
    pub width: u32,
    pub height: u32,
    pub created_at: u64,
    pub pinned: bool,
    pub file_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: i64,
    pub ts_epoch: u64,
    pub actor_parent_id: String,
    pub actor_name: String,
    pub action: String,
    pub target: String,
    pub detail_json: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PruneReport {
    pub events_deleted: usize,
    pub snapshots_deleted: usize,
    pub audit_deleted: usize,
}

/// Authoritative server-pooled daily screen-time ledger shared across all devices bound to a `KidProfile`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileDailyPool {
    pub profile_id: String,
    pub local_date: String,
    pub used_seconds: u64,
    pub banked_minutes: u32,
    pub chore_bonus_minutes: u32,
    pub parent_bonus_minutes: u32,
    pub updated_at: u64,
    #[serde(default)]
    pub app_used_seconds: BTreeMap<String, u64>,
}

impl ProfileDailyPool {
    pub fn to_budget_state(&self) -> BudgetState {
        BudgetState {
            used_minutes: (self.used_seconds / 60) as u32,
            banked_minutes: self.banked_minutes,
            chore_bonus_minutes: self.chore_bonus_minutes,
            parent_bonus_minutes: self.parent_bonus_minutes,
            emitted_warnings: Vec::new(),
            completed_chores: BTreeMap::new(),
        }
    }
}

/// Discovered OS local/domain account persisted from `AccountInventory` messages.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredAccountRecord {
    pub machine_id: String,
    pub os_user_id: String,
    pub username: String,
    pub display_name: String,
    pub is_admin: bool,
    pub group_sids: Vec<String>,
    pub bound_profile_id: Option<String>,
    pub last_seen_epoch: u64,
    #[serde(default)]
    pub os_family: Option<OsFamily>,
}

/// Signed `guard-agent` binary update release metadata stored by `guard-server`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredAgentUpdate {
    pub version: String,
    pub target: String,
    #[serde(default)]
    pub os_family: OsFamily,
    #[serde(default)]
    pub arch: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub release_notes: String,
    pub released_at_epoch: u64,
    pub signed: SignedAgentUpdate,
    pub file_name: String,
}

/// Inner plaintext payload sealed inside an `EncryptedBackupBundle`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupPayload {
    pub schema_version: u32,
    pub exported_at_epoch: u64,
    pub policy_revision_id: String,
    pub policy: PolicyDocument,
    pub rules_toml: String,
    pub dns_config: DnsProxyConfig,
    pub offline_totp_secret: Option<String>,
    #[serde(default)]
    pub discovered_accounts: Vec<DiscoveredAccountRecord>,
    pub payload_sha256: String,
}

/// Encrypted portable server policy & state backup (`tetherguard-backup-v1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedBackupBundle {
    pub format: String,
    pub kdf: String,
    #[serde(default)]
    pub kdf_salt_hex: Option<String>,
    pub envelope: EncryptedEnvelope,
}

/// Encrypted WAL-mode SQLite + encrypted snapshot file store for `guard-server`.
#[derive(Clone)]
pub struct ServerStore {
    conn: Arc<Mutex<Connection>>,
    master_key: MasterKey,
    snapshots_dir: PathBuf,
    updates_dir: PathBuf,
}

impl ServerStore {
    pub fn open(
        db_path: &Path,
        snapshots_dir: &Path,
        master_key: MasterKey,
    ) -> Result<Self, ServerError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::create_dir_all(snapshots_dir)?;
        let updates_dir = snapshots_dir
            .parent()
            .unwrap_or(snapshots_dir)
            .join("updates");
        std::fs::create_dir_all(&updates_dir)?;
        let conn = Connection::open(db_path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key,
            snapshots_dir: snapshots_dir.to_path_buf(),
            updates_dir,
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn snapshots_dir(&self) -> &Path {
        &self.snapshots_dir
    }

    pub fn updates_dir(&self) -> &Path {
        &self.updates_dir
    }

    fn init_schema(&self) -> Result<(), ServerError> {
        let conn = self.lock()?;
        
        let mut has_windows_sid = false;
        if let Ok(mut stmt) = conn.prepare("PRAGMA table_info(discovered_accounts)") {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(row)) = rows.next() {
                    if let Ok(name) = row.get::<_, String>(1) {
                        if name == "windows_sid" {
                            has_windows_sid = true;
                            break;
                        }
                    }
                }
            }
        }
        if has_windows_sid {
            let _ = conn.execute("ALTER TABLE discovered_accounts RENAME COLUMN windows_sid TO os_user_id", []);
        }

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS kv_state (
                 key TEXT PRIMARY KEY,
                 updated_at INTEGER NOT NULL,
                 value_enc BLOB NOT NULL
             );

             CREATE TABLE IF NOT EXISTS parents (
                 id TEXT PRIMARY KEY,
                 display_name TEXT NOT NULL,
                 role TEXT NOT NULL,
                 password_hash TEXT NOT NULL,
                 totp_secret_enc BLOB,
                 totp_last_step INTEGER,
                 created_at INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS sessions (
                 token_sha256 TEXT PRIMARY KEY,
                 parent_id TEXT NOT NULL,
                 device_label TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 revoked INTEGER NOT NULL DEFAULT 0
             );

             CREATE TABLE IF NOT EXISTS push_tokens (
                 token_sha256 TEXT PRIMARY KEY,
                 parent_id TEXT NOT NULL,
                 provider TEXT NOT NULL,
                 endpoint TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS pairing_tokens (
                 token_sha256 TEXT PRIMARY KEY,
                 parent_id TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 consumed INTEGER NOT NULL DEFAULT 0
             );

             CREATE TABLE IF NOT EXISTS machines (
                 machine_id TEXT PRIMARY KEY,
                 group_id TEXT NOT NULL,
                 cert_sha256 TEXT NOT NULL,
                 agent_version TEXT NOT NULL,
                 active_revision_id TEXT,
                 last_seen_epoch INTEGER NOT NULL,
                 online INTEGER NOT NULL DEFAULT 0,
                 offline_alerted INTEGER NOT NULL DEFAULT 0,
                 os_family TEXT,
                 arch TEXT
             );

             CREATE TABLE IF NOT EXISTS events_alerts (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 machine_id TEXT NOT NULL,
                 profile_id TEXT,
                 event_kind TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 rule_id TEXT,
                 alert_id TEXT,
                 created_at INTEGER NOT NULL,
                 acknowledged INTEGER NOT NULL DEFAULT 0,
                 acked_by TEXT,
                 payload_enc BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_events_created ON events_alerts(created_at DESC);
             CREATE INDEX IF NOT EXISTS idx_events_kind ON events_alerts(event_kind);

             CREATE TABLE IF NOT EXISTS snapshots (
                 alert_id TEXT PRIMARY KEY,
                 machine_id TEXT NOT NULL,
                 profile_id TEXT,
                 rule_id TEXT NOT NULL,
                 width INTEGER NOT NULL,
                 height INTEGER NOT NULL,
                 created_at INTEGER NOT NULL,
                 pinned INTEGER NOT NULL DEFAULT 0,
                 file_name TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS audit_log (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts_epoch INTEGER NOT NULL,
                 actor_parent_id TEXT NOT NULL,
                 actor_name TEXT NOT NULL,
                 action TEXT NOT NULL,
                 target TEXT NOT NULL,
                 detail_enc BLOB NOT NULL,
                 prev_hash TEXT NOT NULL,
                 entry_hash TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS discovered_accounts (
                 machine_id TEXT NOT NULL,
                 os_user_id TEXT NOT NULL,
                 username TEXT NOT NULL,
                 display_name TEXT NOT NULL,
                 is_admin INTEGER NOT NULL DEFAULT 0,
                 group_sids_json TEXT NOT NULL DEFAULT '[]',
                 bound_profile_id TEXT,
                 last_seen_epoch INTEGER NOT NULL,
                 os_family TEXT,
                 PRIMARY KEY (machine_id, os_user_id)
             );
             CREATE INDEX IF NOT EXISTS idx_discovered_accounts_profile
                 ON discovered_accounts(bound_profile_id);

             CREATE TABLE IF NOT EXISTS agent_updates (
                 version TEXT NOT NULL,
                 target TEXT NOT NULL,
                 os_family TEXT NOT NULL DEFAULT 'windows',
                 arch TEXT NOT NULL DEFAULT 'x86_64',
                 sha256_hex TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 release_notes TEXT NOT NULL,
                 released_at_epoch INTEGER NOT NULL,
                 manifest_json TEXT NOT NULL,
                 signature_hex TEXT NOT NULL,
                 file_name TEXT NOT NULL,
                 PRIMARY KEY (version, target)
             );

             CREATE TABLE IF NOT EXISTS profile_daily_pool (
                 profile_id TEXT NOT NULL,
                 local_date TEXT NOT NULL,
                 used_seconds INTEGER NOT NULL DEFAULT 0,
                 banked_minutes INTEGER NOT NULL DEFAULT 0,
                 chore_bonus_minutes INTEGER NOT NULL DEFAULT 0,
                 parent_bonus_minutes INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (profile_id, local_date)
             );

             CREATE TABLE IF NOT EXISTS profile_daily_app_usage (
                 profile_id TEXT NOT NULL,
                 local_date TEXT NOT NULL,
                 app_name TEXT NOT NULL,
                 used_seconds INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (profile_id, local_date, app_name)
             );

             CREATE TABLE IF NOT EXISTS usage_report_dedup (
                 report_id TEXT PRIMARY KEY,
                 created_at INTEGER NOT NULL
             );",
        )?;

        // Idempotent column & schema migrations for existing SQLite databases.
        let machine_cols = table_columns(&conn, "machines");
        if !machine_cols.iter().any(|(c, _)| c == "os_family") {
            let _ = conn.execute("ALTER TABLE machines ADD COLUMN os_family TEXT", []);
        }
        if !machine_cols.iter().any(|(c, _)| c == "arch") {
            let _ = conn.execute("ALTER TABLE machines ADD COLUMN arch TEXT", []);
        }

        let acct_cols = table_columns(&conn, "discovered_accounts");
        if !acct_cols.iter().any(|(c, _)| c == "os_family") {
            let _ = conn.execute("ALTER TABLE discovered_accounts ADD COLUMN os_family TEXT", []);
        }

        let upd_cols = table_columns(&conn, "agent_updates");
        let has_upd_os_family = upd_cols.iter().any(|(c, _)| c == "os_family");
        let target_is_pk = upd_cols
            .iter()
            .any(|(c, pk)| c == "target" && *pk > 0);
        if !upd_cols.is_empty() && (!has_upd_os_family || !target_is_pk) {
            let os_col_expr = if has_upd_os_family {
                "os_family"
            } else {
                "'windows'"
            };
            let arch_col_expr = if upd_cols.iter().any(|(c, _)| c == "arch") {
                "arch"
            } else {
                "'x86_64'"
            };
            conn.execute_batch(&format!(
                "CREATE TABLE agent_updates_v2 (
                     version TEXT NOT NULL,
                     target TEXT NOT NULL,
                     os_family TEXT NOT NULL DEFAULT 'windows',
                     arch TEXT NOT NULL DEFAULT 'x86_64',
                     sha256_hex TEXT NOT NULL,
                     size_bytes INTEGER NOT NULL,
                     release_notes TEXT NOT NULL,
                     released_at_epoch INTEGER NOT NULL,
                     manifest_json TEXT NOT NULL,
                     signature_hex TEXT NOT NULL,
                     file_name TEXT NOT NULL,
                     PRIMARY KEY (version, target)
                 );
                 INSERT OR REPLACE INTO agent_updates_v2
                 (version, target, os_family, arch, sha256_hex, size_bytes, release_notes, released_at_epoch, manifest_json, signature_hex, file_name)
                 SELECT version, target, {os_col_expr}, {arch_col_expr}, sha256_hex, size_bytes, release_notes, released_at_epoch, manifest_json, signature_hex, file_name
                 FROM agent_updates;
                 DROP TABLE agent_updates;
                 ALTER TABLE agent_updates_v2 RENAME TO agent_updates;"
            ))?;
        }
        let _ = self.prune_default_windows_accounts_with_conn(&conn);
        Ok(())
    }

    fn prune_default_windows_accounts_with_conn(
        &self,
        conn: &Connection,
    ) -> Result<usize, ServerError> {
        let mut stmt = conn.prepare(
            "SELECT machine_id, os_user_id, username FROM discovered_accounts WHERE bound_profile_id IS NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut to_delete: Vec<(String, String)> = Vec::new();
        for row in rows {
            let (machine_id, os_user_id, username) = row?;
            if guard_policy::is_default_windows_account_sid_or_name(&os_user_id, &username).is_some()
            {
                to_delete.push((machine_id, os_user_id));
            }
        }
        drop(stmt);
        let mut removed = 0usize;
        for (machine_id, os_user_id) in to_delete {
            removed += conn.execute(
                "DELETE FROM discovered_accounts WHERE machine_id = ?1 AND os_user_id = ?2",
                params![machine_id, os_user_id],
            )?;
        }
        Ok(removed)
    }

    pub fn prune_default_windows_accounts(&self) -> Result<usize, ServerError> {
        let conn = self.lock()?;
        self.prune_default_windows_accounts_with_conn(&conn)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ServerError> {
        self.conn
            .lock()
            .map_err(|_| ServerError::Internal("SQLite mutex poisoned".to_string()))
    }

    fn seal_bytes(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, ServerError> {
        let env = self
            .master_key
            .seal_bytes(aad, plaintext)
            .map_err(ServerError::Crypto)?;
        Ok(serde_json::to_vec(&env)?)
    }

    fn open_bytes(&self, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, ServerError> {
        let env: EncryptedEnvelope = serde_json::from_slice(blob)?;
        self.master_key
            .open_bytes(aad, &env)
            .map_err(ServerError::Crypto)
    }

    // ------------------------------------------------------------------------
    // Encrypted KV State
    // ------------------------------------------------------------------------

    fn put_kv(&self, key: &str, value: &[u8], now_epoch: u64) -> Result<(), ServerError> {
        let enc = self.seal_bytes(AAD_KV, value)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO kv_state (key, updated_at, value_enc) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET updated_at = excluded.updated_at, value_enc = excluded.value_enc",
            params![key, now_epoch as i64, enc],
        )?;
        Ok(())
    }

    fn get_kv(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let conn = self.lock()?;
        let row: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value_enc FROM kv_state WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(blob) => Ok(Some(self.open_bytes(AAD_KV, &blob)?)),
            None => Ok(None),
        }
    }

    pub fn save_policy(
        &self,
        policy: &PolicyDocument,
        revision_id: &str,
        now_epoch: u64,
    ) -> Result<(), ServerError> {
        policy.validate()?;
        let bytes = serde_json::to_vec(policy)?;
        self.put_kv(KEY_POLICY_JSON, &bytes, now_epoch)?;
        self.put_kv(KEY_POLICY_REV, revision_id.as_bytes(), now_epoch)?;
        Ok(())
    }

    pub fn load_policy(&self) -> Result<Option<(PolicyDocument, String)>, ServerError> {
        let Some(bytes) = self.get_kv(KEY_POLICY_JSON)? else {
            return Ok(None);
        };
        let policy: PolicyDocument = serde_json::from_slice(&bytes)?;
        let rev = self
            .get_kv(KEY_POLICY_REV)?
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| "rev-initial".to_string());
        Ok(Some((policy, rev)))
    }

    pub fn save_rules_toml(&self, rules_toml: &str, now_epoch: u64) -> Result<(), ServerError> {
        let _ = RulesDocument::from_toml_str(rules_toml)?;
        self.put_kv(KEY_RULES_TOML, rules_toml.as_bytes(), now_epoch)
    }

    pub fn load_rules_toml(&self) -> Result<Option<String>, ServerError> {
        match self.get_kv(KEY_RULES_TOML)? {
            Some(b) => Ok(Some(String::from_utf8(b).map_err(|_| {
                ServerError::Crypto("Invalid UTF-8 in stored rules_toml".to_string())
            })?)),
            None => Ok(None),
        }
    }

    pub fn save_dns_config(&self, cfg: &DnsProxyConfig, now_epoch: u64) -> Result<(), ServerError> {
        let bytes = serde_json::to_vec(cfg)?;
        self.put_kv(KEY_DNS_CONFIG, &bytes, now_epoch)
    }

    pub fn load_dns_config(&self) -> Result<Option<DnsProxyConfig>, ServerError> {
        match self.get_kv(KEY_DNS_CONFIG)? {
            Some(b) => Ok(Some(serde_json::from_slice(&b)?)),
            None => Ok(None),
        }
    }

    pub fn save_offline_totp_secret(
        &self,
        secret_base32: &str,
        now_epoch: u64,
    ) -> Result<(), ServerError> {
        self.put_kv(KEY_OFFLINE_TOTP, secret_base32.as_bytes(), now_epoch)
    }

    pub fn load_offline_totp_secret(&self) -> Result<Option<String>, ServerError> {
        match self.get_kv(KEY_OFFLINE_TOTP)? {
            Some(b) => Ok(Some(String::from_utf8(b).map_err(|_| {
                ServerError::Crypto("Invalid UTF-8 in offline_totp_secret".to_string())
            })?)),
            None => Ok(None),
        }
    }

    pub fn save_signing_key_pkcs8_b64(
        &self,
        pkcs8_b64: &str,
        now_epoch: u64,
    ) -> Result<(), ServerError> {
        self.put_kv(KEY_SIGNING_KEY_PKCS8, pkcs8_b64.as_bytes(), now_epoch)
    }

    pub fn load_signing_key_pkcs8_b64(&self) -> Result<Option<String>, ServerError> {
        match self.get_kv(KEY_SIGNING_KEY_PKCS8)? {
            Some(b) => Ok(Some(String::from_utf8(b).map_err(|_| {
                ServerError::Crypto("Invalid UTF-8 in stored signing key".to_string())
            })?)),
            None => Ok(None),
        }
    }

    pub fn upsert_lockdown_status(
        &self,
        report: &LockdownStatusReport,
        now_epoch: u64,
    ) -> Result<(), ServerError> {
        let mut all = self.load_lockdown_statuses().unwrap_or_default();
        all.insert(report.machine_id.clone(), report.clone());
        let bytes = serde_json::to_vec(&all)?;
        self.put_kv(KEY_LOCKDOWN_STATUSES, &bytes, now_epoch)
    }

    pub fn load_lockdown_statuses(
        &self,
    ) -> Result<HashMap<String, LockdownStatusReport>, ServerError> {
        match self.get_kv(KEY_LOCKDOWN_STATUSES)? {
            Some(b) => Ok(serde_json::from_slice(&b)?),
            None => Ok(HashMap::new()),
        }
    }

    pub fn load_auto_update_on_connect(&self) -> Result<bool, ServerError> {
        match self.get_kv(KEY_AUTO_UPDATE_ON_CONNECT)? {
            Some(b) => Ok(b == b"1" || b.eq_ignore_ascii_case(b"true")),
            None => Ok(false),
        }
    }

    pub fn save_auto_update_on_connect(
        &self,
        enabled: bool,
        now_epoch: u64,
    ) -> Result<(), ServerError> {
        self.put_kv(
            KEY_AUTO_UPDATE_ON_CONNECT,
            if enabled { b"1" } else { b"0" },
            now_epoch,
        )
    }

    // ------------------------------------------------------------------------
    // Parents, Sessions & Pairing Tokens
    // ------------------------------------------------------------------------

    pub fn count_parents(&self) -> Result<usize, ServerError> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM parents", [], |r| r.get(0))?;
        Ok(count.max(0) as usize)
    }

    pub fn create_parent(&self, parent: &ParentRecord) -> Result<(), ServerError> {
        let totp_enc = match &parent.totp_secret_base32 {
            Some(s) => Some(self.seal_bytes(AAD_PARENT, s.as_bytes())?),
            None => None,
        };
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO parents (id, display_name, role, password_hash, totp_secret_enc, totp_last_step, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                parent.id,
                parent.display_name,
                parent.role,
                parent.password_hash,
                totp_enc,
                parent.totp_last_step.map(|v| v as i64),
                parent.created_at as i64,
            ],
        )?;
        Ok(())
    }

    /// Atomically insert the very first parent account only if `parents` is empty.
    /// Returns `Ok(true)` if inserted, `Ok(false)` if another setup request won the race.
    pub fn create_initial_parent(&self, parent: &ParentRecord) -> Result<bool, ServerError> {
        let totp_enc = match &parent.totp_secret_base32 {
            Some(s) => Some(self.seal_bytes(AAD_PARENT, s.as_bytes())?),
            None => None,
        };
        let conn = self.lock()?;
        let rows = conn.execute(
            "INSERT INTO parents (id, display_name, role, password_hash, totp_secret_enc, totp_last_step, created_at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
             WHERE NOT EXISTS (SELECT 1 FROM parents)",
            params![
                parent.id,
                parent.display_name,
                parent.role,
                parent.password_hash,
                totp_enc,
                parent.totp_last_step.map(|v| v as i64),
                parent.created_at as i64,
            ],
        )?;
        Ok(rows == 1)
    }

    pub fn get_parent(&self, id: &str) -> Result<Option<ParentRecord>, ServerError> {
        let conn = self.lock()?;
        let row: Option<(String, String, String, String, Option<Vec<u8>>, Option<i64>, i64)> = conn
            .query_row(
                "SELECT id, display_name, role, password_hash, totp_secret_enc, totp_last_step, created_at
                 FROM parents WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, display_name, role, password_hash, totp_enc, totp_last_step, created_at)) =
            row
        else {
            return Ok(None);
        };
        let totp_secret_base32 = match totp_enc {
            Some(blob) => {
                let raw = self.open_bytes(AAD_PARENT, &blob)?;
                Some(String::from_utf8(raw).map_err(|_| {
                    ServerError::Crypto("Invalid UTF-8 in parent TOTP secret".to_string())
                })?)
            }
            None => None,
        };
        Ok(Some(ParentRecord {
            id,
            display_name,
            role,
            password_hash,
            totp_secret_base32,
            totp_last_step: totp_last_step.map(|v| v as u64),
            created_at: created_at.max(0) as u64,
        }))
    }

    pub fn update_parent_totp_step(&self, id: &str, step: u64) -> Result<(), ServerError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE parents SET totp_last_step = ?2 WHERE id = ?1",
            params![id, step as i64],
        )?;
        Ok(())
    }

    pub fn list_parents_public(&self) -> Result<Vec<(String, String, String)>, ServerError> {
        let conn = self.lock()?;
        let mut stmt =
            conn.prepare("SELECT id, display_name, role FROM parents ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn insert_session(&self, sess: &SessionRecord) -> Result<(), ServerError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO sessions (token_sha256, parent_id, device_label, created_at, expires_at, revoked)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                sess.token_sha256,
                sess.parent_id,
                sess.device_label,
                sess.created_at as i64,
                sess.expires_at as i64,
                if sess.revoked { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    pub fn get_session(&self, token_sha256: &str) -> Result<Option<SessionRecord>, ServerError> {
        let conn = self.lock()?;
        let row: Option<(String, String, String, i64, i64, i64)> = conn
            .query_row(
                "SELECT token_sha256, parent_id, device_label, created_at, expires_at, revoked
                 FROM sessions WHERE token_sha256 = ?1",
                params![token_sha256],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        Ok(row.map(
            |(token_sha256, parent_id, device_label, created_at, expires_at, revoked)| {
                SessionRecord {
                    token_sha256,
                    parent_id,
                    device_label,
                    created_at: created_at.max(0) as u64,
                    expires_at: expires_at.max(0) as u64,
                    revoked: revoked != 0,
                }
            },
        ))
    }

    pub fn lookup_active_session(
        &self,
        token_sha256: &str,
        now_epoch: u64,
    ) -> Result<Option<SessionRecord>, ServerError> {
        let conn = self.lock()?;
        let row: Option<(String, String, String, i64, i64, i64)> = conn
            .query_row(
                "SELECT token_sha256, parent_id, device_label, created_at, expires_at, revoked
                 FROM sessions WHERE token_sha256 = ?1 AND revoked = 0 AND expires_at > ?2",
                params![token_sha256, now_epoch as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        Ok(row.map(
            |(token_sha256, parent_id, device_label, created_at, expires_at, revoked)| {
                SessionRecord {
                    token_sha256,
                    parent_id,
                    device_label,
                    created_at: created_at.max(0) as u64,
                    expires_at: expires_at.max(0) as u64,
                    revoked: revoked != 0,
                }
            },
        ))
    }

    pub fn revoke_session(&self, token_sha256: &str) -> Result<(), ServerError> {
        let _ = self.revoke_session_returning_changed(token_sha256)?;
        Ok(())
    }

    pub fn revoke_session_returning_changed(&self, token_sha256: &str) -> Result<bool, ServerError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE sessions SET revoked = 1 WHERE token_sha256 = ?1 AND revoked = 0",
            params![token_sha256],
        )?;
        let _ = conn.execute(
            "DELETE FROM push_tokens WHERE token_sha256 = ?1",
            params![token_sha256],
        );
        Ok(changed > 0)
    }

    pub fn upsert_push_token(
        &self,
        token_sha256: &str,
        parent_id: &str,
        provider: &str,
        endpoint: &str,
        now_epoch: u64,
    ) -> Result<(), ServerError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO push_tokens (token_sha256, parent_id, provider, endpoint, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(token_sha256) DO UPDATE SET
                 parent_id = excluded.parent_id,
                 provider = excluded.provider,
                 endpoint = excluded.endpoint,
                 updated_at = excluded.updated_at",
            params![token_sha256, parent_id, provider, endpoint, now_epoch as i64],
        )?;
        Ok(())
    }

    pub fn delete_push_token(&self, token_sha256: &str) -> Result<bool, ServerError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "DELETE FROM push_tokens WHERE token_sha256 = ?1",
            params![token_sha256],
        )?;
        Ok(changed > 0)
    }

    pub fn list_active_push_tokens(&self, now_epoch: u64) -> Result<Vec<PushTokenRecord>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT p.token_sha256, p.parent_id, p.provider, p.endpoint, p.updated_at
             FROM push_tokens p
             INNER JOIN sessions s ON p.token_sha256 = s.token_sha256
             WHERE s.revoked = 0 AND s.expires_at > ?1
             ORDER BY p.updated_at DESC",
        )?;
        let rows = stmt.query_map(params![now_epoch as i64], |r| {
            Ok(PushTokenRecord {
                token_sha256: r.get(0)?,
                parent_id: r.get(1)?,
                provider: r.get(2)?,
                endpoint: r.get(3)?,
                updated_at: r.get::<_, i64>(4)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_sessions(
        &self,
        parent_id_filter: Option<&str>,
    ) -> Result<Vec<SessionRecord>, ServerError> {
        let conn = self.lock()?;
        let mut out = Vec::new();
        if let Some(pid) = parent_id_filter {
            let mut stmt = conn.prepare(
                "SELECT token_sha256, parent_id, device_label, created_at, expires_at, revoked
                 FROM sessions WHERE parent_id = ?1 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map(params![pid], |r| {
                Ok(SessionRecord {
                    token_sha256: r.get(0)?,
                    parent_id: r.get(1)?,
                    device_label: r.get(2)?,
                    created_at: r.get::<_, i64>(3)?.max(0) as u64,
                    expires_at: r.get::<_, i64>(4)?.max(0) as u64,
                    revoked: r.get::<_, i64>(5)? != 0,
                })
            })?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT token_sha256, parent_id, device_label, created_at, expires_at, revoked
                 FROM sessions ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(SessionRecord {
                    token_sha256: r.get(0)?,
                    parent_id: r.get(1)?,
                    device_label: r.get(2)?,
                    created_at: r.get::<_, i64>(3)?.max(0) as u64,
                    expires_at: r.get::<_, i64>(4)?.max(0) as u64,
                    revoked: r.get::<_, i64>(5)? != 0,
                })
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn insert_pairing_token(
        &self,
        token_sha256: &str,
        parent_id: &str,
        created_at: u64,
        expires_at: u64,
    ) -> Result<(), ServerError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO pairing_tokens (token_sha256, parent_id, created_at, expires_at, consumed)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![token_sha256, parent_id, created_at as i64, expires_at as i64],
        )?;
        Ok(())
    }

    /// Atomically consume a valid, unconsumed, unexpired pairing token and return its `parent_id`.
    pub fn consume_pairing_token(
        &self,
        token_sha256: &str,
        now_epoch: u64,
    ) -> Result<Option<String>, ServerError> {
        let conn = self.lock()?;
        let parent_id: Option<String> = conn
            .query_row(
                "SELECT parent_id FROM pairing_tokens
                 WHERE token_sha256 = ?1 AND consumed = 0 AND expires_at > ?2",
                params![token_sha256, now_epoch as i64],
                |r| r.get(0),
            )
            .optional()?;
        let Some(pid) = parent_id else {
            return Ok(None);
        };
        let changed = conn.execute(
            "UPDATE pairing_tokens SET consumed = 1 WHERE token_sha256 = ?1 AND consumed = 0",
            params![token_sha256],
        )?;
        if changed == 1 {
            Ok(Some(pid))
        } else {
            Ok(None)
        }
    }

    // ------------------------------------------------------------------------
    // Machines
    // ------------------------------------------------------------------------

    pub fn upsert_machine(&self, m: &MachineRecord) -> Result<(), ServerError> {
        let conn = self.lock()?;
        let os_family_str = m.os_family.as_ref().map(OsFamily::as_str);
        let arch_clean = m
            .arch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        conn.execute(
            "INSERT INTO machines (machine_id, group_id, cert_sha256, agent_version, active_revision_id, last_seen_epoch, online, offline_alerted, os_family, arch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(machine_id) DO UPDATE SET
               group_id = excluded.group_id,
               cert_sha256 = excluded.cert_sha256,
               agent_version = excluded.agent_version,
               active_revision_id = excluded.active_revision_id,
               last_seen_epoch = excluded.last_seen_epoch,
               online = excluded.online,
               offline_alerted = excluded.offline_alerted,
               os_family = COALESCE(excluded.os_family, machines.os_family),
               arch = COALESCE(excluded.arch, machines.arch)",
            params![
                m.machine_id,
                m.group_id,
                m.cert_sha256,
                m.agent_version,
                m.active_revision_id,
                m.last_seen_epoch as i64,
                if m.online { 1i64 } else { 0i64 },
                if m.offline_alerted { 1i64 } else { 0i64 },
                os_family_str,
                arch_clean,
            ],
        )?;
        Ok(())
    }

    pub fn set_machine_offline(&self, machine_id: &str) -> Result<(), ServerError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE machines SET online = 0 WHERE machine_id = ?1",
            params![machine_id],
        )?;
        Ok(())
    }

    pub fn mark_machine_offline_alerted(&self, machine_id: &str) -> Result<(), ServerError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE machines SET offline_alerted = 1, online = 0 WHERE machine_id = ?1",
            params![machine_id],
        )?;
        Ok(())
    }

    pub fn get_machine(&self, machine_id: &str) -> Result<Option<MachineRecord>, ServerError> {
        let conn = self.lock()?;
        let row: Option<(
            String,
            String,
            String,
            String,
            Option<String>,
            i64,
            i64,
            i64,
            Option<String>,
            Option<String>,
        )> = conn
            .query_row(
                "SELECT machine_id, group_id, cert_sha256, agent_version, active_revision_id, last_seen_epoch, online, offline_alerted, os_family, arch
                 FROM machines WHERE machine_id = ?1",
                params![machine_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.map(tuple_to_machine))
    }

    pub fn list_machines(&self) -> Result<Vec<MachineRecord>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT machine_id, group_id, cert_sha256, agent_version, active_revision_id, last_seen_epoch, online, offline_alerted, os_family, arch
             FROM machines ORDER BY machine_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(tuple_to_machine(r?));
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------
    // Encrypted Alerts / Events & Encrypted Snapshot Files
    // ------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn insert_alert_event(
        &self,
        machine_id: &str,
        profile_id: Option<&str>,
        event_kind: &str,
        severity: Severity,
        rule_id: Option<&str>,
        alert_id: Option<&str>,
        created_at: u64,
        payload_json: &serde_json::Value,
    ) -> Result<i64, ServerError> {
        let payload_bytes = serde_json::to_vec(payload_json)?;
        let enc = self.seal_bytes(AAD_EVENT, &payload_bytes)?;
        let sev_str = severity_to_str(severity);
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO events_alerts (machine_id, profile_id, event_kind, severity, rule_id, alert_id, created_at, payload_enc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                machine_id,
                profile_id,
                event_kind,
                sev_str,
                rule_id,
                alert_id,
                created_at as i64,
                enc,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// List alert events created at or after `since_epoch` (up to `limit`, newest first).
    pub fn list_alert_events_since(
        &self,
        since_epoch: u64,
        limit: usize,
    ) -> Result<Vec<AlertEventRecord>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, machine_id, profile_id, event_kind, severity, rule_id, alert_id, created_at, acknowledged, acked_by, payload_enc
             FROM events_alerts
             WHERE created_at >= ?1
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![since_epoch as i64, limit.clamp(1, 5000) as i64],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Vec<u8>>(10)?,
                ))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                machine_id,
                profile_id,
                event_kind,
                sev_str,
                rule_id,
                alert_id,
                created_at,
                acked,
                acked_by,
                enc,
            ) = row?;
            let payload_bytes = self.open_bytes(AAD_EVENT, &enc)?;
            let payload_json: serde_json::Value =
                serde_json::from_slice(&payload_bytes).unwrap_or_else(|_| serde_json::json!({}));
            out.push(AlertEventRecord {
                id,
                machine_id,
                profile_id,
                event_kind,
                severity: str_to_severity(&sev_str),
                rule_id,
                alert_id,
                created_at: created_at.max(0) as u64,
                acknowledged: acked != 0,
                acked_by,
                payload_json,
            });
        }
        Ok(out)
    }

    pub fn list_alert_events(&self, limit: usize) -> Result<Vec<AlertEventRecord>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, machine_id, profile_id, event_kind, severity, rule_id, alert_id, created_at, acknowledged, acked_by, payload_enc
             FROM events_alerts ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 500) as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Vec<u8>>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                machine_id,
                profile_id,
                event_kind,
                sev_str,
                rule_id,
                alert_id,
                created_at,
                acked,
                acked_by,
                blob,
            ) = row?;
            let plain = self.open_bytes(AAD_EVENT, &blob)?;
            let payload_json: serde_json::Value = serde_json::from_slice(&plain)?;
            out.push(AlertEventRecord {
                id,
                machine_id,
                profile_id,
                event_kind,
                severity: str_to_severity(&sev_str),
                rule_id,
                alert_id,
                created_at: created_at.max(0) as u64,
                acknowledged: acked != 0,
                acked_by,
                payload_json,
            });
        }
        Ok(out)
    }

    pub fn get_alert_event(&self, id: i64) -> Result<Option<AlertEventRecord>, ServerError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT id, machine_id, profile_id, event_kind, severity, rule_id, alert_id, created_at, acknowledged, acked_by, payload_enc
                 FROM events_alerts WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Vec<u8>>(10)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            id,
            machine_id,
            profile_id,
            event_kind,
            sev_str,
            rule_id,
            alert_id,
            created_at,
            acked,
            acked_by,
            blob,
        )) = row
        else {
            return Ok(None);
        };
        let plain = self.open_bytes(AAD_EVENT, &blob)?;
        let payload_json: serde_json::Value = serde_json::from_slice(&plain)?;
        Ok(Some(AlertEventRecord {
            id,
            machine_id,
            profile_id,
            event_kind,
            severity: str_to_severity(&sev_str),
            rule_id,
            alert_id,
            created_at: created_at.max(0) as u64,
            acknowledged: acked != 0,
            acked_by,
            payload_json,
        }))
    }

    pub fn list_pending_approvals(
        &self,
        limit: usize,
    ) -> Result<Vec<AlertEventRecord>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, machine_id, profile_id, event_kind, severity, rule_id, alert_id, created_at, acknowledged, acked_by, payload_enc
             FROM events_alerts
             WHERE acknowledged = 0
               AND event_kind IN ('BonusRequested', 'ChoreSubmitted', 'InstallBlocked', 'UsbBlocked', 'DnsBlocked')
             ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 200) as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Vec<u8>>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                machine_id,
                profile_id,
                event_kind,
                sev_str,
                rule_id,
                alert_id,
                created_at,
                acked,
                acked_by,
                blob,
            ) = row?;
            let plain = self.open_bytes(AAD_EVENT, &blob)?;
            let payload_json: serde_json::Value = serde_json::from_slice(&plain)?;
            out.push(AlertEventRecord {
                id,
                machine_id,
                profile_id,
                event_kind,
                severity: str_to_severity(&sev_str),
                rule_id,
                alert_id,
                created_at: created_at.max(0) as u64,
                acknowledged: acked != 0,
                acked_by,
                payload_json,
            });
        }
        Ok(out)
    }

    pub fn acknowledge_alert(&self, id: i64, actor_name: &str) -> Result<bool, ServerError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE events_alerts SET acknowledged = 1, acked_by = ?2 WHERE id = ?1",
            params![id, actor_name],
        )?;
        Ok(changed > 0)
    }

    /// List alert events filtered by optional severity, event_kind, and unacknowledged status,
    /// supporting up to 5,000 records (for CSV/JSON log exports).
    pub fn list_alert_events_filtered(
        &self,
        severity: Option<Severity>,
        event_kind: Option<&str>,
        unacked_only: bool,
        limit: usize,
    ) -> Result<Vec<AlertEventRecord>, ServerError> {
        let sev_filter = severity.map(severity_to_str);
        let kind_filter = event_kind
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, machine_id, profile_id, event_kind, severity, rule_id, alert_id, created_at, acknowledged, acked_by, payload_enc
             FROM events_alerts
             WHERE (?1 IS NULL OR LOWER(severity) = LOWER(?1))
               AND (?2 IS NULL OR event_kind = ?2)
               AND (?3 = 0 OR acknowledged = 0)
             ORDER BY id DESC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![
                sev_filter,
                kind_filter,
                if unacked_only { 1i64 } else { 0i64 },
                limit.clamp(1, 5000) as i64,
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Vec<u8>>(10)?,
                ))
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                machine_id,
                profile_id,
                event_kind,
                sev_str,
                rule_id,
                alert_id,
                created_at,
                acked,
                acked_by,
                blob,
            ) = row?;
            let plain = self.open_bytes(AAD_EVENT, &blob)?;
            let payload_json: serde_json::Value = serde_json::from_slice(&plain)?;
            out.push(AlertEventRecord {
                id,
                machine_id,
                profile_id,
                event_kind,
                severity: str_to_severity(&sev_str),
                rule_id,
                alert_id,
                created_at: created_at.max(0) as u64,
                acknowledged: acked != 0,
                acked_by,
                payload_json,
            });
        }
        Ok(out)
    }

    /// Atomically acknowledge multiple alert IDs in a single transaction.
    pub fn acknowledge_alerts_batch(
        &self,
        ids: &[i64],
        actor_name: &str,
    ) -> Result<usize, ServerError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare(
                "UPDATE events_alerts SET acknowledged = 1, acked_by = ?2 WHERE id = ?1 AND acknowledged = 0",
            )?;
            for &id in ids {
                count += stmt.execute(params![id, actor_name])?;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    /// Acknowledge all unacknowledged executable-block alerts matching `(profile_id, exe_path/app_name)`
    /// (or across all profiles when `profile_id` is `None`, e.g. for global approval).
    pub fn acknowledge_matching_exe_alerts(
        &self,
        profile_id: Option<&str>,
        exe_path: Option<&str>,
        app_name: Option<&str>,
        actor_name: &str,
    ) -> Result<usize, ServerError> {
        let target_path = exe_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.replace('\\', "/").to_ascii_lowercase());
        let target_base = app_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .or_else(|| {
                exe_path
                    .map(guard_policy::extract_basename)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_ascii_lowercase())
            });
        if target_path.is_none() && target_base.is_none() {
            return Ok(0);
        }

        let candidates = self.list_alert_events_filtered(None, None, true, 5000)?;
        let mut matching_ids = Vec::new();
        for ev in candidates {
            if !matches!(
                ev.event_kind.as_str(),
                "AppBlocked" | "AppSoftWarn" | "InstallBlocked"
            ) {
                continue;
            }
            if let Some(pid) = profile_id {
                if ev.profile_id.as_deref() != Some(pid) {
                    continue;
                }
            }
            let p = &ev.payload_json;
            let ev_path = p
                .get("exe_path")
                .or_else(|| p.get("file_path"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().replace('\\', "/").to_ascii_lowercase());
            let ev_base = p
                .get("app_name")
                .or_else(|| p.get("file_name"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .or_else(|| {
                    ev_path
                        .as_deref()
                        .map(guard_policy::extract_basename)
                        .map(|s| s.to_ascii_lowercase())
                });

            let matched = match (&target_path, &ev_path) {
                (Some(tp), Some(ep)) => tp == ep,
                _ => match (&target_base, &ev_base) {
                    (Some(tb), Some(eb)) => tb == eb,
                    _ => false,
                },
            };
            if matched {
                matching_ids.push(ev.id);
            }
        }
        self.acknowledge_alerts_batch(&matching_ids, actor_name)
    }

    /// Encrypt raw JPEG snapshot bytes with `MasterKey` + alert-bound AAD and write `<safe_id>.enc` to disk.
    #[allow(clippy::too_many_arguments)]
    pub fn store_snapshot_jpeg(
        &self,
        alert_id: &str,
        machine_id: &str,
        profile_id: Option<&str>,
        rule_id: &str,
        width: u32,
        height: u32,
        created_at: u64,
        jpeg_bytes: &[u8],
    ) -> Result<SnapshotRecord, ServerError> {
        let safe_name = sanitize_snapshot_filename(alert_id)?;
        let file_name = format!("{}.enc", safe_name);
        let aad = snapshot_aad(alert_id);
        let enc_blob = self.seal_bytes(aad.as_bytes(), jpeg_bytes)?;

        std::fs::create_dir_all(&self.snapshots_dir)?;
        let full_path = self.snapshots_dir.join(&file_name);
        std::fs::write(&full_path, &enc_blob)?;

        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO snapshots (alert_id, machine_id, profile_id, rule_id, width, height, created_at, pinned, file_name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)
             ON CONFLICT(alert_id) DO UPDATE SET
               machine_id = excluded.machine_id,
               profile_id = excluded.profile_id,
               rule_id = excluded.rule_id,
               width = excluded.width,
               height = excluded.height,
               created_at = excluded.created_at,
               file_name = excluded.file_name",
            params![
                alert_id,
                machine_id,
                profile_id,
                rule_id,
                width as i64,
                height as i64,
                created_at as i64,
                file_name,
            ],
        )?;

        Ok(SnapshotRecord {
            alert_id: alert_id.to_string(),
            machine_id: machine_id.to_string(),
            profile_id: profile_id.map(str::to_string),
            rule_id: rule_id.to_string(),
            width,
            height,
            created_at,
            pinned: false,
            file_name,
        })
    }

    pub fn list_snapshots(&self, limit: usize) -> Result<Vec<SnapshotRecord>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT alert_id, machine_id, profile_id, rule_id, width, height, created_at, pinned, file_name
             FROM snapshots ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 200) as i64], |r| {
            Ok(SnapshotRecord {
                alert_id: r.get(0)?,
                machine_id: r.get(1)?,
                profile_id: r.get(2)?,
                rule_id: r.get(3)?,
                width: r.get::<_, i64>(4)?.max(0) as u32,
                height: r.get::<_, i64>(5)?.max(0) as u32,
                created_at: r.get::<_, i64>(6)?.max(0) as u64,
                pinned: r.get::<_, i64>(7)? != 0,
                file_name: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn load_snapshot_jpeg(&self, alert_id: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let file_name: Option<String> = {
            let conn = self.lock()?;
            conn.query_row(
                "SELECT file_name FROM snapshots WHERE alert_id = ?1",
                params![alert_id],
                |r| r.get(0),
            )
            .optional()?
        };
        let Some(fname) = file_name else {
            return Ok(None);
        };
        let full_path = self.snapshots_dir.join(fname);
        if !full_path.exists() {
            return Ok(None);
        }
        let enc_blob = std::fs::read(full_path)?;
        let aad = snapshot_aad(alert_id);
        let plain = self.open_bytes(aad.as_bytes(), &enc_blob)?;
        Ok(Some(plain))
    }

    pub fn set_snapshot_pinned(&self, alert_id: &str, pinned: bool) -> Result<bool, ServerError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE snapshots SET pinned = ?2 WHERE alert_id = ?1",
            params![alert_id, if pinned { 1i64 } else { 0i64 }],
        )?;
        Ok(changed > 0)
    }

    /// Delete an unpinned snapshot (both DB row and encrypted file on disk).
    /// Returns `Err(ServerError::Conflict)` if the snapshot is pinned.
    pub fn delete_unpinned_snapshot(&self, alert_id: &str) -> Result<bool, ServerError> {
        let file_name: String = {
            let conn = self.lock()?;
            let row: Option<(i64, String)> = conn
                .query_row(
                    "SELECT pinned, file_name FROM snapshots WHERE alert_id = ?1",
                    params![alert_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((pinned, fname)) = row else {
                return Ok(false);
            };
            if pinned != 0 {
                return Err(ServerError::Conflict(format!(
                    "Snapshot '{}' is pinned; unpin it before dismissing",
                    alert_id
                )));
            }
            conn.execute("DELETE FROM snapshots WHERE alert_id = ?1", params![alert_id])?;
            fname
        };
        let path = self.snapshots_dir.join(file_name);
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        Ok(true)
    }

    // ------------------------------------------------------------------------
    // Tamper-Evident Hash-Chained Multi-Parent Audit Log
    // ------------------------------------------------------------------------

    pub fn append_audit(
        &self,
        ts_epoch: u64,
        actor_parent_id: &str,
        actor_name: &str,
        action: &str,
        target: &str,
        detail_json: &serde_json::Value,
    ) -> Result<AuditEntry, ServerError> {
        let detail_str = serde_json::to_string(detail_json)?;
        let detail_enc = self.seal_bytes(AAD_AUDIT, detail_str.as_bytes())?;

        let conn = self.lock()?;
        let prev_hash: String = conn
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "GENESIS".to_string());

        let entry_hash = compute_audit_hash(
            ts_epoch,
            actor_parent_id,
            actor_name,
            action,
            target,
            &detail_str,
            &prev_hash,
        );

        conn.execute(
            "INSERT INTO audit_log (ts_epoch, actor_parent_id, actor_name, action, target, detail_enc, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                ts_epoch as i64,
                actor_parent_id,
                actor_name,
                action,
                target,
                detail_enc,
                prev_hash,
                entry_hash,
            ],
        )?;
        let seq = conn.last_insert_rowid();

        Ok(AuditEntry {
            seq,
            ts_epoch,
            actor_parent_id: actor_parent_id.to_string(),
            actor_name: actor_name.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            detail_json: detail_json.clone(),
            prev_hash,
            entry_hash,
        })
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT seq, ts_epoch, actor_parent_id, actor_name, action, target, detail_enc, prev_hash, entry_hash
             FROM audit_log ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 500) as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Vec<u8>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, ts, actor_id, actor_name, action, target, enc, prev_hash, entry_hash) = row?;
            let plain = self.open_bytes(AAD_AUDIT, &enc)?;
            let detail_json: serde_json::Value = serde_json::from_slice(&plain)?;
            out.push(AuditEntry {
                seq,
                ts_epoch: ts.max(0) as u64,
                actor_parent_id: actor_id,
                actor_name,
                action,
                target,
                detail_json,
                prev_hash,
                entry_hash,
            });
        }
        Ok(out)
    }

    /// Walk the entire `audit_log` in ascending order and verify cryptographic hash-chain integrity.
    pub fn verify_audit_chain(&self) -> Result<bool, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT ts_epoch, actor_parent_id, actor_name, action, target, detail_enc, prev_hash, entry_hash
             FROM audit_log ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let mut expected_prev: Option<String> = None;
        for row in rows {
            let (ts, actor_id, actor_name, action, target, enc, prev_hash, entry_hash) = row?;
            if let Some(ref exp) = expected_prev {
                if &prev_hash != exp {
                    return Ok(false);
                }
            }
            let plain = match self.open_bytes(AAD_AUDIT, &enc) {
                Ok(p) => p,
                Err(_) => return Ok(false),
            };
            let detail_str = match String::from_utf8(plain) {
                Ok(s) => s,
                Err(_) => return Ok(false),
            };
            let computed = compute_audit_hash(
                ts.max(0) as u64,
                &actor_id,
                &actor_name,
                &action,
                &target,
                &detail_str,
                &prev_hash,
            );
            if computed != entry_hash {
                return Ok(false);
            }
            expected_prev = Some(entry_hash);
        }
        Ok(true)
    }

    // ------------------------------------------------------------------------
    // Retention Pruning
    // ------------------------------------------------------------------------

    /// Prune expired routine telemetry, expired unpinned snapshots (deleting `.enc` files on disk
    /// while ALWAYS preserving `pinned = 1` snapshots), and expired audit records.
    pub fn prune_expired(
        &self,
        now_epoch: u64,
        retention: &RetentionConfig,
    ) -> Result<PruneReport, ServerError> {
        let mut report = PruneReport::default();
        let events_cutoff =
            now_epoch.saturating_sub(retention.routine_telemetry_days.saturating_mul(86_400));
        let snaps_cutoff =
            now_epoch.saturating_sub(retention.unpinned_snapshots_days.saturating_mul(86_400));
        let audit_cutoff =
            now_epoch.saturating_sub(retention.audit_log_days.saturating_mul(86_400));

        let files_to_delete: Vec<String> = {
            let conn = self.lock()?;
            report.events_deleted = conn.execute(
                "DELETE FROM events_alerts WHERE created_at < ?1 AND severity IN ('Low', 'Medium')",
                params![events_cutoff as i64],
            )?;

            let mut stmt = conn.prepare(
                "SELECT alert_id, file_name FROM snapshots WHERE pinned = 0 AND created_at < ?1",
            )?;
            let expired: Vec<(String, String)> = stmt
                .query_map(params![snaps_cutoff as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            let mut fnames = Vec::with_capacity(expired.len());
            for (aid, fname) in expired {
                conn.execute("DELETE FROM snapshots WHERE alert_id = ?1", params![aid])?;
                fnames.push(fname);
            }
            report.snapshots_deleted = fnames.len();

            report.audit_deleted = conn.execute(
                "DELETE FROM audit_log WHERE ts_epoch < ?1",
                params![audit_cutoff as i64],
            )?;

            // Clean up expired sessions and pairing tokens as well.
            conn.execute(
                "DELETE FROM sessions WHERE expires_at < ?1 OR revoked = 1",
                params![now_epoch as i64],
            )?;
            conn.execute(
                "DELETE FROM pairing_tokens WHERE expires_at < ?1 OR consumed = 1",
                params![now_epoch as i64],
            )?;
            conn.execute(
                "DELETE FROM usage_report_dedup WHERE created_at < ?1",
                params![events_cutoff as i64],
            )?;

            fnames
        };

        for fname in files_to_delete {
            let p = self.snapshots_dir.join(fname);
            let _ = std::fs::remove_file(p);
        }

        Ok(report)
    }

    // ------------------------------------------------------------------------
    // Discovered Windows Accounts (Auto-SID Binding & Unassigned Tracking)
    // ------------------------------------------------------------------------

    pub fn upsert_discovered_account(
        &self,
        rec: &DiscoveredAccountRecord,
    ) -> Result<(), ServerError> {
        let norm_sid = normalize_sid(&rec.os_user_id);
        let group_sids_json = serde_json::to_string(&rec.group_sids)?;
        let os_family_str = rec.os_family.as_ref().map(OsFamily::as_str);
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO discovered_accounts
             (machine_id, os_user_id, username, display_name, is_admin, group_sids_json, bound_profile_id, last_seen_epoch, os_family)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(machine_id, os_user_id) DO UPDATE SET
               username = excluded.username,
               display_name = excluded.display_name,
               is_admin = excluded.is_admin,
               group_sids_json = excluded.group_sids_json,
               bound_profile_id = excluded.bound_profile_id,
               last_seen_epoch = excluded.last_seen_epoch,
               os_family = COALESCE(excluded.os_family, discovered_accounts.os_family)",
            params![
                rec.machine_id,
                norm_sid,
                rec.username,
                rec.display_name,
                if rec.is_admin { 1i64 } else { 0i64 },
                group_sids_json,
                rec.bound_profile_id,
                rec.last_seen_epoch as i64,
                os_family_str,
            ],
        )?;
        Ok(())
    }

    pub fn get_discovered_account(
        &self,
        machine_id: &str,
        os_user_id: &str,
    ) -> Result<Option<DiscoveredAccountRecord>, ServerError> {
        let norm_sid = normalize_sid(os_user_id);
        let conn = self.lock()?;
        let row: Option<(
            String,
            String,
            String,
            String,
            i64,
            String,
            Option<String>,
            i64,
            Option<String>,
        )> = conn
            .query_row(
                "SELECT machine_id, os_user_id, username, display_name, is_admin, group_sids_json, bound_profile_id, last_seen_epoch, os_family
                 FROM discovered_accounts WHERE machine_id = ?1 AND os_user_id = ?2",
                params![machine_id, norm_sid],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .optional()?;
        row.map(tuple_to_discovered_account).transpose()
    }

    pub fn list_discovered_accounts(
        &self,
        machine_id_filter: Option<&str>,
        unassigned_only: bool,
    ) -> Result<Vec<DiscoveredAccountRecord>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT machine_id, os_user_id, username, display_name, is_admin, group_sids_json, bound_profile_id, last_seen_epoch, os_family
             FROM discovered_accounts
             ORDER BY machine_id ASC, username ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, Option<String>>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let rec = tuple_to_discovered_account(row?)?;
            if let Some(mid) = machine_id_filter {
                if rec.machine_id != mid {
                    continue;
                }
            }
            if unassigned_only && (rec.is_admin || rec.bound_profile_id.is_some()) {
                continue;
            }
            out.push(rec);
        }
        Ok(out)
    }

    pub fn set_discovered_account_binding(
        &self,
        machine_id: &str,
        os_user_id: &str,
        bound_profile_id: Option<&str>,
    ) -> Result<bool, ServerError> {
        let norm_sid = normalize_sid(os_user_id);
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE discovered_accounts SET bound_profile_id = ?3
             WHERE machine_id = ?1 AND os_user_id = ?2",
            params![machine_id, norm_sid, bound_profile_id],
        )?;
        Ok(changed > 0)
    }

    pub fn unbind_all_for_profile(&self, profile_id: &str) -> Result<usize, ServerError> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE discovered_accounts SET bound_profile_id = NULL WHERE bound_profile_id = ?1",
            params![profile_id],
        )?;
        Ok(changed)
    }

    // ------------------------------------------------------------------------
    // Signed Agent Update Releases
    // ------------------------------------------------------------------------

    pub fn save_agent_update(
        &self,
        manifest: &AgentUpdateManifest,
        signed: &SignedAgentUpdate,
        binary_bytes: &[u8],
    ) -> Result<StoredAgentUpdate, ServerError> {
        let clean_ver = sanitize_version_filename(&manifest.version)?;
        let clean_target = sanitize_version_filename(&manifest.target)?;
        let file_name = format!("guard-agent-{}-{}.bin", clean_ver, clean_target);
        let full_path = self.updates_dir.join(&file_name);
        std::fs::write(&full_path, binary_bytes)?;

        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO agent_updates
             (version, target, os_family, arch, sha256_hex, size_bytes, release_notes, released_at_epoch, manifest_json, signature_hex, file_name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(version, target) DO UPDATE SET
               os_family = excluded.os_family,
               arch = excluded.arch,
               sha256_hex = excluded.sha256_hex,
               size_bytes = excluded.size_bytes,
               release_notes = excluded.release_notes,
               released_at_epoch = excluded.released_at_epoch,
               manifest_json = excluded.manifest_json,
               signature_hex = excluded.signature_hex,
               file_name = excluded.file_name",
            params![
                manifest.version,
                manifest.target,
                manifest.os_family.as_str(),
                manifest.arch,
                manifest.sha256_hex,
                manifest.size_bytes as i64,
                manifest.release_notes,
                manifest.released_at_epoch as i64,
                signed.manifest_json,
                signed.signature_hex,
                file_name,
            ],
        )?;

        Ok(StoredAgentUpdate {
            version: manifest.version.clone(),
            target: manifest.target.clone(),
            os_family: manifest.os_family,
            arch: manifest.arch.clone(),
            sha256_hex: manifest.sha256_hex.clone(),
            size_bytes: manifest.size_bytes,
            release_notes: manifest.release_notes.clone(),
            released_at_epoch: manifest.released_at_epoch,
            signed: signed.clone(),
            file_name,
        })
    }

    pub fn list_agent_updates(&self) -> Result<Vec<StoredAgentUpdate>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT version, target, os_family, arch, sha256_hex, size_bytes, release_notes, released_at_epoch, manifest_json, signature_hex, file_name
             FROM agent_updates ORDER BY released_at_epoch DESC, target ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let os_raw: String = r.get(2)?;
            Ok(StoredAgentUpdate {
                version: r.get(0)?,
                target: r.get(1)?,
                os_family: OsFamily::from_str_lossy(&os_raw).unwrap_or(OsFamily::Windows),
                arch: r.get(3)?,
                sha256_hex: r.get(4)?,
                size_bytes: r.get::<_, i64>(5)?.max(0) as u64,
                release_notes: r.get(6)?,
                released_at_epoch: r.get::<_, i64>(7)?.max(0) as u64,
                signed: SignedAgentUpdate {
                    manifest_json: r.get(8)?,
                    signature_hex: r.get(9)?,
                },
                file_name: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_agent_update(
        &self,
        version: &str,
        target: Option<&str>,
    ) -> Result<Option<StoredAgentUpdate>, ServerError> {
        let conn = self.lock()?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<StoredAgentUpdate> {
            let os_raw: String = r.get(2)?;
            Ok(StoredAgentUpdate {
                version: r.get(0)?,
                target: r.get(1)?,
                os_family: OsFamily::from_str_lossy(&os_raw).unwrap_or(OsFamily::Windows),
                arch: r.get(3)?,
                sha256_hex: r.get(4)?,
                size_bytes: r.get::<_, i64>(5)?.max(0) as u64,
                release_notes: r.get(6)?,
                released_at_epoch: r.get::<_, i64>(7)?.max(0) as u64,
                signed: SignedAgentUpdate {
                    manifest_json: r.get(8)?,
                    signature_hex: r.get(9)?,
                },
                file_name: r.get(10)?,
            })
        };
        let row = if let Some(tgt) = target.map(str::trim).filter(|s| !s.is_empty()) {
            conn.query_row(
                "SELECT version, target, os_family, arch, sha256_hex, size_bytes, release_notes, released_at_epoch, manifest_json, signature_hex, file_name
                 FROM agent_updates WHERE version = ?1 AND target = ?2",
                params![version, tgt],
                map_row,
            )
            .optional()?
        } else {
            conn.query_row(
                "SELECT version, target, os_family, arch, sha256_hex, size_bytes, release_notes, released_at_epoch, manifest_json, signature_hex, file_name
                 FROM agent_updates WHERE version = ?1 ORDER BY released_at_epoch DESC LIMIT 1",
                params![version],
                map_row,
            )
            .optional()?
        };
        Ok(row)
    }

    pub fn load_agent_update_binary(
        &self,
        version: &str,
        target: Option<&str>,
    ) -> Result<Option<(StoredAgentUpdate, Vec<u8>)>, ServerError> {
        let Some(meta) = self.get_agent_update(version, target)? else {
            return Ok(None);
        };
        let path = self.updates_dir.join(&meta.file_name);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        Ok(Some((meta, bytes)))
    }

    // ------------------------------------------------------------------------
    // Cross-Device Pooled Daily Screen-Time Ledger
    // ------------------------------------------------------------------------

    fn load_pool_row_locked(
        conn: &Connection,
        profile_id: &str,
        local_date: &str,
    ) -> Result<Option<ProfileDailyPool>, ServerError> {
        let row: Option<(i64, i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT used_seconds, banked_minutes, chore_bonus_minutes, parent_bonus_minutes, updated_at
                 FROM profile_daily_pool
                 WHERE profile_id = ?1 AND local_date = ?2",
                params![profile_id, local_date],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((used_secs, banked, chore_bonus, parent_bonus, updated_at)) = row else {
            return Ok(None);
        };
        let mut app_used_seconds = BTreeMap::new();
        let mut stmt = conn.prepare(
            "SELECT app_name, used_seconds FROM profile_daily_app_usage
             WHERE profile_id = ?1 AND local_date = ?2",
        )?;
        let rows = stmt.query_map(params![profile_id, local_date], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        for r in rows {
            let (name, secs) = r?;
            app_used_seconds.insert(name, secs.max(0) as u64);
        }
        Ok(Some(ProfileDailyPool {
            profile_id: profile_id.to_string(),
            local_date: local_date.to_string(),
            used_seconds: used_secs.max(0) as u64,
            banked_minutes: banked.max(0) as u32,
            chore_bonus_minutes: chore_bonus.max(0) as u32,
            parent_bonus_minutes: parent_bonus.max(0) as u32,
            updated_at: updated_at.max(0) as u64,
            app_used_seconds,
        }))
    }

    fn ensure_pool_row_locked(
        conn: &Connection,
        profile: &KidProfile,
        local_date: &str,
        now_epoch: u64,
    ) -> Result<ProfileDailyPool, ServerError> {
        if let Some(existing) = Self::load_pool_row_locked(conn, &profile.profile_id, local_date)? {
            return Ok(existing);
        }

        // Compute end-of-day rollover from the most recent prior day's pooled ledger row.
        let prior_row: Option<(String, i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT local_date, used_seconds, banked_minutes, chore_bonus_minutes, parent_bonus_minutes
                 FROM profile_daily_pool
                 WHERE profile_id = ?1 AND local_date < ?2
                 ORDER BY local_date DESC LIMIT 1",
                params![profile.profile_id, local_date],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let banked_minutes = if let Some((p_date_str, p_used, p_banked, p_chore, p_parent)) =
            prior_row
        {
            if let Ok(prior_date) = LocalDate::parse(&p_date_str) {
                let prior_state = BudgetState {
                    used_minutes: (p_used.max(0) as u64 / 60) as u32,
                    banked_minutes: p_banked.max(0) as u32,
                    chore_bonus_minutes: p_chore.max(0) as u32,
                    parent_bonus_minutes: p_parent.max(0) as u32,
                    emitted_warnings: Vec::new(),
                    completed_chores: BTreeMap::new(),
                };
                compute_end_of_day_rollover(profile, prior_date, &prior_state)
            } else {
                0
            }
        } else {
            0
        };

        conn.execute(
            "INSERT OR IGNORE INTO profile_daily_pool
             (profile_id, local_date, used_seconds, banked_minutes, chore_bonus_minutes, parent_bonus_minutes, updated_at)
             VALUES (?1, ?2, 0, ?3, 0, 0, ?4)",
            params![
                profile.profile_id,
                local_date,
                banked_minutes as i64,
                now_epoch as i64
            ],
        )?;

        Ok(Self::load_pool_row_locked(conn, &profile.profile_id, local_date)?
            .unwrap_or_else(|| ProfileDailyPool {
                profile_id: profile.profile_id.clone(),
                local_date: local_date.to_string(),
                used_seconds: 0,
                banked_minutes,
                chore_bonus_minutes: 0,
                parent_bonus_minutes: 0,
                updated_at: now_epoch,
                app_used_seconds: BTreeMap::new(),
            }))
    }

    /// Read-only lookup of a profile's pooled daily budget row for `local_date`.
    pub fn get_profile_daily_pool(
        &self,
        profile_id: &str,
        local_date: &str,
    ) -> Result<Option<ProfileDailyPool>, ServerError> {
        let conn = self.lock()?;
        Self::load_pool_row_locked(&conn, profile_id, local_date)
    }

    /// Ensure a pooled daily row exists for `(profile, local_date)` (computing rollover once) and return it.
    pub fn ensure_profile_daily_pool(
        &self,
        profile: &KidProfile,
        local_date: &str,
        now_epoch: u64,
    ) -> Result<ProfileDailyPool, ServerError> {
        let conn = self.lock()?;
        Self::ensure_pool_row_locked(&conn, profile, local_date, now_epoch)
    }

    /// Atomically deduplicate `report_id` and apply an agent's screen-time & per-app usage deltas
    /// to the shared cross-device pool. Returns `(updated_pool, applied_newly)`.
    pub fn apply_usage_delta(
        &self,
        profile: &KidProfile,
        local_date: &str,
        report_id: &str,
        delta_used_seconds: u64,
        app_usage_deltas: &BTreeMap<String, u64>,
        now_epoch: u64,
    ) -> Result<(ProfileDailyPool, bool), ServerError> {
        let conn = self.lock()?;
        let _ = Self::ensure_pool_row_locked(&conn, profile, local_date, now_epoch)?;

        let clean_report_id = report_id.trim();
        if !clean_report_id.is_empty() {
            let inserted = conn.execute(
                "INSERT OR IGNORE INTO usage_report_dedup (report_id, created_at) VALUES (?1, ?2)",
                params![clean_report_id, now_epoch as i64],
            )?;
            if inserted == 0 {
                let current =
                    Self::load_pool_row_locked(&conn, &profile.profile_id, local_date)?
                        .unwrap_or_default();
                return Ok((current, false));
            }
        }

        if delta_used_seconds > 0 {
            conn.execute(
                "UPDATE profile_daily_pool
                 SET used_seconds = used_seconds + ?3, updated_at = ?4
                 WHERE profile_id = ?1 AND local_date = ?2",
                params![
                    profile.profile_id,
                    local_date,
                    delta_used_seconds as i64,
                    now_epoch as i64
                ],
            )?;
        }

        for (app_name, &secs) in app_usage_deltas {
            if secs == 0 || app_name.trim().is_empty() {
                continue;
            }
            conn.execute(
                "INSERT INTO profile_daily_app_usage (profile_id, local_date, app_name, used_seconds)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(profile_id, local_date, app_name) DO UPDATE SET
                   used_seconds = profile_daily_app_usage.used_seconds + excluded.used_seconds",
                params![profile.profile_id, local_date, app_name, secs as i64],
            )?;
        }

        let updated = Self::load_pool_row_locked(&conn, &profile.profile_id, local_date)?
            .unwrap_or_default();
        Ok((updated, true))
    }

    /// Credit parent bonus or chore reward minutes **once** to the shared cross-device pool.
    pub fn add_profile_bonus_minutes(
        &self,
        profile: &KidProfile,
        local_date: &str,
        minutes: u32,
        is_chore: bool,
        now_epoch: u64,
    ) -> Result<ProfileDailyPool, ServerError> {
        let conn = self.lock()?;
        let _ = Self::ensure_pool_row_locked(&conn, profile, local_date, now_epoch)?;
        if minutes > 0 {
            let sql = if is_chore {
                "UPDATE profile_daily_pool
                 SET chore_bonus_minutes = chore_bonus_minutes + ?3, updated_at = ?4
                 WHERE profile_id = ?1 AND local_date = ?2"
            } else {
                "UPDATE profile_daily_pool
                 SET parent_bonus_minutes = parent_bonus_minutes + ?3, updated_at = ?4
                 WHERE profile_id = ?1 AND local_date = ?2"
            };
            conn.execute(
                sql,
                params![
                    profile.profile_id,
                    local_date,
                    minutes as i64,
                    now_epoch as i64
                ],
            )?;
        }
        Ok(Self::load_pool_row_locked(&conn, &profile.profile_id, local_date)?.unwrap_or_default())
    }

    /// List daily cross-device pooled ledger rows for `profile_id` within `[start_date, end_date]` (inclusive),
    /// ordered chronologically by `local_date ASC`.
    pub fn list_profile_daily_pools_in_range(
        &self,
        profile_id: &str,
        start_date: &str,
        end_date: &str,
    ) -> Result<Vec<ProfileDailyPool>, ServerError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT local_date FROM profile_daily_pool
             WHERE profile_id = ?1 AND local_date >= ?2 AND local_date <= ?3
             ORDER BY local_date ASC",
        )?;
        let dates: Vec<String> = stmt
            .query_map(params![profile_id, start_date, end_date], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::new();
        for d in dates {
            if let Some(pool) = Self::load_pool_row_locked(&conn, profile_id, &d)? {
                out.push(pool);
            }
        }
        Ok(out)
    }

    /// Retrieve the UTC epoch timestamp when the last Weekly Family Digest was dispatched.
    pub fn get_last_weekly_digest_epoch(&self) -> Result<Option<u64>, ServerError> {
        match self.get_kv(KEY_LAST_WEEKLY_DIGEST_EPOCH)? {
            Some(bytes) => {
                let s = String::from_utf8_lossy(&bytes);
                Ok(s.trim().parse::<u64>().ok())
            }
            None => Ok(None),
        }
    }

    /// Persist the UTC epoch timestamp when a Weekly Family Digest was dispatched.
    pub fn set_last_weekly_digest_epoch(&self, epoch: u64) -> Result<(), ServerError> {
        self.put_kv(KEY_LAST_WEEKLY_DIGEST_EPOCH, epoch.to_string().as_bytes(), epoch)
    }

    // ------------------------------------------------------------------------
    // Encrypted Policy & State Backup Export / Import
    // ------------------------------------------------------------------------

    /// Export policy, rules, DNS config, offline TOTP secret, and discovered accounts into a
    /// ChaCha20-Poly1305 encrypted backup bundle (using an Argon2id-derived passphrase key when
    /// `passphrase` is provided, or the server's `MasterKey` otherwise).
    pub fn export_encrypted_backup(
        &self,
        passphrase: Option<&str>,
        now_epoch: u64,
    ) -> Result<EncryptedBackupBundle, ServerError> {
        let (policy, policy_revision_id) = self
            .load_policy()?
            .ok_or_else(|| ServerError::Internal("No policy present to export".to_string()))?;
        let rules_toml = self.load_rules_toml()?.unwrap_or_default();
        let dns_config = self.load_dns_config()?.unwrap_or_default();
        let offline_totp_secret = self.load_offline_totp_secret()?;
        let discovered_accounts = self.list_discovered_accounts(None, false)?;

        let mut payload = BackupPayload {
            schema_version: 1,
            exported_at_epoch: now_epoch,
            policy_revision_id,
            policy,
            rules_toml,
            dns_config,
            offline_totp_secret,
            discovered_accounts,
            payload_sha256: String::new(),
        };
        let canonical = serde_json::to_vec(&payload)?;
        payload.payload_sha256 = sha256_hex(&canonical);
        let plaintext = serde_json::to_vec(&payload)?;

        let clean_pass = passphrase.map(str::trim).filter(|s| !s.is_empty());
        let (kdf, kdf_salt_hex, envelope) = if let Some(pass) = clean_pass {
            if pass.len() < 8 {
                return Err(ServerError::BadRequest(
                    "Backup passphrase must be at least 8 characters".to_string(),
                ));
            }
            let mut salt = [0u8; 16];
            SystemRandom::new()
                .fill(&mut salt)
                .map_err(|_| ServerError::Crypto("CSPRNG failure".to_string()))?;
            let derived = derive_backup_key_argon2id(pass, &salt)?;
            let env = derived
                .seal_bytes(AAD_BACKUP, &plaintext)
                .map_err(ServerError::Crypto)?;
            ("argon2id".to_string(), Some(hex::encode(salt)), env)
        } else {
            let env = self
                .master_key
                .seal_bytes(AAD_BACKUP, &plaintext)
                .map_err(ServerError::Crypto)?;
            ("master_key".to_string(), None, env)
        };

        Ok(EncryptedBackupBundle {
            format: BACKUP_FORMAT_V1.to_string(),
            kdf,
            kdf_salt_hex,
            envelope,
        })
    }

    /// Decrypt, integrity-check, validate Windows safety invariants, and restore an
    /// `EncryptedBackupBundle` into `ServerStore`.
    pub fn import_encrypted_backup(
        &self,
        bundle: &EncryptedBackupBundle,
        passphrase: Option<&str>,
        now_epoch: u64,
    ) -> Result<BackupPayload, ServerError> {
        if bundle.format != BACKUP_FORMAT_V1 {
            return Err(ServerError::BadRequest(format!(
                "Unsupported backup format '{}'",
                bundle.format
            )));
        }

        let plaintext = match bundle.kdf.as_str() {
            "argon2id" => {
                let pass = passphrase
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ServerError::BadRequest(
                            "Passphrase required to decrypt passphrase-protected backup"
                                .to_string(),
                        )
                    })?;
                let salt_hex = bundle.kdf_salt_hex.as_deref().ok_or_else(|| {
                    ServerError::BadRequest("Missing kdf_salt_hex in backup bundle".to_string())
                })?;
                let salt = hex::decode(salt_hex.trim()).map_err(|e| {
                    ServerError::BadRequest(format!("Invalid kdf_salt_hex: {}", e))
                })?;
                let derived = derive_backup_key_argon2id(pass, &salt)?;
                derived
                    .open_bytes(AAD_BACKUP, &bundle.envelope)
                    .map_err(|_| {
                        ServerError::Unauthorized(
                            "Backup decryption failed (wrong passphrase or tampered bundle)"
                                .to_string(),
                        )
                    })?
            }
            "master_key" => self
                .master_key
                .open_bytes(AAD_BACKUP, &bundle.envelope)
                .map_err(|_| {
                    ServerError::Unauthorized(
                        "Backup decryption failed under server master key".to_string(),
                    )
                })?,
            other => {
                return Err(ServerError::BadRequest(format!(
                    "Unsupported backup KDF '{}'",
                    other
                )));
            }
        };

        let payload: BackupPayload = serde_json::from_slice(&plaintext).map_err(|e| {
            ServerError::BadRequest(format!("Corrupted backup payload JSON: {}", e))
        })?;

        // Verify payload SHA-256 digest before restoring anything.
        let mut verify_copy = payload.clone();
        verify_copy.payload_sha256 = String::new();
        let recomputed = sha256_hex(&serde_json::to_vec(&verify_copy)?);
        if recomputed != payload.payload_sha256 {
            return Err(ServerError::BadRequest(
                "Backup payload SHA-256 integrity verification failed".to_string(),
            ));
        }

        // Validate Windows admin exemption invariants & rules syntax before mutating DB.
        payload.policy.validate()?;
        if !payload.rules_toml.trim().is_empty() {
            let _ = RulesDocument::from_toml_str(&payload.rules_toml)?;
        }

        self.save_policy(&payload.policy, &payload.policy_revision_id, now_epoch)?;
        if !payload.rules_toml.trim().is_empty() {
            self.save_rules_toml(&payload.rules_toml, now_epoch)?;
        }
        self.save_dns_config(&payload.dns_config, now_epoch)?;
        if let Some(ref secret) = payload.offline_totp_secret {
            self.save_offline_totp_secret(secret, now_epoch)?;
        }
        for acct in &payload.discovered_accounts {
            self.upsert_discovered_account(acct)?;
        }

        Ok(payload)
    }
}

fn derive_backup_key_argon2id(passphrase: &str, salt: &[u8]) -> Result<MasterKey, ServerError> {
    let mut out = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| ServerError::Crypto(format!("Argon2id backup KDF failed: {}", e)))?;
    Ok(MasterKey::from_raw_bytes(out, MasterKeySource::Memory))
}

fn table_columns(conn: &Connection, table: &str) -> Vec<(String, i64)> {
    let mut cols = Vec::new();
    if let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({})", table)) {
        if let Ok(mut rows) = stmt.query([]) {
            while let Ok(Some(row)) = rows.next() {
                if let (Ok(name), Ok(pk)) = (row.get::<_, String>(1), row.get::<_, i64>(5)) {
                    cols.push((name, pk));
                }
            }
        }
    }
    cols
}

fn tuple_to_discovered_account(
    t: (
        String,
        String,
        String,
        String,
        i64,
        String,
        Option<String>,
        i64,
        Option<String>,
    ),
) -> Result<DiscoveredAccountRecord, ServerError> {
    let group_sids: Vec<String> = serde_json::from_str(&t.5).unwrap_or_default();
    Ok(DiscoveredAccountRecord {
        machine_id: t.0,
        os_user_id: t.1,
        username: t.2,
        display_name: t.3,
        is_admin: t.4 != 0,
        group_sids,
        bound_profile_id: t.6,
        last_seen_epoch: t.7.max(0) as u64,
        os_family: t.8.as_deref().and_then(OsFamily::from_str_lossy),
    })
}

fn sanitize_version_filename(version: &str) -> Result<String, ServerError> {
    let clean: String = version
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() || clean.len() > 64 || clean.contains("..") {
        return Err(ServerError::BadRequest(format!(
            "Invalid agent update version '{}'",
            version
        )));
    }
    Ok(clean)
}

fn tuple_to_machine(
    t: (
        String,
        String,
        String,
        String,
        Option<String>,
        i64,
        i64,
        i64,
        Option<String>,
        Option<String>,
    ),
) -> MachineRecord {
    MachineRecord {
        machine_id: t.0,
        group_id: t.1,
        cert_sha256: t.2,
        agent_version: t.3,
        active_revision_id: t.4,
        last_seen_epoch: t.5.max(0) as u64,
        online: t.6 != 0,
        offline_alerted: t.7 != 0,
        os_family: t.8.as_deref().and_then(OsFamily::from_str_lossy),
        arch: t.9.filter(|s| !s.trim().is_empty()),
    }
}

fn snapshot_aad(alert_id: &str) -> String {
    format!("tetherguard:server:snapshot:v1:{}", alert_id)
}

fn sanitize_snapshot_filename(alert_id: &str) -> Result<String, ServerError> {
    let clean: String = alert_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean.is_empty() || clean.len() > 128 {
        return Err(ServerError::BadRequest(format!(
            "Invalid snapshot alert_id '{}'",
            alert_id
        )));
    }
    Ok(clean)
}

fn compute_audit_hash(
    ts_epoch: u64,
    actor_parent_id: &str,
    actor_name: &str,
    action: &str,
    target: &str,
    detail_str: &str,
    prev_hash: &str,
) -> String {
    let preimage = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        ts_epoch, actor_parent_id, actor_name, action, target, detail_str, prev_hash
    );
    sha256_hex(preimage.as_bytes())
}

pub fn severity_to_str(sev: Severity) -> &'static str {
    match sev {
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

pub fn str_to_severity(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        _ => Severity::Low,
    }
}
