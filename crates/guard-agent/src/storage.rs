use crate::config::DnsProxyConfig;
use crate::error::AgentError;
pub use guard_policy::OutboxEvent;
use guard_policy::{
    BudgetState, PolicyDocument, RulesDocument, SignedAllowInstallsToken,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tether_core::{EncryptedEnvelope, MasterKey};

const AAD_KV: &[u8] = b"tetherguard:agent:kv:v1";
const AAD_ROLLBACK: &[u8] = b"tetherguard:agent:rollback:v1";
const AAD_TOKEN: &[u8] = b"tetherguard:agent:install_token:v1";
const AAD_OUTBOX: &[u8] = b"tetherguard:agent:outbox:v1";

const KEY_POLICY_JSON: &str = "policy_json";
const KEY_RULES_TOML: &str = "rules_toml";
const KEY_DNS_CONFIG: &str = "dns_config_json";
const KEY_TOTP_SECRET: &str = "offline_totp_secret";
const KEY_TOTP_LAST_STEP: &str = "offline_totp_last_step";
const KEY_PARENT_PUBKEY: &str = "parent_signing_pubkey_hex";
const KEY_ACTIVE_REVISION: &str = "active_revision_id";
const KEY_LAST_TICK_STATE: &str = "last_tick_state_json";
const KEY_CACHED_SERVER_IPS: &str = "cached_server_ips_json";

/// A persisted rollback snapshot armed by the Dead-Man's Switch prior to applying a pushed update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackSnapshot {
    pub revision_id: String,
    pub armed_at_epoch: u64,
    pub deadline_epoch: u64,
    pub previous_policy: PolicyDocument,
    pub previous_dns_config: DnsProxyConfig,
}

/// Encrypted offline SQLite store (WAL mode) for `guard-agent`.
#[derive(Clone)]
pub struct AgentStore {
    conn: Arc<Mutex<Connection>>,
    master_key: MasterKey,
}

impl AgentStore {
    /// Open (or create) an encrypted WAL-mode SQLite database at `db_path`.
    pub fn open(db_path: &Path, master_key: MasterKey) -> Result<Self, AgentError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key,
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Open an in-memory SQLite store (for deterministic unit/integration testing).
    pub fn open_in_memory(master_key: MasterKey) -> Result<Self, AgentError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key,
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        
        // Migrate old 'sid' column to 'os_user_id' if present
        let mut has_sid_budgets = false;
        if let Ok(mut stmt) = conn.prepare("PRAGMA table_info(daily_budgets)") {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(row)) = rows.next() {
                    if let Ok(name) = row.get::<_, String>(1) {
                        if name == "sid" {
                            has_sid_budgets = true;
                            break;
                        }
                    }
                }
            }
        }
        if has_sid_budgets {
            let _ = conn.execute("ALTER TABLE daily_budgets RENAME COLUMN sid TO os_user_id", []);
        }

        let mut has_sid_app = false;
        if let Ok(mut stmt) = conn.prepare("PRAGMA table_info(daily_app_usage)") {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(row)) = rows.next() {
                    if let Ok(name) = row.get::<_, String>(1) {
                        if name == "sid" {
                            has_sid_app = true;
                            break;
                        }
                    }
                }
            }
        }
        if has_sid_app {
            let _ = conn.execute("ALTER TABLE daily_app_usage RENAME COLUMN sid TO os_user_id", []);
        }

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS kv_state (
                key TEXT PRIMARY KEY,
                value_enc TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rollback_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                revision_id TEXT NOT NULL,
                armed_at_epoch INTEGER NOT NULL,
                deadline_epoch INTEGER NOT NULL,
                prev_policy_enc TEXT NOT NULL,
                prev_dns_enc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS daily_budgets (
                os_user_id TEXT NOT NULL,
                local_date TEXT NOT NULL,
                used_seconds INTEGER NOT NULL DEFAULT 0,
                banked_minutes INTEGER NOT NULL DEFAULT 0,
                chore_bonus_minutes INTEGER NOT NULL DEFAULT 0,
                parent_bonus_minutes INTEGER NOT NULL DEFAULT 0,
                emitted_warnings_json TEXT NOT NULL DEFAULT '[]',
                completed_chores_json TEXT NOT NULL DEFAULT '{}',
                PRIMARY KEY (os_user_id, local_date)
            );

            CREATE TABLE IF NOT EXISTS daily_app_usage (
                os_user_id TEXT NOT NULL,
                local_date TEXT NOT NULL,
                app_name TEXT NOT NULL,
                used_seconds INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (os_user_id, local_date, app_name)
            );

            CREATE TABLE IF NOT EXISTS install_tokens (
                token_id TEXT PRIMARY KEY,
                profile_id TEXT NOT NULL,
                expires_at_epoch INTEGER NOT NULL,
                token_enc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS telemetry_outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at_epoch INTEGER NOT NULL,
                event_kind TEXT NOT NULL,
                payload_enc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_pool_deltas (
                profile_id TEXT NOT NULL,
                os_user_id TEXT NOT NULL,
                local_date TEXT NOT NULL,
                delta_used_seconds INTEGER NOT NULL DEFAULT 0,
                app_deltas_json TEXT NOT NULL DEFAULT '{}',
                report_id TEXT NOT NULL,
                PRIMARY KEY (profile_id, os_user_id, local_date)
            );
            ",
        )?;
        Ok(())
    }

    fn seal_string(&self, aad: &[u8], plaintext: &str) -> Result<String, AgentError> {
        let env = self
            .master_key
            .seal_bytes(aad, plaintext.as_bytes())
            .map_err(AgentError::Crypto)?;
        Ok(serde_json::to_string(&env)?)
    }

    fn open_string(&self, aad: &[u8], sealed_json: &str) -> Result<String, AgentError> {
        let env: EncryptedEnvelope = serde_json::from_str(sealed_json)?;
        let raw = self
            .master_key
            .open_bytes(aad, &env)
            .map_err(AgentError::Crypto)?;
        String::from_utf8(raw).map_err(|e| AgentError::Crypto(format!("invalid UTF-8: {}", e)))
    }

    fn put_kv(&self, key: &str, plaintext: &str, now_epoch: u64) -> Result<(), AgentError> {
        let sealed = self.seal_string(AAD_KV, plaintext)?;
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO kv_state (key, value_enc, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at",
            params![key, sealed, now_epoch as i64],
        )?;
        Ok(())
    }

    fn get_kv(&self, key: &str) -> Result<Option<String>, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let sealed: Option<String> = conn
            .query_row(
                "SELECT value_enc FROM kv_state WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        match sealed {
            Some(s) => Ok(Some(self.open_string(AAD_KV, &s)?)),
            None => Ok(None),
        }
    }

    pub fn save_policy(&self, policy: &PolicyDocument, now_epoch: u64) -> Result<(), AgentError> {
        policy.validate()?;
        let json = serde_json::to_string(policy)?;
        self.put_kv(KEY_POLICY_JSON, &json, now_epoch)
    }

    pub fn load_policy(&self) -> Result<Option<PolicyDocument>, AgentError> {
        match self.get_kv(KEY_POLICY_JSON)? {
            Some(json) => Ok(Some(PolicyDocument::from_json_str(&json)?)),
            None => Ok(None),
        }
    }

    pub fn save_rules_toml(&self, rules_toml: &str, now_epoch: u64) -> Result<(), AgentError> {
        let _ = RulesDocument::from_toml_str(rules_toml)?;
        self.put_kv(KEY_RULES_TOML, rules_toml, now_epoch)
    }

    pub fn load_rules(&self) -> Result<Option<RulesDocument>, AgentError> {
        match self.get_kv(KEY_RULES_TOML)? {
            Some(raw) => Ok(Some(RulesDocument::from_toml_str(&raw)?)),
            None => Ok(None),
        }
    }

    pub fn save_dns_config(
        &self,
        dns_cfg: &DnsProxyConfig,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        let json = serde_json::to_string(dns_cfg)?;
        self.put_kv(KEY_DNS_CONFIG, &json, now_epoch)
    }

    pub fn load_dns_config(&self) -> Result<Option<DnsProxyConfig>, AgentError> {
        match self.get_kv(KEY_DNS_CONFIG)? {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    pub fn save_active_revision_id(
        &self,
        revision_id: &str,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        self.put_kv(KEY_ACTIVE_REVISION, revision_id, now_epoch)
    }

    pub fn load_active_revision_id(&self) -> Result<Option<String>, AgentError> {
        self.get_kv(KEY_ACTIVE_REVISION)
    }

    pub fn save_parent_signing_pubkey_hex(
        &self,
        pubkey_hex: &str,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        self.put_kv(KEY_PARENT_PUBKEY, pubkey_hex.trim(), now_epoch)
    }

    pub fn load_parent_signing_pubkey_hex(&self) -> Result<Option<String>, AgentError> {
        self.get_kv(KEY_PARENT_PUBKEY)
    }

    pub fn save_offline_totp_secret(
        &self,
        secret_base32: &str,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        self.put_kv(KEY_TOTP_SECRET, secret_base32.trim(), now_epoch)
    }

    pub fn load_offline_totp_secret(&self) -> Result<Option<String>, AgentError> {
        self.get_kv(KEY_TOTP_SECRET)
    }

    pub fn save_totp_last_used_step(
        &self,
        step: u64,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        self.put_kv(KEY_TOTP_LAST_STEP, &step.to_string(), now_epoch)
    }

    pub fn load_totp_last_used_step(&self) -> Result<Option<u64>, AgentError> {
        match self.get_kv(KEY_TOTP_LAST_STEP)? {
            Some(raw) => Ok(raw.trim().parse::<u64>().ok()),
            None => Ok(None),
        }
    }

    pub fn save_cached_server_ips(
        &self,
        map: &BTreeMap<String, Vec<String>>,
        now_epoch: u64,
    ) -> Result<(), AgentError> {
        let json = serde_json::to_string(map)?;
        self.put_kv(KEY_CACHED_SERVER_IPS, &json, now_epoch)
    }

    pub fn load_cached_server_ips(&self) -> Result<BTreeMap<String, Vec<String>>, AgentError> {
        match self.get_kv(KEY_CACHED_SERVER_IPS)? {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(BTreeMap::new()),
        }
    }

    pub fn save_last_tick_state(
        &self,
        now_epoch: u64,
        uptime_secs: u64,
    ) -> Result<(), AgentError> {
        let json = serde_json::json!({
            "epoch": now_epoch,
            "uptime_secs": uptime_secs,
        })
        .to_string();
        self.put_kv(KEY_LAST_TICK_STATE, &json, now_epoch)
    }

    pub fn load_last_tick_state(&self) -> Result<Option<(u64, u64)>, AgentError> {
        match self.get_kv(KEY_LAST_TICK_STATE)? {
            Some(raw) => {
                let parsed: serde_json::Value = serde_json::from_str(&raw)?;
                let epoch = parsed.get("epoch").and_then(|v| v.as_u64());
                let uptime = parsed.get("uptime_secs").and_then(|v| v.as_u64());
                match (epoch, uptime) {
                    (Some(e), Some(u)) => Ok(Some((e, u))),
                    _ => Ok(None),
                }
            }
            None => Ok(None),
        }
    }

    // ------------------------------------------------------------------------
    // Dead-Man's Switch Rollback Snapshot
    // ------------------------------------------------------------------------

    pub fn arm_rollback_snapshot(
        &self,
        revision_id: &str,
        armed_at_epoch: u64,
        deadline_epoch: u64,
        previous_policy: &PolicyDocument,
        previous_dns: &DnsProxyConfig,
    ) -> Result<(), AgentError> {
        let pol_enc = self.seal_string(AAD_ROLLBACK, &serde_json::to_string(previous_policy)?)?;
        let dns_enc = self.seal_string(AAD_ROLLBACK, &serde_json::to_string(previous_dns)?)?;
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO rollback_state (id, revision_id, armed_at_epoch, deadline_epoch, prev_policy_enc, prev_dns_enc)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               revision_id = excluded.revision_id,
               armed_at_epoch = excluded.armed_at_epoch,
               deadline_epoch = excluded.deadline_epoch,
               prev_policy_enc = excluded.prev_policy_enc,
               prev_dns_enc = excluded.prev_dns_enc",
            params![
                revision_id,
                armed_at_epoch as i64,
                deadline_epoch as i64,
                pol_enc,
                dns_enc
            ],
        )?;
        Ok(())
    }

    pub fn load_rollback_snapshot(&self) -> Result<Option<RollbackSnapshot>, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let row: Option<(String, i64, i64, String, String)> = conn
            .query_row(
                "SELECT revision_id, armed_at_epoch, deadline_epoch, prev_policy_enc, prev_dns_enc
                 FROM rollback_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        match row {
            Some((revision_id, armed_at, deadline, pol_enc, dns_enc)) => {
                let pol_json = self.open_string(AAD_ROLLBACK, &pol_enc)?;
                let dns_json = self.open_string(AAD_ROLLBACK, &dns_enc)?;
                Ok(Some(RollbackSnapshot {
                    revision_id,
                    armed_at_epoch: armed_at.max(0) as u64,
                    deadline_epoch: deadline.max(0) as u64,
                    previous_policy: PolicyDocument::from_json_str(&pol_json)?,
                    previous_dns_config: serde_json::from_str(&dns_json)?,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn clear_rollback_snapshot(&self) -> Result<(), AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute("DELETE FROM rollback_state WHERE id = 1", [])?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Daily Per-SID Screen-Time & Per-App Usage Ledger
    // ------------------------------------------------------------------------

    pub fn load_budget_state(
        &self,
        sid: &str,
        local_date: &str,
    ) -> Result<(BudgetState, u64), AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let row: Option<(i64, i64, i64, i64, String, String)> = conn
            .query_row(
                "SELECT used_seconds, banked_minutes, chore_bonus_minutes, parent_bonus_minutes,
                        emitted_warnings_json, completed_chores_json
                 FROM daily_budgets WHERE os_user_id = ?1 AND local_date = ?2",
                params![sid, local_date],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;

        match row {
            Some((used_secs, banked, chore_bonus, parent_bonus, warns_json, chores_json)) => {
                let used_seconds = used_secs.max(0) as u64;
                let emitted_warnings: Vec<u32> = serde_json::from_str(&warns_json)?;
                let completed_chores: BTreeMap<String, u32> = serde_json::from_str(&chores_json)?;
                Ok((
                    BudgetState {
                        used_minutes: (used_seconds / 60) as u32,
                        banked_minutes: banked.max(0) as u32,
                        chore_bonus_minutes: chore_bonus.max(0) as u32,
                        parent_bonus_minutes: parent_bonus.max(0) as u32,
                        emitted_warnings,
                        completed_chores,
                    },
                    used_seconds,
                ))
            }
            None => Ok((BudgetState::default(), 0)),
        }
    }

    pub fn save_budget_state(
        &self,
        sid: &str,
        local_date: &str,
        state: &BudgetState,
        used_seconds: u64,
    ) -> Result<(), AgentError> {
        let warns_json = serde_json::to_string(&state.emitted_warnings)?;
        let chores_json = serde_json::to_string(&state.completed_chores)?;
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO daily_budgets
               (os_user_id, local_date, used_seconds, banked_minutes, chore_bonus_minutes, parent_bonus_minutes,
                emitted_warnings_json, completed_chores_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(os_user_id, local_date) DO UPDATE SET
               used_seconds = excluded.used_seconds,
               banked_minutes = excluded.banked_minutes,
               chore_bonus_minutes = excluded.chore_bonus_minutes,
               parent_bonus_minutes = excluded.parent_bonus_minutes,
               emitted_warnings_json = excluded.emitted_warnings_json,
               completed_chores_json = excluded.completed_chores_json",
            params![
                sid,
                local_date,
                used_seconds as i64,
                state.banked_minutes as i64,
                state.chore_bonus_minutes as i64,
                state.parent_bonus_minutes as i64,
                warns_json,
                chores_json
            ],
        )?;
        Ok(())
    }

    pub fn add_app_usage_seconds(
        &self,
        sid: &str,
        local_date: &str,
        app_name: &str,
        delta_seconds: u64,
    ) -> Result<u64, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO daily_app_usage (os_user_id, local_date, app_name, used_seconds)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(os_user_id, local_date, app_name) DO UPDATE SET
               used_seconds = daily_app_usage.used_seconds + excluded.used_seconds",
            params![sid, local_date, app_name, delta_seconds as i64],
        )?;
        let total: i64 = conn.query_row(
            "SELECT used_seconds FROM daily_app_usage WHERE os_user_id = ?1 AND local_date = ?2 AND app_name = ?3",
            params![sid, local_date, app_name],
            |r| r.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    pub fn get_app_usage_minutes(
        &self,
        sid: &str,
        local_date: &str,
        app_name: &str,
    ) -> Result<u32, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let secs: Option<i64> = conn
            .query_row(
                "SELECT used_seconds FROM daily_app_usage WHERE os_user_id = ?1 AND local_date = ?2 AND app_name = ?3",
                params![sid, local_date, app_name],
                |r| r.get(0),
            )
            .optional()?;
        Ok((secs.unwrap_or(0).max(0) as u64 / 60) as u32)
    }

    /// Reconcile a local `daily_app_usage` counter up to at least `min_seconds` (from server pool sync).
    pub fn ensure_min_app_usage_seconds(
        &self,
        sid: &str,
        local_date: &str,
        app_name: &str,
        min_seconds: u64,
    ) -> Result<(), AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO daily_app_usage (os_user_id, local_date, app_name, used_seconds)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(os_user_id, local_date, app_name) DO UPDATE SET
               used_seconds = MAX(daily_app_usage.used_seconds, excluded.used_seconds)",
            params![sid, local_date, app_name, min_seconds as i64],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Unsynced Cross-Device Pool Usage Deltas (Offline-Resilient)
    // ------------------------------------------------------------------------

    pub fn add_pending_pool_delta(
        &self,
        profile_id: &str,
        os_user_id: &str,
        local_date: &str,
        delta_used_seconds: u64,
        app_delta: Option<(&str, u64)>,
        new_report_id: &str,
    ) -> Result<(), AgentError> {
        if delta_used_seconds == 0 && app_delta.is_none_or(|(_, s)| s == 0) {
            return Ok(());
        }
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let existing: Option<(i64, String, String)> = conn
            .query_row(
                "SELECT delta_used_seconds, app_deltas_json, report_id
                 FROM pending_pool_deltas
                 WHERE profile_id = ?1 AND os_user_id = ?2 AND local_date = ?3",
                params![profile_id, os_user_id, local_date],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (mut total_secs, mut apps, report_id) = match existing {
            Some((secs, apps_json, rid)) => {
                let map: BTreeMap<String, u64> =
                    serde_json::from_str(&apps_json).unwrap_or_default();
                (secs.max(0) as u64, map, rid)
            }
            None => (0u64, BTreeMap::new(), new_report_id.to_string()),
        };

        total_secs = total_secs.saturating_add(delta_used_seconds);
        if let Some((app_name, app_secs)) = app_delta {
            if app_secs > 0 && !app_name.trim().is_empty() {
                let entry = apps.entry(app_name.to_string()).or_insert(0);
                *entry = entry.saturating_add(app_secs);
            }
        }
        let apps_json = serde_json::to_string(&apps)?;
        conn.execute(
            "INSERT INTO pending_pool_deltas
               (profile_id, os_user_id, local_date, delta_used_seconds, app_deltas_json, report_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(profile_id, os_user_id, local_date) DO UPDATE SET
               delta_used_seconds = excluded.delta_used_seconds,
               app_deltas_json = excluded.app_deltas_json,
               report_id = excluded.report_id",
            params![
                profile_id,
                os_user_id,
                local_date,
                total_secs as i64,
                apps_json,
                report_id
            ],
        )?;
        Ok(())
    }

    pub fn take_pending_pool_deltas(
        &self,
    ) -> Result<Vec<(String, String, String, u64, BTreeMap<String, u64>, String)>, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT profile_id, os_user_id, local_date, delta_used_seconds, app_deltas_json, report_id
             FROM pending_pool_deltas",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (pid, sid, date, secs, apps_json, rid) = row?;
            let apps: BTreeMap<String, u64> =
                serde_json::from_str(&apps_json).unwrap_or_default();
            if secs > 0 || !apps.is_empty() {
                out.push((pid, sid, date, secs.max(0) as u64, apps, rid));
            }
        }
        if !out.is_empty() {
            conn.execute("DELETE FROM pending_pool_deltas", [])?;
        }
        Ok(out)
    }

    /// Return the most recent prior day's `(local_date, BudgetState)` before `before_date` for rollover calculation.
    pub fn load_latest_prior_budget(
        &self,
        sid: &str,
        before_date: &str,
    ) -> Result<Option<(String, BudgetState)>, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let row: Option<(String, i64, i64, i64, i64, String, String)> = conn
            .query_row(
                "SELECT local_date, used_seconds, banked_minutes, chore_bonus_minutes,
                        parent_bonus_minutes, emitted_warnings_json, completed_chores_json
                 FROM daily_budgets
                 WHERE os_user_id = ?1 AND local_date < ?2
                 ORDER BY local_date DESC LIMIT 1",
                params![sid, before_date],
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
        match row {
            Some((date, used_secs, banked, chore_bonus, parent_bonus, warns_json, chores_json)) => {
                Ok(Some((
                    date,
                    BudgetState {
                        used_minutes: (used_secs.max(0) as u64 / 60) as u32,
                        banked_minutes: banked.max(0) as u32,
                        chore_bonus_minutes: chore_bonus.max(0) as u32,
                        parent_bonus_minutes: parent_bonus.max(0) as u32,
                        emitted_warnings: serde_json::from_str(&warns_json)?,
                        completed_chores: serde_json::from_str(&chores_json)?,
                    },
                )))
            }
            None => Ok(None),
        }
    }

    // ------------------------------------------------------------------------
    // Cached Signed AllowInstalls Tokens
    // ------------------------------------------------------------------------

    pub fn store_install_token(
        &self,
        token_id: &str,
        profile_id: &str,
        expires_at_epoch: u64,
        token: &SignedAllowInstallsToken,
    ) -> Result<(), AgentError> {
        let enc = self.seal_string(AAD_TOKEN, &serde_json::to_string(token)?)?;
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO install_tokens (token_id, profile_id, expires_at_epoch, token_enc)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(token_id) DO UPDATE SET
               profile_id = excluded.profile_id,
               expires_at_epoch = excluded.expires_at_epoch,
               token_enc = excluded.token_enc",
            params![token_id, profile_id, expires_at_epoch as i64, enc],
        )?;
        Ok(())
    }

    pub fn load_active_install_tokens(
        &self,
        profile_id: &str,
        now_epoch: u64,
    ) -> Result<Vec<SignedAllowInstallsToken>, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "DELETE FROM install_tokens WHERE expires_at_epoch < ?1",
            params![now_epoch as i64],
        )?;
        let mut stmt = conn.prepare(
            "SELECT token_enc FROM install_tokens
             WHERE profile_id = ?1 AND expires_at_epoch >= ?2",
        )?;
        let rows = stmt.query_map(params![profile_id, now_epoch as i64], |r| {
            r.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for row in rows {
            let enc = row?;
            let json = self.open_string(AAD_TOKEN, &enc)?;
            out.push(serde_json::from_str(&json)?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------
    // Offline Telemetry & Alert Outbox Queue
    // ------------------------------------------------------------------------

    /// Maximum number of encrypted outbox rows retained locally to prevent unbounded growth.
    pub const MAX_OUTBOX_ROWS: usize = 5_000;

    pub fn enqueue_outbox(
        &self,
        created_at_epoch: u64,
        event_kind: &str,
        payload: &serde_json::Value,
    ) -> Result<i64, AgentError> {
        let enc = self.seal_string(AAD_OUTBOX, &serde_json::to_string(payload)?)?;
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO telemetry_outbox (created_at_epoch, event_kind, payload_enc)
             VALUES (?1, ?2, ?3)",
            params![created_at_epoch as i64, event_kind, enc],
        )?;
        let row_id = conn.last_insert_rowid();
        let _ = conn.execute(
            "DELETE FROM telemetry_outbox
             WHERE id IN (
                 SELECT id FROM telemetry_outbox
                 ORDER BY id ASC
                 LIMIT MAX(0, (SELECT COUNT(*) FROM telemetry_outbox) - ?1)
             )",
            params![Self::MAX_OUTBOX_ROWS as i64],
        );
        Ok(row_id)
    }

    pub fn peek_outbox(&self, limit: usize) -> Result<Vec<OutboxEvent>, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, created_at_epoch, event_kind, payload_enc
             FROM telemetry_outbox ORDER BY id ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts, kind, enc) = row?;
            let json = self.open_string(AAD_OUTBOX, &enc)?;
            out.push(OutboxEvent {
                id,
                created_at_epoch: ts.max(0) as u64,
                event_kind: kind,
                payload_json: serde_json::from_str(&json)?,
            });
        }
        Ok(out)
    }

    pub fn ack_outbox_through(&self, up_to_id: i64) -> Result<usize, AgentError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let deleted = conn.execute(
            "DELETE FROM telemetry_outbox WHERE id <= ?1",
            params![up_to_id],
        )?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sqlite_store_encrypts_at_rest_and_roundtrips_outbox_and_budgets() {
        let key = MasterKey::from_raw_bytes(
            [7u8; 32],
            tether_core::MasterKeySource::EnvVar("TEST".to_string()),
        );
        let store = AgentStore::open_in_memory(key).unwrap();

        let id1 = store
            .enqueue_outbox(1_760_000_001, "Alert", &json!({"secret_text": "s3lf h4rm"}))
            .unwrap();
        let id2 = store
            .enqueue_outbox(1_760_000_002, "AppBlocked", &json!({"exe": "brave.exe"}))
            .unwrap();
        assert!(id2 > id1);

        let batch = store.peek_outbox(10).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].event_kind, "Alert");
        assert_eq!(batch[1].payload_json["exe"], "brave.exe");

        assert_eq!(store.ack_outbox_through(id1).unwrap(), 1);
        assert_eq!(store.peek_outbox(10).unwrap().len(), 1);

        let mut b = BudgetState::default();
        b.banked_minutes = 30;
        b.emitted_warnings.push(15);
        store
            .save_budget_state("S-1-5-21-1-2-3-1005", "2026-12-24", &b, 900)
            .unwrap();
        let (loaded, secs) = store
            .load_budget_state("S-1-5-21-1-2-3-1005", "2026-12-24")
            .unwrap();
        assert_eq!(secs, 900);
        assert_eq!(loaded.used_minutes, 15);
        assert_eq!(loaded.banked_minutes, 30);
        assert_eq!(loaded.emitted_warnings, vec![15]);
    }
}
