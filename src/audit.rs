use crate::crypto::{set_private_dir_permissions, set_private_file_permissions};
use tether_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: u64,
    pub actor: String,
    pub peer_ip: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditQueryResult {
    pub total_entries: usize,
    pub chain_valid: bool,
    pub entries: Vec<AuditEntry>,
}

struct AuditInner {
    path: PathBuf,
    last_seq: u64,
    last_hash: String,
}

pub struct AuditLog {
    inner: Mutex<AuditInner>,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn compute_entry_hash(e: &AuditEntry) -> String {
    let material = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        e.seq,
        e.timestamp,
        e.actor,
        e.peer_ip,
        e.action,
        e.target,
        e.outcome,
        e.detail,
        e.prev_hash
    );
    sha256_hex(material.as_bytes())
}

impl AuditLog {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create audit data dir '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir);
        let path = data_dir.join("audit.jsonl");

        let mut last_seq = 0u64;
        let mut last_hash = GENESIS_HASH.to_string();

        if path.exists() {
            let file = fs::File::open(&path)
                .map_err(|e| format!("Failed to open '{}': {}", path.display(), e))?;
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<AuditEntry>(trimmed) {
                    last_seq = entry.seq;
                    last_hash = entry.entry_hash;
                }
            }
            set_private_file_permissions(&path);
        }

        Ok(Self {
            inner: Mutex::new(AuditInner {
                path,
                last_seq,
                last_hash,
            }),
        })
    }

    pub fn record(
        &self,
        actor: &str,
        peer_ip: &str,
        action: &str,
        target: &str,
        outcome: &str,
        detail: &str,
    ) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return,
        };

        let seq = guard.last_seq.saturating_add(1);
        let mut entry = AuditEntry {
            seq,
            timestamp: now_epoch_secs(),
            actor: actor.chars().take(64).collect(),
            peer_ip: peer_ip.chars().take(64).collect(),
            action: action.chars().take(64).collect(),
            target: target.chars().take(128).collect(),
            outcome: outcome.chars().take(32).collect(),
            detail: detail.chars().take(256).collect(),
            prev_hash: guard.last_hash.clone(),
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&entry);

        if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&guard.path)
            {
                if writeln!(f, "{}", line).is_ok() {
                    let _ = f.flush();
                    set_private_file_permissions(&guard.path);
                    guard.last_seq = seq;
                    guard.last_hash = entry.entry_hash;
                }
            }
        }
    }

    pub fn query_recent(&self, limit: usize) -> AuditQueryResult {
        let path = match self.inner.lock() {
            Ok(g) => g.path.clone(),
            Err(_) => {
                return AuditQueryResult {
                    total_entries: 0,
                    chain_valid: false,
                    entries: Vec::new(),
                }
            }
        };

        if !path.exists() {
            return AuditQueryResult {
                total_entries: 0,
                chain_valid: true,
                entries: Vec::new(),
            };
        }

        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(_) => {
                return AuditQueryResult {
                    total_entries: 0,
                    chain_valid: false,
                    entries: Vec::new(),
                }
            }
        };

        let mut all = Vec::new();
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut expected_seq = 1u64;
        let mut chain_valid = true;

        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<AuditEntry>(trimmed) {
                Ok(entry) => {
                    let recomputed = compute_entry_hash(&entry);
                    if entry.seq != expected_seq
                        || entry.prev_hash != expected_prev
                        || entry.entry_hash != recomputed
                    {
                        chain_valid = false;
                    }
                    expected_prev = entry.entry_hash.clone();
                    expected_seq = entry.seq.saturating_add(1);
                    all.push(entry);
                }
                Err(_) => {
                    chain_valid = false;
                }
            }
        }

        let total_entries = all.len();
        let take_n = limit.clamp(1, 500);
        all.reverse();
        all.truncate(take_n);

        AuditQueryResult {
            total_entries,
            chain_valid,
            entries: all,
        }
    }
}
