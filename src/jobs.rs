use crate::crypto::{set_private_dir_permissions, set_private_file_permissions};
use ring::rand::{SecureRandom, SystemRandom};
use tether_core::ScriptShell;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_STORED_JOBS: usize = 200;

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_id(prefix: &str) -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 6];
    let _ = rng.fill(&mut bytes);
    format!("{}_{}", prefix, hex::encode(bytes))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedScript {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub shell: ScriptShell,
    pub script: String,
    pub timeout_secs: u64,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub group_id: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobTargetResult {
    pub key_id: String,
    pub device_name: String,
    #[serde(default)]
    pub group_id: String,
    pub group_name: String,
    /// `"running" | "ok" | "failed" | "timeout" | "offline" | "denied"`
    pub status: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub completed_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobRun {
    pub id: String,
    pub script_id: Option<String>,
    pub script_name: String,
    pub shell: ScriptShell,
    pub script: String,
    pub timeout_secs: u64,
    pub created_by: String,
    pub created_at: u64,
    pub targets: Vec<JobTargetResult>,
}

pub struct JobStore {
    scripts_path: PathBuf,
    jobs_path: PathBuf,
    scripts: Mutex<Vec<SavedScript>>,
    jobs: Mutex<Vec<JobRun>>,
}

impl JobStore {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create data directory '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir);

        let scripts_path = data_dir.join("scripts.json");
        let jobs_path = data_dir.join("jobs.json");

        let scripts: Vec<SavedScript> = if scripts_path.exists() {
            fs::read_to_string(&scripts_path)
                .ok()
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let jobs: Vec<JobRun> = if jobs_path.exists() {
            fs::read_to_string(&jobs_path)
                .ok()
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        Ok(Self {
            scripts_path,
            jobs_path,
            scripts: Mutex::new(scripts),
            jobs: Mutex::new(jobs),
        })
    }

    fn save_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
        let json = serde_json::to_string_pretty(value)
            .map_err(|e| format!("Failed to serialize '{}': {}", path.display(), e))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json.as_bytes())
            .map_err(|e| format!("Failed to write '{}': {}", tmp.display(), e))?;
        set_private_file_permissions(&tmp);
        fs::rename(&tmp, path)
            .map_err(|e| format!("Failed to commit '{}': {}", path.display(), e))?;
        set_private_file_permissions(path);
        Ok(())
    }

    pub fn list_scripts(&self) -> Vec<SavedScript> {
        self.scripts.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn get_script(&self, id: &str) -> Option<SavedScript> {
        self.scripts
            .lock()
            .ok()
            .and_then(|g| g.iter().find(|s| s.id == id).cloned())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_script(
        &self,
        id: Option<String>,
        name: String,
        description: String,
        shell: ScriptShell,
        script: String,
        timeout_secs: u64,
        created_by: String,
        group_id: Option<String>,
    ) -> Result<SavedScript, String> {
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err("Script name must be 1-80 characters".to_string());
        }
        if script.trim().is_empty() || script.len() > 64 * 1024 {
            return Err("Script body must be 1 byte to 64 KiB".to_string());
        }
        let clean_desc: String = description.trim().chars().take(240).collect();
        let clean_group = group_id
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty());
        let timeout = timeout_secs.clamp(5, 600);
        let now = now_epoch_secs();

        let mut guard = self
            .scripts
            .lock()
            .map_err(|_| "Scripts lock poisoned".to_string())?;

        if let Some(existing_id) = id.filter(|s| !s.trim().is_empty()) {
            if let Some(existing) = guard.iter_mut().find(|s| s.id == existing_id) {
                existing.name = clean_name.to_string();
                existing.description = clean_desc;
                existing.shell = shell;
                existing.script = script;
                existing.timeout_secs = timeout;
                if clean_group.is_some() {
                    existing.group_id = clean_group;
                }
                existing.updated_at = now;
                let updated = existing.clone();
                Self::save_json_atomic(&self.scripts_path, &*guard)?;
                return Ok(updated);
            }
        }

        let created = SavedScript {
            id: random_id("scr"),
            name: clean_name.to_string(),
            description: clean_desc,
            shell,
            script,
            timeout_secs: timeout,
            created_by,
            group_id: clean_group,
            created_at: now,
            updated_at: now,
        };
        guard.push(created.clone());
        Self::save_json_atomic(&self.scripts_path, &*guard)?;
        Ok(created)
    }

    pub fn delete_script(&self, id: &str) -> Result<(), String> {
        let mut guard = self
            .scripts
            .lock()
            .map_err(|_| "Scripts lock poisoned".to_string())?;
        let before = guard.len();
        guard.retain(|s| s.id != id);
        if guard.len() == before {
            return Err(format!("Script '{}' not found", id));
        }
        Self::save_json_atomic(&self.scripts_path, &*guard)?;
        Ok(())
    }

    pub fn create_job(
        &self,
        script_id: Option<String>,
        script_name: String,
        shell: ScriptShell,
        script: String,
        timeout_secs: u64,
        created_by: String,
        targets: Vec<JobTargetResult>,
    ) -> Result<JobRun, String> {
        let job = JobRun {
            id: random_id("job"),
            script_id,
            script_name,
            shell,
            script,
            timeout_secs: timeout_secs.clamp(5, 600),
            created_by,
            created_at: now_epoch_secs(),
            targets,
        };
        let mut guard = self
            .jobs
            .lock()
            .map_err(|_| "Jobs lock poisoned".to_string())?;
        guard.insert(0, job.clone());
        if guard.len() > MAX_STORED_JOBS {
            guard.truncate(MAX_STORED_JOBS);
        }
        Self::save_json_atomic(&self.jobs_path, &*guard)?;
        Ok(job)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_target_result(
        &self,
        job_id: &str,
        key_id: &str,
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        duration_ms: u64,
        timed_out: bool,
    ) {
        let mut guard = match self.jobs.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if let Some(job) = guard.iter_mut().find(|j| j.id == job_id) {
            if let Some(t) = job.targets.iter_mut().find(|t| t.key_id == key_id) {
                t.status = if timed_out {
                    "timeout".to_string()
                } else if exit_code == Some(0) {
                    "ok".to_string()
                } else {
                    "failed".to_string()
                };
                t.exit_code = exit_code;
                t.stdout = stdout;
                t.stderr = stderr;
                t.duration_ms = duration_ms;
                t.completed_at = Some(now_epoch_secs());
                let _ = Self::save_json_atomic(&self.jobs_path, &*guard);
            }
        }
    }

    pub fn list_jobs(&self, limit: usize) -> Vec<JobRun> {
        self.jobs
            .lock()
            .map(|g| g.iter().take(limit.clamp(1, MAX_STORED_JOBS)).cloned().collect())
            .unwrap_or_default()
    }

    pub fn get_job(&self, job_id: &str) -> Option<JobRun> {
        self.jobs
            .lock()
            .ok()
            .and_then(|g| g.iter().find(|j| j.id == job_id).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_and_jobs_persist_and_record_results() {
        let dir = std::env::temp_dir().join(format!(
            "tether_jobs_test_{}_{}",
            std::process::id(),
            now_epoch_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = JobStore::open(&dir).unwrap();

        let scr = store
            .upsert_script(
                None,
                "Disk Check".to_string(),
                "Checks free space".to_string(),
                ScriptShell::Sh,
                "df -h".to_string(),
                30,
                "admin".to_string(),
                None,
            )
            .unwrap();
        assert_eq!(store.list_scripts().len(), 1);

        let job = store
            .create_job(
                Some(scr.id.clone()),
                scr.name.clone(),
                scr.shell,
                scr.script.clone(),
                30,
                "admin".to_string(),
                vec![JobTargetResult {
                    key_id: "key_1".to_string(),
                    device_name: "Node-1".to_string(),
                    group_id: "grp_ops".to_string(),
                    group_name: "Ops".to_string(),
                    status: "running".to_string(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    duration_ms: 0,
                    completed_at: None,
                }],
            )
            .unwrap();

        store.record_target_result(
            &job.id,
            "key_1",
            Some(0),
            "ok\n".to_string(),
            String::new(),
            42,
            false,
        );

        // Reload from disk and verify persistence
        let reloaded = JobStore::open(&dir).unwrap();
        assert_eq!(reloaded.list_scripts().len(), 1);
        let rjob = reloaded.get_job(&job.id).unwrap();
        assert_eq!(rjob.targets[0].status, "ok");
        assert_eq!(rjob.targets[0].stdout, "ok\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
