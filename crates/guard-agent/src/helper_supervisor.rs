//! Agent-owned supervisor that automatically spawns and maintains `guard-agent --helper`
//! as a managed child subprocess inside each active interactive desktop user session.
//!
//! - **Windows (`LocalSystem` service in Session 0):** Spawns `--helper` directly inside each
//!   active interactive WTS session (`session_id != 0`) using `WTSQueryUserToken` +
//!   `CreateEnvironmentBlock` + `CreateProcessAsUserW` on `winsta0\default` under that user's
//!   own non-elevated token (never elevated as `SYSTEM`). When running non-SYSTEM (foreground /
//!   user fallback), spawns `--helper` directly as a normal child process.
//! - **Linux (`root` daemon):** Spawns `--helper` as the session user (`uid`/`gid`) with
//!   discovered `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `DISPLAY` / `WAYLAND_DISPLAY`.
//! - **macOS (`root` LaunchDaemon):** Spawns `--helper` inside the active Aqua GUI session via
//!   `launchctl asuser <uid> <exe> --helper --pipe <pipe>`.

use crate::error::AgentError;
use crate::platform::ActiveSession;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MIN_RESTART_BACKOFF: Duration = Duration::from_secs(2);
const MAX_RESTART_BACKOFF: Duration = Duration::from_secs(15);
const HEALTHY_RESET_UPTIME: Duration = Duration::from_secs(60);

/// Abstract handle to a supervised child `guard-agent --helper` process.
pub trait SupervisedHelperHandle: Send {
    fn pid(&self) -> u32;
    fn try_poll_exit(&mut self) -> Option<i32>;
    fn terminate(&mut self);
}

/// Platform-neutral spawner trait so `HelperSupervisor` is 100% unit-testable without OS GUIs.
pub trait HelperSpawner: Send + Sync {
    fn spawn_for_session(
        &self,
        exe_path: &Path,
        pipe_name: &str,
        session: &ActiveSession,
    ) -> Result<Box<dyn SupervisedHelperHandle>, AgentError>;
}

/// Lifecycle event emitted by `HelperSupervisor::reconcile`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SupervisorEvent {
    Spawned {
        session_id: u32,
        user_sid: String,
        pid: u32,
    },
    Exited {
        session_id: u32,
        user_sid: String,
        exit_code: i32,
        restart_count: u32,
    },
    SessionEnded {
        session_id: u32,
        user_sid: String,
    },
    SpawnFailed {
        session_id: u32,
        user_sid: String,
        error: String,
    },
}

struct ManagedHelper {
    handle: Option<Box<dyn SupervisedHelperHandle>>,
    user_sid: String,
    spawned_at: Option<Instant>,
    restart_count: u32,
    next_spawn_at: Instant,
}

/// Manages one `guard-agent --helper` child subprocess per active interactive desktop session.
pub struct HelperSupervisor {
    exe_path: PathBuf,
    pipe_name: String,
    spawner: Box<dyn HelperSpawner>,
    entries: HashMap<u32, ManagedHelper>,
}

impl HelperSupervisor {
    pub fn new(
        exe_path: PathBuf,
        pipe_name: String,
        spawner: Box<dyn HelperSpawner>,
    ) -> Self {
        Self {
            exe_path,
            pipe_name,
            spawner,
            entries: HashMap::new(),
        }
    }

    pub fn active_count(&self) -> usize {
        self.entries.values().filter(|e| e.handle.is_some()).count()
    }

    pub fn running_pid_for_session(&self, session_id: u32) -> Option<u32> {
        self.entries
            .get(&session_id)
            .and_then(|e| e.handle.as_ref().map(|h| h.pid()))
    }

    /// Reconcile running helper child processes against the current list of active OS sessions.
    pub fn reconcile(
        &mut self,
        sessions: &[ActiveSession],
        now: Instant,
    ) -> Vec<SupervisorEvent> {
        let mut events = Vec::new();
        let mut wanted_sessions: HashMap<u32, &ActiveSession> = HashMap::new();

        for sess in sessions {
            // Never spawn a GUI helper inside Windows Session 0 or for SYSTEM / root (UID 0).
            if (cfg!(windows) && sess.session_id == 0)
                || sess.account.sid.eq_ignore_ascii_case("S-1-5-18")
                || sess.account.sid.trim() == "0"
            {
                continue;
            }
            // Skip invalid/empty user IDs.
            if sess.account.sid.trim().is_empty() {
                continue;
            }
            wanted_sessions.insert(sess.session_id, sess);
        }

        // 1. Clean up helpers for sessions that have logged off (or whose owner changed).
        let stale_ids: Vec<u32> = self
            .entries
            .iter()
            .filter_map(|(&sid, entry)| match wanted_sessions.get(&sid) {
                None => Some(sid),
                Some(sess) if sess.account.sid != entry.user_sid => Some(sid),
                _ => None,
            })
            .collect();
        for sid in stale_ids {
            if let Some(mut entry) = self.entries.remove(&sid) {
                if let Some(mut handle) = entry.handle.take() {
                    handle.terminate();
                }
                events.push(SupervisorEvent::SessionEnded {
                    session_id: sid,
                    user_sid: entry.user_sid,
                });
            }
        }

        // 2. Poll existing child handles for unexpected exit/kill.
        let tracked_ids: Vec<u32> = self.entries.keys().copied().collect();
        for sid in tracked_ids {
            if let Some(entry) = self.entries.get_mut(&sid) {
                if let Some(handle) = entry.handle.as_mut() {
                    if let Some(code) = handle.try_poll_exit() {
                        let healthy_long_enough = entry
                            .spawned_at
                            .map(|t| now.saturating_duration_since(t) >= HEALTHY_RESET_UPTIME)
                            .unwrap_or(false);
                        if healthy_long_enough {
                            entry.restart_count = 1;
                        } else {
                            entry.restart_count = entry.restart_count.saturating_add(1);
                        }
                        let backoff = restart_backoff(entry.restart_count);
                        entry.handle = None;
                        entry.spawned_at = None;
                        entry.next_spawn_at = now + backoff;
                        events.push(SupervisorEvent::Exited {
                            session_id: sid,
                            user_sid: entry.user_sid.clone(),
                            exit_code: code,
                            restart_count: entry.restart_count,
                        });
                    }
                }
            }
        }

        // 3. Ensure every active interactive session has a live helper subprocess.
        let mut active_ids: Vec<u32> = wanted_sessions.keys().copied().collect();
        active_ids.sort_unstable();
        let mut spawned_sids: HashSet<u32> = HashSet::new();
        for sid in active_ids {
            let sess = wanted_sessions[&sid];
            let entry = self.entries.entry(sid).or_insert_with(|| ManagedHelper {
                handle: None,
                user_sid: sess.account.sid.clone(),
                spawned_at: None,
                restart_count: 0,
                next_spawn_at: now,
            });
            if entry.handle.is_some() || now < entry.next_spawn_at || spawned_sids.contains(&sid) {
                continue;
            }
            match self
                .spawner
                .spawn_for_session(&self.exe_path, &self.pipe_name, sess)
            {
                Ok(handle) => {
                    let pid = handle.pid();
                    entry.handle = Some(handle);
                    entry.spawned_at = Some(now);
                    spawned_sids.insert(sid);
                    events.push(SupervisorEvent::Spawned {
                        session_id: sid,
                        user_sid: sess.account.sid.clone(),
                        pid,
                    });
                }
                Err(e) => {
                    entry.restart_count = entry.restart_count.saturating_add(1);
                    entry.next_spawn_at = now + restart_backoff(entry.restart_count);
                    events.push(SupervisorEvent::SpawnFailed {
                        session_id: sid,
                        user_sid: sess.account.sid.clone(),
                        error: e.to_string(),
                    });
                }
            }
        }

        events
    }

    /// Gracefully terminate all supervised helper child subprocesses on agent shutdown.
    pub fn shutdown_all(&mut self) {
        for (_, mut entry) in self.entries.drain() {
            if let Some(mut handle) = entry.handle.take() {
                handle.terminate();
            }
        }
    }
}

impl Drop for HelperSupervisor {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

fn restart_backoff(restart_count: u32) -> Duration {
    let shift = restart_count.saturating_sub(1).min(4);
    let secs = (MIN_RESTART_BACKOFF.as_secs() << shift).min(MAX_RESTART_BACKOFF.as_secs());
    Duration::from_secs(secs)
}

/// Standard `std::process::Child` handle wrapper used on Unix and non-SYSTEM Windows launches.
struct StdChildHandle {
    child: std::process::Child,
}

impl SupervisedHelperHandle for StdChildHandle {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_poll_exit(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            Ok(None) => None,
            Err(_) => Some(-1),
        }
    }

    fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Native OS helper spawner supporting Windows (`LocalSystem` -> user session or direct),
/// Linux (`root` -> user UID/GID with desktop env or direct), and macOS (`launchctl asuser` or direct).
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeHelperSpawner;

impl HelperSpawner for NativeHelperSpawner {
    fn spawn_for_session(
        &self,
        exe_path: &Path,
        pipe_name: &str,
        session: &ActiveSession,
    ) -> Result<Box<dyn SupervisedHelperHandle>, AgentError> {
        #[cfg(windows)]
        {
            windows_spawner::spawn(exe_path, pipe_name, session)
        }
        #[cfg(target_os = "linux")]
        {
            linux_spawner::spawn(exe_path, pipe_name, session)
        }
        #[cfg(target_os = "macos")]
        {
            macos_spawner::spawn(exe_path, pipe_name, session)
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = (exe_path, pipe_name, session);
            Err(AgentError::Platform(
                "Helper supervision is not supported on this OS".to_string(),
            ))
        }
    }
}

#[cfg(windows)]
mod windows_spawner {
    use super::{StdChildHandle, SupervisedHelperHandle};
    use crate::error::AgentError;
    use crate::platform::ActiveSession;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };

    const STILL_ACTIVE: u32 = 259;

    struct Win32ProcessHandle {
        handle: HANDLE,
        pid: u32,
    }

    // SAFETY: Win32 process HANDLEs are kernel object references safe to transfer between threads.
    unsafe impl Send for Win32ProcessHandle {}

    impl SupervisedHelperHandle for Win32ProcessHandle {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn try_poll_exit(&mut self) -> Option<i32> {
            unsafe {
                let mut code: u32 = 0;
                if GetExitCodeProcess(self.handle, &mut code) != 0 && code != STILL_ACTIVE {
                    Some(code as i32)
                } else {
                    None
                }
            }
        }

        fn terminate(&mut self) {
            unsafe {
                if !self.handle.is_null() {
                    TerminateProcess(self.handle, 0);
                    WaitForSingleObject(self.handle, 3000);
                    CloseHandle(self.handle);
                    self.handle = null_mut();
                }
            }
        }
    }

    impl Drop for Win32ProcessHandle {
        fn drop(&mut self) {
            unsafe {
                if !self.handle.is_null() {
                    CloseHandle(self.handle);
                    self.handle = null_mut();
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn spawn(
        exe_path: &Path,
        pipe_name: &str,
        session: &ActiveSession,
    ) -> Result<Box<dyn SupervisedHelperHandle>, AgentError> {
        if !tether_core::win_service::is_running_as_system() {
            // Foreground or user-fallback mode: spawn directly as a child process in the current session.
            let child = Command::new(exe_path)
                .args(["--helper", "--pipe", pipe_name])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()?;
            return Ok(Box::new(StdChildHandle { child }));
        }

        if session.session_id == 0 {
            return Err(AgentError::Platform(
                "Refusing to spawn interactive helper in Windows Session 0".to_string(),
            ));
        }

        let cmd_line = format!(
            "\"{}\" --helper --pipe \"{}\"",
            exe_path.display(),
            pipe_name.replace('"', "")
        );
        let mut cmd_w = to_wide_null(&cmd_line);
        let mut desktop_w = to_wide_null(r"winsta0\default");

        unsafe {
            let mut user_token: HANDLE = null_mut();
            if WTSQueryUserToken(session.session_id, &mut user_token) == 0 || user_token.is_null() {
                let err = GetLastError();
                return Err(AgentError::Platform(format!(
                    "WTSQueryUserToken(session={}) failed (Win32 error {})",
                    session.session_id, err
                )));
            }

            let mut env_block: *mut c_void = null_mut();
            let has_env = CreateEnvironmentBlock(&mut env_block, user_token, 0) != 0
                && !env_block.is_null();

            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = desktop_w.as_mut_ptr();

            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let flags = if has_env {
                CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT
            } else {
                CREATE_NO_WINDOW
            };

            let ok = CreateProcessAsUserW(
                user_token,
                null(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                if has_env { env_block } else { null() },
                null(),
                &si,
                &mut pi,
            );

            if has_env {
                DestroyEnvironmentBlock(env_block);
            }
            CloseHandle(user_token);

            if ok == 0 {
                let err = GetLastError();
                return Err(AgentError::Platform(format!(
                    "CreateProcessAsUserW(session={}) failed (Win32 error {})",
                    session.session_id, err
                )));
            }

            if !pi.hThread.is_null() {
                CloseHandle(pi.hThread);
            }

            Ok(Box::new(Win32ProcessHandle {
                handle: pi.hProcess,
                pid: pi.dwProcessId,
            }))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_spawner {
    use super::{StdChildHandle, SupervisedHelperHandle};
    use crate::error::AgentError;
    use crate::platform::ActiveSession;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    fn lookup_user_gid_home(uid: u32) -> Option<(u32, String)> {
        let uid_str = uid.to_string();
        let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
        for line in passwd.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 6 && parts[2].trim() == uid_str {
                let gid = parts[3].trim().parse::<u32>().ok()?;
                return Some((gid, parts[5].trim().to_string()));
            }
        }
        None
    }

    fn detect_linux_display(uid: u32) -> (Option<String>, Option<String>) {
        let runtime_dir = format!("/run/user/{}", uid);
        let wayland = Path::new(&runtime_dir)
            .join("wayland-0")
            .exists()
            .then(|| "wayland-0".to_string());
        let display = std::env::var("DISPLAY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                Path::new("/tmp/.X11-unix/X0")
                    .exists()
                    .then(|| ":0".to_string())
            });
        (display, wayland)
    }

    pub fn spawn(
        exe_path: &Path,
        pipe_name: &str,
        session: &ActiveSession,
    ) -> Result<Box<dyn SupervisedHelperHandle>, AgentError> {
        let mut cmd = Command::new(exe_path);
        cmd.args(["--helper", "--pipe", pipe_name]);

        if crate::config::is_unix_root() {
            let uid = session.account.sid.trim().parse::<u32>().map_err(|_| {
                AgentError::Platform(format!(
                    "Invalid Linux UID '{}' for session {}",
                    session.account.sid, session.session_id
                ))
            })?;
            let (gid, home) = lookup_user_gid_home(uid).unwrap_or((uid, "/tmp".to_string()));
            let runtime_dir = format!("/run/user/{}", uid);
            cmd.uid(uid).gid(gid);
            cmd.env("HOME", &home);
            cmd.env("USER", &session.account.username);
            cmd.env("XDG_RUNTIME_DIR", &runtime_dir);
            cmd.env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}/bus", runtime_dir),
            );
            let (display, wayland) = detect_linux_display(uid);
            if let Some(d) = display {
                cmd.env("DISPLAY", d);
            }
            if let Some(w) = wayland {
                cmd.env("WAYLAND_DISPLAY", w);
            }
        }

        let child = cmd.spawn()?;
        Ok(Box::new(StdChildHandle { child }))
    }
}

#[cfg(target_os = "macos")]
mod macos_spawner {
    use super::{StdChildHandle, SupervisedHelperHandle};
    use crate::error::AgentError;
    use crate::platform::ActiveSession;
    use std::path::Path;
    use std::process::Command;

    pub fn spawn(
        exe_path: &Path,
        pipe_name: &str,
        session: &ActiveSession,
    ) -> Result<Box<dyn SupervisedHelperHandle>, AgentError> {
        let child = if crate::config::is_unix_root() {
            let uid = session.account.sid.trim();
            Command::new("launchctl")
                .args([
                    "asuser",
                    uid,
                    &exe_path.to_string_lossy(),
                    "--helper",
                    "--pipe",
                    pipe_name,
                ])
                .spawn()?
        } else {
            Command::new(exe_path)
                .args(["--helper", "--pipe", pipe_name])
                .spawn()?
        };
        Ok(Box::new(StdChildHandle { child }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guard_policy::DiscoveredAccount;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    struct MockHandle {
        pid: u32,
        exit_code: Arc<Mutex<Option<i32>>>,
        terminated: Arc<AtomicBool>,
    }

    impl SupervisedHelperHandle for MockHandle {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn try_poll_exit(&mut self) -> Option<i32> {
            *self.exit_code.lock().unwrap()
        }

        fn terminate(&mut self) {
            self.terminated.store(true, Ordering::SeqCst);
        }
    }

    struct MockSpawner {
        next_pid: AtomicU32,
        spawned: Arc<Mutex<Vec<(u32, String, Arc<Mutex<Option<i32>>>, Arc<AtomicBool>)>>>,
    }

    impl MockSpawner {
        fn new() -> (
            Self,
            Arc<Mutex<Vec<(u32, String, Arc<Mutex<Option<i32>>>, Arc<AtomicBool>)>>>,
        ) {
            let log = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    next_pid: AtomicU32::new(1000),
                    spawned: Arc::clone(&log),
                },
                log,
            )
        }
    }

    impl HelperSpawner for MockSpawner {
        fn spawn_for_session(
            &self,
            _exe_path: &Path,
            _pipe_name: &str,
            session: &ActiveSession,
        ) -> Result<Box<dyn SupervisedHelperHandle>, AgentError> {
            let pid = self.next_pid.fetch_add(1, Ordering::SeqCst);
            let exit_code = Arc::new(Mutex::new(None));
            let terminated = Arc::new(AtomicBool::new(false));
            self.spawned.lock().unwrap().push((
                session.session_id,
                session.account.sid.clone(),
                Arc::clone(&exit_code),
                Arc::clone(&terminated),
            ));
            Ok(Box::new(MockHandle {
                pid,
                exit_code,
                terminated,
            }))
        }
    }

    fn make_session(session_id: u32, sid: &str, username: &str) -> ActiveSession {
        ActiveSession {
            session_id,
            account: DiscoveredAccount {
                sid: sid.to_string(),
                username: username.to_string(),
                machine_id: "KIDS-PC".to_string(),
                is_admin: false,
                group_sids: vec![],
            },
            is_console_active: true,
            is_locked: false,
        }
    }

    #[test]
    fn supervisor_spawns_restarts_with_backoff_and_cleans_up_on_logoff_and_shutdown() {
        let (spawner, log) = MockSpawner::new();
        let mut sup = HelperSupervisor::new(
            PathBuf::from("guard-agent"),
            r"\\.\pipe\TetherGuardHelperV1".to_string(),
            Box::new(spawner),
        );
        let t0 = Instant::now();

        // Spawn helper for session 1 (and skip SYSTEM / Session 0).
        let sessions = vec![
            make_session(0, "S-1-5-18", "SYSTEM"),
            make_session(1, "S-1-5-21-1001", "kid1"),
        ];
        let evs = sup.reconcile(&sessions, t0);
        let first_pid = sup.running_pid_for_session(1).expect("session 1 helper spawned");
        assert!(evs.iter().any(|e| matches!(
            e,
            SupervisorEvent::Spawned {
                session_id: 1,
                pid,
                ..
            } if *pid == first_pid
        )));
        assert_eq!(sup.running_pid_for_session(0), None);

        // Simulate kid killing the helper process: should record Exited and respect 2s backoff.
        {
            let guard = log.lock().unwrap();
            let entry = guard.iter().find(|(s, ..)| *s == 1).unwrap();
            *entry.2.lock().unwrap() = Some(1);
        }
        let evs_kill = sup.reconcile(&sessions, t0 + Duration::from_secs(1));
        assert!(evs_kill.iter().any(|e| matches!(
            e,
            SupervisorEvent::Exited {
                session_id: 1,
                restart_count: 1,
                ..
            }
        )));
        assert_eq!(sup.running_pid_for_session(1), None);

        // Before backoff expires (+1s after exit), must not respawn yet.
        let evs_wait = sup.reconcile(&sessions, t0 + Duration::from_secs(2));
        assert!(evs_wait.is_empty());

        // After backoff expires (+3s after exit), respawns fresh helper PID.
        let evs_respawn = sup.reconcile(&sessions, t0 + Duration::from_secs(4));
        assert!(evs_respawn
            .iter()
            .any(|e| matches!(e, SupervisorEvent::Spawned { session_id: 1, .. })));
        let new_pid = sup.running_pid_for_session(1).unwrap();
        assert!(new_pid > first_pid);

        // Log off session 1 -> terminates helper and removes entry.
        let evs_logoff = sup.reconcile(&[], t0 + Duration::from_secs(10));
        assert!(evs_logoff
            .iter()
            .any(|e| matches!(e, SupervisorEvent::SessionEnded { session_id: 1, .. })));
        assert_eq!(sup.active_count(), 0);

        // Re-login session 2 -> shutdown_all terminates cleanly.
        let s2 = vec![make_session(2, "S-1-5-21-1002", "kid2")];
        let _ = sup.reconcile(&s2, t0 + Duration::from_secs(12));
        assert_eq!(sup.active_count(), 1);
        sup.shutdown_all();
        assert_eq!(sup.active_count(), 0);
        let guard = log.lock().unwrap();
        let last = guard.last().unwrap();
        assert!(last.3.load(Ordering::SeqCst));
    }
}
