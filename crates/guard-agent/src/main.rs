use base64::Engine as _;
use clap::Parser;
use guard_agent::{
    agent_persistence_status, current_local_datetime, detach_console_if_windows,
    ensure_auto_persistence_on_launch, install_agent_persistence, load_stamped_client_config,
    run_stamped_tunnel_loop, uninstall_agent_persistence, warm_server_ip_cache, AgentConfig,
    AgentError, AgentStore, AutoPersistAction, DnsRuntimeState, EnforcementEngine,
    HelperSupervisor, HickoryUpstreamResolver, HostPlatform, NativeHelperSpawner,
    NativeHostPlatform, RunningDnsProxy, SupervisorEvent, UpstreamResolver,
};
use guard_helper::{
    format_tray_tooltip, send_oneshot_request, HeadlessHelperUi, HelperConfig, HelperRuntime,
    HelperStatusSnapshot, HelperUi, NativeDesktopObserver, NativeNamedPipeConnector,
    NativeSnapshotCapturer, NativeUiaProbe, SnapshotCapturer, UiAction,
};
use guard_policy::{
    AgentToHelper, HelperToAgent, InstallBlockerConfig, InstallWhitelist, PolicyDefaults,
    PolicyDocument, RulesDocument, SoftLandingConfig, TamperDetectionConfig, UiaProbeConfig,
    UnassignedAccountMode, DEFAULT_HELPER_PIPE_NAME, POLICY_SCHEMA_VERSION,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tether_core::{set_private_dir_permissions, MasterKey};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Parser)]
#[command(
    name = "guard-agent",
    version,
    about = "TetherGuard Unified Agent (auto-persistent OS service + supervised user-session --helper)"
)]
struct Cli {
    /// Install and start guard-agent as a persistent OS service (Windows Service, Linux systemd, macOS launchd).
    #[arg(long)]
    install: bool,

    /// Stop and uninstall the guard-agent persistent OS service and fallback tasks.
    #[arg(long)]
    uninstall: bool,

    /// Print JSON persistence status for guard-agent and exit.
    #[arg(long)]
    persistence_status: bool,

    /// Internal flag passed by Windows Service Control Manager when starting the service.
    #[arg(long)]
    service: Option<String>,

    /// Internal flag passed by systemd, launchd, or user logon tasks to run directly as a managed daemon.
    #[arg(long)]
    service_daemon: bool,

    /// Detach the Windows console window (used automatically by user-level logon tasks).
    #[arg(long)]
    background: bool,

    /// Skip automatic OS service installation on launch and stay in-process.
    #[arg(long)]
    no_auto_persist: bool,

    /// Disable automatic spawning and supervision of the child `guard-agent --helper` subprocess.
    #[arg(long)]
    no_helper: bool,

    /// Run as the interactive user-session desktop tray, UIA probe, and snapshot helper.
    #[arg(long)]
    helper: bool,

    /// Internal hidden mode: on-demand remote desktop worker spawned inside the active console session.
    #[arg(long, hide = true)]
    desktop_worker: bool,

    /// Local Named Pipe or Unix domain socket path for `--desktop-worker`.
    #[arg(long, hide = true)]
    desktop_pipe: Option<String>,

    /// Named Pipe path used by `--helper` or one-shot helper CLI commands.
    #[arg(long, default_value = DEFAULT_HELPER_PIPE_NAME)]
    pipe: String,

    /// Activity & UIA poll interval in seconds (used with `--helper`).
    #[arg(long, default_value_t = 5)]
    activity_poll_secs: u64,

    /// Periodic status refresh interval in seconds (used with `--helper`).
    #[arg(long, default_value_t = 15)]
    status_poll_secs: u64,

    /// Run `--helper` without registering a Win32 system tray icon (headless logging mode).
    #[arg(long)]
    no_tray: bool,

    /// One-shot helper command: query and print current user status from guard-agent.
    #[arg(long)]
    status: bool,

    /// One-shot helper command: submit a 6-digit offline parent TOTP unlock code.
    #[arg(long)]
    unlock_code: Option<String>,

    /// Unlock duration in minutes used with `--unlock-code`.
    #[arg(long, default_value_t = 30)]
    unlock_mins: u32,

    /// One-shot helper command: report completion of a chore ID (e.g., `clean_room`).
    #[arg(long)]
    chore: Option<String>,

    /// One-shot helper command: request bonus screen-time minutes from a parent.
    #[arg(long)]
    request_bonus: Option<u32>,

    /// Optional reason text attached to `--request-bonus`.
    #[arg(long)]
    bonus_reason: Option<String>,

    /// One-shot helper command: flag something weird to a parent (attaches a best-effort desktop snapshot).
    #[arg(long)]
    flag: Option<String>,

    /// Run directly in the foreground (CLI / diagnostics / local testing).
    #[arg(long)]
    run_foreground: bool,

    /// Path to agent.toml or agent.json configuration file.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Override data directory for encrypted SQLite DB and master key.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Optional initial policy.json file to seed into encrypted local storage.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Optional initial rules.toml file to seed into encrypted local storage.
    #[arg(long)]
    rules: Option<PathBuf>,

    /// Override embedded DNS proxy listen address (e.g., 127.0.0.1:53 or 127.0.0.1:5353).
    #[arg(long)]
    dns_listen: Option<String>,

    /// Disable the embedded DNS proxy on this run.
    #[arg(long)]
    no_dns: bool,
}

fn main() {
    let cli = Cli::parse();

    if cli.desktop_worker {
        let Some(pipe_path) = cli.desktop_pipe.as_deref() else {
            eprintln!("--desktop-worker requires --desktop-pipe <path>");
            std::process::exit(2);
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build desktop worker runtime");
        if let Err(e) = rt.block_on(guard_agent::remote_session::worker::run_desktop_worker(pipe_path)) {
            eprintln!("desktop worker failed: {}", e);
            std::process::exit(1);
        }
        return;
    }

    // User-session helper mode or one-shot helper CLI commands do not require reading
    // LocalSystem `agent.toml` or `C:\ProgramData\TetherGuard`.
    if cli.helper
        || cli.status
        || cli.unlock_code.is_some()
        || cli.chore.is_some()
        || cli.request_bonus.is_some()
        || cli.flag.is_some()
    {
        run_helper_mode(&cli);
        return;
    }

    let mut cfg = match load_config(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("guard-agent config error: {}", e);
            std::process::exit(1);
        }
    };

    if cli.background {
        detach_console_if_windows();
    }

    if cli.persistence_status {
        let status = agent_persistence_status(&cfg);
        println!(
            "{}",
            serde_json::to_string_pretty(&status).unwrap_or_else(|_| format!("{:?}", status))
        );
        std::process::exit(0);
    }

    if cli.install {
        match install_agent_persistence(&cfg) {
            Ok(outcome) => {
                println!("{}", outcome.message);
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("Failed to install guard-agent persistence: {}", e);
                std::process::exit(1);
            }
        }
    }

    if cli.uninstall {
        match uninstall_agent_persistence(&cfg) {
            Ok(msg) => {
                println!("{}", msg);
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("Failed to uninstall guard-agent persistence: {}", e);
                std::process::exit(1);
            }
        }
    }

    if let Some(svc_name) = cli.service.clone() {
        #[cfg(windows)]
        {
            let policy_path = cli.policy.clone();
            let rules_path = cli.rules.clone();
            let res = tether_core::win_service::run_in_process_windows_service(
                &svc_name,
                move |stop_flag| match run_runtime(cfg, policy_path, rules_path, Some(stop_flag)) {
                    Ok(RuntimeExit::Shutdown) => 0,
                    Ok(RuntimeExit::UpdateRestart(_)) => {
                        tether_core::win_service::SERVICE_WORKER_UPDATED_EXIT_CODE
                    }
                    Err(e) => {
                        eprintln!("guard-agent service exited with error: {}", e);
                        1
                    }
                },
            );
            if let Err(e) = res {
                eprintln!("{}", e);
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(windows))]
        {
            let _ = svc_name;
            eprintln!("--service is only supported on Windows (use --service-daemon on Unix).");
            std::process::exit(1);
        }
    }

    // Automatic zero-setup persistence on default launch (skipped for --run-foreground,
    // --no-auto-persist, and managed --service-daemon launches).
    if !cli.run_foreground && !cli.no_auto_persist && !cli.service_daemon {
        match ensure_auto_persistence_on_launch(&cfg) {
            Ok(AutoPersistAction::HandedOffToService(msg)) => {
                println!("{}", msg);
                std::process::exit(0);
            }
            Ok(AutoPersistAction::ContinueInProcess {
                effective_data_dir,
                detach_console,
                note,
            }) => {
                cfg.data_dir = effective_data_dir;
                if let Some(n) = note {
                    eprintln!("{}", n);
                }
                if detach_console {
                    detach_console_if_windows();
                }
            }
            Err(e) => {
                eprintln!("guard-agent auto-persistence error: {}", e);
            }
        }
    }

    // Managed service-daemon, foreground, or user-fallback runtime loop.
    match run_runtime(cfg, cli.policy, cli.rules, None) {
        Ok(RuntimeExit::Shutdown) => {}
        Ok(RuntimeExit::UpdateRestart(target_exe)) => {
            restart_into_updated_binary(&target_exe);
        }
        Err(e) => {
            eprintln!("guard-agent error: {}", e);
            std::process::exit(1);
        }
    }
}

enum RuntimeExit {
    Shutdown,
    UpdateRestart(PathBuf),
}

fn restart_into_updated_binary(target_exe: &std::path::Path) {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(target_exe).args(&args).exec();
        eprintln!(
            "Failed to exec updated binary '{}': {}",
            target_exe.display(),
            err
        );
        std::process::exit(1);
    }
    #[cfg(windows)]
    {
        match std::process::Command::new(target_exe).args(&args).spawn() {
            Ok(_) => std::process::exit(0),
            Err(err) => {
                eprintln!(
                    "Failed to spawn updated binary '{}': {}",
                    target_exe.display(),
                    err
                );
                std::process::exit(1);
            }
        }
    }
}

fn load_config(cli: &Cli) -> Result<AgentConfig, AgentError> {
    let mut cfg = match &cli.config {
        Some(path) => AgentConfig::load_from_path(path)?,
        None => {
            let default_cfg = AgentConfig::default();
            let default_toml = default_cfg.data_dir.join("agent.toml");
            if default_toml.exists() {
                AgentConfig::load_from_path(&default_toml)?
            } else {
                default_cfg
            }
        }
    };
    if let Some(ref dir) = cli.data_dir {
        cfg.data_dir = dir.clone();
    }
    if let Some(ref addr) = cli.dns_listen {
        cfg.dns_proxy.listen_addr = addr.clone();
    }
    if cli.no_dns {
        cfg.dns_proxy.enabled = false;
    }
    if cli.no_helper {
        cfg.supervise_helper = false;
    }
    cfg.validate()?;
    Ok(cfg)
}

fn run_runtime(
    cfg: AgentConfig,
    seed_policy_path: Option<PathBuf>,
    seed_rules_path: Option<PathBuf>,
    scm_stop_flag: Option<Arc<AtomicBool>>,
) -> Result<RuntimeExit, AgentError> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_agent_async(
        cfg,
        seed_policy_path,
        seed_rules_path,
        scm_stop_flag,
    ))
}

async fn run_agent_async(
    mut cfg: AgentConfig,
    seed_policy_path: Option<PathBuf>,
    seed_rules_path: Option<PathBuf>,
    scm_stop_flag: Option<Arc<AtomicBool>>,
) -> Result<RuntimeExit, AgentError> {
    if let Ok(exe) = std::env::current_exe() {
        guard_agent::cleanup_stale_update_backups(&exe);
    }
    std::fs::create_dir_all(&cfg.data_dir)?;
    set_private_dir_permissions(&cfg.data_dir).map_err(AgentError::Crypto)?;

    // Load the signed server profile BEFORE constructing SelfProtectionScope and DnsRuntimeState
    // so stamped DNS hostnames are unconditionally exempted from local DNS filtering.
    let stamped_client_cfg = load_stamped_client_config(&cfg)?;
    if let Some(ref stamped) = stamped_client_cfg {
        cfg.register_stamped_server_addrs(
            &stamped.server_addr,
            stamped.fallback_server_addr.as_deref(),
        );
    }

    let master_key = MasterKey::load_or_create(&cfg.data_dir).map_err(AgentError::Crypto)?;

    let store = AgentStore::open(&cfg.sqlite_path(), master_key)?;
    let now_epoch = now_unix_epoch();

    // Pre-resolve stamped DNS hostnames into the encrypted IP cache BEFORE the embedded DNS proxy
    // switches host network adapters to 127.0.0.1:53.
    if let Some(ref stamped) = stamped_client_cfg {
        let mut endpoints = vec![stamped.server_addr.clone()];
        if let Some(ref fb) = stamped.fallback_server_addr {
            if !fb.trim().is_empty() && fb != &stamped.server_addr {
                endpoints.push(fb.clone());
            }
        }
        warm_server_ip_cache(&endpoints, &store, now_epoch).await;
    }

    let policy = if let Some(path) = seed_policy_path {
        let raw = std::fs::read_to_string(path)?;
        let doc = PolicyDocument::from_json_str(&raw)?;
        store.save_policy(&doc, now_epoch)?;
        doc
    } else if let Some(saved) = store.load_policy()? {
        saved
    } else {
        let doc = default_empty_policy();
        store.save_policy(&doc, now_epoch)?;
        doc
    };

    let rules = if let Some(path) = seed_rules_path {
        let raw = std::fs::read_to_string(path)?;
        let doc = RulesDocument::from_toml_str(&raw)?;
        store.save_rules_toml(&raw, now_epoch)?;
        Some(doc)
    } else {
        store.load_rules()?
    };

    let self_protect = cfg.self_protection_scope();
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            rules.as_ref(),
            self_protect,
            cfg.dns_proxy.sinkhole_mode,
        )?
        .with_machine_id(cfg.machine_id.clone()),
    ));

    let platform: Arc<dyn HostPlatform> = Arc::new(NativeHostPlatform::new(cfg.machine_id.clone()));
    let engine = Arc::new(Mutex::new(EnforcementEngine::new(
        cfg.clone(),
        store,
        Arc::clone(&platform),
        policy,
        rules,
        Arc::clone(&dns_state),
    )?));

    let shutdown = CancellationToken::new();

    // Start embedded hickory-server DNS proxy if enabled.
    let (dns_tx, mut dns_rx) = mpsc::unbounded_channel();
    let dns_proxy = if cfg.dns_proxy.enabled {
        let listen_addr: SocketAddr = cfg.dns_proxy.listen_addr.parse().map_err(|e| {
            AgentError::Config(format!(
                "Invalid dns_proxy.listen_addr '{}': {}",
                cfg.dns_proxy.listen_addr, e
            ))
        })?;
        let upstream: Arc<dyn UpstreamResolver> =
            Arc::new(HickoryUpstreamResolver::from_config(&cfg.dns_proxy)?);
        let adapter_guard = if cfg.dns_proxy.configure_host_adapters {
            Some((
                Arc::clone(&platform),
                cfg.dns_proxy.failsafe_fallback_dns.clone(),
            ))
        } else {
            None
        };
        Some(
            RunningDnsProxy::start(
                listen_addr,
                Arc::clone(&dns_state),
                upstream,
                Some(dns_tx),
                adapter_guard,
            )
            .await?,
        )
    } else {
        None
    };

    // Consume DNS events into the encrypted SQLite outbox.
    let dns_engine = Arc::clone(&engine);
    let dns_ev_shutdown = shutdown.clone();
    let dns_ev_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = dns_ev_shutdown.cancelled() => break,
                maybe_ev = dns_rx.recv() => {
                    let Some(ev) = maybe_ev else { break; };
                    let mut guard = dns_engine.lock().await;
                    if let Err(e) = guard.handle_dns_event(ev, now_unix_epoch()) {
                        tracing::warn!(error = %e, "Failed to persist DNS proxy event");
                    }
                }
            }
        }
    });

    // Start platform local IPC server for user-session `guard-helper` processes.
    let ipc_task = {
        let pipe_name = cfg.helper_pipe_name.clone();
        let ipc_engine = Arc::clone(&engine);
        let ipc_shutdown = shutdown.clone();
        let handler = Arc::new(move |peer, msg| {
            let eng = Arc::clone(&ipc_engine);
            async move {
                let mut guard = eng.lock().await;
                match guard.handle_helper_message(
                    peer,
                    msg,
                    current_local_datetime(),
                    now_unix_epoch(),
                ) {
                    Ok(replies) => replies,
                    Err(e) => vec![guard_agent::AgentToHelper::Error {
                        message: e.to_string(),
                    }],
                }
            }
        });
        #[cfg(windows)]
        {
            Some(tokio::spawn(async move {
                if let Err(e) = guard_agent::helper_ipc::windows_pipe::run_named_pipe_server(
                    pipe_name,
                    handler,
                    ipc_shutdown,
                )
                .await
                {
                    tracing::error!(error = %e, "Helper Named Pipe server stopped with error");
                }
            }))
        }
        #[cfg(unix)]
        {
            Some(tokio::spawn(async move {
                if let Err(e) = guard_agent::helper_ipc::unix_socket::run_unix_socket_server(
                    pipe_name,
                    handler,
                    ipc_shutdown,
                )
                .await
                {
                    tracing::error!(error = %e, "Helper Unix socket IPC server stopped with error");
                }
            }))
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (pipe_name, handler, ipc_shutdown);
            Option::<tokio::task::JoinHandle<()>>::None
        }
    };

    // Start mTLS reverse tunnel if a signed server profile or stamped trailer is present.
    let tunnel_task = match stamped_client_cfg {
        Some(stamped) => {
            let t_engine = Arc::clone(&engine);
            let t_data_dir = cfg.data_dir.clone();
            let t_shutdown = shutdown.clone();
            let hb = Duration::from_secs(cfg.heartbeat_interval_secs.max(5));
            Some(tokio::spawn(async move {
                run_stamped_tunnel_loop(stamped, t_data_dir, t_engine, hb, t_shutdown).await;
            }))
        }
        None => None,
    };

    // Start agent-owned HelperSupervisor so `guard-agent --helper` runs as a supervised
    // child subprocess inside each active interactive desktop user session.
    let helper_supervisor_task = if cfg.supervise_helper {
        let exe_path = std::env::current_exe().unwrap_or_else(|_| cfg.installed_binary_path());
        let pipe_name = cfg.helper_pipe_name.clone();
        let sup_platform = Arc::clone(&platform);
        let sup_shutdown = shutdown.clone();
        Some(tokio::spawn(async move {
            let mut supervisor =
                HelperSupervisor::new(exe_path, pipe_name, Box::new(NativeHelperSpawner));
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = sup_shutdown.cancelled() => {
                        supervisor.shutdown_all();
                        break;
                    }
                    _ = ticker.tick() => {
                        if let Ok(sessions) = sup_platform.list_active_sessions() {
                            for ev in supervisor.reconcile(&sessions, std::time::Instant::now()) {
                                match ev {
                                    SupervisorEvent::Spawned { session_id, user_sid, pid } => {
                                        tracing::info!(
                                            session_id,
                                            user_sid = %user_sid,
                                            pid,
                                            "Spawned supervised guard-agent --helper subprocess"
                                        );
                                    }
                                    SupervisorEvent::Exited { session_id, user_sid, exit_code, restart_count } => {
                                        tracing::warn!(
                                            session_id,
                                            user_sid = %user_sid,
                                            exit_code,
                                            restart_count,
                                            "Supervised guard-helper exited; scheduled restart"
                                        );
                                    }
                                    SupervisorEvent::SessionEnded { session_id, user_sid } => {
                                        tracing::info!(
                                            session_id,
                                            user_sid = %user_sid,
                                            "Cleaned up guard-helper for ended session"
                                        );
                                    }
                                    SupervisorEvent::SpawnFailed { session_id, user_sid, error } => {
                                        tracing::warn!(
                                            session_id,
                                            user_sid = %user_sid,
                                            error = %error,
                                            "Failed to spawn supervised guard-helper"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    // Monitor shutdown triggers (Windows SCM stop flag, Ctrl+C, or Unix SIGTERM).
    let sig_shutdown = shutdown.clone();
    tokio::spawn(async move {
        if let Some(flag) = scm_stop_flag {
            loop {
                if flag.load(Ordering::SeqCst) {
                    sig_shutdown.cancel();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        } else {
            #[cfg(unix)]
            {
                let mut term = tokio::signal::unix::signal(
                    tokio::signal::unix::SignalKind::terminate(),
                )
                .ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = async {
                        if let Some(ref mut s) = term {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
                sig_shutdown.cancel();
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
                sig_shutdown.cancel();
            }
        }
    });

    // Main periodic enforcement loop.
    let tick_secs = cfg.enforcement_tick_secs.max(1);
    let mut ticker = tokio::time::interval(Duration::from_secs(tick_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while !shutdown.is_cancelled() {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = ticker.tick() => {
                let mut guard = engine.lock().await;
                if let Err(e) = guard.run_enforcement_tick(
                    current_local_datetime(),
                    now_unix_epoch(),
                    tick_secs,
                ) {
                    tracing::error!(error = %e, "Enforcement tick failed");
                }
            }
        }
    }

    // Graceful teardown: restore failsafe DNS and stop supervised helper children immediately.
    shutdown.cancel();
    if let Some(task) = helper_supervisor_task {
        let _ = task.await;
    }
    if let Some(proxy) = dns_proxy {
        proxy.shutdown().await;
    }
    let _ = dns_ev_task.await;
    if let Some(task) = tunnel_task {
        let _ = task.await;
    }
    if let Some(task) = ipc_task {
        let _ = task.await;
    }

    if let Some(update_res) = engine.lock().await.take_pending_update_restart() {
        return Ok(RuntimeExit::UpdateRestart(update_res.target_path));
    }
    Ok(RuntimeExit::Shutdown)
}

fn default_empty_policy() -> PolicyDocument {
    PolicyDocument {
        schema_version: POLICY_SCHEMA_VERSION,
        policy_id: "default-initial".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        updated_by: "guard-agent".to_string(),
        defaults: PolicyDefaults {
            exempt_admin_accounts: true,
            unassigned_standard_account_mode: UnassignedAccountMode::NotifyOnly,
            idle_threshold_secs: 300,
            count_audio_playback_as_active: true,
            warning_thresholds_mins: vec![15, 5, 1],
            first_login_transparency_banner: true,
            dead_mans_switch_ack_secs: 60,
            uia_probe: UiaProbeConfig {
                enabled: false,
                timeout_ms: 50,
                poll_interval_secs: 10,
                skip_password_fields: true,
                allowlisted_processes: vec!["msedge.exe".to_string(), "chrome.exe".to_string()],
            },
            unapproved_browsers_blocked: vec![],
            install_blocker: InstallBlockerConfig {
                enabled: false,
                deny_path_globs: vec![],
                deny_removable_drive_execution: true,
                global_whitelist: InstallWhitelist::default(),
                watch_downloads_quarantine: true,
                quarantine_extensions: vec![
                    ".exe".to_string(),
                    ".msi".to_string(),
                    ".msix".to_string(),
                    ".bat".to_string(),
                    ".cmd".to_string(),
                    ".ps1".to_string(),
                    ".vbs".to_string(),
                    ".dmg".to_string(),
                    ".pkg".to_string(),
                    ".appimage".to_string(),
                    ".sh".to_string(),
                ],
            },
            soft_landing: SoftLandingConfig::default(),
            tamper_detection: TamperDetectionConfig::default(),
            allow_os_essential_processes: true,
            global_allowed_apps: vec![],
        },
        service_bundles: Default::default(),
        profiles: vec![],
        account_overrides: vec![],
    }
}

fn now_unix_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn run_helper_mode(cli: &Cli) {
    let mut config = HelperConfig::default();
    config.pipe_name = cli.pipe.clone();
    config.activity_poll_secs = cli.activity_poll_secs;
    config.status_poll_secs = cli.status_poll_secs;
    config.enable_tray_ui = cfg!(windows) && !cli.no_tray;

    if let Err(e) = config.validate() {
        eprintln!("Invalid guard-agent --helper configuration: {}", e);
        std::process::exit(2);
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Failed to initialize helper tokio runtime: {}", e);
            std::process::exit(1);
        }
    };

    rt.block_on(async move {
        let connector = Arc::new(NativeNamedPipeConnector::new(config.pipe_name.clone()));

        if cli.status {
            match send_oneshot_request(connector.as_ref(), HelperToAgent::StatusRequest).await {
                Ok(AgentToHelper::StatusUpdate {
                    profile_id,
                    display_name,
                    remaining_minutes,
                    curfew_active,
                    homework_mode_active,
                    trust_mode,
                    chores,
                    ..
                }) => {
                    let snap = HelperStatusSnapshot {
                        profile_id,
                        display_name,
                        remaining_minutes,
                        curfew_active,
                        homework_mode_active,
                        trust_mode,
                        chores,
                    };
                    println!("{}", format_tray_tooltip(&snap));
                    std::process::exit(0);
                }
                Ok(other) => {
                    println!("{:?}", other);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Status request failed: {}", e);
                    std::process::exit(1);
                }
            }
        }

        if let Some(ref code) = cli.unlock_code {
            let req = HelperToAgent::OfflineTotpUnlockRequest {
                code: code.clone(),
                duration_minutes: cli.unlock_mins,
            };
            match send_oneshot_request(connector.as_ref(), req).await {
                Ok(AgentToHelper::UnlockResult {
                    granted, message, ..
                }) => {
                    println!("{}", message);
                    std::process::exit(if granted { 0 } else { 1 });
                }
                Ok(other) => {
                    eprintln!("Unexpected response: {:?}", other);
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("Offline unlock failed: {}", e);
                    std::process::exit(1);
                }
            }
        }

        if let Some(ref chore_id) = cli.chore {
            let req = HelperToAgent::ChoreCompletedRequest {
                chore_id: chore_id.clone(),
            };
            match send_oneshot_request(connector.as_ref(), req).await {
                Ok(AgentToHelper::ChoreResult {
                    granted, message, ..
                }) => {
                    println!("{}", message);
                    std::process::exit(if granted { 0 } else { 1 });
                }
                Ok(other) => {
                    eprintln!("Unexpected response: {:?}", other);
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("Chore request failed: {}", e);
                    std::process::exit(1);
                }
            }
        }

        if let Some(minutes) = cli.request_bonus {
            let reason = cli
                .bonus_reason
                .clone()
                .unwrap_or_else(|| "Requested via guard-agent CLI".to_string());
            let req = HelperToAgent::BonusTimeRequest {
                requested_minutes: minutes,
                reason,
            };
            match send_oneshot_request(connector.as_ref(), req).await {
                Ok(AgentToHelper::RequestResult { ok, message }) => {
                    println!("{}", message);
                    std::process::exit(if ok { 0 } else { 1 });
                }
                Ok(other) => {
                    eprintln!("Unexpected response: {:?}", other);
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("Bonus time request failed: {}", e);
                    std::process::exit(1);
                }
            }
        }

        if let Some(ref note) = cli.flag {
            let max_width = config.snapshot_max_width;
            let quality = config.snapshot_jpeg_quality;
            let max_bytes = config.snapshot_max_bytes;
            let (jpeg_base64, width, height) = match tokio::task::spawn_blocking(move || {
                let capturer = NativeSnapshotCapturer::new();
                capturer.capture_primary_jpeg(max_width, quality, max_bytes)
            })
            .await
            {
                Ok(Ok(snap)) => (
                    Some(base64::engine::general_purpose::STANDARD.encode(&snap.jpeg_bytes)),
                    snap.width,
                    snap.height,
                ),
                _ => (None, 0, 0),
            };
            let req = HelperToAgent::FlagToParent {
                note: note.clone(),
                jpeg_base64,
                width,
                height,
            };
            match send_oneshot_request(connector.as_ref(), req).await {
                Ok(AgentToHelper::RequestResult { ok, message }) => {
                    println!("{}", message);
                    std::process::exit(if ok { 0 } else { 1 });
                }
                Ok(other) => {
                    eprintln!("Unexpected response: {:?}", other);
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("Flag request failed: {}", e);
                    std::process::exit(1);
                }
            }
        }

        let (action_tx, mut action_rx) = mpsc::unbounded_channel::<UiAction>();
        let ui: Arc<dyn HelperUi> = build_helper_ui(&config, action_tx);

        let mut runtime = match HelperRuntime::new(
            config,
            Arc::new(NativeDesktopObserver::new()),
            Arc::new(NativeUiaProbe::new()),
            Arc::new(NativeSnapshotCapturer::new()),
            ui,
        ) {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("Failed to initialize guard-agent --helper runtime: {}", e);
                std::process::exit(1);
            }
        };

        let shutdown = CancellationToken::new();
        let sig_shutdown = shutdown.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                sig_shutdown.cancel();
            }
        });

        if let Err(e) = runtime
            .run_forever(connector, &mut action_rx, shutdown)
            .await
        {
            eprintln!("guard-agent --helper exited with error: {}", e);
            std::process::exit(1);
        }
    });
}

fn build_helper_ui(
    config: &HelperConfig,
    action_tx: mpsc::UnboundedSender<UiAction>,
) -> Arc<dyn HelperUi> {
    #[cfg(windows)]
    {
        if config.enable_tray_ui {
            match guard_helper::win_ui::Win32HelperUi::start(action_tx) {
                Ok(win_ui) => return Arc::new(win_ui),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "Falling back to headless helper UI because Win32 tray init failed"
                    );
                }
            }
        }
        Arc::new(HeadlessHelperUi::new())
    }
    #[cfg(not(windows))]
    {
        let _ = (config, action_tx);
        Arc::new(HeadlessHelperUi::new())
    }
}
