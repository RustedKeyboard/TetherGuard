use clap::Parser;
use guard_agent::{
    current_local_datetime, load_tunnel_client_config, persist_stamped_trailer_to_data_dir,
    run_tunnel_loop, AgentConfig, AgentError, AgentStore, DnsRuntimeState, EnforcementEngine,
    HickoryUpstreamResolver, HostPlatform, NativeHostPlatform, RunningDnsProxy, UpstreamResolver,
};
use guard_helper::{
    format_tray_tooltip, send_oneshot_request, HeadlessHelperUi, HelperConfig, HelperRuntime,
    HelperStatusSnapshot, HelperUi, NativeDesktopObserver, NativeNamedPipeConnector,
    NativeSnapshotCapturer, NativeUiaProbe, UiAction,
};
use guard_policy::{
    AgentToHelper, HelperToAgent, InstallBlockerConfig, InstallWhitelist, PolicyDefaults,
    PolicyDocument, RulesDocument, UiaProbeConfig, UnassignedAccountMode,
    DEFAULT_HELPER_PIPE_NAME, POLICY_SCHEMA_VERSION,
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
    about = "TetherGuard Unified Windows Agent (LocalSystem service + user-session --helper)"
)]
struct Cli {
    /// Install and start guard-agent as a native Windows LocalSystem service
    /// (also registers the per-user logon Scheduled Task for `guard-agent.exe --helper`).
    #[arg(long)]
    install: bool,

    /// Stop and uninstall the guard-agent Windows service and helper logon task.
    #[arg(long)]
    uninstall: bool,

    /// Internal flag passed by Windows Service Control Manager when starting the service.
    #[arg(long)]
    service: Option<String>,

    /// Run as the interactive user-session desktop tray, UIA probe, and snapshot helper.
    #[arg(long)]
    helper: bool,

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

    // User-session helper mode or one-shot helper CLI commands do not require reading
    // LocalSystem `agent.toml` or `C:\ProgramData\TetherGuard`.
    if cli.helper || cli.status || cli.unlock_code.is_some() || cli.chore.is_some() {
        run_helper_mode(&cli);
        return;
    }

    let cfg = match load_config(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("guard-agent config error: {}", e);
            std::process::exit(1);
        }
    };

    if cli.install {
        #[cfg(windows)]
        {
            if let Ok(exe) = std::env::current_exe() {
                match persist_stamped_trailer_to_data_dir(&exe, &cfg) {
                    Ok(Some(stamped)) => {
                        println!(
                            "Verified server-signed mTLS identity for '{}' (server '{}') and sealed into '{}'.",
                            stamped.device_name,
                            stamped.server_addr,
                            cfg.enrolled_profile_path().display()
                        );
                    }
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("Failed to seal stamped mTLS profile: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            let spec = cfg.service_spec();
            match tether_core::win_service::install_windows_service_spec(&spec) {
                Ok(msg) => {
                    println!("{}", msg);
                    let target_exe = spec.install_target_path();
                    if let Err(e) = register_helper_logon_task(&target_exe) {
                        eprintln!(
                            "Warning: failed to register helper logon Scheduled Task: {}",
                            e
                        );
                    } else {
                        println!(
                            "Registered logon Scheduled Task '\\TetherGuard\\TetherGuardHelper' -> \"{}\" --helper",
                            target_exe.display()
                        );
                    }
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Failed to install guard-agent service: {}", e);
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(windows))]
        {
            eprintln!("--install is only supported on Windows.");
            std::process::exit(1);
        }
    }

    if cli.uninstall {
        #[cfg(windows)]
        {
            let spec = cfg.service_spec();
            unregister_helper_logon_task();
            tether_core::win_service::uninstall_windows_service_at(
                &spec.service_name,
                &spec.install_target_path(),
                true,
            );
            println!("Uninstalled service '{}' and helper logon task.", spec.service_name);
            std::process::exit(0);
        }
        #[cfg(not(windows))]
        {
            eprintln!("--uninstall is only supported on Windows.");
            std::process::exit(1);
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
                    Ok(()) => 0,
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
            eprintln!("--service is only supported on Windows.");
            std::process::exit(1);
        }
    }

    // Default or `--run-foreground`: run in foreground until Ctrl+C.
    if let Err(e) = run_runtime(cfg, cli.policy, cli.rules, None) {
        eprintln!("guard-agent error: {}", e);
        std::process::exit(1);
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
    cfg.validate()?;
    Ok(cfg)
}

fn run_runtime(
    cfg: AgentConfig,
    seed_policy_path: Option<PathBuf>,
    seed_rules_path: Option<PathBuf>,
    scm_stop_flag: Option<Arc<AtomicBool>>,
) -> Result<(), AgentError> {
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
    cfg: AgentConfig,
    seed_policy_path: Option<PathBuf>,
    seed_rules_path: Option<PathBuf>,
    scm_stop_flag: Option<Arc<AtomicBool>>,
) -> Result<(), AgentError> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    set_private_dir_permissions(&cfg.data_dir);

    let master_key = MasterKey::load_or_create(&cfg.data_dir).map_err(AgentError::Crypto)?;

    let store = AgentStore::open(&cfg.sqlite_path(), master_key)?;
    let now_epoch = now_unix_epoch();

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
    let dns_state = Arc::new(RwLock::new(DnsRuntimeState::new(
        policy.clone(),
        rules.as_ref(),
        self_protect,
        cfg.dns_proxy.sinkhole_mode,
    )?));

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

    // Start Windows Named Pipe IPC server for user-session `guard-helper` processes.
    #[cfg(windows)]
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
    };

    // Start mTLS reverse tunnel if a signed server profile or stamped trailer is present.
    let tunnel_task = match load_tunnel_client_config(&cfg)? {
        Some(tunnel_cfg) => {
            let t_engine = Arc::clone(&engine);
            let t_shutdown = shutdown.clone();
            let hb = Duration::from_secs(cfg.heartbeat_interval_secs.max(5));
            Some(tokio::spawn(async move {
                run_tunnel_loop(tunnel_cfg, t_engine, hb, t_shutdown).await;
            }))
        }
        None => None,
    };

    // Monitor shutdown triggers (Windows SCM stop flag or Ctrl+C in foreground mode).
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
            let _ = tokio::signal::ctrl_c().await;
            sig_shutdown.cancel();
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

    // Graceful teardown: restore failsafe DNS immediately on shutdown.
    shutdown.cancel();
    if let Some(proxy) = dns_proxy {
        proxy.shutdown().await;
    }
    let _ = dns_ev_task.await;
    if let Some(task) = tunnel_task {
        let _ = task.await;
    }
    #[cfg(windows)]
    if let Some(task) = ipc_task {
        let _ = task.await;
    }

    Ok(())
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
            },
        },
        service_bundles: Default::default(),
        profiles: vec![],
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

#[cfg(windows)]
fn register_helper_logon_task(exe_path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let tr = format!("\"{}\" --helper", exe_path.display());
    let out = std::process::Command::new("schtasks.exe")
        .args([
            "/Create",
            "/F",
            "/TN",
            r"\TetherGuard\TetherGuardHelper",
            "/SC",
            "ONLOGON",
            "/RL",
            "LIMITED",
            "/TR",
            &tr,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to launch schtasks.exe: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "schtasks /Create failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn unregister_helper_logon_task() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("schtasks.exe")
        .args(["/Delete", "/F", "/TN", r"\TetherGuard\TetherGuardHelper"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}
