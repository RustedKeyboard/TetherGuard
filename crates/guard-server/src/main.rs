use clap::{Parser, Subcommand};
use guard_server::config::ServerConfig;
use guard_server::persistence::{
    self, detach_console_if_windows, NativeServerPersistence, ServerRuntimeSpec,
};
use guard_server::start_server_with_options;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "guard-server",
    version,
    about = "TetherGuard self-contained control-plane server, embedded web UI, and mTLS tunnel"
)]
struct Cli {
    /// Path to TOML server configuration file (optional; defaults to built-in self-contained config).
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Data directory for master.key, encrypted SQLite DB, snapshots, and PKI store.
    #[arg(long, global = true, default_value = "./tetherguard-server-data")]
    data_dir: PathBuf,

    /// Override HTTPS/HTTP web dashboard & API bind address (default: 0.0.0.0:443).
    #[arg(long, alias = "bind-addr", global = true)]
    http_bind: Option<String>,

    /// Override dedicated mTLS 1.3 agent tunnel bind address (default: 0.0.0.0:9443, or "none" to accept agents only on --http-bind via SNI multiplexing).
    #[arg(long, alias = "agent-bind-addr", global = true)]
    tunnel_bind: Option<String>,

    /// Optional plain HTTP port (e.g. 80) that redirects (301) visitors to HTTPS and serves ACME HTTP-01 challenges.
    #[arg(long, global = true)]
    http_redirect_port: Option<u16>,

    /// Disable HTTPS on the web dashboard & API (serve plain HTTP, e.g. behind a reverse proxy or localhost dev).
    #[arg(long, global = true, default_value_t = false)]
    no_tls: bool,

    /// Optional custom PEM TLS certificate file for HTTPS on the web dashboard.
    #[arg(long, global = true)]
    tls_cert: Option<PathBuf>,

    /// Optional custom PEM TLS private key file for HTTPS on the web dashboard.
    #[arg(long, global = true)]
    tls_key: Option<PathBuf>,

    /// Enable automatic Let's Encrypt HTTPS for this domain or public IP (overrides saved Web UI config).
    #[arg(long, global = true)]
    acme_domain: Option<String>,

    /// Optional contact email for ACME / Let's Encrypt registration.
    #[arg(long, global = true)]
    acme_email: Option<String>,

    /// Port for ACME HTTP-01 challenge listener fallback (default: 80).
    #[arg(long, global = true)]
    acme_http_port: Option<u16>,

    /// Use Let's Encrypt Staging ACME directory (for testing without rate limits).
    #[arg(long, global = true, default_value_t = false)]
    acme_staging: bool,

    /// Disable zero-config automatic Let's Encrypt HTTPS provisioning (stay on self-signed cert).
    #[arg(long, global = true, default_value_t = false)]
    no_auto_tls: bool,

    /// Detach the Windows console window (used automatically by logon persistence tasks).
    #[arg(long)]
    background: bool,

    /// Internal flag passed by Windows Service Control Manager when running as a Windows Service.
    #[arg(long)]
    service: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Manage OS auto-start persistence for guard-server (Windows Service/Task, Linux systemd, macOS launchd).
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Manage mTLS PKI Key Groups and generate/revoke/delete client binaries offline.
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
}

#[derive(Subcommand, Debug)]
enum KeysAction {
    /// Generate a new Ed25519 Key Group (CA keypair + server TLS leaf cert).
    CreateGroup {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Comma-separated permissions (connect,heartbeat,inventory,desktop,files,terminal).
        #[arg(long)]
        permissions: Option<String>,
    },
    /// List all server Key Groups.
    ListGroups,
    /// Permanently delete a Key Group and all client keys issued under it.
    DeleteGroup {
        group_id: String,
    },
    /// Mint a unique client keypair + CA-signed cert and stamp a standalone client binary.
    GenerateClient {
        /// Key Group ID (defaults to first group if omitted).
        #[arg(long)]
        group: Option<String>,
        /// Device name (omit or pass --use-hostname for a reusable fleet installer).
        #[arg(long)]
        device: Option<String>,
        /// Create a reusable fleet installer that auto-detects each computer's hostname.
        #[arg(long, default_value_t = false)]
        use_hostname: bool,
        /// Fleet enrollment key lifetime in hours (default: 24; pass 0 for never/manual revoke).
        #[arg(long)]
        enroll_ttl_hours: Option<u64>,
        /// Optional maximum number of computers allowed to enroll with this fleet key.
        #[arg(long)]
        max_enrollments: Option<u32>,
        /// Optional key label.
        #[arg(long, default_value = "default")]
        label: String,
        /// Primary server host:port baked into the generated client binary.
        #[arg(long)]
        server_addr: Option<String>,
        /// Optional fallback server host:port tried if primary fails.
        #[arg(long)]
        fallback_addr: Option<String>,
        /// Target platform (windows-x64, windows-arm64, linux-x64, linux-arm64, macos-arm64, macos-x64).
        #[arg(long)]
        target: Option<String>,
        /// Enable auto-install OS persistence on first run (enabled by default; accepted for Tether CLI parity).
        #[arg(long, default_value_t = false)]
        auto_persist: bool,
        /// Disable auto-install OS persistence on first run (enabled by default).
        #[arg(long, default_value_t = false)]
        no_auto_persist: bool,
        /// Output path for the generated standalone client binary.
        #[arg(long)]
        out: PathBuf,
    },
    /// List all issued client keys.
    ListClients,
    /// Revoke an issued client key (blocks future connections).
    RevokeClient {
        key_id: String,
    },
    /// Permanently delete an issued client key record.
    DeleteClient {
        key_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum ServiceAction {
    /// Install and start auto-start persistence for guard-server.
    Install,
    /// Remove auto-start persistence for guard-server.
    Uninstall,
    /// Show current OS persistence status for guard-server.
    Status,
}

fn load_effective_config(cli: &Cli) -> Result<(ServerConfig, ServerRuntimeSpec), Box<dyn std::error::Error>> {
    let mut cfg = match &cli.config {
        Some(path) => ServerConfig::load_from_file(path)?,
        None => {
            let auto_cfg = cli.data_dir.join("config.toml");
            if auto_cfg.is_file() {
                ServerConfig::load_from_file(&auto_cfg)?
            } else {
                ServerConfig::default()
            }
        }
    };

    if let Some(ref http_bind) = cli.http_bind {
        cfg.server.http_bind = http_bind.clone();
    }
    if let Some(ref tunnel_bind) = cli.tunnel_bind {
        cfg.tunnel.bind_addr = tunnel_bind.clone();
    }
    if cli.no_tls {
        cfg.server.tls.enabled = false;
    }
    if let Some(ref cert) = cli.tls_cert {
        cfg.server.tls.cert_path = Some(cert.clone());
    }
    if let Some(ref key) = cli.tls_key {
        cfg.server.tls.key_path = Some(key.clone());
    }
    if let Some(port) = cli.http_redirect_port {
        cfg.server.tls.http_redirect_port = Some(port);
    }
    if cli.no_auto_tls {
        cfg.server.tls.auto_acme = false;
    }
    if let Some(ref domain) = cli.acme_domain {
        cfg.server.tls.auto_acme = true;
        cfg.server.tls.acme_domain = Some(domain.clone());
    }
    if let Some(ref email) = cli.acme_email {
        cfg.server.tls.acme_email = Some(email.clone());
    }
    if let Some(port) = cli.acme_http_port {
        cfg.server.tls.acme_http_port = port;
    }
    if cli.acme_staging {
        cfg.server.tls.acme_staging = true;
    }

    let mut extra_args = Vec::new();
    if cli.no_tls {
        extra_args.push("--no-tls".to_string());
    }
    if let Some(ref cert) = cli.tls_cert {
        extra_args.push("--tls-cert".to_string());
        extra_args.push(cert.to_string_lossy().into_owned());
    }
    if let Some(ref key) = cli.tls_key {
        extra_args.push("--tls-key".to_string());
        extra_args.push(key.to_string_lossy().into_owned());
    }
    if let Some(port) = cli.http_redirect_port {
        extra_args.push("--http-redirect-port".to_string());
        extra_args.push(port.to_string());
    }
    if cli.no_auto_tls {
        extra_args.push("--no-auto-tls".to_string());
    }
    if let Some(ref domain) = cli.acme_domain {
        extra_args.push("--acme-domain".to_string());
        extra_args.push(domain.clone());
    }
    if let Some(ref email) = cli.acme_email {
        extra_args.push("--acme-email".to_string());
        extra_args.push(email.clone());
    }
    if let Some(port) = cli.acme_http_port {
        extra_args.push("--acme-http-port".to_string());
        extra_args.push(port.to_string());
    }
    if cli.acme_staging {
        extra_args.push("--acme-staging".to_string());
    }

    let spec = ServerRuntimeSpec {
        config_path: cli.config.clone(),
        data_dir: cli.data_dir.clone(),
        http_bind: cfg.server.http_bind.clone(),
        tunnel_bind: cfg.tunnel.bind_addr.clone(),
        extra_args,
        running_as_service: cli.service.is_some(),
    };
    Ok((cfg, spec))
}

fn load_config_for_restart(
    active_cfg_path: &std::path::Path,
    prev_cfg: &ServerConfig,
    prev_spec: &ServerRuntimeSpec,
) -> Result<(ServerConfig, ServerRuntimeSpec), Box<dyn std::error::Error>> {
    let cfg = if active_cfg_path.is_file() {
        ServerConfig::load_from_file(active_cfg_path)?
    } else {
        prev_cfg.clone()
    };
    let spec = ServerRuntimeSpec {
        config_path: prev_spec.config_path.clone(),
        data_dir: prev_spec.data_dir.clone(),
        http_bind: cfg.server.http_bind.clone(),
        tunnel_bind: cfg.tunnel.bind_addr.clone(),
        extra_args: prev_spec.extra_args.clone(),
        running_as_service: prev_spec.running_as_service,
    };
    Ok((cfg, spec))
}

fn run_server_blocking(
    initial_cfg: ServerConfig,
    initial_spec: ServerRuntimeSpec,
    scm_stop_flag: Option<Arc<AtomicBool>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let mut current_cfg = initial_cfg;
        let mut current_spec = initial_spec;
        let mut last_good: Option<(ServerConfig, ServerRuntimeSpec)> = None;

        loop {
            let data_dir_display = current_spec.data_dir.display().to_string();
            let data_dir = current_spec.data_dir.clone();
            let bind_hint = current_cfg.server.http_bind.clone();
            let running = match start_server_with_options(
                current_cfg.clone(),
                data_dir,
                current_spec.clone(),
                Arc::new(NativeServerPersistence),
            )
            .await
            {
                Ok(r) => {
                    last_good = Some((current_cfg.clone(), current_spec.clone()));
                    r
                }
                Err(e) => {
                    if matches!(&e, guard_server::error::ServerError::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied)
                    {
                        eprintln!(
                            "Failed to bind '{}': permission denied. Binding privileged port 443/80 requires Administrator/root privileges (or `sudo setcap cap_net_bind_service=+ep <binary>` on Linux). For local unprivileged testing, pass `--http-bind 127.0.0.1:8443`.",
                            bind_hint
                        );
                    }
                    if let Some((fallback_cfg, fallback_spec)) = last_good.clone() {
                        eprintln!(
                            "Failed to restart with updated config ({}). Reverting to last known-good configuration...",
                            e
                        );
                        current_cfg = fallback_cfg;
                        current_spec = fallback_spec;
                        start_server_with_options(
                            current_cfg.clone(),
                            current_spec.data_dir.clone(),
                            current_spec.clone(),
                            Arc::new(NativeServerPersistence),
                        )
                        .await
                        .map_err(|fe| Box::new(fe) as Box<dyn std::error::Error>)?
                    } else {
                        return Err(Box::new(e) as Box<dyn std::error::Error>);
                    }
                }
            };

            let scheme = if running.tls_enabled { "https" } else { "http" };
            let tunnel_display = if running.dedicated_tunnel_listener {
                running.tunnel_addr.to_string()
            } else {
                format!("{} (single-port SNI multiplexed)", running.http_addr)
            };
            eprintln!(
                "TetherGuard server running:\n  Web UI & API  : {}://{}\n  mTLS Tunnel   : {}\n  Data Dir      : {}\n  Signing PubKey: {}",
                scheme,
                running.http_addr,
                tunnel_display,
                data_dir_display,
                running.state.signing_key.public_key_hex()
            );
            if let Some(ref tls_mgr) = running.state.web_tls {
                let st = tls_mgr.status();
                eprintln!(
                    "  Dashboard TLS : {} (single-port SNI agent multiplexing + HTTP->HTTPS auto-redirect enabled)",
                    st.source
                );
                if let Some(ref acme_mgr) = running.state.acme {
                    let av = acme_mgr.status_view();
                    let method = if av.tls_alpn01_ready {
                        "TLS-ALPN-01 on port 443"
                    } else {
                        "HTTP-01 fallback on port 80"
                    };
                    let target_desc = if av.enabled {
                        if av.domain.is_empty() {
                            format!("enabled — Auto Public IP [{}]", av.state)
                        } else {
                            format!("enabled — {} [{}]", av.domain, av.state)
                        }
                    } else {
                        "disabled".to_string()
                    };
                    eprintln!("  Let's Encrypt : {} ({})", target_desc, method);
                }
            } else {
                eprintln!("  Dashboard TLS : disabled (--no-tls / server.tls.enabled = false)");
            }
            if let Some(redir) = running.http_redirect_addr {
                eprintln!(
                    "  HTTP Redirect : http://{} -> {}://{} (also serves ACME HTTP-01)",
                    redir, scheme, running.http_addr
                );
            }

            let mut should_restart = false;
            if let Some(ref flag) = scm_stop_flag {
                loop {
                    if flag.load(Ordering::SeqCst) {
                        break;
                    }
                    if running.state.is_restart_requested() {
                        should_restart = true;
                        break;
                    }
                    tokio::select! {
                        _ = running.state.restart_notify.notified() => {
                            if running.state.is_restart_requested() {
                                should_restart = true;
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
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
                        _ = async {
                            if !running.state.is_restart_requested() {
                                running.state.restart_notify.notified().await;
                            }
                        } => {
                            should_restart = true;
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    tokio::select! {
                        res = tokio::signal::ctrl_c() => { res?; }
                        _ = async {
                            if !running.state.is_restart_requested() {
                                running.state.restart_notify.notified().await;
                            }
                        } => {
                            should_restart = true;
                        }
                    }
                }
            }

            let active_cfg_path = running.state.active_config_path();
            if should_restart {
                eprintln!("Restarting TetherGuard server with updated configuration...");
            } else {
                eprintln!("Shutting down TetherGuard server...");
            }
            running.shutdown().await;

            if !should_restart {
                return Ok(());
            }

            // Give the OS a brief window to release listening sockets before rebinding.
            tokio::time::sleep(Duration::from_millis(200)).await;
            match load_config_for_restart(&active_cfg_path, &current_cfg, &current_spec) {
                Ok((next_cfg, next_spec)) => {
                    current_cfg = next_cfg;
                    current_spec = next_spec;
                }
                Err(e) => {
                    eprintln!(
                        "Failed to reload '{}' ({}). Keeping last known-good configuration.",
                        active_cfg_path.display(),
                        e
                    );
                    if let Some((fallback_cfg, fallback_spec)) = last_good.clone() {
                        current_cfg = fallback_cfg;
                        current_spec = fallback_spec;
                    }
                }
            }
        }
    })
}

fn run_keys_command(
    cfg: &ServerConfig,
    data_dir: &std::path::Path,
    action: KeysAction,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    let master_key = tether_core::MasterKey::load_or_create_with_env(
        data_dir,
        &cfg.storage.encryption_key_env,
    )
    .map_err(|e| format!("Failed to load master key: {}", e))?;
    let pki_dir = data_dir.join("pki");
    let mut store = tether_core::PkiStore::load_or_create(&pki_dir, Arc::new(master_key))
        .map_err(|e| format!("Failed to load PKI store: {}", e))?;
    if store.groups().is_empty() {
        store
            .create_group(
                guard_server::state::DEFAULT_GROUP_NAME.to_string(),
                "Default TetherGuard agents group".to_string(),
                None,
            )
            .map_err(|e| format!("Failed to create default group: {}", e))?;
    }

    match action {
        KeysAction::CreateGroup {
            name,
            description,
            permissions,
        } => {
            let perms = permissions.map(|p| {
                p.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            });
            let g = store.create_group(name, description, perms)?;
            println!(
                "Created Key Group '{}' (id={}, ca_sha256={})",
                g.name, g.id, g.ca_fingerprint_sha256
            );
        }
        KeysAction::ListGroups => {
            for g in store.list_groups_public(|_| false) {
                println!(
                    "{}\t{}\tactive={}/{}\tca_sha256={}",
                    g.id, g.name, g.active_key_count, g.client_key_count, g.ca_fingerprint_sha256
                );
            }
        }
        KeysAction::DeleteGroup { group_id } => {
            let removed = store.delete_group(&group_id)?;
            println!(
                "Deleted Key Group '{}' (removed {} client key(s))",
                group_id, removed
            );
        }
        KeysAction::GenerateClient {
            group,
            device,
            use_hostname,
            enroll_ttl_hours,
            max_enrollments,
            label,
            server_addr,
            fallback_addr,
            target,
            auto_persist,
            no_auto_persist,
            out,
        } => {
            let group_id = match group {
                Some(g) => g,
                None => store
                    .groups()
                    .first()
                    .map(|g| g.id.clone())
                    .ok_or("No PKI group available")?,
            };
            let target_id: &str = target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| guard_server::templates::host_default_target_id());
            let (_parsed_target, template_bytes) =
                guard_server::templates::load_agent_template(target_id, Some(data_dir))
                    .map_err(|e| format!("Failed to load template '{}': {}", target_id, e))?;
            let effective_use_hostname =
                use_hostname || device.as_deref().map(str::trim).unwrap_or("").is_empty();
            let device_name = device.unwrap_or_default();
            let eff_server_addr = server_addr
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| cfg.tunnel.bind_addr.clone());

            let _ = auto_persist;
            let effective_auto_persist = !no_auto_persist;
            let (rec, exe_bytes) = store.mint_and_stamp_client_ex(
                &group_id,
                device_name,
                label,
                eff_server_addr,
                fallback_addr,
                tether_core::DesktopCodec::Auto,
                effective_auto_persist,
                effective_use_hostname,
                enroll_ttl_hours,
                max_enrollments,
                &template_bytes,
            )?;
            if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out, &exe_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755));
            }
            println!(
                "Generated signed client binary '{}' (key_id={}, group={}, device={}, target={}, auto_persist={}, size={} bytes)",
                out.display(),
                rec.id,
                rec.group_id,
                rec.device_name,
                target_id,
                rec.auto_persist,
                exe_bytes.len()
            );
            if rec.is_enrollment_key {
                let exp_desc = match rec.enrollment_expires_at {
                    Some(ts) => format!(
                        "epoch {} ({}h TTL)",
                        ts,
                        enroll_ttl_hours.unwrap_or(tether_core::pki::DEFAULT_ENROLLMENT_TTL_HOURS)
                    ),
                    None => "never (manual revoke)".to_string(),
                };
                let max_desc = rec
                    .max_enrollments
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "unlimited".to_string());
                println!(
                    "  Fleet installer: expires={}, max_enrollments={}",
                    exp_desc, max_desc
                );
            }
        }
        KeysAction::ListClients => {
            for c in store.client_keys() {
                let status = if c.revoked {
                    "REVOKED"
                } else if c.is_enrollment_key {
                    "FLEET"
                } else {
                    "ACTIVE"
                };
                println!(
                    "{}\t{}\t{}\tgroup={}\tserver={}\tauto_persist={}\tdevice={}",
                    c.id, status, c.label, c.group_id, c.server_addr, c.auto_persist, c.device_name
                );
            }
        }
        KeysAction::RevokeClient { key_id } => {
            let rec = store.revoke_client_key(&key_id)?;
            println!(
                "Revoked client key '{}' (device='{}')",
                rec.id, rec.device_name
            );
        }
        KeysAction::DeleteClient { key_id } => {
            store.delete_client_key(&key_id)?;
            println!("Deleted client key '{}'", key_id);
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    if cli.background {
        detach_console_if_windows();
    }

    let (cfg, spec) = load_effective_config(&cli)?;

    if let Some(cmd) = cli.command {
        match cmd {
            Commands::Service { action } => match action {
                ServiceAction::Install => match persistence::install(&spec, true) {
                    Ok(msg) => {
                        println!("{}", msg);
                        return Ok(());
                    }
                    Err(e) => {
                        eprintln!("Failed to install guard-server persistence: {}", e);
                        std::process::exit(1);
                    }
                },
                ServiceAction::Uninstall => match persistence::uninstall(&spec) {
                    Ok(msg) => {
                        println!("{}", msg);
                        return Ok(());
                    }
                    Err(e) => {
                        eprintln!("Failed to uninstall guard-server persistence: {}", e);
                        std::process::exit(1);
                    }
                },
                ServiceAction::Status => {
                    let st = persistence::status(&spec);
                    println!("{}", serde_json::to_string_pretty(&st)?);
                    return Ok(());
                }
            },
            Commands::Keys { action } => {
                if let Err(e) = run_keys_command(&cfg, &cli.data_dir, action) {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
                return Ok(());
            }
        }
    }

    if let Some(svc_name) = cli.service {
        #[cfg(windows)]
        {
            let res = tether_core::win_service::run_in_process_windows_service(
                &svc_name,
                move |stop_flag| match run_server_blocking(cfg, spec, Some(stop_flag)) {
                    Ok(()) => 0,
                    Err(e) => {
                        eprintln!("guard-server service exited with error: {}", e);
                        1
                    }
                },
            );
            if let Err(e) = res {
                eprintln!("{}", e);
                std::process::exit(1);
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let _ = svc_name;
            eprintln!("--service is only supported on Windows.");
            std::process::exit(1);
        }
    }

    run_server_blocking(cfg, spec, None)
}
