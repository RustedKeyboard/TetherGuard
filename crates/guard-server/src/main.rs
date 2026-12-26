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

fn run_server_blocking(
    cfg: ServerConfig,
    spec: ServerRuntimeSpec,
    scm_stop_flag: Option<Arc<AtomicBool>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let data_dir_display = spec.data_dir.display().to_string();
        let data_dir = spec.data_dir.clone();
        let bind_hint = cfg.server.http_bind.clone();
        let running = match start_server_with_options(
            cfg,
            data_dir,
            spec,
            Arc::new(NativeServerPersistence),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                if matches!(&e, guard_server::error::ServerError::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied)
                {
                    eprintln!(
                        "Failed to bind '{}': permission denied. Binding privileged port 443/80 requires Administrator/root privileges (or `sudo setcap cap_net_bind_service=+ep <binary>` on Linux). For local unprivileged testing, pass `--http-bind 127.0.0.1:8443`.",
                        bind_hint
                    );
                }
                return Err(Box::new(e) as Box<dyn std::error::Error>);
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

        if let Some(flag) = scm_stop_flag {
            while !flag.load(Ordering::SeqCst) {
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
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await?;
            }
        }

        eprintln!("Shutting down TetherGuard server...");
        running.shutdown().await;
        Ok(())
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    if cli.background {
        detach_console_if_windows();
    }

    let (cfg, spec) = load_effective_config(&cli)?;

    if let Some(Commands::Service { action }) = cli.command {
        match action {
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
