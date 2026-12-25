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

    /// Override HTTP bind address (e.g. 127.0.0.1:8443).
    #[arg(long, global = true)]
    http_bind: Option<String>,

    /// Override mTLS tunnel bind address (e.g. 0.0.0.0:9443).
    #[arg(long, global = true)]
    tunnel_bind: Option<String>,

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

    let spec = ServerRuntimeSpec {
        config_path: cli.config.clone(),
        data_dir: cli.data_dir.clone(),
        http_bind: cfg.server.http_bind.clone(),
        tunnel_bind: cfg.tunnel.bind_addr.clone(),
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
        let running = start_server_with_options(
            cfg,
            data_dir,
            spec,
            Arc::new(NativeServerPersistence),
        )
        .await?;
        eprintln!(
            "TetherGuard server running:\n  Web UI & API  : http://{}\n  mTLS Tunnel   : {}\n  Data Dir      : {}\n  Signing PubKey: {}",
            running.http_addr,
            running.tunnel_addr,
            data_dir_display,
            running.state.signing_key.public_key_hex()
        );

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
