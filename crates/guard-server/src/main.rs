use clap::Parser;
use guard_server::config::ServerConfig;
use guard_server::start_server;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "guard-server",
    version,
    about = "TetherGuard self-contained control-plane server, embedded web UI, and mTLS tunnel"
)]
struct Cli {
    /// Path to TOML server configuration file (optional; defaults to built-in self-contained config).
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Data directory for master.key, encrypted SQLite DB, snapshots, and PKI store.
    #[arg(long, default_value = "./tetherguard-server-data")]
    data_dir: PathBuf,

    /// Override HTTP bind address (e.g. 127.0.0.1:8443).
    #[arg(long)]
    http_bind: Option<String>,

    /// Override mTLS tunnel bind address (e.g. 0.0.0.0:9443).
    #[arg(long)]
    tunnel_bind: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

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

    if let Some(http_bind) = cli.http_bind {
        cfg.server.http_bind = http_bind;
    }
    if let Some(tunnel_bind) = cli.tunnel_bind {
        cfg.tunnel.bind_addr = tunnel_bind;
    }

    let data_dir_display = cli.data_dir.display().to_string();
    let running = start_server(cfg, cli.data_dir).await?;
    eprintln!(
        "TetherGuard server running:\n  Web UI & API  : http://{}\n  mTLS Tunnel   : {}\n  Data Dir      : {}\n  Signing PubKey: {}",
        running.http_addr,
        running.tunnel_addr,
        data_dir_display,
        running.state.signing_key.public_key_hex()
    );

    tokio::signal::ctrl_c().await?;
    eprintln!("Shutting down TetherGuard server...");
    running.shutdown().await;
    Ok(())
}
