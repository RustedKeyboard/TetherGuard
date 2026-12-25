//! Tether Server v1.4.0
mod acme;
mod agent_listener;
mod alerts;
mod audit;
mod auth;
mod backup;
pub use tether_core::crypto;
mod device_meta;
mod jobs;
mod persistence;
pub use tether_core::pki;
mod updater;
mod web_tls;
mod ws_bridge;

use acme::{
    AcmeChallengeStore, AcmeManager, AcmePersistedConfig, UpdateAcmeConfigRequest,
    ACME_TLS_ALPN_PROTO,
};
use agent_listener::{ActiveSessions, AgentUpdateProgress};
use alerts::{AlertManager, AlertSettings};
use audit::AuditLog;
use auth::{
    build_clear_session_cookie, build_session_set_cookie, extract_session_token, is_same_origin,
    AuthManager, AuthedUser, LoginOutcome, Role,
};
use clap::{Parser, Subcommand};
use crypto::MasterKey;
use device_meta::DeviceMetaStore;
use jobs::{JobStore, JobTargetResult};
use persistence::ServerRuntimeConfig;
use pki::PkiStore;
use tether_core::{parse_group_id_from_sni, ClientTarget, DesktopCodec, ScriptShell, SystemTelemetry};
use rustls::server::Acceptor;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::time;
use tokio_rustls::LazyConfigAcceptor;
use web_tls::ReloadableWebTls;

const DASHBOARD_HTML: &str = include_str!("../assets/dashboard.html");
const SETTINGS_HTML: &str = include_str!("../assets/settings.html");
const TERMINAL_HTML: &str = include_str!("../assets/terminal.html");
const DEVICES_HTML: &str = include_str!("../assets/devices.html");
const INFO_HTML: &str = include_str!("../assets/info.html");
const SESSION_HTML: &str = include_str!("../assets/session.html");
const LOGIN_HTML: &str = include_str!("../assets/login.html");
const THEME_JS: &str = include_str!("../assets/theme.js");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/tether.ico");
const ICON_SVG: &str = include_str!("../assets/tether-icon.svg");
const LOGO_SVG: &str = include_str!("../assets/tether-logo.svg");
const ICON_192_PNG: &[u8] = include_bytes!("../assets/icon-192.png");
const ICON_512_PNG: &[u8] = include_bytes!("../assets/tether-icon.png");
const MANIFEST_JSON: &str = include_str!("../assets/manifest.json");
const XTERM_JS: &str = include_str!("../assets/vendor/xterm.js");
const XTERM_CSS: &str = include_str!("../assets/vendor/xterm.css");
const XTERM_FIT_JS: &str = include_str!("../assets/vendor/xterm-addon-fit.js");
const EMBEDDED_TEMPLATE_WINDOWS_X64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-windows-x64.exe.gz"));
const EMBEDDED_TEMPLATE_WINDOWS_ARM64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-windows-arm64.exe.gz"));
const EMBEDDED_TEMPLATE_WINDOWS_X86_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-windows-x86.exe.gz"));
const EMBEDDED_TEMPLATE_MACOS_ARM64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-macos-arm64.gz"));
const EMBEDDED_TEMPLATE_MACOS_X64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-macos-x64.gz"));
const EMBEDDED_TEMPLATE_LINUX_X64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-linux-x64.gz"));
const EMBEDDED_TEMPLATE_LINUX_ARM64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-linux-arm64.gz"));
const EMBEDDED_TEMPLATE_LINUX_X64_HEADLESS_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-linux-x64-headless.gz"));
const EMBEDDED_TEMPLATE_LINUX_ARM64_HEADLESS_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-linux-arm64-headless.gz"));
const EMBEDDED_TEMPLATE_LINUX_X64_MUSL_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-linux-x64-musl.gz"));
const EMBEDDED_TEMPLATE_LINUX_ARM64_MUSL_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-linux-arm64-musl.gz"));
const EMBEDDED_TEMPLATE_LINUX_ARMV7_MUSL_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-linux-armv7-musl.gz"));
const EMBEDDED_TEMPLATE_FREEBSD_X64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tether-agent-freebsd-x64.gz"));

fn embedded_gz_for_target(target: ClientTarget) -> &'static [u8] {
    match target {
        ClientTarget::WindowsX64 => EMBEDDED_TEMPLATE_WINDOWS_X64_GZ,
        ClientTarget::WindowsArm64 => EMBEDDED_TEMPLATE_WINDOWS_ARM64_GZ,
        ClientTarget::WindowsX86 => EMBEDDED_TEMPLATE_WINDOWS_X86_GZ,
        ClientTarget::MacosArm64 => EMBEDDED_TEMPLATE_MACOS_ARM64_GZ,
        ClientTarget::MacosX64 => EMBEDDED_TEMPLATE_MACOS_X64_GZ,
        ClientTarget::LinuxX64 => EMBEDDED_TEMPLATE_LINUX_X64_GZ,
        ClientTarget::LinuxArm64 => EMBEDDED_TEMPLATE_LINUX_ARM64_GZ,
        ClientTarget::LinuxX64Headless => EMBEDDED_TEMPLATE_LINUX_X64_HEADLESS_GZ,
        ClientTarget::LinuxArm64Headless => EMBEDDED_TEMPLATE_LINUX_ARM64_HEADLESS_GZ,
        ClientTarget::LinuxX64Musl => EMBEDDED_TEMPLATE_LINUX_X64_MUSL_GZ,
        ClientTarget::LinuxArm64Musl => EMBEDDED_TEMPLATE_LINUX_ARM64_MUSL_GZ,
        ClientTarget::LinuxArmv7Musl => EMBEDDED_TEMPLATE_LINUX_ARMV7_MUSL_GZ,
        ClientTarget::FreebsdX64 => EMBEDDED_TEMPLATE_FREEBSD_X64_GZ,
    }
}

fn is_gzip_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 18 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn gzip_uncompressed_size_hint(gz: &[u8]) -> usize {
    if is_gzip_bytes(gz) {
        let tail = &gz[gz.len() - 4..];
        u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as usize
    } else {
        gz.len()
    }
}

fn decompress_gzip_bytes(gz: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut decoder = flate2::read::GzDecoder::new(gz);
    let mut out = Vec::with_capacity(gzip_uncompressed_size_hint(gz));
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("Failed to decompress gzip template: {}", e))?;
    Ok(out)
}

#[cfg(test)]
fn test_host_client_template() -> &'static [u8] {
    static CACHE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let gz = embedded_gz_for_target(ClientTarget::host_default());
            if is_gzip_bytes(gz) {
                decompress_gzip_bytes(gz).expect("decompress host client template")
            } else {
                gz.to_vec()
            }
        })
        .as_slice()
}

const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_BACKUP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 128;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Parser, Debug)]
#[command(name = "tether-server", version = SERVER_VERSION, about = "Tether Web & mTLS Server")]
struct Args {
    /// Address and port to bind the HTTP web dashboard & WebSocket server to
    #[arg(long, default_value = "127.0.0.1:8443")]
    bind_addr: String,

    /// Address and port to bind the dedicated mTLS 1.3 agent listener to (or "none" to accept agents only on --bind-addr via SNI multiplexing)
    #[arg(long, default_value = "127.0.0.1:8444")]
    agent_bind_addr: String,

    /// Optional plain HTTP port (e.g. 80) that redirects (301) visitors to HTTPS on --bind-addr
    #[arg(long)]
    http_redirect_port: Option<u16>,

    /// Directory for persistent server key groups and client key metadata
    #[arg(long, default_value = "./data")]
    data_dir: PathBuf,

    /// Optional path to an external tether-agent template executable (overrides host target template)
    #[arg(long)]
    client_template: Option<PathBuf>,

    /// Optional directory containing external multi-OS client templates (defaults to <data_dir>/templates)
    #[arg(long)]
    client_templates_dir: Option<PathBuf>,

    /// Disable HTTPS on the web dashboard (use plain HTTP, e.g. behind Caddy/Nginx or localhost dev)
    #[arg(long, default_value_t = false)]
    no_tls: bool,

    /// Optional custom PEM TLS certificate file for HTTPS on the web dashboard
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// Optional custom PEM TLS private key file for HTTPS on the web dashboard
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Enable automatic Let's Encrypt HTTPS for this domain or public IP (overrides saved Web UI config)
    #[arg(long)]
    acme_domain: Option<String>,

    /// Optional contact email for ACME / Let's Encrypt registration
    #[arg(long)]
    acme_email: Option<String>,

    /// Port for ACME HTTP-01 challenge listener fallback (default: 80)
    #[arg(long, default_value_t = 80)]
    acme_http_port: u16,

    /// Use Let's Encrypt Staging ACME directory (for testing without rate limits)
    #[arg(long, default_value_t = false)]
    acme_staging: bool,

    /// Disable zero-config automatic Let's Encrypt HTTPS provisioning (stay on self-signed cert)
    #[arg(long, default_value_t = false)]
    no_auto_tls: bool,

    /// Run detached with no console window on Windows (used by auto-start persistence)
    #[arg(long, default_value_t = false)]
    background: bool,

    /// Internal: wait for previous server PID to exit during safe self-update
    #[arg(long, hide = true)]
    wait_pid: Option<u32>,

    /// Internal: remove old server executable after safe self-update restart
    #[arg(long, hide = true)]
    cleanup_old: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug, Clone)]
enum Command {
    /// Manage server Key Groups (CA keypairs) and generate/revoke paired client binaries
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// Emergency local CLI administration for dashboard password and 2FA recovery
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Manage OS auto-start persistence for tether-server (Windows Scheduled Task / Linux systemd)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Export or restore a passphrase-encrypted server backup archive (.tetherbak)
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Check for or apply a safe tether-server binary update without touching --data-dir or paired keys
    Update {
        /// Only check for the latest GitHub Release without installing
        #[arg(long, default_value_t = false)]
        check: bool,
        /// GitHub repository slug (default: RustedKeyboard/Tether)
        #[arg(long)]
        repo: Option<String>,
        /// Optional local .zip, .tar.gz, or raw tether-server binary to install offline
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional expected SHA-256 hex digest when installing via --file
        #[arg(long)]
        sha256: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum BackupAction {
    /// Export all server PKI, keys, auth, settings, scripts, jobs, and TLS certs to an encrypted .tetherbak file
    Export {
        /// Output archive file path (e.g. ./tether-backup.tetherbak)
        #[arg(long)]
        out: PathBuf,
        /// Backup passphrase (min 12 chars). Omit to read from TETHER_BACKUP_PASSPHRASE env var.
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Restore server state from an encrypted .tetherbak archive into --data-dir
    Restore {
        /// Input archive file path (.tetherbak)
        #[arg(long)]
        file: PathBuf,
        /// Backup passphrase. Omit to read from TETHER_BACKUP_PASSPHRASE env var.
        #[arg(long)]
        passphrase: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum ServiceAction {
    /// Register tether-server to start automatically on login/boot
    Install,
    /// Remove tether-server auto-start persistence
    Uninstall,
    /// Check whether tether-server auto-start persistence is installed
    Status,
}

#[derive(Subcommand, Debug, Clone)]
enum AuthAction {
    /// Reset a user password (defaults to primary admin; reads --password or TETHER_ADMIN_PASSWORD)
    ResetPassword {
        /// Optional target username (defaults to primary administrator)
        #[arg(long)]
        user: Option<String>,
        /// New password (minimum 10 characters). Omit to read from TETHER_ADMIN_PASSWORD env var.
        #[arg(long)]
        password: Option<String>,
    },
    /// Disable TOTP 2FA and clear recovery codes for a user (defaults to primary admin)
    Disable2fa {
        /// Optional target username (defaults to primary administrator)
        #[arg(long)]
        user: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
enum KeysAction {
    /// Generate a new Ed25519 Key Group (CA keypair + server TLS leaf cert)
    CreateGroup {
        /// Human-readable name for the Key Group / Access Control Group
        #[arg(long)]
        name: String,

        /// Optional description
        #[arg(long, default_value = "")]
        description: String,

        /// Comma-separated permissions (connect,heartbeat,inventory,desktop,files,terminal)
        #[arg(long)]
        permissions: Option<String>,
    },
    /// List all server Key Groups
    ListGroups,
    /// Permanently delete a Key Group and all client keys issued under it
    DeleteGroup {
        /// Key Group ID (e.g. grp_...)
        group_id: String,
    },
    /// Mint a new unique client keypair + CA-signed cert and emit a standalone client .exe
    GenerateClient {
        /// Key Group ID to sign this client with
        #[arg(long)]
        group: String,

        /// Device name (omit or pass --use-hostname to create a reusable fleet installer that pulls each computer's hostname)
        #[arg(long)]
        device: Option<String>,

        /// Create a reusable fleet installer that auto-detects each computer's hostname on first connect
        #[arg(long, default_value_t = false)]
        use_hostname: bool,

        /// Fleet enrollment key lifetime in hours when --use-hostname is set (default: 24; pass 0 for never/manual revoke)
        #[arg(long)]
        enroll_ttl_hours: Option<u64>,

        /// Optional maximum number of computers that may enroll with this --use-hostname fleet key (omit for unlimited)
        #[arg(long)]
        max_enrollments: Option<u32>,

        /// Optional key label (e.g. primary, backup)
        #[arg(long, default_value = "default")]
        label: String,

        /// Server host:port baked into the generated client .exe
        #[arg(long)]
        server_addr: Option<String>,

        /// Optional fallback server host:port (e.g. tether.example.com:443) tried if primary fails
        #[arg(long)]
        fallback_addr: Option<String>,

        /// Default Remote Desktop codec baked into client binary (auto, jpeg-tiles, h264)
        #[arg(long, default_value = "auto")]
        codec: String,

        /// Target platform for the generated client (windows-x64, linux-x64, linux-x64-headless)
        #[arg(long)]
        target: Option<String>,

        /// Bake auto-install OS persistence on first run into the generated client binary
        #[arg(long, default_value_t = false)]
        auto_persist: bool,

        /// Output path for the generated standalone client binary
        #[arg(long)]
        out: PathBuf,
    },
    /// List all issued client keys
    ListClients,
    /// Revoke an issued client key (blocks future connections)
    RevokeClient {
        /// Client Key ID (e.g. key_...)
        key_id: String,
    },
    /// Permanently delete an issued client key record
    DeleteClient {
        /// Client Key ID (e.g. key_...)
        key_id: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct UiTheme {
    preset: String,
    bg: String,
    surface: String,
    card: String,
    input_bg: String,
    border: String,
    accent: String,
    text: String,
    muted: String,
}

impl Default for UiTheme {
    fn default() -> Self {
        Self {
            preset: "midnight_teal".to_string(),
            bg: "#1a1a2e".to_string(),
            surface: "#16213e".to_string(),
            card: "#1e2a4a".to_string(),
            input_bg: "#0f172a".to_string(),
            border: "#2d3b5e".to_string(),
            accent: "#4ecdc4".to_string(),
            text: "#e2e8f0".to_string(),
            muted: "#94a3b8".to_string(),
        }
    }
}

fn is_valid_hex_color(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7 && b[0] == b'#' && b[1..].iter().all(|c| c.is_ascii_hexdigit())
}

fn sanitize_theme(raw: &UiTheme) -> UiTheme {
    let def = UiTheme::default();
    let pick = |val: &str, fallback: String| {
        if is_valid_hex_color(val) {
            val.to_ascii_lowercase()
        } else {
            fallback
        }
    };
    let preset = {
        let p = raw.preset.trim();
        if !p.is_empty()
            && p.len() <= 32
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            p.to_string()
        } else {
            def.preset
        }
    };
    UiTheme {
        preset,
        bg: pick(&raw.bg, def.bg),
        surface: pick(&raw.surface, def.surface),
        card: pick(&raw.card, def.card),
        input_bg: pick(&raw.input_bg, def.input_bg),
        border: pick(&raw.border, def.border),
        accent: pick(&raw.accent, def.accent),
        text: pick(&raw.text, def.text),
        muted: pick(&raw.muted, def.muted),
    }
}

const DEFAULT_SESSION_IDLE_MINS: u64 = 60;

fn default_session_idle_mins() -> u64 {
    DEFAULT_SESSION_IDLE_MINS
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ServerSettings {
    security_headers: bool,
    cors_enabled: bool,
    max_body_bytes: usize,
    timeout_secs: u64,
    thumbnail_refresh_secs: u64,
    #[serde(default = "default_session_idle_mins")]
    session_idle_timeout_mins: u64,
    api_logging: bool,
    rate_limit_enabled: bool,
    #[serde(default)]
    theme: UiTheme,
    #[serde(default)]
    alerts: AlertSettings,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            security_headers: true,
            cors_enabled: false,
            max_body_bytes: MAX_BODY_BYTES,
            timeout_secs: IO_TIMEOUT.as_secs(),
            thumbnail_refresh_secs: agent_listener::DEFAULT_THUMBNAIL_REFRESH_SECS,
            session_idle_timeout_mins: DEFAULT_SESSION_IDLE_MINS,
            api_logging: true,
            rate_limit_enabled: true,
            theme: UiTheme::default(),
            alerts: AlertSettings::default(),
        }
    }
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    security_headers: Option<bool>,
    cors_enabled: Option<bool>,
    max_body_bytes: Option<usize>,
    timeout_secs: Option<u64>,
    thumbnail_refresh_secs: Option<u64>,
    session_idle_timeout_mins: Option<u64>,
    api_logging: Option<bool>,
    rate_limit_enabled: Option<bool>,
    theme: Option<UiTheme>,
    alerts: Option<AlertSettings>,
}

enum TemplateSource {
    EmbeddedGz(&'static [u8]),
    ExternalGz(Arc<Vec<u8>>),
    Raw(Arc<Vec<u8>>),
}

impl TemplateSource {
    fn size_info(&self) -> (usize, usize) {
        match self {
            Self::EmbeddedGz(gz) => (gzip_uncompressed_size_hint(gz), gz.len()),
            Self::ExternalGz(gz) => (gzip_uncompressed_size_hint(gz), gz.len()),
            Self::Raw(raw) => (raw.len(), raw.len()),
        }
    }
}

struct ClientTemplateRegistry {
    sources: HashMap<ClientTarget, TemplateSource>,
    decompressed_cache: RwLock<HashMap<ClientTarget, Arc<Vec<u8>>>>,
}

impl ClientTemplateRegistry {
    fn load(
        data_dir: &std::path::Path,
        override_single: Option<&PathBuf>,
        override_dir: Option<&PathBuf>,
    ) -> Result<Self, String> {
        let mut sources: HashMap<ClientTarget, TemplateSource> = HashMap::new();

        for &target in ClientTarget::ALL {
            let embedded = embedded_gz_for_target(target);
            if !embedded.is_empty() {
                if is_gzip_bytes(embedded) {
                    sources.insert(target, TemplateSource::EmbeddedGz(embedded));
                } else {
                    sources.insert(target, TemplateSource::Raw(Arc::new(embedded.to_vec())));
                }
            }
        }

        // Overlay any external templates found in <exe_dir>/templates, <data_dir>/templates, or --client-templates-dir.
        let mut search_dirs: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                let sidecar = parent.join("templates");
                if sidecar.is_dir() {
                    search_dirs.push(sidecar);
                }
            }
        }
        let primary_dir = override_dir
            .cloned()
            .unwrap_or_else(|| data_dir.join("templates"));
        if primary_dir.is_dir() && !search_dirs.iter().any(|d| d == &primary_dir) {
            search_dirs.push(primary_dir);
        }

        for dir in search_dirs {
            for &target in ClientTarget::ALL {
                let raw_candidate = dir.join(target.template_filename());
                let gz_candidate = dir.join(format!("{}.gz", target.template_filename()));
                if raw_candidate.is_file() {
                    let bytes = fs::read(&raw_candidate).map_err(|e| {
                        format!(
                            "Failed to read external client template '{}': {}",
                            raw_candidate.display(),
                            e
                        )
                    })?;
                    if !bytes.is_empty() {
                        sources.insert(target, TemplateSource::Raw(Arc::new(bytes)));
                    }
                } else if gz_candidate.is_file() {
                    let bytes = fs::read(&gz_candidate).map_err(|e| {
                        format!(
                            "Failed to read external gzip client template '{}': {}",
                            gz_candidate.display(),
                            e
                        )
                    })?;
                    if !bytes.is_empty() {
                        sources.insert(target, TemplateSource::ExternalGz(Arc::new(bytes)));
                    }
                }
            }
        }

        if let Some(path) = override_single {
            let bytes = fs::read(path).map_err(|e| {
                format!(
                    "Failed to read --client-template '{}': {}",
                    path.display(),
                    e
                )
            })?;
            if bytes.is_empty() {
                return Err(format!("--client-template '{}' is empty", path.display()));
            }
            let src = if is_gzip_bytes(&bytes) {
                TemplateSource::ExternalGz(Arc::new(bytes))
            } else {
                TemplateSource::Raw(Arc::new(bytes))
            };
            sources.insert(ClientTarget::host_default(), src);
        }

        Ok(Self {
            sources,
            decompressed_cache: RwLock::new(HashMap::new()),
        })
    }

    #[cfg(test)]
    fn from_single(target: ClientTarget, bytes: Arc<Vec<u8>>) -> Self {
        let mut sources = HashMap::new();
        if !bytes.is_empty() {
            let src = if is_gzip_bytes(&bytes) {
                TemplateSource::ExternalGz(bytes)
            } else {
                TemplateSource::Raw(bytes)
            };
            sources.insert(target, src);
        }
        Self {
            sources,
            decompressed_cache: RwLock::new(HashMap::new()),
        }
    }

    fn size_info(&self, target: ClientTarget) -> Option<(usize, usize)> {
        self.sources.get(&target).map(|s| s.size_info())
    }

    fn get(&self, target: ClientTarget) -> Option<Arc<Vec<u8>>> {
        if let Ok(cache) = self.decompressed_cache.read() {
            if let Some(hit) = cache.get(&target) {
                return Some(Arc::clone(hit));
            }
        }
        let source = self.sources.get(&target)?;
        match source {
            TemplateSource::Raw(raw) => Some(Arc::clone(raw)),
            TemplateSource::EmbeddedGz(gz) => {
                let decoded = Arc::new(decompress_gzip_bytes(gz).ok()?);
                if let Ok(mut cache) = self.decompressed_cache.write() {
                    cache.insert(target, Arc::clone(&decoded));
                }
                Some(decoded)
            }
            TemplateSource::ExternalGz(gz) => {
                let decoded = Arc::new(decompress_gzip_bytes(gz).ok()?);
                if let Ok(mut cache) = self.decompressed_cache.write() {
                    cache.insert(target, Arc::clone(&decoded));
                }
                Some(decoded)
            }
        }
    }

    fn available_ids(&self) -> Vec<&'static str> {
        ClientTarget::ALL
            .iter()
            .copied()
            .filter(|t| self.sources.contains_key(t))
            .map(|t| t.id())
            .collect()
    }
}

struct AppState {
    bind_addr: String,
    agent_bind_addr: String,
    tls_enabled: bool,
    web_tls: Option<Arc<ReloadableWebTls>>,
    acme: Option<Arc<AcmeManager>>,
    runtime_cfg: ServerRuntimeConfig,
    settings_path: PathBuf,
    start_time: Instant,
    request_count: AtomicU64,
    active_connections: AtomicUsize,
    settings: Mutex<ServerSettings>,
    pki: Arc<RwLock<PkiStore>>,
    sessions: Arc<ActiveSessions>,
    client_templates: Arc<ClientTemplateRegistry>,
    auth: Arc<AuthManager>,
    audit: Arc<AuditLog>,
    alerts: Arc<AlertManager>,
    jobs: Arc<JobStore>,
    device_meta: Arc<DeviceMetaStore>,
    update_in_progress: AtomicBool,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        bind_addr: String,
        agent_bind_addr: String,
        tls_enabled: bool,
        web_tls: Option<Arc<ReloadableWebTls>>,
        runtime_cfg: ServerRuntimeConfig,
        data_dir: &std::path::Path,
        pki: Arc<RwLock<PkiStore>>,
        sessions: Arc<ActiveSessions>,
        client_templates: Arc<ClientTemplateRegistry>,
        auth: Arc<AuthManager>,
        audit: Arc<AuditLog>,
    ) -> Self {
        let settings_path = data_dir.join("settings.json");
        let loaded_settings = fs::read_to_string(&settings_path)
            .ok()
            .and_then(|s| serde_json::from_str::<ServerSettings>(&s).ok())
            .map(|mut s| {
                s.max_body_bytes = s.max_body_bytes.clamp(256, MAX_BODY_BYTES);
                s.timeout_secs = s.timeout_secs.clamp(5, 120);
                s.thumbnail_refresh_secs = if s.thumbnail_refresh_secs == 0 {
                    0
                } else {
                    s.thumbnail_refresh_secs.clamp(2, 300)
                };
                s.session_idle_timeout_mins = if s.session_idle_timeout_mins == 0 {
                    0
                } else {
                    s.session_idle_timeout_mins.clamp(5, 720)
                };
                s.theme = sanitize_theme(&s.theme);
                s.alerts.sanitize();
                s
            })
            .unwrap_or_default();

        sessions.set_thumbnail_interval_secs(loaded_settings.thumbnail_refresh_secs);
        let alerts = Arc::new(AlertManager::new(loaded_settings.alerts.clone()));
        let jobs = Arc::new(
            JobStore::open(data_dir).unwrap_or_else(|e| {
                eprintln!("Warning: failed to open JobStore ({}); falling back to temp dir", e);
                JobStore::open(&std::env::temp_dir().join("tether_jobs_fallback")).unwrap()
            }),
        );
        let device_meta = Arc::new(
            DeviceMetaStore::open(data_dir).unwrap_or_else(|e| {
                eprintln!(
                    "Warning: failed to open DeviceMetaStore ({}); falling back to temp dir",
                    e
                );
                DeviceMetaStore::open(&std::env::temp_dir().join("tether_devmeta_fallback")).unwrap()
            }),
        );

        Self {
            bind_addr,
            agent_bind_addr,
            tls_enabled,
            web_tls,
            acme: None,
            runtime_cfg,
            settings_path,
            start_time: Instant::now(),
            request_count: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
            settings: Mutex::new(loaded_settings),
            pki,
            sessions,
            client_templates,
            auth,
            audit,
            alerts,
            jobs,
            device_meta,
            update_in_progress: AtomicBool::new(false),
        }
    }

    fn with_acme(mut self, acme: Option<Arc<AcmeManager>>) -> Self {
        self.acme = acme;
        self
    }

    fn persist_settings(&self, settings: &ServerSettings) {
        if let Some(parent) = self.settings_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(settings) {
            let tmp = self.settings_path.with_extension("json.tmp");
            if fs::write(&tmp, json.as_bytes()).is_ok() {
                let _ = fs::rename(&tmp, &self.settings_path);
            }
        }
    }
}

struct HttpRequest {
    method: String,
    raw_target: String,
    path: String,
    host: Option<String>,
    origin: Option<String>,
    sec_fetch_site: Option<String>,
    user_agent: Option<String>,
    cookie: Option<String>,
    update_sha256: Option<String>,
    body: String,
    body_bytes: Vec<u8>,
}

#[derive(Deserialize, Default)]
struct ServerUpdateApplyRequest {
    #[serde(default)]
    repo: Option<String>,
}

#[derive(Deserialize)]
struct AuthSetupRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct AuthLoginRequest {
    username: String,
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
}

#[derive(Deserialize)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

#[derive(Deserialize)]
struct TotpConfirmRequest {
    code: String,
}

#[derive(Deserialize)]
struct TotpDisableRequest {
    current_password: String,
}

#[derive(Deserialize)]
struct TogglePersistenceRequest {
    enabled: bool,
}

enum ReadRequestError {
    Empty,
    TooLarge,
    Malformed,
    Io(std::io::Error),
}

#[derive(Deserialize)]
struct CreateGroupRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    permissions: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct GenerateClientRequest {
    group_id: String,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    use_hostname: bool,
    #[serde(default)]
    enrollment_ttl_hours: Option<u64>,
    #[serde(default)]
    max_enrollments: Option<u32>,
    #[serde(default)]
    label: String,
    #[serde(default)]
    server_addr: Option<String>,
    #[serde(default)]
    fallback_server_addr: Option<String>,
    #[serde(default)]
    desktop_codec: DesktopCodec,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    auto_persist: bool,
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    #[serde(default)]
    role: Role,
    #[serde(default)]
    all_groups: bool,
    #[serde(default)]
    allowed_group_ids: Vec<String>,
}

#[derive(Deserialize)]
struct UpdateUserRequest {
    #[serde(default)]
    role: Option<Role>,
    #[serde(default)]
    all_groups: Option<bool>,
    #[serde(default)]
    allowed_group_ids: Option<Vec<String>>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    new_password: Option<String>,
}

#[derive(Deserialize)]
struct UploadTlsRequest {
    cert_pem: String,
    key_pem: String,
}

#[derive(Deserialize)]
struct UpsertScriptRequest {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    description: String,
    shell: ScriptShell,
    script: String,
    #[serde(default = "default_job_timeout")]
    timeout_secs: u64,
    #[serde(default)]
    group_id: Option<String>,
}

#[derive(Deserialize)]
struct RunJobRequest {
    #[serde(default)]
    script_id: Option<String>,
    #[serde(default)]
    script_name: Option<String>,
    #[serde(default)]
    shell: Option<ScriptShell>,
    #[serde(default)]
    script: Option<String>,
    #[serde(default = "default_job_timeout")]
    timeout_secs: u64,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    key_ids: Vec<String>,
}

#[derive(Deserialize, Default)]
struct UpdateAllClientsRequest {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
struct UpdateDeviceMetaRequest {
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    notes: String,
}

#[derive(Deserialize)]
struct BackupExportRequest {
    passphrase: String,
}

#[derive(Deserialize)]
struct BackupRestoreRequest {
    passphrase: String,
    archive_json: String,
}

fn default_job_timeout() -> u64 {
    60
}

#[derive(Serialize)]
struct ClientKeyView {
    id: String,
    group_id: String,
    group_name: String,
    permissions: Vec<String>,
    device_name: String,
    label: String,
    desktop_codec: DesktopCodec,
    auto_persist: bool,
    is_enrollment_key: bool,
    enrollment_expires_at: Option<u64>,
    max_enrollments: Option<u32>,
    enrolled_count: u32,
    enrolled_via_key_id: Option<String>,
    persistence_installed: Option<bool>,
    agent_version: Option<String>,
    target_id: Option<String>,
    update_available: bool,
    update_status: Option<AgentUpdateProgress>,
    cert_sha256: String,
    server_addr: String,
    fallback_server_addr: Option<String>,
    created_at: u64,
    last_seen_epoch: Option<u64>,
    last_hostname: Option<String>,
    last_os: Option<String>,
    last_peer_addr: Option<String>,
    revoked: bool,
    online: bool,
}

#[derive(Serialize)]
struct DeviceView {
    id: String,
    name: String,
    #[serde(rename = "type")]
    device_type: String,
    online: bool,
    online_key_id: Option<String>,
    last_seen_epoch: u64,
    has_thumbnail: bool,
    thumbnail_epoch: Option<u64>,
    group_id: Option<String>,
    group_name: Option<String>,
    key_count: usize,
    active_key_count: usize,
    hostname: Option<String>,
    os: Option<String>,
    agent_version: Option<String>,
    update_available: bool,
    telemetry: Option<SystemTelemetry>,
    tags: Vec<String>,
    notes: String,
}

fn handle_keys_cli(args: &Args, action: KeysAction) -> Result<(), String> {
    let master_key = Arc::new(MasterKey::load_or_create(&args.data_dir)?);
    let mut store = PkiStore::load_or_create(&args.data_dir, master_key)?;
    match action {
        KeysAction::CreateGroup {
            name,
            description,
            permissions,
        } => {
            let perms = permissions.map(|csv| {
                csv.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            });
            let group = store.create_group(name, description, perms)?;
            println!("Created Key Group:");
            println!("  ID:          {}", group.id);
            println!("  Name:        {}", group.name);
            println!("  Permissions: {}", group.permissions.join(", "));
            println!("  CA SHA-256:  {}", group.ca_fingerprint_sha256);
            println!("  Server SNI:  {}", tether_core::group_sni(&group.id));
        }
        KeysAction::ListGroups => {
            let groups = store.list_groups_public(|_| false);
            if groups.is_empty() {
                println!("No key groups found in '{}'.", args.data_dir.display());
            } else {
                for g in groups {
                    println!(
                        "{}  name='{}'  keys={}/{}  perms=[{}]  ca={}",
                        g.id,
                        g.name,
                        g.active_key_count,
                        g.client_key_count,
                        g.permissions.join(","),
                        &g.ca_fingerprint_sha256[..16]
                    );
                }
            }
        }
        KeysAction::DeleteGroup { group_id } => {
            let removed = store.delete_group(&group_id)?;
            println!(
                "Deleted Key Group '{}' and {} issued client key(s).",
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
            codec,
            target,
            auto_persist,
            out,
        } => {
            let registry = ClientTemplateRegistry::load(
                &args.data_dir,
                args.client_template.as_ref(),
                args.client_templates_dir.as_ref(),
            )?;
            let selected_target = match target {
                Some(ref raw) => ClientTarget::from_id(raw).ok_or_else(|| {
                    let all_ids: Vec<&str> = ClientTarget::ALL.iter().map(|t| t.id()).collect();
                    format!(
                        "Unknown --target '{}'. Valid targets: {}",
                        raw,
                        all_ids.join(", ")
                    )
                })?,
                None => ClientTarget::host_default(),
            };
            let template = registry.get(selected_target).ok_or_else(|| {
                format!(
                    "Client template for '{}' is not bundled in this build (available: [{}]). Place '{}' in '{}' or use a multi-OS release build.",
                    selected_target.id(),
                    registry.available_ids().join(", "),
                    selected_target.template_filename(),
                    args.data_dir.join("templates").display()
                )
            })?;
            let connect_addr = server_addr.unwrap_or_else(|| {
                if is_dedicated_agent_disabled(&args.agent_bind_addr) {
                    args.bind_addr.clone()
                } else {
                    args.agent_bind_addr.clone()
                }
            });
            let parsed_codec = DesktopCodec::from_str_loose(&codec);
            let effective_use_hostname = use_hostname
                || device
                    .as_deref()
                    .map(|d| d.trim().is_empty() || d.trim().eq_ignore_ascii_case("auto"))
                    .unwrap_or(true);
            let device_str = device.unwrap_or_default();
            let (rec, exe_bytes) = store.mint_and_stamp_client_ex(
                &group,
                device_str,
                label,
                connect_addr,
                fallback_addr,
                parsed_codec,
                auto_persist,
                effective_use_hostname,
                enroll_ttl_hours,
                max_enrollments,
                &template,
            )?;
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("Failed to create output dir '{}': {}", parent.display(), e)
                    })?;
                }
            }
            fs::write(&out, &exe_bytes)
                .map_err(|e| format!("Failed to write '{}': {}", out.display(), e))?;
            #[cfg(unix)]
            if selected_target.os_name() != "windows" {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o755));
            }
            println!("Generated paired client executable:");
            println!("  Output:      {}", out.display());
            println!("  Target:      {} ({})", selected_target.id(), selected_target.label());
            println!("  Size:        {} bytes", exe_bytes.len());
            println!("  Client Key:  {}", rec.id);
            println!("  Group ID:    {}", rec.group_id);
            println!("  Device:      {} (label='{}')", rec.device_name, rec.label);
            if rec.is_enrollment_key {
                let exp_desc = match rec.enrollment_expires_at {
                    Some(ts) => format!("epoch {} ({}h TTL)", ts, enroll_ttl_hours.unwrap_or(pki::DEFAULT_ENROLLMENT_TTL_HOURS)),
                    None => "Never (manual revoke — remember to revoke after rollout)".to_string(),
                };
                let max_desc = match rec.max_enrollments {
                    Some(cap) => format!("{}", cap),
                    None => "Unlimited".to_string(),
                };
                println!("  Fleet Mode:  Use Computer Name (auto-enrolls each PC)");
                println!("  Expires:     {}", exp_desc);
                println!("  Max Enrolls: {}", max_desc);
            }
            println!("  Codec:       {}", rec.desktop_codec.as_str());
            println!("  Server Addr: {}", rec.server_addr);
            println!("  Cert SHA256: {}", rec.cert_sha256);
        }
        KeysAction::ListClients => {
            let clients = store.client_keys();
            if clients.is_empty() {
                println!("No client keys issued.");
            } else {
                let now_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                for c in clients {
                    let status = if c.revoked {
                        "REVOKED"
                    } else if c.is_enrollment_key
                        && c.enrollment_expires_at.is_some_and(|exp| now_ts >= exp)
                    {
                        "EXPIRED"
                    } else if c.is_enrollment_key {
                        "FLEET"
                    } else {
                        "ACTIVE"
                    };
                    let fleet_extra = if c.is_enrollment_key {
                        let cap = c
                            .max_enrollments
                            .map(|m| format!("{}/{}", c.enrolled_count, m))
                            .unwrap_or_else(|| format!("{}", c.enrolled_count));
                        format!("  enrolled={}", cap)
                    } else {
                        String::new()
                    };
                    println!(
                        "{}  [{}]  device='{}'  label='{}'  codec='{}'  group='{}'  addr='{}'{}  cert={}",
                        c.id,
                        status,
                        c.device_name,
                        c.label,
                        c.desktop_codec.as_str(),
                        c.group_id,
                        c.server_addr,
                        fleet_extra,
                        &c.cert_sha256[..16]
                    );
                }
            }
        }
        KeysAction::RevokeClient { key_id } => {
            let rec = store.revoke_client_key(&key_id)?;
            println!(
                "Revoked client key '{}' (device='{}').",
                rec.id, rec.device_name
            );
        }
        KeysAction::DeleteClient { key_id } => {
            store.delete_client_key(&key_id)?;
            println!("Deleted client key '{}'.", key_id);
        }
    }
    Ok(())
}

fn handle_auth_cli(args: &Args, action: AuthAction) -> Result<(), String> {
    let master_key = Arc::new(MasterKey::load_or_create(&args.data_dir)?);
    let auth = AuthManager::load_or_create(&args.data_dir, master_key)?;
    let audit = AuditLog::open(&args.data_dir)?;
    match action {
        AuthAction::ResetPassword { user, password } => {
            let new_pw = password
                .or_else(|| std::env::var("TETHER_ADMIN_PASSWORD").ok())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "Provide --password <NEW_PASSWORD> or set TETHER_ADMIN_PASSWORD env var"
                        .to_string()
                })?;
            let target = auth
                .cli_reset_password(user.as_deref(), &new_pw)
                .map_err(|e| e.status_and_msg().2.to_string())?;
            audit.record(
                "local-cli",
                "127.0.0.1",
                "auth.cli_password_reset",
                &target,
                "ok",
                "Account password reset via local CLI",
            );
            println!("Password reset for user '{}'. Restart tether-server if currently running.", target);
        }
        AuthAction::Disable2fa { user } => {
            let target = auth
                .cli_disable_totp(user.as_deref())
                .map_err(|e| e.status_and_msg().2.to_string())?;
            audit.record(
                "local-cli",
                "127.0.0.1",
                "auth.cli_totp_disabled",
                &target,
                "ok",
                "TOTP 2FA disabled via local CLI",
            );
            println!("Disabled 2FA for user '{}'. Restart tether-server if currently running.", target);
        }
    }
    Ok(())
}

fn is_dedicated_agent_disabled(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "none" | "off" | "disabled"
    )
}

fn runtime_config_from_args(args: &Args) -> ServerRuntimeConfig {
    ServerRuntimeConfig {
        bind_addr: args.bind_addr.clone(),
        agent_bind_addr: args.agent_bind_addr.clone(),
        http_redirect_port: args.http_redirect_port,
        data_dir: args.data_dir.clone(),
        no_tls: args.no_tls,
        tls_cert: args.tls_cert.clone(),
        tls_key: args.tls_key.clone(),
        client_templates_dir: args.client_templates_dir.clone(),
    }
}

fn handle_service_cli(args: &Args, action: ServiceAction) -> Result<(), String> {
    let cfg = runtime_config_from_args(args);
    match action {
        ServiceAction::Install => {
            let st = persistence::install(&cfg)?;
            println!("Installed server persistence:");
            println!("  Mechanism: {}", st.mechanism);
            println!("  Task/Unit: {}", st.task_or_unit_name);
            println!("  Binary:    {}", st.executable_path);
            println!("  Data Dir:  {}", st.data_dir);
        }
        ServiceAction::Uninstall => {
            let st = persistence::uninstall(&cfg)?;
            println!("Removed server persistence ({}).", st.task_or_unit_name);
        }
        ServiceAction::Status => {
            let st = persistence::status(&cfg);
            println!(
                "Server Persistence: {}",
                if st.installed { "installed" } else { "not installed" }
            );
            println!("  Mechanism: {}", st.mechanism);
            println!("  Task/Unit: {}", st.task_or_unit_name);
            println!("  Binary:    {}", st.executable_path);
            println!("  Data Dir:  {}", st.data_dir);
        }
    }
    Ok(())
}

fn handle_backup_cli(args: &Args, action: BackupAction) -> Result<(), String> {
    let resolve_pass = |opt: Option<String>| -> Result<String, String> {
        if let Some(p) = opt {
            return Ok(p);
        }
        std::env::var("TETHER_BACKUP_PASSPHRASE").map_err(|_| {
            "Provide --passphrase <PASS> or set the TETHER_BACKUP_PASSPHRASE environment variable"
                .to_string()
        })
    };
    match action {
        BackupAction::Export { out, passphrase } => {
            let pass = resolve_pass(passphrase)?;
            let (bytes, count) =
                backup::create_encrypted_backup(&args.data_dir, SERVER_VERSION, &pass)?;
            if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create '{}': {}", parent.display(), e))?;
            }
            fs::write(&out, &bytes)
                .map_err(|e| format!("Failed to write '{}': {}", out.display(), e))?;
            println!(
                "Exported encrypted server backup ({} state files, {} bytes) -> {}",
                count,
                bytes.len(),
                out.display()
            );
        }
        BackupAction::Restore { file, passphrase } => {
            let pass = resolve_pass(passphrase)?;
            let bytes = fs::read(&file)
                .map_err(|e| format!("Failed to read '{}': {}", file.display(), e))?;
            let summary = backup::restore_encrypted_backup(&args.data_dir, &bytes, &pass)?;
            println!(
                "Restored {} files into '{}' (backup v{}):",
                summary.restored_files.len(),
                args.data_dir.display(),
                summary.backup_server_version
            );
            for f in &summary.restored_files {
                println!("  - {}", f);
            }
            if let Some(pre) = summary.pre_restore_backup_dir {
                println!("Previous state backed up to: {}", pre);
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    match args.command.clone() {
        Some(Command::Keys { action }) => {
            if let Err(e) = handle_keys_cli(&args, action) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
            return;
        }
        Some(Command::Auth { action }) => {
            if let Err(e) = handle_auth_cli(&args, action) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
            return;
        }
        Some(Command::Service { action }) => {
            if let Err(e) = handle_service_cli(&args, action) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
            return;
        }
        Some(Command::Backup { action }) => {
            if let Err(e) = handle_backup_cli(&args, action) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
            return;
        }
        Some(Command::Update {
            check,
            repo,
            file,
            sha256,
        }) => {
            let res: Result<(), String> = if check {
                updater::check_latest_github_release(
                    repo.as_deref(),
                    SERVER_VERSION,
                    &args.data_dir,
                )
                .await
                .map(|info| {
                    println!(
                        "Current: v{} | Latest: {} ({})",
                        info.current_version,
                        info.latest_tag,
                        if info.update_available {
                            "UPDATE AVAILABLE"
                        } else {
                            "up to date"
                        }
                    );
                    println!("Release: {}", info.release_url);
                    println!("Data dir preserved: {}", info.data_dir_preserved);
                    if let Some(a) = info.asset_name {
                        println!("Host asset: {} ({} bytes)", a, info.asset_size.unwrap_or(0));
                    }
                })
            } else if let Some(path) = file {
                fs::read(&path)
                    .map_err(|e| format!("Failed reading '{}': {}", path.display(), e))
                    .and_then(|bytes| {
                        updater::verify_and_apply_uploaded_update(
                            &bytes,
                            sha256.as_deref(),
                            SERVER_VERSION,
                            &args.data_dir,
                        )
                    })
                    .map(|applied| {
                        println!("{}", applied.message);
                    })
            } else {
                updater::download_verify_and_apply_github_release(
                    repo.as_deref(),
                    SERVER_VERSION,
                    &args.data_dir,
                )
                .await
                .map(|applied| {
                    println!("{}", applied.message);
                })
            };
            if let Err(e) = res {
                eprintln!("Update failed: {}", e);
                std::process::exit(1);
            }
            return;
        }
        None => {}
    }

    if args.wait_pid.is_some() || args.cleanup_old.is_some() {
        updater::wait_for_previous_process_and_cleanup(args.wait_pid, args.cleanup_old.as_deref());
    }

    if args.background {
        persistence::detach_console_if_windows();
    }

    let http_addr = match args.bind_addr.parse::<SocketAddr>() {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("Invalid --bind-addr '{}': {}", args.bind_addr, e);
            std::process::exit(1);
        }
    };

    let dedicated_agent_disabled = is_dedicated_agent_disabled(&args.agent_bind_addr);
    let agent_addr_opt = if dedicated_agent_disabled {
        if args.no_tls {
            eprintln!(
                "Invalid configuration: --agent-bind-addr '{}' requires HTTPS/TLS (cannot be combined with --no-tls)",
                args.agent_bind_addr
            );
            std::process::exit(1);
        }
        None
    } else {
        match args.agent_bind_addr.parse::<SocketAddr>() {
            Ok(addr) => Some(addr),
            Err(e) => {
                eprintln!(
                    "Invalid --agent-bind-addr '{}' (expected IP:PORT or 'none'): {}",
                    args.agent_bind_addr, e
                );
                std::process::exit(1);
            }
        }
    };

    let master_key = match MasterKey::load_or_create(&args.data_dir) {
        Ok(k) => Arc::new(k),
        Err(e) => {
            eprintln!("Failed to initialize master key: {}", e);
            std::process::exit(1);
        }
    };

    let pki_store = match PkiStore::load_or_create(&args.data_dir, Arc::clone(&master_key)) {
        Ok(store) => Arc::new(RwLock::new(store)),
        Err(e) => {
            eprintln!(
                "Failed to initialize PKI store in '{}': {}",
                args.data_dir.display(),
                e
            );
            std::process::exit(1);
        }
    };

    let auth_manager = match AuthManager::load_or_create(&args.data_dir, Arc::clone(&master_key)) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            eprintln!("Failed to initialize auth store: {}", e);
            std::process::exit(1);
        }
    };

    let audit_log = match AuditLog::open(&args.data_dir) {
        Ok(l) => Arc::new(l),
        Err(e) => {
            eprintln!("Failed to initialize audit log: {}", e);
            std::process::exit(1);
        }
    };

    let client_templates = match ClientTemplateRegistry::load(
        &args.data_dir,
        args.client_template.as_ref(),
        args.client_templates_dir.as_ref(),
    ) {
        Ok(reg) => Arc::new(reg),
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    let custom_cli_tls = args.tls_cert.is_some() || args.tls_key.is_some();
    let mut acme_cfg = AcmePersistedConfig::load_or_default(&args.data_dir);
    if args.no_auto_tls {
        acme_cfg.enabled = false;
    }
    if let Some(ref d) = args.acme_domain {
        acme_cfg.enabled = true;
        acme_cfg.domain = d.clone();
    }
    if let Some(ref e) = args.acme_email {
        acme_cfg.email = e.clone();
    }
    if args.acme_http_port != 80 {
        acme_cfg.http_port = args.acme_http_port;
    }
    if args.acme_staging {
        acme_cfg.staging = true;
    }
    acme_cfg.sanitize();

    let acme_boot_active = !args.no_tls && !custom_cli_tls && acme_cfg.enabled;
    let acme_target_hint = if !acme_cfg.domain.is_empty() {
        Some(acme_cfg.domain.as_str())
    } else {
        acme_cfg.last_target.as_deref()
    };

    let web_tls = if args.no_tls {
        None
    } else {
        match ReloadableWebTls::load_or_generate_with_acme(
            &args.data_dir,
            http_addr,
            args.tls_cert.as_ref(),
            args.tls_key.as_ref(),
            acme_boot_active,
            acme_target_hint,
        ) {
            Ok(mgr) => Some(mgr),
            Err(e) => {
                eprintln!("Failed to initialize HTTPS TLS certificate: {}", e);
                std::process::exit(1);
            }
        }
    };

    let http_listener = match TcpListener::bind(http_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind HTTP dashboard to {}: {}", http_addr, e);
            std::process::exit(1);
        }
    };

    let agent_listener = if let Some(agent_addr) = agent_addr_opt {
        match TcpListener::bind(agent_addr).await {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("Failed to bind mTLS agent listener to {}: {}", agent_addr, e);
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let local_http_addr = http_listener.local_addr().unwrap_or(http_addr);
    let local_agent_addr_str = match (&agent_listener, agent_addr_opt) {
        (Some(l), Some(fallback)) => l.local_addr().unwrap_or(fallback).to_string(),
        _ => local_http_addr.to_string(),
    };
    let sessions = Arc::new(ActiveSessions::with_data_dir(&args.data_dir));
    let tls_enabled = web_tls.is_some();
    let scheme = if tls_enabled { "https" } else { "http" };
    let runtime_cfg = runtime_config_from_args(&args);
    let acme_challenges = Arc::new(AcmeChallengeStore::default());

    let mut active_http_redirect_addr: Option<SocketAddr> = None;
    if let Some(redir_port) = args.http_redirect_port {
        if !tls_enabled {
            eprintln!("Warning: --http-redirect-port {} ignored because --no-tls is enabled", redir_port);
        } else if redir_port == local_http_addr.port() {
            eprintln!(
                "Note: --http-redirect-port {} matches --bind-addr port (same-port HTTP->HTTPS redirect is already active)",
                redir_port
            );
        } else {
            let redir_bind = SocketAddr::new(local_http_addr.ip(), redir_port);
            match TcpListener::bind(redir_bind).await {
                Ok(redir_listener) => {
                    let bound = redir_listener.local_addr().unwrap_or(redir_bind);
                    active_http_redirect_addr = Some(bound);
                    let https_port = local_http_addr.port();
                    let fallback_addr = local_http_addr.to_string();
                    let chal_for_redir = Arc::clone(&acme_challenges);
                    tokio::spawn(async move {
                        run_http_redirect_server(
                            redir_listener,
                            https_port,
                            fallback_addr,
                            Some(chal_for_redir),
                        )
                        .await;
                    });
                }
                Err(e) => {
                    eprintln!(
                        "Failed to bind --http-redirect-port listener on {}: {}",
                        redir_bind, e
                    );
                    std::process::exit(1);
                }
            }
        }
    }

    let acme_manager = web_tls.as_ref().map(|tls_mgr| {
        let mgr = AcmeManager::new(
            args.data_dir.clone(),
            acme_cfg.clone(),
            local_http_addr.port(),
            local_http_addr.ip().is_loopback(),
            active_http_redirect_addr.map(|a| a.port()),
            custom_cli_tls,
            Arc::clone(&acme_challenges),
            Arc::clone(tls_mgr),
            Arc::clone(&audit_log),
        );
        mgr.spawn_background_loop();
        mgr
    });

    println!("Tether Server v{}", SERVER_VERSION);
    println!("Web Dashboard:  {}://{}", scheme, local_http_addr);
    if let Some(ref tls_mgr) = web_tls {
        let st = tls_mgr.status();
        println!(
            "Dashboard TLS:  {} (single-port SNI agent multiplexing + HTTP->HTTPS auto-redirect enabled)",
            st.source
        );
        if let Some(ref acme_mgr) = acme_manager {
            let av = acme_mgr.status_view();
            let method = if av.tls_alpn01_ready {
                "TLS-ALPN-01 on port 443"
            } else {
                "HTTP-01 fallback on port 80"
            };
            println!(
                "Let's Encrypt:  {} ({})",
                if av.enabled {
                    if av.domain.is_empty() {
                        format!("auto-HTTPS enabled [auto public IP, {}]", method)
                    } else {
                        format!("auto-HTTPS enabled [domain '{}', {}]", av.domain, method)
                    }
                } else {
                    "disabled".to_string()
                },
                av.detail
            );
        }
    } else {
        println!("Dashboard TLS:  disabled (--no-tls)");
    }
    if let Some(redir_addr) = active_http_redirect_addr {
        println!(
            "HTTP Redirect:  http://{} -> https://<host>{} (+ ACME HTTP-01 challenge handler)",
            redir_addr,
            if local_http_addr.port() == 443 {
                String::new()
            } else {
                format!(":{}", local_http_addr.port())
            }
        );
    }
    if agent_listener.is_some() {
        if tls_enabled {
            println!("Agent mTLS 1.3: tls://{} (plus single-port SNI on {})", local_agent_addr_str, local_http_addr);
        } else {
            println!("Agent mTLS 1.3: tls://{}", local_agent_addr_str);
        }
    } else {
        println!("Agent mTLS 1.3: tls://{} (single-port SNI only; dedicated port disabled)", local_http_addr);
    }
    println!("PKI Data Dir:   {} (encrypted via {})", args.data_dir.display(), master_key.source().label());
    println!(
        "Admin Auth:     {}",
        if auth_manager.is_setup_required() {
            "first-run setup required at /"
        } else if auth_manager.totp_enabled() {
            "configured (Multi-User RBAC + Argon2id + TOTP 2FA)"
        } else {
            "configured (Multi-User RBAC + Argon2id)"
        }
    );
    println!(
        "Client Targets: {}",
        client_templates.available_ids().join(", ")
    );

    let state = Arc::new(
        AppState::new(
            local_http_addr.to_string(),
            local_agent_addr_str,
            tls_enabled,
            web_tls.clone(),
            runtime_cfg,
            &args.data_dir,
            Arc::clone(&pki_store),
            Arc::clone(&sessions),
            client_templates,
            auth_manager,
            Arc::clone(&audit_log),
        )
        .with_acme(acme_manager),
    );

    if let Some(agent_listener) = agent_listener {
        let agent_pki = Arc::clone(&pki_store);
        let agent_sessions = Arc::clone(&sessions);
        let agent_audit = Arc::clone(&audit_log);
        let agent_alerts = Arc::clone(&state.alerts);
        let agent_jobs = Arc::clone(&state.jobs);
        tokio::spawn(async move {
            agent_listener::run_agent_server(
                agent_listener,
                agent_pki,
                agent_sessions,
                agent_audit,
                agent_alerts,
                agent_jobs,
            )
            .await;
        });
    }

    run_server(http_listener, web_tls, state).await;
}

/// Stream wrapper that replays already-read HTTP upgrade bytes before reading from `inner`.
struct PrefixedStream<S> {
    prefix: Cursor<Vec<u8>>,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let slice = self.prefix.get_ref();
        if pos < slice.len() {
            let remaining = &slice[pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.prefix.set_position((pos + to_copy) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn extract_host_without_port(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return None;
    }
    if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        let bracketed = &trimmed[..=end];
        let rest = &trimmed[end + 1..];
        if !rest.is_empty() {
            let port_part = rest.strip_prefix(':')?;
            if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        Some(bracketed)
    } else if let Some((host, port_part)) = trimmed.rsplit_once(':') {
        if host.is_empty()
            || host.contains(':')
            || port_part.is_empty()
            || !port_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        Some(host)
    } else {
        Some(trimmed)
    }
}

fn build_https_redirect_location(
    host_header: Option<&str>,
    raw_target: &str,
    fallback_bind_addr: &str,
    https_port: u16,
) -> String {
    let host_only = host_header
        .and_then(extract_host_without_port)
        .map(str::to_string)
        .unwrap_or_else(|| {
            if let Ok(addr) = fallback_bind_addr.parse::<SocketAddr>() {
                match addr.ip() {
                    std::net::IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
                    std::net::IpAddr::V4(v4) => v4.to_string(),
                    std::net::IpAddr::V6(v6) if v6.is_unspecified() => "[::1]".to_string(),
                    std::net::IpAddr::V6(v6) => format!("[{}]", v6),
                }
            } else {
                "127.0.0.1".to_string()
            }
        });

    let safe_path = if raw_target.starts_with('/')
        && !raw_target.starts_with("//")
        && !raw_target.starts_with("/\\")
        && raw_target.len() <= 2048
        && !raw_target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        raw_target
    } else {
        "/"
    };

    if https_port == 443 {
        format!("https://{}{}", host_only, safe_path)
    } else {
        format!("https://{}:{}{}", host_only, https_port, safe_path)
    }
}

async fn handle_plain_http_to_https_redirect(
    mut socket: tokio::net::TcpStream,
    https_port: u16,
    fallback_bind_addr: &str,
    acme_challenges: Option<&AcmeChallengeStore>,
) {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        match time::timeout(Duration::from_secs(5), socket.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&chunk[..n]);
                if find_header_end(&raw).is_some() || raw.len() >= MAX_HEADER_BYTES {
                    break;
                }
            }
            _ => break,
        }
    }

    let head = String::from_utf8_lossy(&raw);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");
    let is_head = method.eq_ignore_ascii_case("HEAD");

    // Answer ACME HTTP-01 challenges directly on the redirect port (e.g. port 80) before redirecting.
    if let Some(challenges) = acme_challenges {
        if let Some(token) = raw_target.strip_prefix("/.well-known/acme-challenge/") {
            let clean = token.split('?').next().unwrap_or(token).trim();
            if let Some(key_auth) = challenges.get(clean) {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                    key_auth.len(),
                    if is_head { "" } else { key_auth.as_str() }
                );
                let _ = time::timeout(Duration::from_secs(5), socket.write_all(resp.as_bytes())).await;
                let _ = socket.shutdown().await;
                return;
            }
        }
    }

    let mut host_header: Option<&str> = None;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                host_header = Some(v.trim());
                break;
            }
        }
    }

    let location =
        build_https_redirect_location(host_header, raw_target, fallback_bind_addr, https_port);
    let body = format!("Redirecting to {}\n", location);
    let resp = format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        location,
        body.len(),
        if is_head { "" } else { body.as_str() }
    );
    let _ = time::timeout(Duration::from_secs(5), socket.write_all(resp.as_bytes())).await;
    let _ = socket.shutdown().await;
}

async fn run_http_redirect_server(
    listener: TcpListener,
    https_port: u16,
    fallback_bind_addr: String,
    acme_challenges: Option<Arc<AcmeChallengeStore>>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        match listener.accept().await {
            Ok((socket, _)) => {
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                if current > MAX_CONCURRENT_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(socket);
                    continue;
                }
                let active_clone = Arc::clone(&active);
                let fallback = fallback_bind_addr.clone();
                let chal_clone = acme_challenges.clone();
                tokio::spawn(async move {
                    let _ = socket.set_nodelay(true);
                    handle_plain_http_to_https_redirect(
                        socket,
                        https_port,
                        &fallback,
                        chal_clone.as_deref(),
                    )
                    .await;
                    active_clone.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => {
                eprintln!("HTTP redirect accept error: {}", e);
                time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn run_server(
    listener: TcpListener,
    web_tls: Option<Arc<ReloadableWebTls>>,
    state: Arc<AppState>,
) {
    let local_https_port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or_else(|_| {
            state
                .bind_addr
                .parse::<SocketAddr>()
                .map(|a| a.port())
                .unwrap_or(443)
        });
    loop {
        match listener.accept().await {
            Ok((socket, peer_addr)) => {
                let current = state.active_connections.fetch_add(1, Ordering::SeqCst) + 1;
                if current > MAX_CONCURRENT_CONNECTIONS {
                    state.active_connections.fetch_sub(1, Ordering::SeqCst);
                    drop(socket);
                    continue;
                }

                let state_clone = Arc::clone(&state);
                let tls_clone = web_tls.clone();
                let peer_ip = peer_addr.ip().to_string();
                let peer_addr_str = peer_addr.to_string();
                tokio::spawn(async move {
                    let _ = socket.set_nodelay(true);
                    match tls_clone {
                        Some(tls_mgr) => {
                            // Peek first byte before TLS handshake:
                            // - 0x16 = TLS ClientHello (proceed to SNI multiplexing / Web HTTPS)
                            // - anything else (e.g. 'G' for GET) = plain HTTP on the HTTPS port -> 301 redirect to https://
                            let mut first = [0u8; 1];
                            match time::timeout(Duration::from_secs(10), socket.peek(&mut first)).await {
                                Ok(Ok(1)) if first[0] != 0x16 => {
                                    let chal = state_clone.acme.as_ref().map(|m| m.challenges());
                                    handle_plain_http_to_https_redirect(
                                        socket,
                                        local_https_port,
                                        &state_clone.bind_addr,
                                        chal.as_deref(),
                                    )
                                    .await;
                                }
                                Ok(Ok(1)) => {
                                    // Single-port SNI + ALPN multiplexing: inspect ClientHello lazily.
                                    // 1. ALPN `acme-tls/1` routes directly to active ACME TLS-ALPN-01 challenge cert.
                                    // 2. Agent SNIs (`grp-*.tether.internal`) route directly to mTLS 1.3.
                                    // 3. All browser hostnames route to the live-reloadable Web TLS config.
                                    if let Ok(Ok(start_handshake)) = time::timeout(
                                        Duration::from_secs(10),
                                        LazyConfigAcceptor::new(Acceptor::default(), socket),
                                    )
                                    .await
                                    {
                                        let is_acme_alpn = start_handshake
                                            .client_hello()
                                            .alpn()
                                            .map(|mut protos| protos.any(|p| p == ACME_TLS_ALPN_PROTO))
                                            .unwrap_or(false);
                                        if is_acme_alpn {
                                            let alpn_cfg = state_clone.acme.as_ref().and_then(|m| {
                                                m.challenges().get_tls_alpn(
                                                    start_handshake.client_hello().server_name(),
                                                )
                                            });
                                            if let Some(cfg) = alpn_cfg {
                                                if let Ok(Ok(mut tls_stream)) = time::timeout(
                                                    Duration::from_secs(10),
                                                    start_handshake.into_stream(cfg),
                                                )
                                                .await
                                                {
                                                    // RFC 8737: CA validates the presented cert during TLS handshake
                                                    // and closes immediately; wait briefly then close cleanly.
                                                    let mut scratch = [0u8; 16];
                                                    let _ = time::timeout(
                                                        Duration::from_secs(2),
                                                        tls_stream.read(&mut scratch),
                                                    )
                                                    .await;
                                                    let _ = tls_stream.shutdown().await;
                                                }
                                            }
                                            state_clone
                                                .active_connections
                                                .fetch_sub(1, Ordering::SeqCst);
                                            return;
                                        }
                                        let maybe_group = start_handshake
                                            .client_hello()
                                            .server_name()
                                            .and_then(|sni| {
                                                parse_group_id_from_sni(sni).map(str::to_string)
                                            });
                                        if let Some(group_id) = maybe_group {
                                            agent_listener::handle_agent_accepted_client_hello(
                                                start_handshake,
                                                peer_addr_str,
                                                peer_ip,
                                                group_id,
                                                &state_clone.pki,
                                                &state_clone.sessions,
                                                &state_clone.audit,
                                                &state_clone.alerts,
                                                &state_clone.jobs,
                                            )
                                            .await;
                                        } else {
                                            let web_cfg = tls_mgr.current_server_config();
                                            if let Ok(Ok(tls_stream)) = time::timeout(
                                                Duration::from_secs(10),
                                                start_handshake.into_stream(web_cfg),
                                            )
                                            .await
                                            {
                                                handle_connection(
                                                    tls_stream,
                                                    peer_ip,
                                                    &state_clone,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        None => {
                            handle_connection(socket, peer_ip, &state_clone).await;
                        }
                    }
                    state_clone.active_connections.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => {
                eprintln!("Accept error: {}", e);
                time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

enum IncomingHttp {
    Request(HttpRequest),
    WebSocketUpgrade(Vec<u8>),
}

async fn read_incoming_http<S: AsyncRead + Unpin>(
    socket: &mut S,
) -> Result<IncomingHttp, ReadRequestError> {
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;

    loop {
        match time::timeout(IO_TIMEOUT, socket.read(&mut chunk)).await {
            Ok(Ok(0)) => {
                if raw.is_empty() {
                    return Err(ReadRequestError::Empty);
                }
                return Err(ReadRequestError::Malformed);
            }
            Ok(Ok(n)) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&raw) {
                    header_end = pos;
                    break;
                }
                if raw.len() > MAX_HEADER_BYTES {
                    return Err(ReadRequestError::TooLarge);
                }
            }
            Ok(Err(e)) => return Err(ReadRequestError::Io(e)),
            Err(_) => {
                return Err(ReadRequestError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Read header timed out",
                )))
            }
        }
    }

    let header_bytes = &raw[..header_end];
    let header_text = String::from_utf8_lossy(header_bytes);
    let lower_hdr = header_text.to_ascii_lowercase();
    if header_text.starts_with("GET /ws/agent/") && lower_hdr.contains("upgrade: websocket") {
        return Ok(IncomingHttp::WebSocketUpgrade(raw));
    }

    let mut lines = header_text.split("\r\n");

    let request_line = match lines.next() {
        Some(line) if !line.is_empty() => line,
        _ => return Err(ReadRequestError::Malformed),
    };

    let mut parts = request_line.split_whitespace();
    let method = match parts.next() {
        Some(m) if !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()) => m.to_string(),
        _ => return Err(ReadRequestError::Malformed),
    };
    let raw_target = match parts.next() {
        Some(t) if t.starts_with('/') => t.to_string(),
        _ => return Err(ReadRequestError::Malformed),
    };
    let version = match parts.next() {
        Some(v) if v.starts_with("HTTP/1.") => v,
        _ => return Err(ReadRequestError::Malformed),
    };
    let _ = version;

    let mut content_length: usize = 0;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut user_agent: Option<String> = None;
    let mut cookie: Option<String> = None;
    let mut update_sha256: Option<String> = None;
    let path_only = raw_target.split('?').next().unwrap_or("/");
    let is_binary_update_upload = path_only == "/api/server/update/upload";
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let trimmed_name = name.trim();
            let trimmed_val = value.trim();
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                let max_allowed = if path_only == "/api/backup/restore" {
                    MAX_BACKUP_BODY_BYTES
                } else if is_binary_update_upload {
                    updater::MAX_UPDATE_ARCHIVE_BYTES
                } else {
                    MAX_BODY_BYTES
                };
                match trimmed_val.parse::<usize>() {
                    Ok(len) if len <= max_allowed => content_length = len,
                    Ok(_) => return Err(ReadRequestError::TooLarge),
                    Err(_) => return Err(ReadRequestError::Malformed),
                }
            } else if trimmed_name.eq_ignore_ascii_case("host") {
                host = Some(trimmed_val.to_string());
            } else if trimmed_name.eq_ignore_ascii_case("origin") {
                origin = Some(trimmed_val.to_string());
            } else if trimmed_name.eq_ignore_ascii_case("sec-fetch-site") {
                sec_fetch_site = Some(trimmed_val.to_string());
            } else if trimmed_name.eq_ignore_ascii_case("user-agent") {
                user_agent = Some(trimmed_val.to_string());
            } else if trimmed_name.eq_ignore_ascii_case("x-tether-sha256") {
                update_sha256 = Some(trimmed_val.to_string());
            } else if trimmed_name.eq_ignore_ascii_case("cookie") {
                match &mut cookie {
                    Some(existing) => {
                        existing.push_str("; ");
                        existing.push_str(trimmed_val);
                    }
                    None => cookie = Some(trimmed_val.to_string()),
                }
            }
        }
    }

    let body_start = header_end + 4;
    let mut body_bytes = Vec::with_capacity(content_length.min(1024 * 1024));
    if raw.len() > body_start {
        body_bytes.extend_from_slice(&raw[body_start..]);
    }

    let read_timeout = if is_binary_update_upload {
        Duration::from_secs(120)
    } else {
        IO_TIMEOUT
    };
    let mut big_chunk = if is_binary_update_upload {
        vec![0u8; 32 * 1024]
    } else {
        Vec::new()
    };
    while body_bytes.len() < content_length {
        let remaining = content_length - body_bytes.len();
        let slice: &mut [u8] = if is_binary_update_upload {
            let n = remaining.min(big_chunk.len());
            &mut big_chunk[..n]
        } else {
            let n = remaining.min(chunk.len());
            &mut chunk[..n]
        };
        match time::timeout(read_timeout, socket.read(slice)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => body_bytes.extend_from_slice(&slice[..n]),
            Ok(Err(e)) => return Err(ReadRequestError::Io(e)),
            Err(_) => {
                return Err(ReadRequestError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Read body timed out",
                )))
            }
        }
    }
    body_bytes.truncate(content_length);

    let path = path_only.to_string();
    let (body, raw_body_bytes) = if is_binary_update_upload {
        (String::new(), body_bytes)
    } else {
        (String::from_utf8_lossy(&body_bytes).into_owned(), Vec::new())
    };

    Ok(IncomingHttp::Request(HttpRequest {
        method,
        raw_target,
        path,
        host,
        origin,
        sec_fetch_site,
        user_agent,
        cookie,
        update_sha256,
        body,
        body_bytes: raw_body_bytes,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn handle_connection<S>(mut socket: S, peer_ip: String, state: &AppState)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let settings_snapshot = state
        .settings
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default();

    let req = match read_incoming_http(&mut socket).await {
        Ok(IncomingHttp::WebSocketUpgrade(prefix)) => {
            let prefixed = PrefixedStream {
                prefix: Cursor::new(prefix),
                inner: socket,
            };
            ws_bridge::handle_ws_upgrade(
                prefixed,
                peer_ip,
                settings_snapshot.session_idle_timeout_mins,
                Arc::clone(&state.sessions),
                Arc::clone(&state.auth),
                Arc::clone(&state.audit),
            )
            .await;
            return;
        }
        Ok(IncomingHttp::Request(r)) => r,
        Err(ReadRequestError::Empty) => return,
        Err(ReadRequestError::TooLarge) => {
            send_response(
                &mut socket,
                413,
                "Payload Too Large",
                "application/json; charset=utf-8",
                r#"{"error":"Request header or body exceeds limit"}"#,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
            return;
        }
        Err(ReadRequestError::Malformed) => {
            send_response(
                &mut socket,
                400,
                "Bad Request",
                "application/json; charset=utf-8",
                r#"{"error":"Malformed HTTP request"}"#,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
            return;
        }
        Err(ReadRequestError::Io(e)) => {
            use std::io::ErrorKind;
            match e.kind() {
                ErrorKind::WouldBlock
                | ErrorKind::TimedOut
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe => {}
                _ => eprintln!("[{}] Read error: {}", std::process::id(), e),
            }
            return;
        }
    };

    state.request_count.fetch_add(1, Ordering::Relaxed);

    if settings_snapshot.api_logging {
        println!("[{}] {} {}", std::process::id(), req.method, req.raw_target);
    }

    let is_head = req.method == "HEAD";

    if req.method == "OPTIONS" {
        send_response(
            &mut socket,
            204,
            "No Content",
            "text/plain; charset=utf-8",
            "",
            settings_snapshot.security_headers,
            settings_snapshot.cors_enabled,
            true,
        )
        .await;
        return;
    }

    if !is_valid_path(&req.raw_target) {
        send_response(
            &mut socket,
            400,
            "Bad Request",
            "application/json; charset=utf-8",
            r#"{"error":"Invalid request path"}"#,
            settings_snapshot.security_headers,
            settings_snapshot.cors_enabled,
            is_head,
        )
        .await;
        return;
    }

    if matches!(req.method.as_str(), "POST" | "DELETE" | "PUT")
        && !is_same_origin(
            req.origin.as_deref(),
            req.host.as_deref(),
            req.sec_fetch_site.as_deref(),
        )
    {
        state.audit.record(
            "anonymous",
            &peer_ip,
            "http.csrf_blocked",
            &req.path,
            "denied",
            &format!(
                "Cross-origin {} rejected (origin={})",
                req.method,
                req.origin.as_deref().unwrap_or("none")
            ),
        );
        send_response(
            &mut socket,
            403,
            "Forbidden",
            "application/json; charset=utf-8",
            r#"{"error":"Cross-origin request rejected"}"#,
            settings_snapshot.security_headers,
            settings_snapshot.cors_enabled,
            false,
        )
        .await;
        return;
    }

    let authed_user = state.auth.validate_cookie_header(
        req.cookie.as_deref(),
        settings_snapshot.session_idle_timeout_mins,
    );

    // Public routes accessible prior to authentication (login page, theme engine, health, auth setup/login/logout).
    match (req.method.as_str(), req.path.as_str()) {
        ("GET" | "HEAD", "/login" | "/login.html" | "/assets/login.html") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "text/html; charset=utf-8",
                LOGIN_HTML,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/theme.js") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                THEME_JS,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/favicon.ico") => {
            send_bytes_response(
                &mut socket,
                200,
                "OK",
                "image/x-icon",
                FAVICON_ICO,
                &[],
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/icon.svg" | "/assets/tether-icon.svg") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "image/svg+xml; charset=utf-8",
                ICON_SVG,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/logo.svg" | "/assets/tether-logo.svg") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "image/svg+xml; charset=utf-8",
                LOGO_SVG,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/icon-192.png" | "/apple-touch-icon.png") => {
            send_bytes_response(
                &mut socket,
                200,
                "OK",
                "image/png",
                ICON_192_PNG,
                &[],
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/icon-512.png") => {
            send_bytes_response(
                &mut socket,
                200,
                "OK",
                "image/png",
                ICON_512_PNG,
                &[],
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/manifest.json") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "application/manifest+json; charset=utf-8",
                MANIFEST_JSON,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/health") => {
            let body = build_health_json(state);
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("GET" | "HEAD", "/api/auth/status") => {
            let username_opt = authed_user.as_ref().map(|u| u.username.clone());
            let role_opt = authed_user.as_ref().map(|u| u.role.as_str());
            let allowed_groups = authed_user
                .as_ref()
                .map(|u| u.allowed_group_ids.clone())
                .unwrap_or_default();
            let user_totp = authed_user
                .as_ref()
                .map(|u| state.auth.user_totp_enabled(&u.username))
                .unwrap_or(false);
            let user_rec = authed_user
                .as_ref()
                .map(|u| state.auth.user_recovery_codes_remaining(&u.username))
                .unwrap_or(0);
            let body = serde_json::json!({
                "setup_required": state.auth.is_setup_required(),
                "authenticated": authed_user.is_some(),
                "username": username_opt,
                "role": role_opt,
                "allowed_group_ids": allowed_groups,
                "totp_enabled": user_totp,
                "recovery_codes_remaining": user_rec,
                "session_idle_timeout_mins": settings_snapshot.session_idle_timeout_mins,
                "tls_enabled": state.tls_enabled,
                "theme": settings_snapshot.theme,
            })
            .to_string();
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
            return;
        }
        ("POST", "/api/auth/setup") => {
            match serde_json::from_str::<AuthSetupRequest>(&req.body) {
                Ok(parsed) => match state.auth.setup_admin(
                    &parsed.username,
                    &parsed.password,
                    &peer_ip,
                    req.user_agent.as_deref(),
                ) {
                    Ok((token, username)) => {
                        state.audit.record(
                            &username,
                            &peer_ip,
                            "auth.setup",
                            &username,
                            "ok",
                            "Administrator account created",
                        );
                        let cookie = build_session_set_cookie(&token, state.tls_enabled);
                        let body = serde_json::json!({
                            "status": "ok",
                            "username": username,
                        })
                        .to_string();
                        send_bytes_response(
                            &mut socket,
                            201,
                            "Created",
                            "application/json; charset=utf-8",
                            body.as_bytes(),
                            &[("Set-Cookie", cookie.as_str())],
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        let (code, reason, msg) = e.status_and_msg();
                        send_response(
                            &mut socket,
                            code,
                            reason,
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": msg }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
            return;
        }
        ("POST", "/api/auth/login") => {
            match serde_json::from_str::<AuthLoginRequest>(&req.body) {
                Ok(parsed) => match state.auth.login(
                    &peer_ip,
                    req.user_agent.as_deref(),
                    &parsed.username,
                    &parsed.password,
                    parsed.totp_code.as_deref(),
                ) {
                    Ok(LoginOutcome::TotpRequired) => {
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            r#"{"totp_required":true}"#,
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Ok(LoginOutcome::Authenticated {
                        token,
                        username,
                        role,
                        used_recovery_code,
                    }) => {
                        let rec_remaining = state.auth.user_recovery_codes_remaining(&username);
                        if used_recovery_code {
                            state.audit.record(
                                &username,
                                &peer_ip,
                                "auth.recovery_code_used",
                                &username,
                                "ok",
                                &format!(
                                    "Signed in with single-use recovery code ({} remaining)",
                                    rec_remaining
                                ),
                            );
                        } else {
                            state.audit.record(
                                &username,
                                &peer_ip,
                                "auth.login",
                                &username,
                                "ok",
                                if state.auth.user_totp_enabled(&username) {
                                    "Authenticated with Argon2id + TOTP 2FA"
                                } else {
                                    "Authenticated with Argon2id"
                                },
                            );
                        }
                        let cookie = build_session_set_cookie(&token, state.tls_enabled);
                        let body = serde_json::json!({
                            "status": "ok",
                            "username": username,
                            "role": role.as_str(),
                            "used_recovery_code": used_recovery_code,
                            "recovery_codes_remaining": rec_remaining,
                        })
                        .to_string();
                        send_bytes_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            body.as_bytes(),
                            &[("Set-Cookie", cookie.as_str())],
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        let (code, reason, msg) = e.status_and_msg();
                        state.audit.record(
                            parsed.username.trim(),
                            &peer_ip,
                            "auth.login_failed",
                            parsed.username.trim(),
                            "denied",
                            msg,
                        );
                        send_response(
                            &mut socket,
                            code,
                            reason,
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": msg }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
            return;
        }
        ("POST", "/api/auth/logout") => {
            if let Some(token) = extract_session_token(req.cookie.as_deref()) {
                state.auth.logout(&token);
            }
            if let Some(ref user) = authed_user {
                state.audit.record(
                    &user.username,
                    &peer_ip,
                    "auth.logout",
                    &user.username,
                    "ok",
                    "Signed out",
                );
            }
            let clear = build_clear_session_cookie(state.tls_enabled);
            send_bytes_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                br#"{"status":"logged_out"}"#,
                &[("Set-Cookie", clear.as_str())],
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
            return;
        }
        _ => {}
    }

    // Enforce authentication for all remaining web pages, assets, and API routes.
    let authed = match authed_user {
        Some(u) => u,
        None => {
            if req.path.starts_with("/api/") {
                send_response(
                    &mut socket,
                    401,
                    "Unauthorized",
                    "application/json; charset=utf-8",
                    r#"{"error":"Authentication required"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            } else if req.path == "/" {
                // Serve the login / first-run setup UI directly at `/` so users
                // never have to type `/login.html` or chase redirects.
                send_response(
                    &mut socket,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    LOGIN_HTML,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            } else {
                let next = if req.raw_target.starts_with('/') && !req.raw_target.starts_with("//") {
                    format!("/login.html?next={}", req.raw_target)
                } else {
                    "/login.html".to_string()
                };
                send_bytes_response(
                    &mut socket,
                    302,
                    "Found",
                    "text/plain; charset=utf-8",
                    b"Redirecting to login...",
                    &[("Location", next.as_str())],
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            }
            return;
        }
    };
    let actor = authed.username.clone();

    // Centralized Deny-by-Default Role-Based Access Control (RBAC) policy enforcement.
    match route_policy(req.method.as_str(), req.path.as_str()) {
        RoutePolicy::Require(required_role) => {
            let allowed = match required_role {
                Role::Admin => authed.is_admin(),
                Role::Operator => authed.can_operate(),
                Role::Viewer => true,
            };
            if !allowed {
                let reason_msg = format!(
                    "Role '{}' does not have '{}' permission for {} {}",
                    authed.role.as_str(),
                    required_role.as_str(),
                    req.method,
                    req.path
                );
                state.audit.record(
                    &actor,
                    &peer_ip,
                    "rbac.denied",
                    &req.path,
                    "denied",
                    &reason_msg,
                );
                send_response(
                    &mut socket,
                    403,
                    "Forbidden",
                    "application/json; charset=utf-8",
                    &serde_json::json!({ "error": reason_msg }).to_string(),
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
                return;
            }
        }
        RoutePolicy::Deny => {
            if req.path.starts_with("/api/") {
                send_response(
                    &mut socket,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    r#"{"error":"Unknown or unauthorized API endpoint"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            } else {
                send_response(
                    &mut socket,
                    404,
                    "Not Found",
                    "text/plain; charset=utf-8",
                    "Not Found",
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            }
            return;
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET" | "HEAD", "/" | "/dashboard" | "/dashboard.html" | "/assets/dashboard.html") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "text/html; charset=utf-8",
                DASHBOARD_HTML,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/settings" | "/settings.html" | "/assets/settings.html") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "text/html; charset=utf-8",
                SETTINGS_HTML,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/terminal" | "/terminal.html" | "/assets/terminal.html") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "text/html; charset=utf-8",
                TERMINAL_HTML,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/devices" | "/devices.html" | "/assets/devices.html") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "text/html; charset=utf-8",
                DEVICES_HTML,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/info" | "/info.html" | "/assets/info.html") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "text/html; charset=utf-8",
                INFO_HTML,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/session" | "/session.html" | "/assets/session.html") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "text/html; charset=utf-8",
                SESSION_HTML,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/vendor/xterm.js") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                XTERM_JS,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/vendor/xterm.css") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "text/css; charset=utf-8",
                XTERM_CSS,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/vendor/xterm-addon-fit.js") => {
            send_response(
                &mut socket,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                XTERM_FIT_JS,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/api/status") => {
            let body = build_status_json(state, &settings_snapshot);
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/api/settings") => {
            let body = build_settings_json(state, &settings_snapshot);
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("POST", "/api/settings") => {
            let (status, reason, body) = handle_update_settings(state, &req.body);
            if status == 200 {
                state.audit.record(
                    &actor,
                    &peer_ip,
                    "settings.updated",
                    "server_settings",
                    "ok",
                    "Updated server settings / UI color scheme",
                );
            }
            let updated = state
                .settings
                .lock()
                .map(|s| s.clone())
                .unwrap_or(settings_snapshot);
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                updated.security_headers,
                updated.cors_enabled,
                false,
            )
            .await;
        }
        ("POST", "/api/auth/password") => {
            let current_tok = extract_session_token(req.cookie.as_deref());
            match serde_json::from_str::<ChangePasswordRequest>(&req.body) {
                Ok(parsed) => match state.auth.change_password(
                    &actor,
                    &parsed.current_password,
                    &parsed.new_password,
                    current_tok.as_deref(),
                ) {
                    Ok(()) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "auth.password_changed",
                            &actor,
                            "ok",
                            "Account password updated",
                        );
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            r#"{"status":"ok"}"#,
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        let (code, reason, msg) = e.status_and_msg();
                        send_response(
                            &mut socket,
                            code,
                            reason,
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": msg }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/auth/totp/begin") => match state.auth.begin_totp_setup(&actor) {
            Ok(enroll) => {
                let body = serde_json::json!({
                    "secret_base32": enroll.secret_base32,
                    "otpauth_url": enroll.otpauth_url,
                    "qr_svg": enroll.qr_svg,
                })
                .to_string();
                send_response(
                    &mut socket,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &body,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
            }
            Err(e) => {
                let (code, reason, msg) = e.status_and_msg();
                send_response(
                    &mut socket,
                    code,
                    reason,
                    "application/json; charset=utf-8",
                    &serde_json::json!({ "error": msg }).to_string(),
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
            }
        },
        ("POST", "/api/auth/totp/confirm") => {
            match serde_json::from_str::<TotpConfirmRequest>(&req.body) {
                Ok(parsed) => match state.auth.confirm_totp_setup(&actor, &parsed.code) {
                    Ok(recovery_codes) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "auth.totp_enabled",
                            &actor,
                            "ok",
                            "Enabled TOTP 2FA and issued 8 single-use recovery codes",
                        );
                        let body = serde_json::json!({
                            "status": "ok",
                            "totp_enabled": true,
                            "recovery_codes": recovery_codes,
                            "recovery_codes_remaining": recovery_codes.len(),
                        })
                        .to_string();
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            &body,
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        let (code, reason, msg) = e.status_and_msg();
                        send_response(
                            &mut socket,
                            code,
                            reason,
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": msg }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/auth/totp/recovery-codes") => {
            match serde_json::from_str::<TotpDisableRequest>(&req.body) {
                Ok(parsed) => match state
                    .auth
                    .regenerate_recovery_codes(&actor, &parsed.current_password)
                {
                    Ok(recovery_codes) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "auth.recovery_codes_regenerated",
                            &actor,
                            "ok",
                            "Regenerated 8 single-use 2FA recovery codes",
                        );
                        let body = serde_json::json!({
                            "status": "ok",
                            "recovery_codes": recovery_codes,
                            "recovery_codes_remaining": recovery_codes.len(),
                        })
                        .to_string();
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            &body,
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        let (code, reason, msg) = e.status_and_msg();
                        send_response(
                            &mut socket,
                            code,
                            reason,
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": msg }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("GET" | "HEAD", "/api/auth/sessions") => {
            let current_tok = extract_session_token(req.cookie.as_deref());
            let sessions = state.auth.list_sessions(
                &authed,
                current_tok.as_deref(),
                settings_snapshot.session_idle_timeout_mins,
            );
            let body = serde_json::json!({ "sessions": sessions }).to_string();
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("POST", "/api/auth/sessions/revoke-others") => {
            let current_tok = extract_session_token(req.cookie.as_deref());
            let revoked = state
                .auth
                .revoke_other_sessions(&authed, current_tok.as_deref());
            state.audit.record(
                &actor,
                &peer_ip,
                "auth.sessions_revoked_others",
                &actor,
                "ok",
                &format!("Revoked {} other browser session(s)", revoked),
            );
            let body = serde_json::json!({ "status": "ok", "revoked": revoked }).to_string();
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("DELETE", p) if p.starts_with("/api/auth/sessions/") => {
            let sid = &p["/api/auth/sessions/".len()..];
            if state.auth.revoke_session_by_id(&authed, sid) {
                state.audit.record(
                    &actor,
                    &peer_ip,
                    "auth.session_revoked",
                    sid,
                    "ok",
                    "Revoked browser session",
                );
                send_response(
                    &mut socket,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &serde_json::json!({ "status": "revoked", "id": sid }).to_string(),
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
            } else {
                send_response(
                    &mut socket,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    r#"{"error":"Session not found"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
            }
        }
        ("POST", "/api/auth/totp/disable") => {
            match serde_json::from_str::<TotpDisableRequest>(&req.body) {
                Ok(parsed) => match state.auth.disable_totp(&actor, &parsed.current_password) {
                    Ok(()) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "auth.totp_disabled",
                            &actor,
                            "ok",
                            "Disabled TOTP 2FA",
                        );
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            r#"{"status":"ok","totp_enabled":false}"#,
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        let (code, reason, msg) = e.status_and_msg();
                        send_response(
                            &mut socket,
                            code,
                            reason,
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": msg }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("GET" | "HEAD", "/api/users") => {
            let users = state.auth.list_users();
            let body = serde_json::json!({ "users": users }).to_string();
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("POST", "/api/users") => {
            match serde_json::from_str::<CreateUserRequest>(&req.body) {
                Ok(parsed) => match state.auth.create_user(
                    &parsed.username,
                    &parsed.password,
                    parsed.role,
                    parsed.all_groups,
                    parsed.allowed_group_ids,
                ) {
                    Ok(user) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "users.created",
                            &user.username,
                            "ok",
                            &format!(
                                "role={} groups={}",
                                user.role.as_str(),
                                if user.all_groups {
                                    "all".to_string()
                                } else if user.allowed_group_ids.is_empty() {
                                    "none".to_string()
                                } else {
                                    user.allowed_group_ids.join(",")
                                }
                            ),
                        );
                        send_response(
                            &mut socket,
                            201,
                            "Created",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "user": user }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        let (code, reason, msg) = e.status_and_msg();
                        send_response(
                            &mut socket,
                            code,
                            reason,
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": msg }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("PUT", p) if p.starts_with("/api/users/") => {
            let uid = &p["/api/users/".len()..];
            match serde_json::from_str::<UpdateUserRequest>(&req.body) {
                Ok(parsed) => match state.auth.update_user(
                    uid,
                    parsed.role,
                    parsed.all_groups,
                    parsed.allowed_group_ids,
                    parsed.enabled,
                    parsed.new_password.as_deref(),
                ) {
                    Ok(user) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "users.updated",
                            &user.username,
                            "ok",
                            &format!(
                                "role={} enabled={} groups={}",
                                user.role.as_str(),
                                user.enabled,
                                if user.all_groups {
                                    "all".to_string()
                                } else if user.allowed_group_ids.is_empty() {
                                    "none".to_string()
                                } else {
                                    user.allowed_group_ids.join(",")
                                }
                            ),
                        );
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "user": user }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        let (code, reason, msg) = e.status_and_msg();
                        send_response(
                            &mut socket,
                            code,
                            reason,
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": msg }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("DELETE", p) if p.starts_with("/api/users/") => {
            let uid = &p["/api/users/".len()..];
            match state.auth.delete_user(uid) {
                Ok(deleted_username) => {
                    state.audit.record(
                        &actor,
                        &peer_ip,
                        "users.deleted",
                        &deleted_username,
                        "ok",
                        "Deleted user account and revoked active sessions",
                    );
                    send_response(
                        &mut socket,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "status": "deleted", "username": deleted_username })
                            .to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
                Err(e) => {
                    let (code, reason, msg) = e.status_and_msg();
                    send_response(
                        &mut socket,
                        code,
                        reason,
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": msg }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("GET" | "HEAD", "/api/tls/status") => {
            let acme_view = state.acme.as_ref().map(|m| m.status_view());
            let body = if let Some(ref mgr) = state.web_tls {
                let st = mgr.status();
                serde_json::json!({
                    "enabled": st.enabled,
                    "mode": st.mode,
                    "source": st.source,
                    "fingerprint_sha256": st.fingerprint_sha256,
                    "acme_domain": st.acme_domain,
                    "not_before_epoch": st.not_before_epoch,
                    "not_after_epoch": st.not_after_epoch,
                    "last_updated_epoch": st.last_updated_epoch,
                    "acme": acme_view,
                })
                .to_string()
            } else {
                serde_json::json!({
                    "enabled": false,
                    "mode": "plaintext",
                    "source": "disabled (--no-tls)",
                    "fingerprint_sha256": "",
                    "acme_domain": null,
                    "not_before_epoch": null,
                    "not_after_epoch": null,
                    "last_updated_epoch": 0,
                    "acme": null,
                })
                .to_string()
            };
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("POST", "/api/tls/acme/config") => {
            let Some(ref acme_mgr) = state.acme else {
                send_response(
                    &mut socket,
                    400,
                    "Bad Request",
                    "application/json; charset=utf-8",
                    r#"{"error":"HTTPS TLS is not enabled on this server instance (restart without --no-tls)"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
                return;
            };
            match serde_json::from_str::<UpdateAcmeConfigRequest>(&req.body) {
                Ok(parsed) => match acme_mgr.update_config(parsed) {
                    Ok(av) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "tls.acme_config_updated",
                            if av.domain.is_empty() { "auto_ip" } else { &av.domain },
                            "ok",
                            &format!(
                                "enabled={} staging={} http_port={}",
                                av.enabled, av.staging, av.http_port
                            ),
                        );
                        let tls_view = state.web_tls.as_ref().map(|m| m.status());
                        let body = serde_json::json!({
                            "ok": true,
                            "tls": tls_view,
                            "acme": av,
                        })
                        .to_string();
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            &body,
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        send_response(
                            &mut socket,
                            400,
                            "Bad Request",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": e }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/tls/acme/provision") => {
            let Some(ref acme_mgr) = state.acme else {
                send_response(
                    &mut socket,
                    400,
                    "Bad Request",
                    "application/json; charset=utf-8",
                    r#"{"error":"HTTPS TLS is not enabled on this server instance (restart without --no-tls)"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
                return;
            };
            match acme_mgr.run_check_once(true, true).await {
                Ok(renewed) => {
                    let tls_view = state.web_tls.as_ref().map(|m| m.status());
                    let av = acme_mgr.status_view();
                    let body = serde_json::json!({
                        "ok": true,
                        "renewed": renewed,
                        "tls": tls_view,
                        "acme": av,
                    })
                    .to_string();
                    send_response(
                        &mut socket,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
                Err(e) => {
                    let tls_view = state.web_tls.as_ref().map(|m| m.status());
                    let av = acme_mgr.status_view();
                    let body = serde_json::json!({
                        "ok": false,
                        "error": e,
                        "tls": tls_view,
                        "acme": av,
                    })
                    .to_string();
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/tls/upload") => {
            let Some(ref mgr) = state.web_tls else {
                send_response(
                    &mut socket,
                    400,
                    "Bad Request",
                    "application/json; charset=utf-8",
                    r#"{"error":"HTTPS TLS is not enabled on this server instance (restart without --no-tls)"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
                return;
            };
            match serde_json::from_str::<UploadTlsRequest>(&req.body) {
                Ok(parsed) => match mgr.reload_from_pem(
                    &parsed.cert_pem,
                    &parsed.key_pem,
                    "uploaded",
                    "Uploaded via Settings API",
                    None,
                    "web_tls_cert.pem",
                    "web_tls_key.pem",
                ) {
                    Ok(st) => {
                        if let Some(ref acme_mgr) = state.acme {
                            acme_mgr.disable_for_custom_upload();
                        }
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "tls.certificate_reloaded",
                            "web_tls",
                            "ok",
                            &format!(
                                "Hot-reloaded custom TLS certificate (sha256={})",
                                &st.fingerprint_sha256[..16.min(st.fingerprint_sha256.len())]
                            ),
                        );
                        let body = serde_json::to_string(&st).unwrap_or_else(|_| "{}".to_string());
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            &body,
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        send_response(
                            &mut socket,
                            400,
                            "Bad Request",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": e }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("GET" | "HEAD", "/api/server/update/status") => {
            let exe_path = std::env::current_exe()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let body = serde_json::json!({
                "current_version": SERVER_VERSION,
                "repo": updater::DEFAULT_GITHUB_REPO,
                "host_platform": updater::host_platform_id(),
                "expected_asset": updater::host_release_asset_name(),
                "auto_update_supported": updater::host_release_asset_name().is_some(),
                "executable_path": exe_path,
                "data_dir_preserved": state.runtime_cfg.data_dir.to_string_lossy(),
                "update_in_progress": state.update_in_progress.load(Ordering::SeqCst),
            })
            .to_string();
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/api/server/update/check") => {
            let repo_param = parse_query_str(&req.raw_target, "repo");
            match updater::check_latest_github_release(
                repo_param.as_deref(),
                SERVER_VERSION,
                &state.runtime_cfg.data_dir,
            )
            .await
            {
                Ok(info) => {
                    let body = serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_string());
                    send_response(
                        &mut socket,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        is_head,
                    )
                    .await;
                }
                Err(e) => {
                    let body = serde_json::json!({ "error": e }).to_string();
                    send_response(
                        &mut socket,
                        502,
                        "Bad Gateway",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        is_head,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/server/update/apply") => {
            if state
                .update_in_progress
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                let body = serde_json::json!({ "error": "A server update is already in progress" }).to_string();
                send_response(
                    &mut socket,
                    409,
                    "Conflict",
                    "application/json; charset=utf-8",
                    &body,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
                return;
            }
            let parsed = serde_json::from_str::<ServerUpdateApplyRequest>(&req.body)
                .unwrap_or_default();
            match updater::download_verify_and_apply_github_release(
                parsed.repo.as_deref(),
                SERVER_VERSION,
                &state.runtime_cfg.data_dir,
            )
            .await
            {
                Ok(applied) => {
                    state.audit.record(
                        &actor,
                        &peer_ip,
                        "server.update_applied",
                        &format!("v{} -> v{}", applied.previous_version, applied.new_version),
                        "ok",
                        &format!("sha256={} mode={}", applied.binary_sha256, applied.restart_mode),
                    );
                    let body = serde_json::to_string(&applied).unwrap_or_else(|_| "{}".to_string());
                    send_response(
                        &mut socket,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                    let _ = socket.flush().await;
                    tokio::spawn(async {
                        time::sleep(Duration::from_millis(300)).await;
                        std::process::exit(0);
                    });
                }
                Err(e) => {
                    state.update_in_progress.store(false, Ordering::SeqCst);
                    state.audit.record(
                        &actor,
                        &peer_ip,
                        "server.update_failed",
                        "github_release",
                        "error",
                        &e,
                    );
                    let body = serde_json::json!({ "error": e }).to_string();
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/server/update/upload") => {
            if state
                .update_in_progress
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                let body = serde_json::json!({ "error": "A server update is already in progress" }).to_string();
                send_response(
                    &mut socket,
                    409,
                    "Conflict",
                    "application/json; charset=utf-8",
                    &body,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
                return;
            }
            let payload = req.body_bytes;
            let expected_sha = req.update_sha256.clone();
            let data_dir = state.runtime_cfg.data_dir.clone();
            let result = tokio::task::spawn_blocking(move || {
                updater::verify_and_apply_uploaded_update(
                    &payload,
                    expected_sha.as_deref(),
                    SERVER_VERSION,
                    &data_dir,
                )
            })
            .await
            .unwrap_or_else(|e| Err(format!("Update worker task failed: {}", e)));

            match result {
                Ok(applied) => {
                    state.audit.record(
                        &actor,
                        &peer_ip,
                        "server.update_applied",
                        &format!("v{} -> v{}", applied.previous_version, applied.new_version),
                        "ok",
                        &format!("upload sha256={} mode={}", applied.binary_sha256, applied.restart_mode),
                    );
                    let body = serde_json::to_string(&applied).unwrap_or_else(|_| "{}".to_string());
                    send_response(
                        &mut socket,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                    let _ = socket.flush().await;
                    tokio::spawn(async {
                        time::sleep(Duration::from_millis(300)).await;
                        std::process::exit(0);
                    });
                }
                Err(e) => {
                    state.update_in_progress.store(false, Ordering::SeqCst);
                    state.audit.record(
                        &actor,
                        &peer_ip,
                        "server.update_failed",
                        "manual_upload",
                        "error",
                        &e,
                    );
                    let body = serde_json::json!({ "error": e }).to_string();
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("GET" | "HEAD", "/api/persistence/status") => {
            let cfg_clone = state.runtime_cfg.clone();
            let st = tokio::task::spawn_blocking(move || persistence::status(&cfg_clone))
                .await
                .unwrap_or_else(|_| persistence::status(&state.runtime_cfg));
            let body = serde_json::to_string(&st).unwrap_or_else(|_| "{}".to_string());
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("POST", "/api/persistence/server") => {
            match serde_json::from_str::<TogglePersistenceRequest>(&req.body) {
                Ok(parsed) => {
                    let res = if parsed.enabled {
                        persistence::install(&state.runtime_cfg)
                    } else {
                        persistence::uninstall(&state.runtime_cfg)
                    };
                    match res {
                        Ok(st) => {
                            state.audit.record(
                                &actor,
                                &peer_ip,
                                if parsed.enabled {
                                    "persistence.server_enabled"
                                } else {
                                    "persistence.server_disabled"
                                },
                                &st.task_or_unit_name,
                                "ok",
                                &st.mechanism,
                            );
                            let body = serde_json::to_string(&st).unwrap_or_else(|_| "{}".to_string());
                            send_response(
                                &mut socket,
                                200,
                                "OK",
                                "application/json; charset=utf-8",
                                &body,
                                settings_snapshot.security_headers,
                                settings_snapshot.cors_enabled,
                                false,
                            )
                            .await;
                        }
                        Err(e) => {
                            send_response(
                                &mut socket,
                                500,
                                "Internal Server Error",
                                "application/json; charset=utf-8",
                                &serde_json::json!({ "error": e }).to_string(),
                                settings_snapshot.security_headers,
                                settings_snapshot.cors_enabled,
                                false,
                            )
                            .await;
                        }
                    }
                }
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("GET" | "HEAD", "/api/audit") => {
            let limit = parse_query_usize(&req.raw_target, "limit").unwrap_or(100);
            let res = state.audit.query_recent(limit);
            let body = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/api/devices") => {
            let body = build_devices_json(state, Some(&authed));
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", p) if p.starts_with("/api/devices/") && p.ends_with("/thumbnail.jpg") => {
            let id = &p["/api/devices/".len()..p.len() - "/thumbnail.jpg".len()];
            let visible = collect_device_views(state, Some(&authed))
                .iter()
                .any(|d| d.id == id);
            if !visible {
                send_response(
                    &mut socket,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    r#"{"error":"Device not found"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            } else if let Some(thumb) = state.sessions.get_thumbnail(id) {
                send_bytes_response(
                    &mut socket,
                    200,
                    "OK",
                    "image/jpeg",
                    &thumb.jpeg_bytes,
                    &[],
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            } else {
                send_response(
                    &mut socket,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    r#"{"error":"No screenshot thumbnail available yet"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            }
        }
        ("GET" | "HEAD", p) if p.starts_with("/api/devices/") && p.ends_with("/telemetry") => {
            let dev_id = &p["/api/devices/".len()..p.len() - "/telemetry".len()];
            let devices = collect_device_views(state, Some(&authed));
            if let Some(dev) = devices.into_iter().find(|d| d.id == dev_id) {
                let history = dev
                    .online_key_id
                    .as_deref()
                    .map(|k| state.sessions.get_telemetry_history(k))
                    .unwrap_or_default();
                let body = serde_json::json!({
                    "device_id": dev.id,
                    "name": dev.name,
                    "online": dev.online,
                    "telemetry": dev.telemetry,
                    "history": history,
                })
                .to_string();
                send_response(
                    &mut socket,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &body,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            } else {
                send_response(
                    &mut socket,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    r#"{"error":"Device not found"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    is_head,
                )
                .await;
            }
        }
        ("POST", p) if p.starts_with("/api/devices/") && p.ends_with("/meta") => {
            let dev_id = &p["/api/devices/".len()..p.len() - "/meta".len()];
            let visible = collect_device_views(state, Some(&authed))
                .iter()
                .any(|d| d.id == dev_id);
            if !visible {
                send_response(
                    &mut socket,
                    403,
                    "Forbidden",
                    "application/json; charset=utf-8",
                    r#"{"error":"Device is outside your allowed Key Group scope"}"#,
                    settings_snapshot.security_headers,
                    settings_snapshot.cors_enabled,
                    false,
                )
                .await;
                return;
            }
            match serde_json::from_str::<UpdateDeviceMetaRequest>(&req.body) {
                Ok(parsed) => match state.device_meta.set(dev_id, parsed.tags, parsed.notes) {
                    Ok(meta) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "devices.meta_updated",
                            dev_id,
                            "ok",
                            &format!("tags={}", meta.tags.join(",")),
                        );
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "device_id": dev_id, "meta": meta }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        send_response(
                            &mut socket,
                            400,
                            "Bad Request",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": e }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/backup/export") => {
            match serde_json::from_str::<BackupExportRequest>(&req.body) {
                Ok(parsed) => match backup::create_encrypted_backup(
                    &state.runtime_cfg.data_dir,
                    SERVER_VERSION,
                    &parsed.passphrase,
                ) {
                    Ok((bytes, count)) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "backup.exported",
                            "server",
                            "ok",
                            &format!("files={} bytes={}", count, bytes.len()),
                        );
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let disp = format!(
                            "attachment; filename=\"tether-backup-{}.tetherbak\"",
                            ts
                        );
                        let count_str = count.to_string();
                        send_bytes_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/octet-stream",
                            &bytes,
                            &[
                                ("Content-Disposition", disp.as_str()),
                                ("X-Tether-Backup-Files", count_str.as_str()),
                            ],
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        send_response(
                            &mut socket,
                            400,
                            "Bad Request",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": e }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/backup/restore") => {
            match serde_json::from_str::<BackupRestoreRequest>(&req.body) {
                Ok(parsed) => match backup::restore_encrypted_backup(
                    &state.runtime_cfg.data_dir,
                    parsed.archive_json.as_bytes(),
                    &parsed.passphrase,
                ) {
                    Ok(summary) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "backup.restored",
                            "server",
                            "ok",
                            &format!(
                                "restored={} files (v{})",
                                summary.restored_files.len(),
                                summary.backup_server_version
                            ),
                        );
                        let body = serde_json::json!({
                            "status": "restored",
                            "restart_required": true,
                            "summary": summary
                        })
                        .to_string();
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            &body,
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "backup.restore_failed",
                            "server",
                            "denied",
                            &e,
                        );
                        send_response(
                            &mut socket,
                            400,
                            "Bad Request",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": e }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/alerts/test") => {
            match state.alerts.send_test_alert().await {
                Ok(detail) => {
                    state.audit.record(
                        &actor,
                        &peer_ip,
                        "alerts.test_sent",
                        "webhook",
                        "ok",
                        &detail,
                    );
                    send_response(
                        &mut socket,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "status": "ok", "detail": detail }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": e }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("GET" | "HEAD", "/api/scripts") => {
            let scripts: Vec<_> = state
                .jobs
                .list_scripts()
                .into_iter()
                .filter(|s| can_read_script(&authed, s))
                .collect();
            let body = serde_json::json!({ "scripts": scripts }).to_string();
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("POST", "/api/scripts") => {
            let (status, reason, body) = handle_upsert_script(state, &authed, &peer_ip, &req.body);
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("DELETE", p) if p.starts_with("/api/scripts/") => {
            let script_id = &p["/api/scripts/".len()..];
            let (status, reason, body) = match state.jobs.get_script(script_id) {
                Some(existing) if !can_modify_script(&authed, &existing) => {
                    state.audit.record(
                        &actor,
                        &peer_ip,
                        "rbac.denied",
                        script_id,
                        "denied",
                        "Script belongs to another Key Group or Admin global library",
                    );
                    (
                        403,
                        "Forbidden",
                        r#"{"error":"You do not have permission to delete this script"}"#.to_string(),
                    )
                }
                Some(_) => match state.jobs.delete_script(script_id) {
                    Ok(()) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            "scripts.deleted",
                            script_id,
                            "ok",
                            "Deleted saved script",
                        );
                        (
                            200,
                            "OK",
                            serde_json::json!({ "status": "deleted", "id": script_id }).to_string(),
                        )
                    }
                    Err(e) => (
                        404,
                        "Not Found",
                        serde_json::json!({ "error": e }).to_string(),
                    ),
                },
                None => (
                    404,
                    "Not Found",
                    serde_json::json!({ "error": format!("Script '{}' not found", script_id) })
                        .to_string(),
                ),
            };
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("GET" | "HEAD", "/api/jobs") => {
            let limit = parse_query_usize(&req.raw_target, "limit").unwrap_or(50);
            let jobs = list_scoped_jobs(state, &authed, limit);
            let body = serde_json::json!({ "jobs": jobs }).to_string();
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", p) if p.starts_with("/api/jobs/") => {
            let job_id = &p["/api/jobs/".len()..];
            match get_scoped_job(state, &authed, job_id) {
                Some(job) => {
                    let body = serde_json::json!({ "job": job }).to_string();
                    send_response(
                        &mut socket,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        &body,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        is_head,
                    )
                    .await;
                }
                None => {
                    send_response(
                        &mut socket,
                        404,
                        "Not Found",
                        "application/json; charset=utf-8",
                        r#"{"error":"Job not found"}"#,
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        is_head,
                    )
                    .await;
                }
            }
        }
        ("POST", "/api/jobs/run") => {
            let (status, reason, body) = handle_run_job(state, &authed, &peer_ip, &req.body);
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("GET" | "HEAD", "/api/keys/templates") => {
            let body = build_client_templates_json(state);
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", "/api/keys/groups") => {
            let body = build_key_groups_json(state, &authed);
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("POST", "/api/keys/groups") => {
            let (status, reason, body) = handle_create_key_group(state, &req.body);
            if status == 201 {
                state.audit.record(
                    &actor,
                    &peer_ip,
                    "keys.group_created",
                    "key_group",
                    "ok",
                    "Created new Ed25519 Key Group",
                );
            }
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("DELETE", p) if p.starts_with("/api/keys/groups/") => {
            let group_id = &p["/api/keys/groups/".len()..];
            let (status, reason, body) = handle_delete_key_group(state, group_id);
            if status == 200 {
                state.audit.record(
                    &actor,
                    &peer_ip,
                    "keys.group_deleted",
                    group_id,
                    "ok",
                    "Deleted Key Group and disconnected active clients",
                );
            }
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("GET" | "HEAD", "/api/keys/clients") => {
            let body = build_client_keys_json(state, &authed);
            send_response(
                &mut socket,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("POST", "/api/keys/clients/generate") => {
            handle_generate_client_exe(
                &mut socket,
                state,
                &settings_snapshot,
                &actor,
                &peer_ip,
                &req.body,
            )
            .await;
        }
        ("POST", "/api/keys/clients/generate-profile") => {
            let (status, reason, body) =
                handle_generate_client_profile(state, &actor, &peer_ip, &req.body);
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("POST", "/api/keys/clients/update-all") => {
            let (status, reason, body) =
                handle_update_all_clients(state, &actor, &peer_ip, &req.body);
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("POST", p) if p.starts_with("/api/keys/clients/") && p.ends_with("/update") => {
            let key_id = &p["/api/keys/clients/".len()..p.len() - "/update".len()];
            let (status, reason, body) = handle_update_client(state, &actor, &peer_ip, key_id);
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("POST", p) if p.starts_with("/api/keys/clients/") && p.ends_with("/persistence") => {
            let key_id = &p["/api/keys/clients/".len()..p.len() - "/persistence".len()];
            match serde_json::from_str::<TogglePersistenceRequest>(&req.body) {
                Ok(parsed) => match state.sessions.set_client_persistence(key_id, parsed.enabled) {
                    Ok(()) => {
                        state.audit.record(
                            &actor,
                            &peer_ip,
                            if parsed.enabled {
                                "persistence.client_enabled"
                            } else {
                                "persistence.client_disabled"
                            },
                            key_id,
                            "ok",
                            "Sent remote persistence command to connected client",
                        );
                        send_response(
                            &mut socket,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            &serde_json::json!({
                                "status": "sent",
                                "key_id": key_id,
                                "enabled": parsed.enabled
                            })
                            .to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                    Err(e) => {
                        send_response(
                            &mut socket,
                            404,
                            "Not Found",
                            "application/json; charset=utf-8",
                            &serde_json::json!({ "error": e }).to_string(),
                            settings_snapshot.security_headers,
                            settings_snapshot.cors_enabled,
                            false,
                        )
                        .await;
                    }
                },
                Err(e) => {
                    send_response(
                        &mut socket,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        &serde_json::json!({ "error": format!("Invalid JSON: {}", e) }).to_string(),
                        settings_snapshot.security_headers,
                        settings_snapshot.cors_enabled,
                        false,
                    )
                    .await;
                }
            }
        }
        ("POST", p) if p.starts_with("/api/keys/clients/") && p.ends_with("/revoke") => {
            let trimmed = &p["/api/keys/clients/".len()..p.len() - "/revoke".len()];
            let (status, reason, body) = handle_revoke_client_key(state, trimmed);
            if status == 200 {
                state.audit.record(
                    &actor,
                    &peer_ip,
                    "keys.client_revoked",
                    trimmed,
                    "ok",
                    "Revoked client key",
                );
            }
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("DELETE", p) if p.starts_with("/api/keys/clients/") => {
            let key_id = &p["/api/keys/clients/".len()..];
            let (status, reason, body) = handle_delete_client_key(state, key_id);
            if status == 200 {
                state.audit.record(
                    &actor,
                    &peer_ip,
                    "keys.client_deleted",
                    key_id,
                    "ok",
                    "Deleted client key record",
                );
            }
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("POST", "/api/execute") => {
            let (status, reason, body) =
                handle_api_exec(state, &settings_snapshot, Some(&authed), &req.body);
            send_response(
                &mut socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &body,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                false,
            )
            .await;
        }
        ("GET" | "HEAD" | "POST" | "PUT" | "DELETE", p) if p.starts_with("/api/") => {
            send_response(
                &mut socket,
                404,
                "Not Found",
                "application/json; charset=utf-8",
                r#"{"error":"API endpoint not found"}"#,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        ("GET" | "HEAD", _) => {
            send_response(
                &mut socket,
                404,
                "Not Found",
                "text/html; charset=utf-8",
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><title>404 Not Found</title></head><body style=\"font-family:sans-serif;background:#1a1a2e;color:#fff;padding:40px;text-align:center\"><h1>404 - Page Not Found</h1><p><a href=\"/\" style=\"color:#4ecdc4\">Return to Dashboard</a></p></body></html>",
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
        _ => {
            send_response(
                &mut socket,
                405,
                "Method Not Allowed",
                "application/json; charset=utf-8",
                r#"{"error":"Method not allowed"}"#,
                settings_snapshot.security_headers,
                settings_snapshot.cors_enabled,
                is_head,
            )
            .await;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoutePolicy {
    Require(Role),
    Deny,
}

/// Deny-by-default RBAC route table. Every authenticated page and API endpoint must be explicitly
/// classified here; any omitted or unknown route returns `RoutePolicy::Deny` and is blocked.
fn route_policy(method: &str, path: &str) -> RoutePolicy {
    match (method, path) {
        // Admin-only routes
        ("POST", "/api/settings")
        | ("GET" | "HEAD" | "POST", "/api/users")
        | ("POST", "/api/keys/groups")
        | ("POST", "/api/keys/clients/generate")
        | ("POST", "/api/keys/clients/generate-profile")
        | ("POST", "/api/keys/clients/update-all")
        | ("POST", "/api/backup/export")
        | ("POST", "/api/backup/restore")
        | ("GET" | "HEAD", "/api/persistence/status")
        | ("POST", "/api/persistence/server")
        | ("GET" | "HEAD", "/api/server/update/status")
        | ("GET" | "HEAD", "/api/server/update/check")
        | ("POST", "/api/server/update/apply")
        | ("POST", "/api/server/update/upload")
        | ("POST", "/api/alerts/test")
        | ("GET" | "HEAD", "/api/audit")
        | ("POST", "/api/tls/upload")
        | ("POST", "/api/tls/acme/config")
        | ("POST", "/api/tls/acme/provision") => RoutePolicy::Require(Role::Admin),
        ("PUT" | "DELETE", p) if p.starts_with("/api/users/") => RoutePolicy::Require(Role::Admin),
        ("DELETE", p) if p.starts_with("/api/keys/groups/") => RoutePolicy::Require(Role::Admin),
        ("DELETE", p) if p.starts_with("/api/keys/clients/") => RoutePolicy::Require(Role::Admin),
        ("POST", p)
            if p.starts_with("/api/keys/clients/")
                && (p.ends_with("/update")
                    || p.ends_with("/persistence")
                    || p.ends_with("/revoke")) =>
        {
            RoutePolicy::Require(Role::Admin)
        }

        // Operator (or Admin) routes — includes scripts & job history to prevent Viewer leaks
        ("GET" | "HEAD" | "POST", "/api/scripts")
        | ("GET" | "HEAD", "/api/jobs")
        | ("POST", "/api/jobs/run")
        | ("POST", "/api/execute") => RoutePolicy::Require(Role::Operator),
        ("DELETE", p) if p.starts_with("/api/scripts/") => RoutePolicy::Require(Role::Operator),
        ("GET" | "HEAD", p) if p.starts_with("/api/jobs/") => RoutePolicy::Require(Role::Operator),
        ("POST", p) if p.starts_with("/api/devices/") && p.ends_with("/meta") => {
            RoutePolicy::Require(Role::Operator)
        }

        // Authenticated Viewer (read-only / self-account / UI assets; device & key APIs enforce Key Group scope)
        (
            "GET" | "HEAD",
            "/"
            | "/dashboard"
            | "/dashboard.html"
            | "/assets/dashboard.html"
            | "/settings"
            | "/settings.html"
            | "/assets/settings.html"
            | "/terminal"
            | "/terminal.html"
            | "/assets/terminal.html"
            | "/devices"
            | "/devices.html"
            | "/assets/devices.html"
            | "/info"
            | "/info.html"
            | "/assets/info.html"
            | "/session"
            | "/session.html"
            | "/assets/session.html"
            | "/vendor/xterm.js"
            | "/vendor/xterm.css"
            | "/vendor/xterm-addon-fit.js"
            | "/api/status"
            | "/api/settings"
            | "/api/tls/status"
            | "/api/devices"
            | "/api/keys/templates"
            | "/api/keys/groups"
            | "/api/keys/clients"
            | "/api/auth/sessions",
        )
        | (
            "POST",
            "/api/auth/password"
            | "/api/auth/totp/begin"
            | "/api/auth/totp/confirm"
            | "/api/auth/totp/recovery-codes"
            | "/api/auth/totp/disable"
            | "/api/auth/sessions/revoke-others",
        ) => RoutePolicy::Require(Role::Viewer),
        ("DELETE", p) if p.starts_with("/api/auth/sessions/") => {
            RoutePolicy::Require(Role::Viewer)
        }
        ("GET" | "HEAD", p)
            if p.starts_with("/api/devices/")
                && (p.ends_with("/thumbnail.jpg") || p.ends_with("/telemetry")) =>
        {
            RoutePolicy::Require(Role::Viewer)
        }

        // Deny-by-default: any unclassified route is rejected.
        _ => RoutePolicy::Deny,
    }
}

fn can_read_script(user: &AuthedUser, script: &jobs::SavedScript) -> bool {
    if user.is_admin() || user.all_groups {
        return true;
    }
    match script.group_id.as_deref() {
        Some(gid) => user.can_access_group(gid),
        // Admin-shared global library scripts (group_id = None) are readable by scoped operators
        // who have access to at least one group.
        None => !user.allowed_group_ids.is_empty(),
    }
}

fn can_modify_script(user: &AuthedUser, script: &jobs::SavedScript) -> bool {
    if user.is_admin() || user.all_groups {
        return true;
    }
    match script.group_id.as_deref() {
        Some(gid) => user.can_access_group(gid),
        // Scoped operators cannot overwrite or delete Admin global scripts.
        None => false,
    }
}

fn filter_job_for_user(
    state: &AppState,
    user: &AuthedUser,
    mut job: jobs::JobRun,
) -> Option<jobs::JobRun> {
    if user.is_admin() || user.all_groups {
        return Some(job);
    }
    let pki_guard = state.pki.read().ok();
    job.targets.retain(|t| {
        let gid = if !t.group_id.is_empty() {
            Some(t.group_id.as_str())
        } else {
            pki_guard
                .as_ref()
                .and_then(|g| g.client_keys().iter().find(|k| k.id == t.key_id))
                .map(|k| k.group_id.as_str())
        };
        gid.map(|g| user.can_access_group(g)).unwrap_or(false)
    });
    if job.targets.is_empty() {
        None
    } else {
        Some(job)
    }
}

fn list_scoped_jobs(state: &AppState, user: &AuthedUser, limit: usize) -> Vec<jobs::JobRun> {
    let clamped = limit.clamp(1, 200);
    if user.is_admin() || user.all_groups {
        return state.jobs.list_jobs(clamped);
    }
    state
        .jobs
        .list_jobs(200)
        .into_iter()
        .filter_map(|j| filter_job_for_user(state, user, j))
        .take(clamped)
        .collect()
}

fn get_scoped_job(state: &AppState, user: &AuthedUser, job_id: &str) -> Option<jobs::JobRun> {
    let job = state.jobs.get_job(job_id)?;
    filter_job_for_user(state, user, job)
}

pub(crate) fn sanitize_filename_segment(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "agent".to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_key_groups_json(state: &AppState, actor: &AuthedUser) -> String {
    let groups: Vec<_> = state
        .pki
        .read()
        .map(|g| g.list_groups_public(|key_id| state.sessions.is_online(key_id)))
        .unwrap_or_default()
        .into_iter()
        .filter(|g| actor.can_access_group(&g.id))
        .collect();
    serde_json::json!({
        "bind_addr": state.bind_addr,
        "agent_bind_addr": state.agent_bind_addr,
        "tls_enabled": state.tls_enabled,
        "dedicated_agent_port": !is_dedicated_agent_disabled(&state.runtime_cfg.agent_bind_addr),
        "groups": groups,
    })
    .to_string()
}

fn handle_create_key_group(state: &AppState, body: &str) -> (u16, &'static str, String) {
    let req: CreateGroupRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                "Bad Request",
                serde_json::json!({ "error": format!("Invalid JSON body: {}", e) }).to_string(),
            )
        }
    };

    let mut guard = match state.pki.write() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                "Internal Server Error",
                r#"{"error":"PKI store lock poisoned"}"#.to_string(),
            )
        }
    };

    match guard.create_group(req.name, req.description, req.permissions) {
        Ok(group) => {
            let public = serde_json::json!({
                "status": "created",
                "group": {
                    "id": group.id,
                    "name": group.name,
                    "description": group.description,
                    "permissions": group.permissions,
                    "created_at": group.created_at,
                    "ca_fingerprint_sha256": group.ca_fingerprint_sha256,
                    "server_sni": tether_core::group_sni(&group.id),
                }
            });
            (201, "Created", public.to_string())
        }
        Err(e) => (
            400,
            "Bad Request",
            serde_json::json!({ "error": e }).to_string(),
        ),
    }
}

fn handle_delete_key_group(state: &AppState, group_id: &str) -> (u16, &'static str, String) {
    let disconnected = state.sessions.disconnect_group(group_id);

    let mut guard = match state.pki.write() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                "Internal Server Error",
                r#"{"error":"PKI store lock poisoned"}"#.to_string(),
            )
        }
    };

    let affected_devices: Vec<String> = guard
        .client_keys()
        .iter()
        .filter(|k| k.group_id == group_id)
        .map(|k| k.device_name.clone())
        .collect();

    match guard.delete_group(group_id) {
        Ok(removed_keys) => {
            for dev in affected_devices {
                let still_exists = guard.client_keys().iter().any(|k| k.device_name == dev);
                if !still_exists {
                    let dev_id = format!("mtls_{}", sanitize_filename_segment(&dev));
                    state.sessions.remove_thumbnail(&dev_id);
                    state.device_meta.remove(&dev_id);
                }
            }
            (
                200,
                "OK",
                serde_json::json!({
                    "status": "deleted",
                    "group_id": group_id,
                    "removed_client_keys": removed_keys,
                    "disconnected_sessions": disconnected,
                })
                .to_string(),
            )
        }
        Err(e) => (
            404,
            "Not Found",
            serde_json::json!({ "error": e }).to_string(),
        ),
    }
}

fn build_client_keys_json(state: &AppState, actor: &AuthedUser) -> String {
    let guard = match state.pki.read() {
        Ok(g) => g,
        Err(_) => return r#"{"clients":[]}"#.to_string(),
    };
    let live_snapshots = state.sessions.snapshots();
    let clients: Vec<ClientKeyView> = guard
        .client_keys()
        .iter()
        .filter(|k| actor.can_access_group(&k.group_id))
        .map(|k| {
            let group = guard.get_group(&k.group_id);
            let live = live_snapshots.iter().find(|s| s.client_key_id == k.id);
            let agent_ver = live.and_then(|s| s.agent_version.clone());
            let update_available = agent_ver
                .as_deref()
                .map(|v| v != SERVER_VERSION)
                .unwrap_or(false);
            ClientKeyView {
                id: k.id.clone(),
                group_id: k.group_id.clone(),
                group_name: group
                    .map(|g| g.name.clone())
                    .unwrap_or_else(|| "Deleted Group".to_string()),
                permissions: group.map(|g| g.permissions.clone()).unwrap_or_default(),
                device_name: k.device_name.clone(),
                label: k.label.clone(),
                desktop_codec: k.desktop_codec,
                auto_persist: k.auto_persist,
                is_enrollment_key: k.is_enrollment_key,
                enrollment_expires_at: k.enrollment_expires_at,
                max_enrollments: k.max_enrollments,
                enrolled_count: k.enrolled_count,
                enrolled_via_key_id: k.enrolled_via_key_id.clone(),
                persistence_installed: live.map(|s| s.persistence_installed),
                agent_version: agent_ver,
                target_id: live.and_then(|s| s.target_id.clone()),
                update_available,
                update_status: live.and_then(|s| s.update_status.clone()),
                cert_sha256: k.cert_sha256.clone(),
                server_addr: k.server_addr.clone(),
                fallback_server_addr: k.fallback_server_addr.clone(),
                created_at: k.created_at,
                last_seen_epoch: live.map(|s| s.last_heartbeat_epoch).or(k.last_seen_epoch),
                last_hostname: live
                    .and_then(|s| s.hostname.clone())
                    .or_else(|| k.last_hostname.clone()),
                last_os: live
                    .and_then(|s| s.os.clone())
                    .or_else(|| k.last_os.clone()),
                last_peer_addr: live
                    .map(|s| s.peer_addr.clone())
                    .or_else(|| k.last_peer_addr.clone()),
                revoked: k.revoked,
                online: live.is_some(),
            }
        })
        .collect();

    let server_now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    serde_json::json!({
        "server_version": SERVER_VERSION,
        "server_now_epoch": server_now_epoch,
        "clients": clients
    })
    .to_string()
}

fn handle_upsert_script(
    state: &AppState,
    actor: &AuthedUser,
    peer_ip: &str,
    body: &str,
) -> (u16, &'static str, String) {
    let req: UpsertScriptRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                "Bad Request",
                serde_json::json!({ "error": format!("Invalid script JSON: {}", e) }).to_string(),
            )
        }
    };

    if let Some(ref existing_id) = req.id.as_ref().filter(|s| !s.trim().is_empty()) {
        if let Some(existing) = state.jobs.get_script(existing_id) {
            if !can_modify_script(actor, &existing) {
                state.audit.record(
                    &actor.username,
                    peer_ip,
                    "rbac.denied",
                    existing_id,
                    "denied",
                    "Attempted to overwrite script outside Key Group scope",
                );
                return (
                    403,
                    "Forbidden",
                    r#"{"error":"You do not have permission to edit this script"}"#.to_string(),
                );
            }
        }
    }

    let effective_group_id = if actor.is_admin() || actor.all_groups {
        req.group_id
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
    } else {
        match req
            .group_id
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
        {
            Some(gid) => {
                if !actor.can_access_group(&gid) {
                    return (
                        403,
                        "Forbidden",
                        r#"{"error":"Selected script Key Group is outside your allowed scope"}"#
                            .to_string(),
                    );
                }
                Some(gid)
            }
            None => match actor.allowed_group_ids.first() {
                Some(first_gid) => Some(first_gid.clone()),
                None => {
                    return (
                        403,
                        "Forbidden",
                        r#"{"error":"Account has no assigned Key Groups and cannot save scripts"}"#
                            .to_string(),
                    );
                }
            },
        }
    };

    match state.jobs.upsert_script(
        req.id,
        req.name,
        req.description,
        req.shell,
        req.script,
        req.timeout_secs,
        actor.username.clone(),
        effective_group_id,
    ) {
        Ok(script) => {
            state.audit.record(
                &actor.username,
                peer_ip,
                "scripts.saved",
                &script.name,
                "ok",
                &format!("id={} shell={}", script.id, script.shell.as_str()),
            );
            (
                200,
                "OK",
                serde_json::json!({ "script": script }).to_string(),
            )
        }
        Err(e) => (
            400,
            "Bad Request",
            serde_json::json!({ "error": e }).to_string(),
        ),
    }
}

fn handle_run_job(
    state: &AppState,
    actor: &AuthedUser,
    peer_ip: &str,
    body: &str,
) -> (u16, &'static str, String) {
    let req: RunJobRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                "Bad Request",
                serde_json::json!({ "error": format!("Invalid job request JSON: {}", e) })
                    .to_string(),
            )
        }
    };

    if let Some(ref gid) = req.group_id {
        if !gid.is_empty() && !actor.can_access_group(gid) {
            state.audit.record(
                &actor.username,
                peer_ip,
                "rbac.denied",
                gid,
                "denied",
                "Job target Key Group is outside operator scope",
            );
            return (
                403,
                "Forbidden",
                r#"{"error":"Selected Key Group is outside your allowed scope"}"#.to_string(),
            );
        }
    }

    let (script_id, script_name, shell, script_body, timeout_secs) =
        if let Some(ref sid) = req.script_id {
            match state.jobs.get_script(sid) {
                Some(s) if !can_read_script(actor, &s) => {
                    return (
                        403,
                        "Forbidden",
                        r#"{"error":"Saved script is outside your allowed Key Group scope"}"#
                            .to_string(),
                    )
                }
                Some(s) => (Some(s.id), s.name, s.shell, s.script, s.timeout_secs),
                None => {
                    return (
                        404,
                        "Not Found",
                        serde_json::json!({ "error": format!("Saved script '{}' not found", sid) })
                            .to_string(),
                    )
                }
            }
        } else {
            let shell = match req.shell {
                Some(s) => s,
                None => {
                    return (
                        400,
                        "Bad Request",
                        r#"{"error":"Provide script_id or shell + script"}"#.to_string(),
                    )
                }
            };
            let body_txt = req.script.unwrap_or_default();
            if body_txt.trim().is_empty() || body_txt.len() > 64 * 1024 {
                return (
                    400,
                    "Bad Request",
                    r#"{"error":"Script body must be 1 byte to 64 KiB"}"#.to_string(),
                );
            }
            let name = req
                .script_name
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| format!("Ad-hoc ({})", shell.as_str()));
            (None, name, shell, body_txt, req.timeout_secs.clamp(5, 600))
        };

    // Resolve unique non-revoked target client keys from group_id and/or key_ids, enforcing RBAC group scope.
    let mut resolved_keys: Vec<(String, String, String, String, Vec<String>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut out_of_scope = false;
    if let Ok(guard) = state.pki.read() {
        for k in guard.client_keys() {
            if k.revoked {
                continue;
            }
            let in_group = req
                .group_id
                .as_deref()
                .map(|gid| !gid.is_empty() && k.group_id == gid)
                .unwrap_or(false);
            let in_explicit = req.key_ids.iter().any(|id| id == &k.id);
            if (in_group || in_explicit) && seen.insert(k.id.clone()) {
                if !actor.can_access_group(&k.group_id) {
                    out_of_scope = true;
                    continue;
                }
                let grp = guard.get_group(&k.group_id);
                let grp_name = grp
                    .map(|g| g.name.clone())
                    .unwrap_or_else(|| "Unknown".to_string());
                let perms = grp.map(|g| g.permissions.clone()).unwrap_or_default();
                resolved_keys.push((
                    k.id.clone(),
                    k.device_name.clone(),
                    k.group_id.clone(),
                    grp_name,
                    perms,
                ));
            }
        }
    }

    if out_of_scope && resolved_keys.is_empty() {
        state.audit.record(
            &actor.username,
            peer_ip,
            "rbac.denied",
            "/api/jobs/run",
            "denied",
            "Target clients are outside operator Key Group scope",
        );
        return (
            403,
            "Forbidden",
            r#"{"error":"Selected target clients are outside your allowed Key Group scope"}"#
                .to_string(),
        );
    }

    if resolved_keys.is_empty() {
        return (
            400,
            "Bad Request",
            r#"{"error":"No active target clients selected (choose a Key Group or at least one client key)"}"#
                .to_string(),
        );
    }

    let mut targets = Vec::with_capacity(resolved_keys.len());
    let mut dispatch_list: Vec<String> = Vec::new();
    for (key_id, device_name, group_id, group_name, perms) in resolved_keys {
        if !perms.iter().any(|p| p == "terminal") {
            targets.push(JobTargetResult {
                key_id,
                device_name,
                group_id,
                group_name,
                status: "denied".to_string(),
                exit_code: None,
                stdout: String::new(),
                stderr: "Key Group does not grant 'terminal' permission".to_string(),
                duration_ms: 0,
                completed_at: None,
            });
        } else if !state.sessions.is_online(&key_id) {
            targets.push(JobTargetResult {
                key_id,
                device_name,
                group_id,
                group_name,
                status: "offline".to_string(),
                exit_code: None,
                stdout: String::new(),
                stderr: "Client is currently offline".to_string(),
                duration_ms: 0,
                completed_at: None,
            });
        } else {
            dispatch_list.push(key_id.clone());
            targets.push(JobTargetResult {
                key_id,
                device_name,
                group_id,
                group_name,
                status: "running".to_string(),
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                duration_ms: 0,
                completed_at: None,
            });
        }
    }

    let job = match state.jobs.create_job(
        script_id,
        script_name.clone(),
        shell,
        script_body.clone(),
        timeout_secs,
        actor.username.clone(),
        targets,
    ) {
        Ok(j) => j,
        Err(e) => {
            return (
                500,
                "Internal Server Error",
                serde_json::json!({ "error": e }).to_string(),
            )
        }
    };

    for key_id in &dispatch_list {
        if let Err(e) = state.sessions.dispatch_script(
            key_id,
            job.id.clone(),
            shell,
            script_body.clone(),
            timeout_secs,
        ) {
            state.jobs.record_target_result(
                &job.id,
                key_id,
                None,
                String::new(),
                e,
                0,
                false,
            );
        }
    }

    state.audit.record(
        &actor.username,
        peer_ip,
        "jobs.dispatched",
        &job.id,
        "ok",
        &format!(
            "script='{}' shell={} dispatched={}/{}",
            script_name,
            shell.as_str(),
            dispatch_list.len(),
            job.targets.len()
        ),
    );

    let refreshed = state.jobs.get_job(&job.id).unwrap_or(job);
    (
        201,
        "Created",
        serde_json::json!({ "job": refreshed }).to_string(),
    )
}

fn resolve_target_for_session(snap: &agent_listener::ActiveSessionSnapshot) -> ClientTarget {
    if let Some(ref tid) = snap.target_id {
        if let Some(t) = ClientTarget::from_id(tid) {
            return t;
        }
    }
    match snap.os.as_deref().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("windows") => ClientTarget::WindowsX64,
        Some("linux") => ClientTarget::LinuxX64,
        Some("macos") => ClientTarget::MacosArm64,
        Some("freebsd") => ClientTarget::FreebsdX64,
        _ => ClientTarget::host_default(),
    }
}

fn trigger_single_client_update(
    state: &AppState,
    actor: &str,
    peer_ip: &str,
    key_id: &str,
) -> Result<serde_json::Value, (u16, &'static str, String)> {
    let snap = state
        .sessions
        .snapshots()
        .into_iter()
        .find(|s| s.client_key_id == key_id)
        .ok_or_else(|| {
            (
                404,
                "Not Found",
                format!("Client '{}' is offline; cannot push update", key_id),
            )
        })?;
    if snap
        .os
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("android"))
        .unwrap_or(false)
        || snap.target_id.as_deref() == Some("android-apk")
    {
        return Err((
            400,
            "Bad Request",
            "Android agents are updated by installing the latest tether-android-agent.apk rather than in-place binary replacement".to_string(),
        ));
    }
    let target = resolve_target_for_session(&snap);
    let template = state.client_templates.get(target).ok_or_else(|| {
        (
            503,
            "Service Unavailable",
            format!(
                "No bundled client template available for target '{}'",
                target.id()
            ),
        )
    })?;

    let (rec, exe_bytes) = {
        let mut guard = state
            .pki
            .write()
            .map_err(|_| (500, "Internal Server Error", "PKI lock poisoned".to_string()))?;
        guard
            .restamp_existing_client(key_id, &template)
            .map_err(|e| (400, "Bad Request", e))?
    };

    let size = exe_bytes.len();
    let sha = tether_core::sha256_hex(&exe_bytes);
    let update_id = state
        .sessions
        .dispatch_agent_update(key_id, SERVER_VERSION.to_string(), exe_bytes)
        .map_err(|e| (500, "Internal Server Error", e))?;

    state.audit.record(
        actor,
        peer_ip,
        "agent.update_pushed",
        &rec.device_name,
        "ok",
        &format!(
            "key={} target={} version={} bytes={}",
            key_id,
            target.id(),
            SERVER_VERSION,
            size
        ),
    );

    Ok(serde_json::json!({
        "status": "updating",
        "key_id": key_id,
        "update_id": update_id,
        "target": target.id(),
        "target_version": SERVER_VERSION,
        "bytes": size,
        "sha256": sha,
    }))
}

fn handle_update_client(
    state: &AppState,
    actor: &str,
    peer_ip: &str,
    key_id: &str,
) -> (u16, &'static str, String) {
    match trigger_single_client_update(state, actor, peer_ip, key_id) {
        Ok(val) => (200, "OK", val.to_string()),
        Err((code, reason, msg)) => (code, reason, serde_json::json!({ "error": msg }).to_string()),
    }
}

fn handle_update_all_clients(
    state: &AppState,
    actor: &str,
    peer_ip: &str,
    body: &str,
) -> (u16, &'static str, String) {
    let req: UpdateAllClientsRequest = serde_json::from_str(body).unwrap_or_default();
    let snaps = state.sessions.snapshots();
    let mut triggered = Vec::new();
    let mut skipped = 0usize;
    let mut errors = Vec::new();

    for snap in snaps {
        let needs = req.force
            || snap
                .agent_version
                .as_deref()
                .map(|v| v != SERVER_VERSION)
                .unwrap_or(true);
        if !needs {
            skipped += 1;
            continue;
        }
        match trigger_single_client_update(state, actor, peer_ip, &snap.client_key_id) {
            Ok(_) => triggered.push(snap.client_key_id),
            Err((_, _, msg)) => errors.push(format!("{}: {}", snap.client_key_id, msg)),
        }
    }

    (
        200,
        "OK",
        serde_json::json!({
            "triggered": triggered,
            "skipped": skipped,
            "errors": errors,
        })
        .to_string(),
    )
}

fn build_client_templates_json(state: &AppState) -> String {
    let default_target = ClientTarget::host_default();
    let templates: Vec<serde_json::Value> = ClientTarget::ALL
        .iter()
        .copied()
        .map(|t| {
            let sizes = state.client_templates.size_info(t);
            serde_json::json!({
                "id": t.id(),
                "label": t.label(),
                "category": t.category(),
                "os": t.os_name(),
                "desktop_capable": t.is_desktop_capable(),
                "template_filename": t.template_filename(),
                "available": sizes.is_some(),
                "size_bytes": sizes.map(|(raw, _)| raw).unwrap_or(0),
                "compressed_size_bytes": sizes.map(|(_, gz)| gz).unwrap_or(0),
                "is_default": t == default_target,
            })
        })
        .collect();

    serde_json::json!({
        "default_target": default_target.id(),
        "templates": templates,
    })
    .to_string()
}

fn handle_generate_client_profile(
    state: &AppState,
    actor: &str,
    peer_ip: &str,
    body: &str,
) -> (u16, &'static str, String) {
    let req: GenerateClientRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                "Bad Request",
                serde_json::json!({ "error": format!("Invalid JSON body: {}", e) }).to_string(),
            )
        }
    };

    let server_addr = req
        .server_addr
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| state.agent_bind_addr.clone());

    let result = match state.pki.write() {
        Ok(mut guard) => guard.mint_signed_profile_ex(
            &req.group_id,
            req.device_name,
            req.label,
            server_addr,
            req.fallback_server_addr,
            req.desktop_codec,
            req.auto_persist,
            req.use_hostname,
            req.enrollment_ttl_hours,
            req.max_enrollments,
        ),
        Err(_) => Err("PKI store lock poisoned".to_string()),
    };

    match result {
        Ok((record, profile)) => {
            let profile_json = match serde_json::to_string_pretty(&profile) {
                Ok(j) => j,
                Err(e) => {
                    return (
                        500,
                        "Internal Server Error",
                        serde_json::json!({ "error": format!("Profile serialization error: {}", e) })
                            .to_string(),
                    )
                }
            };
            let pairing_uri = match tether_core::encode_profile_uri(&profile) {
                Ok(u) => u,
                Err(e) => {
                    return (
                        500,
                        "Internal Server Error",
                        serde_json::json!({ "error": e }).to_string(),
                    )
                }
            };
            let qr_svg = qrcode::QrCode::with_error_correction_level(
                pairing_uri.as_bytes(),
                qrcode::EcLevel::L,
            )
            .ok()
            .map(|code| {
                code.render::<qrcode::render::svg::Color>()
                    .min_dimensions(260, 260)
                    .dark_color(qrcode::render::svg::Color("#0f172a"))
                    .light_color(qrcode::render::svg::Color("#ffffff"))
                    .build()
            })
            .unwrap_or_default();

            let safe_dev = sanitize_filename_segment(&record.device_name);
            let short_id = record.id.strip_prefix("key_").unwrap_or(&record.id);
            let filename = format!("tether-profile-{}-{}.tethercfg", safe_dev, short_id);

            state.audit.record(
                actor,
                peer_ip,
                "keys.mobile_profile_generated",
                &record.device_name,
                "ok",
                &format!("key={} group={} target=android-apk", record.id, record.group_id),
            );

            (
                201,
                "Created",
                serde_json::json!({
                    "status": "created",
                    "client_key_id": record.id,
                    "group_id": record.group_id,
                    "device_name": record.device_name,
                    "cert_sha256": record.cert_sha256,
                    "filename": filename,
                    "pairing_uri": pairing_uri,
                    "profile_json": profile_json,
                    "qr_svg": qr_svg,
                })
                .to_string(),
            )
        }
        Err(e) => {
            let status = if e.contains("not found") { 404 } else { 400 };
            let reason = if status == 404 {
                "Not Found"
            } else {
                "Bad Request"
            };
            (status, reason, serde_json::json!({ "error": e }).to_string())
        }
    }
}

async fn handle_generate_client_exe<S: AsyncWrite + Unpin>(
    socket: &mut S,
    state: &AppState,
    settings: &ServerSettings,
    actor: &str,
    peer_ip: &str,
    body: &str,
) {
    let req: GenerateClientRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            send_response(
                socket,
                400,
                "Bad Request",
                "application/json; charset=utf-8",
                &serde_json::json!({ "error": format!("Invalid JSON body: {}", e) }).to_string(),
                settings.security_headers,
                settings.cors_enabled,
                false,
            )
            .await;
            return;
        }
    };

    let selected_target = match req.target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match ClientTarget::from_id(raw) {
            Some(t) => t,
            None => {
                send_response(
                    socket,
                    400,
                    "Bad Request",
                    "application/json; charset=utf-8",
                    &serde_json::json!({
                        "error": format!(
                            "Unknown client target '{}'. Valid targets: {}",
                            raw,
                            ClientTarget::ALL.iter().map(|t| t.id()).collect::<Vec<_>>().join(", ")
                        )
                    })
                    .to_string(),
                    settings.security_headers,
                    settings.cors_enabled,
                    false,
                )
                .await;
                return;
            }
        },
        None => ClientTarget::host_default(),
    };

    let template_bytes = match state.client_templates.get(selected_target) {
        Some(b) => b,
        None => {
            send_response(
                socket,
                400,
                "Bad Request",
                "application/json; charset=utf-8",
                &serde_json::json!({
                    "error": format!(
                        "Client template '{}' is not bundled in this server build (available: {}). Use a multi-OS GitHub release binary or place '{}' in <data_dir>/templates/.",
                        selected_target.id(),
                        state.client_templates.available_ids().join(", "),
                        selected_target.template_filename()
                    )
                })
                .to_string(),
                settings.security_headers,
                settings.cors_enabled,
                false,
            )
            .await;
            return;
        }
    };

    let server_addr = req
        .server_addr
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| state.agent_bind_addr.clone());

    let result = {
        match state.pki.write() {
            Ok(mut guard) => guard.mint_and_stamp_client_ex(
                &req.group_id,
                req.device_name,
                req.label,
                server_addr,
                req.fallback_server_addr,
                req.desktop_codec,
                req.auto_persist,
                req.use_hostname,
                req.enrollment_ttl_hours,
                req.max_enrollments,
                &template_bytes,
            ),
            Err(_) => Err("PKI store lock poisoned".to_string()),
        }
    };

    match result {
        Ok((record, exe_bytes)) => {
            let safe_dev = if record.is_enrollment_key {
                "fleet".to_string()
            } else {
                sanitize_filename_segment(&record.device_name)
            };
            let short_id = record.id.strip_prefix("key_").unwrap_or(&record.id);
            let filename = selected_target.download_filename(&safe_dev, short_id);
            let disposition = format!("attachment; filename=\"{}\"", filename);
            let extra = [
                ("Content-Disposition", disposition.as_str()),
                ("X-Tether-Client-Key-Id", record.id.as_str()),
                ("X-Tether-Group-Id", record.group_id.as_str()),
                ("X-Tether-Cert-SHA256", record.cert_sha256.as_str()),
                ("X-Tether-Desktop-Codec", record.desktop_codec.as_str()),
                ("X-Tether-Target-OS", selected_target.id()),
            ];
            let fleet_audit = if record.is_enrollment_key {
                let exp = record
                    .enrollment_expires_at
                    .map(|ts| ts.to_string())
                    .unwrap_or_else(|| "never".to_string());
                let max = record
                    .max_enrollments
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "unlimited".to_string());
                format!(" fleet=true expires={} max_enrollments={}", exp, max)
            } else {
                String::new()
            };
            state.audit.record(
                actor,
                peer_ip,
                "keys.client_generated",
                &record.device_name,
                "ok",
                &format!(
                    "key={} group={} target={}{}",
                    record.id,
                    record.group_id,
                    selected_target.id(),
                    fleet_audit
                ),
            );
            send_bytes_response(
                socket,
                200,
                "OK",
                "application/octet-stream",
                &exe_bytes,
                &extra,
                settings.security_headers,
                settings.cors_enabled,
                false,
            )
            .await;
        }
        Err(e) => {
            let status = if e.contains("not found") { 404 } else { 400 };
            let reason = if status == 404 {
                "Not Found"
            } else {
                "Bad Request"
            };
            send_response(
                socket,
                status,
                reason,
                "application/json; charset=utf-8",
                &serde_json::json!({ "error": e }).to_string(),
                settings.security_headers,
                settings.cors_enabled,
                false,
            )
            .await;
        }
    }
}

fn handle_revoke_client_key(state: &AppState, key_id: &str) -> (u16, &'static str, String) {
    let disconnected = state.sessions.disconnect_client_key(key_id);
    let mut guard = match state.pki.write() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                "Internal Server Error",
                r#"{"error":"PKI store lock poisoned"}"#.to_string(),
            )
        }
    };
    match guard.revoke_client_key(key_id) {
        Ok(rec) => (
            200,
            "OK",
            serde_json::json!({
                "status": "revoked",
                "key_id": rec.id,
                "disconnected": disconnected,
            })
            .to_string(),
        ),
        Err(e) => (
            404,
            "Not Found",
            serde_json::json!({ "error": e }).to_string(),
        ),
    }
}

fn handle_delete_client_key(state: &AppState, key_id: &str) -> (u16, &'static str, String) {
    let disconnected = state.sessions.disconnect_client_key(key_id);
    let mut guard = match state.pki.write() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                "Internal Server Error",
                r#"{"error":"PKI store lock poisoned"}"#.to_string(),
            )
        }
    };
    let dev_name = guard
        .client_keys()
        .iter()
        .find(|k| k.id == key_id)
        .map(|k| k.device_name.clone());
    match guard.delete_client_key(key_id) {
        Ok(()) => {
            if let Some(dev) = dev_name {
                let still_exists = guard.client_keys().iter().any(|k| k.device_name == dev);
                if !still_exists {
                    let dev_id = format!("mtls_{}", sanitize_filename_segment(&dev));
                    state.sessions.remove_thumbnail(&dev_id);
                    state.device_meta.remove(&dev_id);
                }
            }
            (
                200,
                "OK",
                serde_json::json!({
                    "status": "deleted",
                    "key_id": key_id,
                    "disconnected": disconnected,
                })
                .to_string(),
            )
        }
        Err(e) => (
            404,
            "Not Found",
            serde_json::json!({ "error": e }).to_string(),
        ),
    }
}

/// Strict path validation rejecting traversal, null bytes, and CRLF injection.
fn is_valid_path(target: &str) -> bool {
    if !target.starts_with('/') {
        return false;
    }

    let lower = target.to_ascii_lowercase();
    if target.contains('\0')
        || target.contains('\r')
        || target.contains('\n')
        || target.contains('\\')
        || lower.contains("%00")
        || lower.contains("%0d")
        || lower.contains("%0a")
        || lower.contains("%2e%2e")
        || lower.contains("%5c")
    {
        return false;
    }

    let path_only = target.split('?').next().unwrap_or("");
    for segment in path_only.split('/') {
        if segment == ".." {
            return false;
        }
    }

    true
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let key_pos = json.find(&needle)?;
    let after_key = &json[key_pos + needle.len()..];
    let colon_pos = after_key.find(':')?;
    let rest = after_key[colon_pos + 1..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let mut chars = rest[1..].chars();
    let mut result = String::new();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                '"' => result.push('"'),
                '\\' => result.push('\\'),
                'n' => result.push('\n'),
                'r' => result.push('\r'),
                't' => result.push('\t'),
                '/' => result.push('/'),
                other => result.push(other),
            },
            '"' => return Some(result),
            other => result.push(other),
        }
    }
    None
}

fn build_health_json(state: &AppState) -> String {
    let uptime_ms = state.start_time.elapsed().as_millis();
    serde_json::json!({
        "status": "healthy",
        "version": SERVER_VERSION,
        "pid": std::process::id(),
        "uptime_ms": uptime_ms,
        "agent_bind_addr": state.agent_bind_addr,
        "online_agents": state.sessions.online_count(),
    })
    .to_string()
}

fn build_status_json(state: &AppState, settings: &ServerSettings) -> String {
    let uptime_ms = state.start_time.elapsed().as_millis();
    let request_count = state.request_count.load(Ordering::Relaxed);
    let active_connections = state.active_connections.load(Ordering::Relaxed);
    let (key_groups, issued_keys, paired_device_count) = state
        .pki
        .read()
        .map(|g| {
            let mut names = std::collections::HashSet::new();
            for k in g.client_keys() {
                names.insert(k.device_name.clone());
            }
            (g.groups().len(), g.client_keys().len(), names.len())
        })
        .unwrap_or((0, 0, 0));

    let tls_status = state.web_tls.as_ref().map(|m| m.status());
    serde_json::json!({
        "status": "ready",
        "version": SERVER_VERSION,
        "pid": std::process::id(),
        "bind_addr": state.bind_addr,
        "agent_bind_addr": state.agent_bind_addr,
        "devices": paired_device_count,
        "key_groups": key_groups,
        "issued_keys": issued_keys,
        "online_agents": state.sessions.online_count(),
        "users": state.auth.user_count(),
        "uptime_ms": uptime_ms,
        "requests_served": request_count,
        "active_connections": active_connections,
        "security_headers": settings.security_headers,
        "cors_enabled": settings.cors_enabled,
        "tls_enabled": state.tls_enabled,
        "tls_mode": tls_status.as_ref().map(|s| s.mode.as_str()).unwrap_or("plaintext"),
        "single_port_multiplex": state.tls_enabled,
        "dedicated_agent_port": !is_dedicated_agent_disabled(&state.runtime_cfg.agent_bind_addr),
        "http_redirect_port": state.runtime_cfg.http_redirect_port,
        "totp_enabled": state.auth.totp_enabled(),
        "os": std::env::consts::OS,
    })
    .to_string()
}

fn build_settings_json(state: &AppState, settings: &ServerSettings) -> String {
    serde_json::json!({
        "bind_addr": state.bind_addr,
        "agent_bind_addr": state.agent_bind_addr,
        "security_headers": settings.security_headers,
        "cors_enabled": settings.cors_enabled,
        "max_body_bytes": settings.max_body_bytes,
        "timeout_secs": settings.timeout_secs,
        "thumbnail_refresh_secs": settings.thumbnail_refresh_secs,
        "session_idle_timeout_mins": settings.session_idle_timeout_mins,
        "api_logging": settings.api_logging,
        "rate_limit_enabled": settings.rate_limit_enabled,
        "theme": settings.theme,
        "alerts": settings.alerts,
    })
    .to_string()
}

fn handle_update_settings(state: &AppState, body: &str) -> (u16, &'static str, String) {
    let req: UpdateSettingsRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                "Bad Request",
                serde_json::json!({ "error": format!("Invalid settings JSON: {}", e) }).to_string(),
            )
        }
    };

    let mut guard = match state.settings.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                500,
                "Internal Server Error",
                r#"{"error":"Settings lock poisoned"}"#.to_string(),
            )
        }
    };

    if let Some(v) = req.security_headers {
        guard.security_headers = v;
    }
    if let Some(v) = req.cors_enabled {
        guard.cors_enabled = v;
    }
    if let Some(v) = req.max_body_bytes {
        guard.max_body_bytes = v.clamp(256, MAX_BODY_BYTES);
    }
    if let Some(v) = req.timeout_secs {
        guard.timeout_secs = v.clamp(5, 120);
    }
    let mut updated_thumb: Option<u64> = None;
    if let Some(v) = req.thumbnail_refresh_secs {
        let clamped = if v == 0 { 0 } else { v.clamp(2, 300) };
        guard.thumbnail_refresh_secs = clamped;
        updated_thumb = Some(clamped);
    }
    if let Some(v) = req.session_idle_timeout_mins {
        guard.session_idle_timeout_mins = if v == 0 { 0 } else { v.clamp(5, 720) };
    }
    if let Some(v) = req.api_logging {
        guard.api_logging = v;
    }
    if let Some(v) = req.rate_limit_enabled {
        guard.rate_limit_enabled = v;
    }
    if let Some(raw_theme) = req.theme {
        guard.theme = sanitize_theme(&raw_theme);
    }
    let mut updated_alerts: Option<AlertSettings> = None;
    if let Some(mut raw_alerts) = req.alerts {
        raw_alerts.sanitize();
        guard.alerts = raw_alerts.clone();
        updated_alerts = Some(raw_alerts);
    }

    let snapshot = guard.clone();
    drop(guard);
    state.persist_settings(&snapshot);
    if let Some(secs) = updated_thumb {
        state.sessions.set_thumbnail_interval_secs(secs);
    }
    if let Some(a) = updated_alerts {
        state.alerts.update_settings(a);
    }
    (200, "OK", build_settings_json(state, &snapshot))
}

fn collect_device_views(state: &AppState, actor: Option<&AuthedUser>) -> Vec<DeviceView> {
    let mut out = Vec::new();

    if let Ok(guard) = state.pki.read() {
        let live_snapshots = state.sessions.snapshots();
        let mut grouped: BTreeMap<String, Vec<&pki::ClientKeyRecord>> = BTreeMap::new();
        for k in guard.client_keys() {
            if k.is_enrollment_key {
                continue;
            }
            if let Some(u) = actor {
                if !u.can_access_group(&k.group_id) {
                    continue;
                }
            }
            grouped.entry(k.device_name.clone()).or_default().push(k);
        }

        for (dev_name, keys) in grouped {
            let mut online = false;
            let mut online_key_id = None;
            let mut last_seen = 0u64;
            let mut active_keys = 0usize;
            let mut hostname = None;
            let mut os = None;
            let mut agent_version = None;
            let mut telemetry = None;
            let mut primary_group_id = None;
            let mut primary_group_name = None;

            for k in &keys {
                if !k.revoked {
                    active_keys += 1;
                }
                if primary_group_id.is_none() {
                    primary_group_id = Some(k.group_id.clone());
                    primary_group_name = guard
                        .get_group(&k.group_id)
                        .map(|g| g.name.clone())
                        .or_else(|| Some("Deleted Group".to_string()));
                }
                if let Some(s) = live_snapshots.iter().find(|s| s.client_key_id == k.id) {
                    online = true;
                    if online_key_id.is_none() {
                        online_key_id = Some(k.id.clone());
                    }
                    last_seen = last_seen.max(s.last_heartbeat_epoch);
                    if s.hostname.is_some() {
                        hostname = s.hostname.clone();
                    }
                    if s.os.is_some() {
                        os = s.os.clone();
                    }
                    if s.agent_version.is_some() {
                        agent_version = s.agent_version.clone();
                    }
                    if s.telemetry.is_some() {
                        telemetry = s.telemetry.clone();
                    }
                } else {
                    if let Some(ts) = k.last_seen_epoch {
                        last_seen = last_seen.max(ts);
                    }
                    if hostname.is_none() {
                        hostname = k.last_hostname.clone();
                    }
                    if os.is_none() {
                        os = k.last_os.clone();
                    }
                }
            }

            let id = format!("mtls_{}", sanitize_filename_segment(&dev_name));
            let thumb_epoch = state.sessions.thumbnail_epoch(&id);
            let meta = state.device_meta.get(&id);
            let update_available = agent_version
                .as_deref()
                .map(|v| v != SERVER_VERSION)
                .unwrap_or(false);
            out.push(DeviceView {
                id,
                name: dev_name,
                device_type: "agent".to_string(),
                online,
                online_key_id,
                last_seen_epoch: last_seen,
                has_thumbnail: thumb_epoch.is_some(),
                thumbnail_epoch: thumb_epoch,
                group_id: primary_group_id,
                group_name: primary_group_name,
                key_count: keys.len(),
                active_key_count: active_keys,
                hostname,
                os,
                agent_version,
                update_available,
                telemetry,
                tags: meta.tags,
                notes: meta.notes,
            });
        }
    }

    out
}

fn build_devices_json(state: &AppState, actor: Option<&AuthedUser>) -> String {
    let devices = collect_device_views(state, actor);
    serde_json::json!({ "devices": devices }).to_string()
}

fn contains_shell_metachar(cmd: &str) -> bool {
    const FORBIDDEN: &[char] = &[';', '|', '&', '$', '`', '>', '<', '(', ')', '\n', '\r'];
    cmd.chars().any(|c| FORBIDDEN.contains(&c))
}

fn handle_api_exec(
    state: &AppState,
    settings: &ServerSettings,
    actor: Option<&AuthedUser>,
    body: &str,
) -> (u16, &'static str, String) {
    let command = extract_json_string(body, "command").unwrap_or_else(|| body.trim().to_string());
    let cmd = command.trim();

    if cmd.is_empty() {
        return (
            400,
            "Bad Request",
            r#"{"status":"error","error":"Empty command"}"#.to_string(),
        );
    }

    if contains_shell_metachar(cmd) {
        return (
            400,
            "Bad Request",
            r#"{"status":"blocked","error":"Command rejected: disallowed shell metacharacters"}"#
                .to_string(),
        );
    }

    let uptime_secs = state.start_time.elapsed().as_secs();
    let reqs = state.request_count.load(Ordering::Relaxed);
    let devices_snapshot = collect_device_views(state, actor);

    let output = match cmd {
        "help" => [
            "Available Commands:",
            "  help     - Show available commands",
            "  status   - Display live server health and metrics",
            "  devices  - List mTLS paired devices",
            "  keys     - List server Key Groups and active client keys",
            "  config   - View current server configuration",
            "  health   - Run health diagnostics",
            "  uptime   - Show server uptime",
            "  clear    - Clear terminal output (client-side)",
        ]
        .join("\n"),
        "status" => format!(
            "System Status:\n  PID: {}\n  Web Address: {}\n  Agent mTLS Address: {}\n  Uptime: {}s\n  Requests Served: {}\n  Paired Devices: {}\n  Online mTLS Agents: {}\n  Security Headers: {}",
            std::process::id(),
            state.bind_addr,
            state.agent_bind_addr,
            uptime_secs,
            reqs,
            devices_snapshot.len(),
            state.sessions.online_count(),
            if settings.security_headers { "enabled" } else { "disabled" }
        ),
        "devices" => {
            if devices_snapshot.is_empty() {
                "Connected Devices:\n  No paired devices yet.\n  Use Keys & Clients to generate a paired client .exe.".to_string()
            } else {
                let mut lines = vec!["Connected Devices:".to_string()];
                for d in &devices_snapshot {
                    let group_part = d
                        .group_name
                        .as_deref()
                        .map(|g| format!(" [group: {}, keys: {}]", g, d.key_count))
                        .unwrap_or_default();
                    lines.push(format!(
                        "  [{}] {} ({}){} - {}",
                        d.id,
                        d.name,
                        d.device_type,
                        group_part,
                        if d.online { "Online" } else { "Offline" }
                    ));
                }
                lines.join("\n")
            }
        }
        "keys" => {
            if let Ok(guard) = state.pki.read() {
                let groups = guard.list_groups_public(|id| state.sessions.is_online(id));
                if groups.is_empty() {
                    "Key Groups:\n  No Key Groups created yet. Create one in the Keys & Clients tab.".to_string()
                } else {
                    let mut lines = vec!["Key Groups:".to_string()];
                    for g in groups {
                        lines.push(format!(
                            "  {} '{}' | perms=[{}] | keys={}/{} | online={} | ca={}",
                            g.id,
                            g.name,
                            g.permissions.join(","),
                            g.active_key_count,
                            g.client_key_count,
                            g.online_count,
                            &g.ca_fingerprint_sha256[..16]
                        ));
                    }
                    lines.join("\n")
                }
            } else {
                "Unable to read PKI store.".to_string()
            }
        }
        "config" => format!(
            "Server Configuration:\n  Web Address: {}\n  Agent mTLS Address: {}\n  Security Headers: {}\n  CORS: {}\n  Max Body Limit: {} bytes\n  Request Timeout: {}s\n  API Logging: {}\n  Rate Limit: {}",
            state.bind_addr,
            state.agent_bind_addr,
            settings.security_headers,
            settings.cors_enabled,
            settings.max_body_bytes,
            settings.timeout_secs,
            settings.api_logging,
            settings.rate_limit_enabled
        ),
        "health" => format!(
            "Health Check Results:\n  Service: Online (v{})\n  Web Address: {}\n  Agent mTLS Address: {}\n  Uptime: {}s\n  Online mTLS Agents: {}",
            SERVER_VERSION, state.bind_addr, state.agent_bind_addr, uptime_secs, state.sessions.online_count()
        ),
        "uptime" => format!(
            "Server uptime: {} seconds (PID {})",
            uptime_secs,
            std::process::id()
        ),
        _ if cmd.starts_with("echo ") => cmd[5..].to_string(),
        _ => format!(
            "Unknown command: '{}'\nType 'help' to see supported built-in commands.",
            cmd
        ),
    };

    (
        200,
        "OK",
        format!(
            r#"{{"status":"ok","command":"{}","output":"{}"}}"#,
            json_escape(cmd),
            json_escape(&output)
        ),
    )
}

fn parse_query_usize(raw_target: &str, key: &str) -> Option<usize> {
    parse_query_str(raw_target, key).and_then(|v| v.parse::<usize>().ok())
}

fn parse_query_str(raw_target: &str, key: &str) -> Option<String> {
    let query = raw_target.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn send_response<S: AsyncWrite + Unpin>(
    socket: &mut S,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &str,
    security_headers: bool,
    cors_enabled: bool,
    head_only: bool,
) {
    send_bytes_response(
        socket,
        status_code,
        reason,
        content_type,
        body.as_bytes(),
        &[],
        security_headers,
        cors_enabled,
        head_only,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn send_bytes_response<S: AsyncWrite + Unpin>(
    socket: &mut S,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
    security_headers: bool,
    cors_enabled: bool,
    head_only: bool,
) {
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status_code,
        reason,
        content_type,
        body.len()
    );

    for (k, v) in extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }

    if security_headers {
        header.push_str("X-Content-Type-Options: nosniff\r\n");
        header.push_str("X-Frame-Options: DENY\r\n");
        header.push_str("Cache-Control: no-store\r\n");
        header.push_str("Referrer-Policy: no-referrer\r\n");
        header.push_str("Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()\r\n");
        header.push_str("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'\r\n");
    }

    if cors_enabled {
        header.push_str("Access-Control-Allow-Origin: *\r\n");
        header.push_str("Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n");
        header.push_str("Access-Control-Allow-Headers: Content-Type\r\n");
    }

    header.push_str("\r\n");

    if let Err(e) = time::timeout(IO_TIMEOUT, socket.write_all(header.as_bytes())).await {
        eprintln!("[{}] Write header timeout/error: {}", std::process::id(), e);
        return;
    }

    if !head_only && !body.is_empty() {
        let write_timeout = Duration::from_secs(30);
        if let Err(e) = time::timeout(write_timeout, socket.write_all(body)).await {
            eprintln!("[{}] Write body timeout/error: {}", std::process::id(), e);
            return;
        }
    }

    let _ = socket.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use rcgen::{
        date_time_ymd, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    };
    use tether_core::{
        extract_and_verify_config, group_sni, pem_to_single_cert_der, sha256_hex, FrameType,
        ServerMessage, WireFrame, FILE_CHUNK_SIZE, FILE_FLAG_DATA, FILE_FLAG_EOF,
    };
    #[allow(deprecated)]
    use rustls::crypto::ring::default_provider;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};
    use rustls_pki_types::ServerName;
    use std::io::{Read, Write};
    use std::process::Command as ProcessCommand;
    use tokio::net::TcpStream;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    struct TestServerHandle {
        http_addr: SocketAddr,
        agent_addr: SocketAddr,
        state: Arc<AppState>,
        temp_dir: PathBuf,
        session_cookie: String,
    }

    impl Drop for TestServerHandle {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.temp_dir);
        }
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "tether_test_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn spawn_test_server_opts(label: &str, pre_setup_auth: bool) -> TestServerHandle {
        let temp_dir = unique_temp_dir(label);
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let agent_addr = agent_listener.local_addr().unwrap();

        let master_key = Arc::new(MasterKey::load_or_create(&temp_dir).unwrap());
        let pki = Arc::new(RwLock::new(
            PkiStore::load_or_create(&temp_dir, Arc::clone(&master_key)).unwrap(),
        ));
        let auth = Arc::new(AuthManager::load_or_create(&temp_dir, Arc::clone(&master_key)).unwrap());
        let audit = Arc::new(AuditLog::open(&temp_dir).unwrap());
        let sessions = Arc::new(ActiveSessions::with_data_dir(&temp_dir));
        let templates = Arc::new(
            ClientTemplateRegistry::load(&temp_dir, None, None)
                .unwrap_or_else(|_| {
                    ClientTemplateRegistry::from_single(
                        ClientTarget::host_default(),
                        Arc::new(test_host_client_template().to_vec()),
                    )
                }),
        );

        let session_cookie = if pre_setup_auth {
            let (tok, _) = auth
                .setup_admin("testadmin", "TestPassphrase123!", "127.0.0.1", Some("TestSuite"))
                .unwrap();
            format!("{}={}", auth::SESSION_COOKIE_NAME, tok)
        } else {
            String::new()
        };

        let runtime_cfg = ServerRuntimeConfig {
            bind_addr: http_addr.to_string(),
            agent_bind_addr: agent_addr.to_string(),
            http_redirect_port: None,
            data_dir: temp_dir.clone(),
            no_tls: true,
            tls_cert: None,
            tls_key: None,
            client_templates_dir: None,
        };

        let state = Arc::new(AppState::new(
            http_addr.to_string(),
            agent_addr.to_string(),
            false,
            None,
            runtime_cfg,
            &temp_dir,
            Arc::clone(&pki),
            Arc::clone(&sessions),
            templates,
            Arc::clone(&auth),
            Arc::clone(&audit),
        ));

        let http_state = Arc::clone(&state);
        let agent_alerts = Arc::clone(&state.alerts);
        let agent_jobs = Arc::clone(&state.jobs);
        tokio::spawn(async move { run_server(http_listener, None, http_state).await });
        tokio::spawn(async move {
            agent_listener::run_agent_server(
                agent_listener,
                pki,
                sessions,
                audit,
                agent_alerts,
                agent_jobs,
            )
            .await
        });

        TestServerHandle {
            http_addr,
            agent_addr,
            state,
            temp_dir,
            session_cookie,
        }
    }

    async fn spawn_test_server(label: &str) -> TestServerHandle {
        spawn_test_server_opts(label, true).await
    }

    fn send_raw(addr: SocketAddr, request: &str) -> String {
        let bytes = send_raw_bytes(addr, request);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn send_raw_bytes(addr: SocketAddr, request: &str) -> Vec<u8> {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        resp
    }

    fn write_test_exe(dir: &PathBuf, name: &str, bytes: &[u8]) -> PathBuf {
        let ext = if cfg!(windows) { ".exe" } else { "" };
        let path = dir.join(format!("{}{}", name, ext));
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    async fn wait_until<F: Fn() -> bool>(timeout: Duration, predicate: F) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if predicate() {
                return true;
            }
            time::sleep(Duration::from_millis(50)).await;
        }
        predicate()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_sized_headers_do_not_reset() {
        let srv = spawn_test_server("browser_hdrs").await;
        let req = format!(
            "GET / HTTP/1.1\r\n\
             Host: {}\r\n\
             Cookie: {}\r\n\
             Connection: keep-alive\r\n\
             sec-ch-ua: \"Chromium\";v=\"130\", \"Google Chrome\";v=\"130\", \"Not?A_Brand\";v=\"99\"\r\n\
             sec-ch-ua-mobile: ?0\r\n\
             sec-ch-ua-platform: \"Windows\"\r\n\
             Upgrade-Insecure-Requests: 1\r\n\
             User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36\r\n\
             Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n\
             Sec-Fetch-Site: none\r\n\
             Sec-Fetch-Mode: navigate\r\n\
             Sec-Fetch-User: ?1\r\n\
             Sec-Fetch-Dest: document\r\n\
             Accept-Encoding: gzip, deflate, br\r\n\
             Accept-Language: en-US,en;q=0.9\r\n\r\n",
            srv.http_addr, srv.session_cookie
        );
        assert!(req.len() > 500);
        let resp = send_raw(srv.http_addr, &req);
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Type: text/html; charset=utf-8"));
        assert!(resp.contains("Tether Server"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_preconnect_does_not_block_other_requests() {
        let srv = spawn_test_server("idle_preconnect").await;
        let _idle1 = std::net::TcpStream::connect(srv.http_addr).unwrap();
        let _idle2 = std::net::TcpStream::connect(srv.http_addr).unwrap();

        let resp = send_raw(srv.http_addr, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("\"status\":\"healthy\""));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn all_web_pages_and_apis_respond() {
        let srv = spawn_test_server("all_pages").await;
        for path in [
            "/",
            "/login.html",
            "/dashboard.html",
            "/settings.html",
            "/terminal.html",
            "/devices.html",
            "/info.html",
            "/session.html",
            "/theme.js",
            "/api/keys/templates",
            "/api/audit",
            "/vendor/xterm.js",
            "/vendor/xterm.css",
            "/vendor/xterm-addon-fit.js",
        ] {
            let resp = send_raw(
                srv.http_addr,
                &format!(
                    "GET {} HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n",
                    path, srv.session_cookie
                ),
            );
            assert!(
                resp.starts_with("HTTP/1.1 200 OK\r\n"),
                "Expected 200 for {}, got: {}",
                path,
                resp.lines().next().unwrap_or("")
            );
        }

        let fav = send_raw(
            srv.http_addr,
            "GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(fav.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(fav.contains("Content-Type: image/x-icon\r\n"));

        for brand_path in ["/icon.svg", "/logo.svg", "/icon-192.png"] {
            let bresp = send_raw(
                srv.http_addr,
                &format!("GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n", brand_path),
            );
            assert!(
                bresp.starts_with("HTTP/1.1 200 OK\r\n"),
                "Expected 200 for {}, got: {}",
                brand_path,
                bresp.lines().next().unwrap_or("")
            );
        }

        // Manual device creation is removed: POST /api/devices must not be allowed.
        let body = r#"{"name":"Workstation-01","type":"workstation"}"#;
        let add_req = format!(
            "POST /api/devices HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            srv.session_cookie,
            body.len(),
            body
        );
        let add_resp = send_raw(srv.http_addr, &add_req);
        assert!(
            add_resp.starts_with("HTTP/1.1 404 Not Found\r\n")
                || add_resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n")
        );

        let list_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/devices HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n",
                srv.session_cookie
            ),
        );
        assert!(list_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(list_resp.contains("\"devices\":[]"));

        let bad_cmd = r#"{"command":"status | whoami"}"#;
        let bad_req = format!(
            "POST /api/execute HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Length: {}\r\n\r\n{}",
            srv.session_cookie,
            bad_cmd.len(),
            bad_cmd
        );
        let bad_resp = send_raw(srv.http_addr, &bad_req);
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        let trav = send_raw(
            srv.http_addr,
            &format!(
                "GET /../../etc/passwd HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n",
                srv.session_cookie
            ),
        );
        assert!(trav.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }

    #[test]
    fn stamped_client_binary_round_trip_and_tamper_detection() {
        let dir = unique_temp_dir("stamp_tamper");
        let mk = Arc::new(MasterKey::load_or_create(&dir).unwrap());
        let mut store = PkiStore::load_or_create(&dir, mk).unwrap();
        let group = store
            .create_group("Ops".to_string(), "Ops group".to_string(), None)
            .unwrap();
        let (rec, mut exe) = store
            .mint_and_stamp_client(
                &group.id,
                "WS-Alpha".to_string(),
                "primary".to_string(),
                "127.0.0.1:8444".to_string(),
                Some("127.0.0.1:8443".to_string()),
                DesktopCodec::H264,
                false,
                test_host_client_template(),
            )
            .unwrap();

        let cfg = extract_and_verify_config(&exe).unwrap();
        assert_eq!(cfg.client_key_id, rec.id);
        assert_eq!(cfg.group_id, group.id);
        assert_eq!(cfg.device_name, "WS-Alpha");
        assert_eq!(cfg.fallback_server_addr.as_deref(), Some("127.0.0.1:8443"));
        assert_eq!(cfg.desktop_codec, DesktopCodec::H264);

        let tamper_idx = exe.len() - tether_core::TRAILER_FIXED_LEN - 5;
        exe[tamper_idx] ^= 0xFF;
        assert!(extract_and_verify_config(&exe).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pki_store_persists_and_mints_after_reload() {
        let dir = unique_temp_dir("pki_reload");
        let group_id = {
            let mk = Arc::new(MasterKey::load_or_create(&dir).unwrap());
            let mut store = PkiStore::load_or_create(&dir, mk).unwrap();
            let g = store
                .create_group(
                    "Persistent Group".to_string(),
                    "Survives restart".to_string(),
                    Some(vec!["connect".to_string(), "terminal".to_string()]),
                )
                .unwrap();
            g.id
        };

        // Verify PKI store on disk is encrypted and does not leak plaintext private keys!
        let on_disk = fs::read_to_string(dir.join("pki_store.json")).unwrap();
        assert!(on_disk.contains("tether-enc-v1"), "Expected encrypted envelope");
        assert!(
            !on_disk.contains("BEGIN PRIVATE KEY"),
            "Plaintext private key leaked in pki_store.json"
        );

        let mk2 = Arc::new(MasterKey::load_or_create(&dir).unwrap());
        let mut reloaded = PkiStore::load_or_create(&dir, mk2).unwrap();
        assert_eq!(reloaded.groups().len(), 1);
        let (rec, exe) = reloaded
            .mint_and_stamp_client(
                &group_id,
                "Reloaded-Host".to_string(),
                "secondary".to_string(),
                "127.0.0.1:8444".to_string(),
                None,
                DesktopCodec::JpegTiles,
                false,
                test_host_client_template(),
            )
            .unwrap();
        assert!(extract_and_verify_config(&exe).is_ok());
        assert!(reloaded
            .authorize_client_cert(&group_id, &rec.cert_sha256)
            .is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_api_key_groups_and_client_exe_download() {
        let srv = spawn_test_server("http_keys_api").await;

        let create_body = r#"{"name":"Workstations","description":"Corp desktops","permissions":["connect","heartbeat","desktop","files"]}"#;
        let create_req = format!(
            "POST /api/keys/groups HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            srv.session_cookie,
            create_body.len(),
            create_body
        );
        let create_resp = send_raw(srv.http_addr, &create_req);
        assert!(create_resp.starts_with("HTTP/1.1 201 Created\r\n"));
        assert!(!create_resp.contains("PRIVATE KEY"));
        let json_part = create_resp.split("\r\n\r\n").nth(1).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(json_part).unwrap();
        let group_id = parsed["group"]["id"].as_str().unwrap().to_string();

        let gen_body = serde_json::json!({
            "group_id": group_id,
            "device_name": "Desk-01",
            "label": "primary",
            "desktop_codec": "h264"
        })
        .to_string();
        let gen_req = format!(
            "POST /api/keys/clients/generate HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            srv.session_cookie,
            gen_body.len(),
            gen_body
        );
        let raw_resp = send_raw_bytes(srv.http_addr, &gen_req);
        let split_pos = raw_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let headers = String::from_utf8_lossy(&raw_resp[..split_pos]);
        let exe_bytes = &raw_resp[split_pos + 4..];

        assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(headers.contains("Content-Type: application/octet-stream"));
        assert!(headers.contains("X-Tether-Desktop-Codec: h264"));
        assert!(exe_bytes.len() > 10_000);

        let cfg = extract_and_verify_config(exe_bytes).unwrap();
        assert_eq!(cfg.device_name, "Desk-01");
        assert_eq!(cfg.desktop_codec, DesktopCodec::H264);
        assert_eq!(cfg.server_addr, srv.agent_addr.to_string());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_paired_client_connects_and_multiple_keys_per_device_and_revocation() {
        let srv = spawn_test_server("e2e_paired").await;
        let group_id = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group("Engineering".to_string(), "Eng laptops".to_string(), None)
            .unwrap()
            .id;

        let (key1, exe1_bytes) = srv
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &group_id,
                "Laptop-01".to_string(),
                "primary".to_string(),
                srv.agent_addr.to_string(),
                None,
                DesktopCodec::Auto,
                false,
                test_host_client_template(),
            )
            .unwrap();
        let (key2, exe2_bytes) = srv
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &group_id,
                "Laptop-01".to_string(),
                "backup".to_string(),
                srv.agent_addr.to_string(),
                None,
                DesktopCodec::JpegTiles,
                false,
                test_host_client_template(),
            )
            .unwrap();
        assert_ne!(key1.id, key2.id);
        assert_ne!(key1.cert_sha256, key2.cert_sha256);

        let exe1 = write_test_exe(&srv.temp_dir, "client1", &exe1_bytes);
        let exe2 = write_test_exe(&srv.temp_dir, "client2", &exe2_bytes);

        let once_out = ProcessCommand::new(&exe1).arg("--once").output().unwrap();
        assert!(
            once_out.status.success(),
            "Expected paired client --once to succeed; stderr: {}",
            String::from_utf8_lossy(&once_out.stderr)
        );

        let mut child1 = ProcessCommand::new(&exe1).spawn().unwrap();
        let mut child2 = ProcessCommand::new(&exe2).spawn().unwrap();

        assert!(
            wait_until(Duration::from_secs(5), || {
                srv.state.sessions.is_online(&key1.id) && srv.state.sessions.is_online(&key2.id)
            })
            .await,
            "Both unique client keys for Laptop-01 should be online"
        );

        let (status, _, _) = handle_revoke_client_key(&srv.state, &key1.id);
        assert_eq!(status, 200);
        assert!(
            wait_until(Duration::from_secs(3), || {
                !srv.state.sessions.is_online(&key1.id)
            })
            .await,
            "Revoked key1 should disconnect immediately"
        );
        assert!(
            srv.state.sessions.is_online(&key2.id),
            "Unrevoked key2 for the same device must stay online"
        );

        let revoked_out = ProcessCommand::new(&exe1).arg("--once").output().unwrap();
        assert!(!revoked_out.status.success());

        let (del_status, _, _) = handle_delete_key_group(&srv.state, &group_id);
        assert_eq!(del_status, 200);
        assert!(
            wait_until(Duration::from_secs(3), || {
                !srv.state.sessions.is_online(&key2.id)
            })
            .await,
            "Deleting key group must immediately disconnect key2"
        );

        let after_group_del = ProcessCommand::new(&exe2).arg("--once").output().unwrap();
        assert!(!after_group_del.status.success());

        let _ = child1.kill();
        let _ = child2.kill();
        let _ = child1.wait();
        let _ = child2.wait();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_client_refuses_wrong_server_and_server_refuses_uncreated_clients() {
        let srv1 = spawn_test_server("srv1").await;
        let srv2 = spawn_test_server("srv2").await;

        let g1 = srv1
            .state
            .pki
            .write()
            .unwrap()
            .create_group("Server1-GroupA".to_string(), "".to_string(), None)
            .unwrap();
        let g1_other = srv1
            .state
            .pki
            .write()
            .unwrap()
            .create_group("Server1-GroupB".to_string(), "".to_string(), None)
            .unwrap();
        let g2 = srv2
            .state
            .pki
            .write()
            .unwrap()
            .create_group("Server2-Group".to_string(), "".to_string(), None)
            .unwrap();

        let (_, wrong_srv_exe_bytes) = srv1
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &g1.id,
                "WrongServerHost".to_string(),
                "test".to_string(),
                srv2.agent_addr.to_string(),
                None,
                DesktopCodec::Auto,
                false,
                test_host_client_template(),
            )
            .unwrap();
        let wrong_srv_exe = write_test_exe(&srv1.temp_dir, "wrong_srv_client", &wrong_srv_exe_bytes);
        let out = ProcessCommand::new(&wrong_srv_exe)
            .arg("--once")
            .output()
            .unwrap();
        assert!(!out.status.success());

        // Rogue client with NO client cert
        {
            let ca1 = pem_to_single_cert_der(&g1.ca_cert_pem).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(ca1).unwrap();
            #[allow(deprecated)]
            let no_auth_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut tcp = std::net::TcpStream::connect(srv1.agent_addr).unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
            let mut conn = ClientConnection::new(
                Arc::new(no_auth_cfg),
                ServerName::try_from(group_sni(&g1.id)).unwrap(),
            )
            .unwrap();
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            let _ = stream.write_all(&[1, 0, 0, 0, 2, b'{', b'}']);
            let mut buf = [0u8; 64];
            let res = stream.read(&mut buf);
            assert!(res.is_err() || res.unwrap_or(0) == 0);
        }

        // Rogue client with SELF-SIGNED client cert
        {
            let rogue_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let mut rogue_params = CertificateParams::new(vec!["rogue.client".to_string()]).unwrap();
            rogue_params.is_ca = IsCa::NoCa;
            rogue_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            rogue_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            rogue_params.not_before = date_time_ymd(2025, 1, 1);
            rogue_params.not_after = date_time_ymd(2036, 12, 31);
            let rogue_cert = rogue_params.self_signed(&rogue_key).unwrap();

            let ca1 = pem_to_single_cert_der(&g1.ca_cert_pem).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(ca1).unwrap();
            #[allow(deprecated)]
            let rogue_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![rogue_cert.der().clone()],
                    tether_core::pem_to_private_key_der(&rogue_key.serialize_pem()).unwrap(),
                )
                .unwrap();

            let mut tcp = std::net::TcpStream::connect(srv1.agent_addr).unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
            let mut conn = ClientConnection::new(
                Arc::new(rogue_cfg),
                ServerName::try_from(group_sni(&g1.id)).unwrap(),
            )
            .unwrap();
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            let _ = stream.write_all(&[1, 0, 0, 0, 2, b'{', b'}']);
            let mut buf = [0u8; 64];
            let res = stream.read(&mut buf);
            assert!(res.is_err() || res.unwrap_or(0) == 0);
        }

        // Cross-group isolation
        {
            let (_, g1_exe_bytes) = srv1
                .state
                .pki
                .write()
                .unwrap()
                .mint_and_stamp_client(
                    &g1.id,
                    "CrossGroupAttempt".to_string(),
                    "a".to_string(),
                    srv1.agent_addr.to_string(),
                    None,
                    DesktopCodec::Auto,
                    false,
                    test_host_client_template(),
                )
                .unwrap();
            let g1_cfg = extract_and_verify_config(&g1_exe_bytes).unwrap();
            let ca_b = pem_to_single_cert_der(&g1_other.ca_cert_pem).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(ca_b).unwrap();
            #[allow(deprecated)]
            let cross_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![pem_to_single_cert_der(&g1_cfg.client_cert_pem).unwrap()],
                    tether_core::pem_to_private_key_der(&g1_cfg.client_key_pem).unwrap(),
                )
                .unwrap();
            let mut tcp = std::net::TcpStream::connect(srv1.agent_addr).unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
            let mut conn = ClientConnection::new(
                Arc::new(cross_cfg),
                ServerName::try_from(group_sni(&g1_other.id)).unwrap(),
            )
            .unwrap();
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            let _ = stream.write_all(&[1, 0, 0, 0, 2, b'{', b'}']);
            let mut buf = [0u8; 64];
            let res = stream.read(&mut buf);
            assert!(res.is_err() || res.unwrap_or(0) == 0);
        }

        // Foreign server client rejected
        {
            let (_, g2_exe_bytes) = srv2
                .state
                .pki
                .write()
                .unwrap()
                .mint_and_stamp_client(
                    &g2.id,
                    "Srv2Client".to_string(),
                    "x".to_string(),
                    srv1.agent_addr.to_string(),
                    None,
                    DesktopCodec::Auto,
                    false,
                    test_host_client_template(),
                )
                .unwrap();
            let g2_exe = write_test_exe(&srv2.temp_dir, "srv2_to_srv1", &g2_exe_bytes);
            let out = ProcessCommand::new(&g2_exe).arg("--once").output().unwrap();
            assert!(!out.status.success());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_ws_acl_file_transfer_and_conpty_terminal() {
        let srv = spawn_test_server("e2e_ws_rc").await;

        // 1. Group with files + terminal (NO desktop) -> verify ACL blocks desktop while allowing files + PTY!
        let restricted_group = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group(
                "FilesAndTermOnly".to_string(),
                "".to_string(),
                Some(vec![
                    "connect".to_string(),
                    "heartbeat".to_string(),
                    "files".to_string(),
                    "terminal".to_string(),
                ]),
            )
            .unwrap();

        let (key_rec, exe_bytes) = srv
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &restricted_group.id,
                "RemoteHost-01".to_string(),
                "rc".to_string(),
                srv.agent_addr.to_string(),
                None,
                DesktopCodec::JpegTiles,
                false,
                test_host_client_template(),
            )
            .unwrap();
        let exe_path = write_test_exe(&srv.temp_dir, "rc_client", &exe_bytes);
        let mut child = ProcessCommand::new(&exe_path).spawn().unwrap();

        assert!(
            wait_until(Duration::from_secs(5), || srv.state.sessions.is_online(&key_rec.id)).await,
            "Client must connect"
        );

        let ws_url = format!("ws://{}/ws/agent/{}", srv.http_addr, key_rec.id);
        // Unauthenticated WebSocket upgrade must be rejected with 401.
        assert!(
            tokio_tungstenite::connect_async(&ws_url).await.is_err(),
            "Unauthenticated WebSocket upgrade must be rejected"
        );

        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut ws_req = ws_url.into_client_request().unwrap();
        ws_req.headers_mut().insert(
            "Cookie",
            srv.session_cookie.parse().unwrap(),
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();

        // Expect initial session_ready JSON
        let ready_txt = match time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            other => panic!("Expected session_ready text, got {:?}", other),
        };
        let ready_val: serde_json::Value = serde_json::from_str(&ready_txt).unwrap();
        assert_eq!(ready_val["type"], "session_ready");
        assert_eq!(ready_val["device_name"], "RemoteHost-01");

        // A. ACL test: DesktopStart must be denied because group lacks "desktop" permission.
        let desk_req = serde_json::to_string(&ServerMessage::DesktopStart {
            session_id: 1,
            monitor_index: 0,
            codec: DesktopCodec::JpegTiles,
            quality: 70,
            fps: 10,
            max_width: None,
        })
        .unwrap();
        ws.send(WsMessage::Text(desk_req.into())).await.unwrap();
        let acl_resp = match time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            other => panic!("Expected ACL error text, got {:?}", other),
        };
        assert!(
            acl_resp.contains("Permission 'desktop' is not granted"),
            "Expected desktop ACL denial, got: {}",
            acl_resp
        );

        // B. File Transfer E2E: mkdir, multi-chunk upload (300 KiB), verify SHA-256 on disk, chunked download back, delete.
        let fs_root = srv.temp_dir.join("fs_sandbox");
        let mkdir_msg = serde_json::to_string(&ServerMessage::FsMkdir {
            req_id: 10,
            path: fs_root.to_string_lossy().into_owned(),
        })
        .unwrap();
        ws.send(WsMessage::Text(mkdir_msg.into())).await.unwrap();
        let mkdir_resp = match time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            other => panic!("Expected FsOpResult, got {:?}", other),
        };
        assert!(mkdir_resp.contains("\"ok\":true"), "mkdir failed: {}", mkdir_resp);
        assert!(fs_root.is_dir());

        // Upload 300 KiB deterministic payload across multiple 128 KiB chunks
        let payload: Vec<u8> = (0..(300 * 1024)).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let expected_sha = sha256_hex(&payload);
        let up_start = serde_json::to_string(&ServerMessage::FsUploadStart {
            transfer_id: 77,
            dir: fs_root.to_string_lossy().into_owned(),
            filename: "sample_300k.bin".to_string(),
            total_size: payload.len() as u64,
        })
        .unwrap();
        ws.send(WsMessage::Text(up_start.into())).await.unwrap();

        let mut seq = 0u32;
        for chunk in payload.chunks(FILE_CHUNK_SIZE) {
            let wf = WireFrame::file_chunk(77, seq, FILE_FLAG_DATA, chunk);
            ws.send(WsMessage::Binary(wf.to_ws_binary().into()))
                .await
                .unwrap();
            seq += 1;
        }
        let eof = WireFrame::file_chunk(77, seq, FILE_FLAG_EOF, &[]);
        ws.send(WsMessage::Binary(eof.to_ws_binary().into()))
            .await
            .unwrap();

        let up_done = match time::timeout(Duration::from_secs(10), ws.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            other => panic!("Expected FsTransferComplete, got {:?}", other),
        };
        let up_val: serde_json::Value = serde_json::from_str(&up_done).unwrap();
        assert_eq!(up_val["type"], "fs_transfer_complete");
        assert_eq!(up_val["sha256"], expected_sha);

        // Download the file back via chunks and verify byte-for-byte match
        let uploaded_path = fs_root.join("sample_300k.bin");
        let dl_start = serde_json::to_string(&ServerMessage::FsDownloadStart {
            transfer_id: 88,
            path: uploaded_path.to_string_lossy().into_owned(),
        })
        .unwrap();
        ws.send(WsMessage::Text(dl_start.into())).await.unwrap();

        let mut downloaded = Vec::new();
        let mut dl_complete = false;
        let dl_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < dl_deadline && !dl_complete {
            match time::timeout(Duration::from_secs(5), ws.next()).await {
                Ok(Some(Ok(WsMessage::Binary(b)))) => {
                    let wf = WireFrame::from_ws_binary(&b).unwrap();
                    if wf.frame_type == FrameType::FileChunk {
                        let (tid, _seq, _flags, data) =
                            WireFrame::parse_file_chunk(&wf.payload).unwrap();
                        if tid == 88 {
                            downloaded.extend_from_slice(data);
                        }
                    }
                }
                Ok(Some(Ok(WsMessage::Text(t)))) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                    if v["type"] == "fs_transfer_complete" && v["transfer_id"] == 88 {
                        assert_eq!(v["sha256"], expected_sha);
                        dl_complete = true;
                    }
                }
                other => panic!("Unexpected WS msg during download: {:?}", other),
            }
        }
        assert!(dl_complete);
        assert_eq!(downloaded, payload);

        // C. PTY Remote Terminal E2E: open host shell (cmd.exe on Windows, sh on Unix), run echo marker, receive output, close.
        let test_shell = if cfg!(windows) { "cmd" } else { "sh" };
        let open_term = serde_json::to_string(&ServerMessage::TermOpen {
            session_id: 5,
            shell: Some(test_shell.to_string()),
            cols: 80,
            rows: 24,
        })
        .unwrap();
        ws.send(WsMessage::Text(open_term.into())).await.unwrap();

        let mut term_opened = false;
        let mut term_output = String::new();
        let term_deadline = Instant::now() + Duration::from_secs(10);
        let mut sent_echo = false;

        while Instant::now() < term_deadline {
            match time::timeout(Duration::from_secs(2), ws.next()).await {
                Ok(Some(Ok(WsMessage::Text(t)))) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                    if v["type"] == "term_opened" && v["session_id"] == 5 {
                        term_opened = true;
                        if !sent_echo {
                            let cmd_bytes: &[u8] = if cfg!(windows) {
                                b"\x1b[1;1Recho TETHER_CONPTY_VERIFIED_123\r\n"
                            } else {
                                b"echo TETHER_CONPTY_VERIFIED_123\n"
                            };
                            let inp = WireFrame::terminal_data(5, cmd_bytes);
                            ws.send(WsMessage::Binary(inp.to_ws_binary().into()))
                                .await
                                .unwrap();
                            sent_echo = true;
                        }
                    }
                }
                Ok(Some(Ok(WsMessage::Binary(b)))) => {
                    let wf = WireFrame::from_ws_binary(&b).unwrap();
                    if wf.frame_type == FrameType::TerminalData {
                        let (sid, data) = WireFrame::parse_terminal_data(&wf.payload).unwrap();
                        if sid == 5 {
                            if data.windows(4).any(|w| w == b"\x1b[6n") {
                                let dsr = WireFrame::terminal_data(5, b"\x1b[1;1R");
                                let _ = ws.send(WsMessage::Binary(dsr.to_ws_binary().into())).await;
                            }
                            term_output.push_str(&String::from_utf8_lossy(data));
                            if term_output.contains("TETHER_CONPTY_VERIFIED_123") {
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        assert!(term_opened, "Expected ConPTY terminal to open");
        assert!(
            term_output.contains("TETHER_CONPTY_VERIFIED_123"),
            "Expected ConPTY output marker, got: {}",
            term_output
        );

        let close_term = serde_json::to_string(&ServerMessage::TermClose { session_id: 5 }).unwrap();
        let _ = ws.send(WsMessage::Text(close_term.into())).await;
        let _ = ws.close(None).await;

        let _ = child.kill();
        let _ = child.wait();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn theme_settings_sanitize_and_persist() {
        let srv = spawn_test_server("theme_persist").await;

        let body = serde_json::json!({
            "thumbnail_refresh_secs": 15,
            "theme": {
                "preset": "custom",
                "bg": "#111827",
                "surface": "#1f2937",
                "card": "javascript:evil",
                "input_bg": "#0b1220",
                "border": "#374151",
                "accent": "#F43F5E",
                "text": "#f8fafc",
                "muted": "#94a3b8"
            }
        })
        .to_string();

        let post_req = format!(
            "POST /api/settings HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            srv.http_addr,
            srv.session_cookie,
            body.len(),
            body
        );
        let resp = send_raw(srv.http_addr, &post_req);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={}", resp);

        let resp_body = resp.split("\r\n\r\n").nth(1).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(resp_body).unwrap();
        assert_eq!(parsed["thumbnail_refresh_secs"], 15);
        assert_eq!(parsed["theme"]["preset"], "custom");
        assert_eq!(parsed["theme"]["bg"], "#111827");
        assert_eq!(parsed["theme"]["accent"], "#f43f5e");
        // Invalid hex color must fall back to default card color
        assert_eq!(parsed["theme"]["card"], UiTheme::default().card);

        // Reload AppState from the same data_dir and verify persistence across restart
        let mk = Arc::new(MasterKey::load_or_create(&srv.temp_dir).unwrap());
        let pki = Arc::new(RwLock::new(
            PkiStore::load_or_create(&srv.temp_dir, Arc::clone(&mk)).unwrap(),
        ));
        let auth = Arc::new(AuthManager::load_or_create(&srv.temp_dir, Arc::clone(&mk)).unwrap());
        let audit = Arc::new(AuditLog::open(&srv.temp_dir).unwrap());
        let sessions = Arc::new(ActiveSessions::with_data_dir(&srv.temp_dir));
        let reloaded_cfg = ServerRuntimeConfig {
            bind_addr: srv.http_addr.to_string(),
            agent_bind_addr: srv.agent_addr.to_string(),
            http_redirect_port: None,
            data_dir: srv.temp_dir.clone(),
            no_tls: true,
            tls_cert: None,
            tls_key: None,
            client_templates_dir: None,
        };
        let reloaded = AppState::new(
            srv.http_addr.to_string(),
            srv.agent_addr.to_string(),
            false,
            None,
            reloaded_cfg,
            &srv.temp_dir,
            pki,
            Arc::clone(&sessions),
            Arc::new(ClientTemplateRegistry::from_single(
                ClientTarget::host_default(),
                Arc::new(Vec::new()),
            )),
            auth,
            audit,
        );
        let loaded = reloaded.settings.lock().unwrap().clone();
        assert_eq!(loaded.thumbnail_refresh_secs, 15);
        assert_eq!(loaded.theme.bg, "#111827");
        assert_eq!(loaded.theme.accent, "#f43f5e");
        assert_eq!(loaded.theme.card, UiTheme::default().card);
        assert_eq!(sessions.thumbnail_interval_secs(), 15);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multi_target_templates_api_and_validation() {
        let srv = spawn_test_server("multi_targets").await;

        let tmpl_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/keys/templates HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nConnection: close\r\n\r\n",
                srv.http_addr, srv.session_cookie
            ),
        );
        assert!(tmpl_resp.starts_with("HTTP/1.1 200 OK"));
        let tmpl_body = tmpl_resp.split("\r\n\r\n").nth(1).unwrap();
        let tmpl_json: serde_json::Value = serde_json::from_str(tmpl_body).unwrap();
        let default_target = ClientTarget::host_default().id();
        assert_eq!(tmpl_json["default_target"], default_target);
        let list = tmpl_json["templates"].as_array().unwrap();
        assert_eq!(list.len(), 13);
        let host_entry = list.iter().find(|t| t["id"] == default_target).unwrap();
        assert_eq!(host_entry["available"], true);
        assert!(host_entry["size_bytes"].as_u64().unwrap() > 1024);
        assert!(host_entry["compressed_size_bytes"].as_u64().unwrap() > 1024);
        assert!(
            host_entry["compressed_size_bytes"].as_u64().unwrap()
                < host_entry["size_bytes"].as_u64().unwrap(),
            "Expected gzip template to be smaller than uncompressed binary"
        );
        assert!(!host_entry["category"].as_str().unwrap_or("").is_empty());

        // Create a group and verify unknown target returns 400 Bad Request
        let grp_id = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group("CrossOS".to_string(), String::new(), None)
            .unwrap()
            .id;

        let bad_body = serde_json::json!({
            "group_id": grp_id,
            "device_name": "LinuxBox-01",
            "target": "solaris-sparc"
        })
        .to_string();
        let bad_req = format!(
            "POST /api/keys/clients/generate HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            srv.http_addr,
            srv.session_cookie,
            bad_body.len(),
            bad_body
        );
        let bad_resp = send_raw(srv.http_addr, &bad_req);
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={}", bad_resp);

        // Requesting the host target explicitly returns 200 OK with X-Tether-Target-OS header
        let ok_body = serde_json::json!({
            "group_id": grp_id,
            "device_name": "HostBox-01",
            "target": default_target
        })
        .to_string();
        let ok_req = format!(
            "POST /api/keys/clients/generate HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            srv.http_addr,
            srv.session_cookie,
            ok_body.len(),
            ok_body
        );
        let ok_bytes = send_raw_bytes(srv.http_addr, &ok_req);
        let header_end = ok_bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let headers = String::from_utf8_lossy(&ok_bytes[..header_end]);
        assert!(headers.starts_with("HTTP/1.1 200 OK"), "headers={}", headers);
        assert!(
            headers.contains(&format!("X-Tether-Target-OS: {}", default_target)),
            "headers={}",
            headers
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_gate_setup_login_totp_and_audit_chain() {
        let srv = spawn_test_server_opts("auth_full", false).await;

        // 1. Unauthenticated `/` serves the login UI directly (200 OK); deep links redirect to /login.html; API returns 401.
        let unauth_root = send_raw(
            srv.http_addr,
            &format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", srv.http_addr),
        );
        assert!(unauth_root.starts_with("HTTP/1.1 200 OK"), "resp={}", unauth_root);
        assert!(unauth_root.contains("Sign In — Tether"));

        let unauth_page = send_raw(
            srv.http_addr,
            &format!("GET /settings.html HTTP/1.1\r\nHost: {}\r\n\r\n", srv.http_addr),
        );
        assert!(unauth_page.starts_with("HTTP/1.1 302 Found"));
        assert!(unauth_page.contains("Location: /login.html?next=/settings.html"));

        let unauth_api = send_raw(
            srv.http_addr,
            &format!("GET /api/devices HTTP/1.1\r\nHost: {}\r\n\r\n", srv.http_addr),
        );
        assert!(unauth_api.starts_with("HTTP/1.1 401 Unauthorized"));

        // 2. First-run admin setup succeeds and issues HttpOnly session cookie.
        let setup_body = r#"{"username":"secadmin","password":"SuperSecurePassword123!"}"#;
        let setup_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/setup HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                setup_body.len(),
                setup_body
            ),
        );
        assert!(setup_resp.starts_with("HTTP/1.1 201 Created"), "resp={}", setup_resp);
        let cookie_line = setup_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .expect("Set-Cookie header");
        let cookie_pair = cookie_line
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 3. Begin TOTP 2FA setup, compute live 6-digit code, confirm 2FA.
        let begin_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/totp/begin HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Length: 0\r\n\r\n",
                srv.http_addr, cookie_pair
            ),
        );
        assert!(begin_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", begin_resp);
        let begin_json: serde_json::Value =
            serde_json::from_str(begin_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let secret_b32 = begin_json["secret_base32"].as_str().unwrap();
        assert!(begin_json["qr_svg"].as_str().unwrap().contains("<svg"));

        let secret = totp_rs::Secret::try_from_base32(secret_b32).unwrap();
        let totp = totp_rs::Builder::new()
            .with_algorithm(totp_rs::Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret)
            .build()
            .unwrap();
        let code = totp.generate_current().to_string();

        let confirm_body = serde_json::json!({ "code": code }).to_string();
        let confirm_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/totp/confirm HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                cookie_pair,
                confirm_body.len(),
                confirm_body
            ),
        );
        assert!(confirm_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", confirm_resp);
        let confirm_json: serde_json::Value =
            serde_json::from_str(confirm_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let recovery_codes = confirm_json["recovery_codes"].as_array().unwrap();
        assert_eq!(recovery_codes.len(), 8);
        let first_recovery = recovery_codes[0].as_str().unwrap().to_string();

        // 4. Login without TOTP returns totp_required: true.
        let login1 = r#"{"username":"secadmin","password":"SuperSecurePassword123!"}"#;
        let login1_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                login1.len(),
                login1
            ),
        );
        assert!(login1_resp.contains("\"totp_required\":true"));

        // Replaying the exact same TOTP code used for confirmation in the same 30s step must be rejected!
        let replay_login = serde_json::json!({
            "username": "secadmin",
            "password": "SuperSecurePassword123!",
            "totp_code": code
        })
        .to_string();
        let replay_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                replay_login.len(),
                replay_login
            ),
        );
        assert!(
            replay_resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "Expected TOTP replay rejection, got: {}",
            replay_resp
        );

        // Single-use recovery code signs in once (7 remaining) and is rejected on reuse!
        let rec_login = serde_json::json!({
            "username": "secadmin",
            "password": "SuperSecurePassword123!",
            "totp_code": first_recovery
        })
        .to_string();
        let rec_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                rec_login.len(),
                rec_login
            ),
        );
        assert!(rec_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", rec_resp);
        assert!(rec_resp.contains("Set-Cookie: tether_session="));
        assert!(rec_resp.contains("\"used_recovery_code\":true"));
        assert!(rec_resp.contains("\"recovery_codes_remaining\":7"));

        let rec_reuse = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                rec_login.len(),
                rec_login
            ),
        );
        assert!(
            rec_reuse.starts_with("HTTP/1.1 401 Unauthorized"),
            "Used recovery code must not work twice: {}",
            rec_reuse
        );

        // 5. Verify tamper-evident hash chain in audit log.
        let audit_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/audit?limit=50 HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, cookie_pair
            ),
        );
        assert!(audit_resp.starts_with("HTTP/1.1 200 OK"));
        let audit_json: serde_json::Value =
            serde_json::from_str(audit_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(audit_json["chain_valid"], true);
        assert!(audit_json["total_entries"].as_u64().unwrap() >= 3);

        // Tamper with audit.jsonl on disk and verify chain_valid flips to false!
        let audit_path = srv.temp_dir.join("audit.jsonl");
        let tampered = fs::read_to_string(&audit_path)
            .unwrap()
            .replace("Administrator account created", "Tampered detail");
        fs::write(&audit_path, tampered).unwrap();
        let audit_tampered = srv.state.audit.query_recent(50);
        assert!(!audit_tampered.chain_valid);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn web_dashboard_https_tls_serves_requests() {
        let temp_dir = unique_temp_dir("web_https");
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let tls_mgr =
            ReloadableWebTls::load_or_generate(&temp_dir, http_addr, None, None, None).unwrap();

        let mk = Arc::new(MasterKey::load_or_create(&temp_dir).unwrap());
        let pki = Arc::new(RwLock::new(
            PkiStore::load_or_create(&temp_dir, Arc::clone(&mk)).unwrap(),
        ));
        let auth = Arc::new(AuthManager::load_or_create(&temp_dir, Arc::clone(&mk)).unwrap());
        let audit = Arc::new(AuditLog::open(&temp_dir).unwrap());
        let sessions = Arc::new(ActiveSessions::with_data_dir(&temp_dir));
        let templates = Arc::new(ClientTemplateRegistry::from_single(
            ClientTarget::host_default(),
            Arc::new(Vec::new()),
        ));
        let runtime_cfg = ServerRuntimeConfig {
            bind_addr: http_addr.to_string(),
            agent_bind_addr: "127.0.0.1:0".to_string(),
            http_redirect_port: None,
            data_dir: temp_dir.clone(),
            no_tls: false,
            tls_cert: None,
            tls_key: None,
            client_templates_dir: None,
        };

        let state = Arc::new(AppState::new(
            http_addr.to_string(),
            "127.0.0.1:0".to_string(),
            true,
            Some(Arc::clone(&tls_mgr)),
            runtime_cfg,
            &temp_dir,
            pki,
            sessions,
            templates,
            auth,
            audit,
        ));
        tokio::spawn(async move { run_server(http_listener, Some(tls_mgr), state).await });

        // Trust the auto-generated self-signed cert and connect via TLS.
        let cert_pem = fs::read_to_string(temp_dir.join("web_tls_cert.pem")).unwrap();
        let cert_der = pem_to_single_cert_der(&cert_pem).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        #[allow(deprecated)]
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(http_addr).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={}", resp);
        assert!(resp.contains("\"status\":\"healthy\""));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn csrf_and_cswsh_origin_checks_and_csp_headers() {
        let srv = spawn_test_server("csrf_csp").await;

        // Verify hardened CSP, Referrer-Policy, and Permissions-Policy headers on normal response
        let ok_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, srv.session_cookie
            ),
        );
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(ok_resp.contains("Content-Security-Policy: default-src 'self'"));
        assert!(ok_resp.contains("Referrer-Policy: no-referrer"));
        assert!(ok_resp.contains("Permissions-Policy: camera=()"));

        // Mismatched Origin on POST must be rejected with 403 Forbidden
        let body = r#"{"security_headers":true}"#;
        let bad_origin = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/settings HTTP/1.1\r\nHost: {}\r\nOrigin: https://evil.example\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                srv.session_cookie,
                body.len(),
                body
            ),
        );
        assert!(bad_origin.starts_with("HTTP/1.1 403 Forbidden"), "resp={}", bad_origin);

        // Sec-Fetch-Site: cross-site on POST must be rejected with 403 Forbidden
        let cross_site = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/settings HTTP/1.1\r\nHost: {}\r\nSec-Fetch-Site: cross-site\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                srv.session_cookie,
                body.len(),
                body
            ),
        );
        assert!(cross_site.starts_with("HTTP/1.1 403 Forbidden"), "resp={}", cross_site);

        // Cross-origin WebSocket upgrade (CSWSH) must be rejected even with a valid session cookie!
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let ws_url = format!("ws://{}/ws/agent/key_dummy", srv.http_addr);
        let mut bad_ws = ws_url.into_client_request().unwrap();
        bad_ws.headers_mut().insert("Cookie", srv.session_cookie.parse().unwrap());
        bad_ws.headers_mut().insert("Origin", "https://attacker.example".parse().unwrap());
        assert!(
            tokio_tungstenite::connect_async(bad_ws).await.is_err(),
            "Cross-origin WebSocket upgrade must be blocked"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn active_sessions_revoke_drops_live_websocket() {
        let srv = spawn_test_server("sess_revoke_ws").await;

        // Create a second browser session via login
        let login_body = r#"{"username":"testadmin","password":"TestPassphrase123!"}"#;
        let login_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nHost: {}\r\nUser-Agent: SecondDevice/1.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                login_body.len(),
                login_body
            ),
        );
        assert!(login_resp.starts_with("HTTP/1.1 200 OK"));
        let cookie2 = login_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // List sessions -> must show 2 active sessions
        let list_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/auth/sessions HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, srv.session_cookie
            ),
        );
        let list_json: serde_json::Value =
            serde_json::from_str(list_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(list_json["sessions"].as_array().unwrap().len(), 2);

        // Connect a real paired client so session #2 can hold an open WebSocket
        let grp = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group("SessTest".to_string(), String::new(), None)
            .unwrap();
        let (key_rec, exe_bytes) = srv
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &grp.id,
                "SessHost".to_string(),
                "p".to_string(),
                srv.agent_addr.to_string(),
                None,
                DesktopCodec::JpegTiles,
                false,
                test_host_client_template(),
            )
            .unwrap();
        let exe_path = write_test_exe(&srv.temp_dir, "sess_cli", &exe_bytes);
        let mut child = ProcessCommand::new(&exe_path).spawn().unwrap();
        assert!(wait_until(Duration::from_secs(5), || srv.state.sessions.is_online(&key_rec.id)).await);

        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let ws_url = format!("ws://{}/ws/agent/{}", srv.http_addr, key_rec.id);
        let mut ws_req = ws_url.into_client_request().unwrap();
        ws_req.headers_mut().insert("Cookie", cookie2.parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
        // Read initial session_ready
        let _ = time::timeout(Duration::from_secs(5), ws.next()).await;

        // Revoke all other sessions from session #1 -> session #2's WS must immediately close!
        let rev_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/auth/sessions/revoke-others HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Length: 0\r\n\r\n",
                srv.http_addr, srv.session_cookie
            ),
        );
        assert!(rev_resp.contains("\"revoked\":1"), "resp={}", rev_resp);

        let revoked_msg = match time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            other => panic!("Expected session revoked WS message, got {:?}", other),
        };
        assert!(
            revoked_msg.contains("Session signed out or revoked"),
            "msg={}",
            revoked_msg
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn mtls_handshake_rate_limiter_throttles_after_20_failures() {
        let sessions = ActiveSessions::new();
        assert!(!sessions.is_ip_rate_limited("198.51.100.7"));
        for _ in 0..19 {
            let (limited, _) = sessions.record_handshake_failure("198.51.100.7");
            assert!(!limited);
        }
        let (limited_20, _) = sessions.record_handshake_failure("198.51.100.7");
        assert!(limited_20);
        assert!(sessions.is_ip_rate_limited("198.51.100.7"));
        sessions.clear_handshake_failures("198.51.100.7");
        assert!(!sessions.is_ip_rate_limited("198.51.100.7"));
    }

    #[test]
    fn thumbnail_cache_persists_across_server_restart() {
        let dir = unique_temp_dir("thumb_persist");
        let sample_jpeg: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0xFF, 0xD9];
        {
            let sessions1 = ActiveSessions::with_data_dir(&dir);
            sessions1.store_thumbnail("dev_abc123", sample_jpeg.clone());
            let got = sessions1.get_thumbnail("dev_abc123").expect("stored in mem");
            assert_eq!(got.jpeg_bytes, sample_jpeg);
        }

        // Verify JPEG file exists on disk under <data_dir>/thumbnails/dev_abc123.jpg
        let thumb_file = dir.join("thumbnails").join("dev_abc123.jpg");
        assert!(thumb_file.is_file(), "Expected thumbnail file on disk");

        // Simulate full server restart by instantiating a brand new ActiveSessions pointing to dir
        let sessions2 = ActiveSessions::with_data_dir(&dir);
        let reloaded = sessions2
            .get_thumbnail("dev_abc123")
            .expect("Expected thumbnail preloaded after restart");
        assert_eq!(reloaded.jpeg_bytes, sample_jpeg);
        assert!(reloaded.updated_at_epoch > 0);

        // Removing thumbnail cleans both memory and disk file
        sessions2.remove_thumbnail("dev_abc123");
        assert!(sessions2.get_thumbnail("dev_abc123").is_none());
        assert!(!thumb_file.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_auto_persist_flag_stamped_and_verified() {
        let dir = unique_temp_dir("auto_persist_stamp");
        let mk = Arc::new(MasterKey::load_or_create(&dir).unwrap());
        let mut store = PkiStore::load_or_create(&dir, mk).unwrap();
        let group = store
            .create_group("PersistOps".to_string(), String::new(), None)
            .unwrap();
        let (rec, exe) = store
            .mint_and_stamp_client(
                &group.id,
                "AlwaysOn-01".to_string(),
                "svc".to_string(),
                "127.0.0.1:8444".to_string(),
                None,
                DesktopCodec::Auto,
                true,
                test_host_client_template(),
            )
            .unwrap();
        assert!(rec.auto_persist);
        let cfg = extract_and_verify_config(&exe).unwrap();
        assert!(cfg.auto_persist, "auto_persist must be baked into signed config");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn persistence_status_api_responds() {
        let srv = spawn_test_server("persist_api").await;

        // Unauthenticated request must return 401
        let unauth = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/persistence/status HTTP/1.1\r\nHost: {}\r\n\r\n",
                srv.http_addr
            ),
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        // Authenticated request returns 200 JSON with mechanism & task_or_unit_name
        let ok = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/persistence/status HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, srv.session_cookie
            ),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "resp={}", ok);
        let body = ok.split("\r\n\r\n").nth(1).unwrap();
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert!(json["installed"].is_boolean());
        assert!(!json["mechanism"].as_str().unwrap_or("").is_empty());
        assert!(!json["task_or_unit_name"].as_str().unwrap_or("").is_empty());
    }

    #[test]
    fn dual_cert_restamp_and_promotion() {
        let dir = unique_temp_dir("dual_cert_upd");
        let mk = Arc::new(MasterKey::load_or_create(&dir).unwrap());
        let mut store = PkiStore::load_or_create(&dir, mk).unwrap();
        let group = store
            .create_group("UpdGroup".to_string(), String::new(), None)
            .unwrap();
        let (rec1, _exe1) = store
            .mint_and_stamp_client(
                &group.id,
                "UpdNode".to_string(),
                "primary".to_string(),
                "127.0.0.1:8444".to_string(),
                None,
                DesktopCodec::Auto,
                false,
                test_host_client_template(),
            )
            .unwrap();
        let orig_sha = rec1.cert_sha256.clone();

        let (rec2, exe2) = store
            .restamp_existing_client(&rec1.id, test_host_client_template())
            .unwrap();
        let pending_sha = rec2.pending_cert_sha256.clone().expect("pending cert set");
        assert_ne!(orig_sha, pending_sha);
        let cfg2 = extract_and_verify_config(&exe2).unwrap();
        assert_eq!(cfg2.client_key_id, rec1.id);
        assert_eq!(cfg2.group_id, group.id);

        // Both old and pending certs are accepted during update transition
        assert!(store.authorize_client_cert(&group.id, &orig_sha).is_some());
        assert!(store.authorize_client_cert(&group.id, &pending_sha).is_some());

        // Promoting pending cert replaces primary and rejects old cert
        assert!(store.promote_pending_cert_if_matched(&rec1.id, &pending_sha));
        assert!(store.authorize_client_cert(&group.id, &pending_sha).is_some());
        assert!(store.authorize_client_cert(&group.id, &orig_sha).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_core_tether_telemetry_processes_scripts_and_self_update() {
        let srv = spawn_test_server("core_tether_e2e").await;

        let grp = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group("CoreTetherOps".to_string(), String::new(), None)
            .unwrap();
        let (key_rec, exe_bytes) = srv
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &grp.id,
                "CoreNode-01".to_string(),
                "main".to_string(),
                srv.agent_addr.to_string(),
                None,
                DesktopCodec::JpegTiles,
                false,
                test_host_client_template(),
            )
            .unwrap();
        let orig_cert_sha = key_rec.cert_sha256.clone();
        let exe_path = write_test_exe(&srv.temp_dir, "core_client", &exe_bytes);
        let mut child = ProcessCommand::new(&exe_path).spawn().unwrap();

        assert!(
            wait_until(Duration::from_secs(6), || {
                srv.state
                    .sessions
                    .snapshots()
                    .iter()
                    .any(|s| s.client_key_id == key_rec.id && s.telemetry.is_some())
            })
            .await,
            "Expected client online with initial live SystemTelemetry"
        );

        // 1. Verify /api/devices includes live telemetry and /api/devices/{id}/telemetry returns history
        let dev_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/devices HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, srv.session_cookie
            ),
        );
        assert!(dev_resp.starts_with("HTTP/1.1 200 OK"));
        let dev_json: serde_json::Value =
            serde_json::from_str(dev_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let dev_entry = &dev_json["devices"][0];
        assert!(dev_entry["telemetry"]["mem_total_bytes"].as_u64().unwrap() > 0);
        let dev_id = dev_entry["id"].as_str().unwrap();

        let telem_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/devices/{}/telemetry HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                dev_id, srv.http_addr, srv.session_cookie
            ),
        );
        assert!(telem_resp.starts_with("HTTP/1.1 200 OK"));
        let telem_json: serde_json::Value =
            serde_json::from_str(telem_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert!(!telem_json["history"].as_array().unwrap().is_empty());

        // 2. Verify System Process List over WebSocket
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let ws_url = format!("ws://{}/ws/agent/{}", srv.http_addr, key_rec.id);
        let mut ws_req = ws_url.into_client_request().unwrap();
        ws_req
            .headers_mut()
            .insert("Cookie", srv.session_cookie.parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
        let _ = time::timeout(Duration::from_secs(5), ws.next()).await; // session_ready

        let proc_req = serde_json::to_string(&ServerMessage::ProcList { req_id: 42 }).unwrap();
        ws.send(WsMessage::Text(proc_req.into())).await.unwrap();
        let proc_txt = match time::timeout(Duration::from_secs(8), ws.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            other => panic!("Expected proc_list_result, got {:?}", other),
        };
        let proc_val: serde_json::Value = serde_json::from_str(&proc_txt).unwrap();
        assert_eq!(proc_val["type"], "proc_list_result");
        assert!(!proc_val["processes"].as_array().unwrap().is_empty());
        let _ = ws.close(None).await;

        // 3. Verify Saved Script + Bulk Job Execution over mTLS
        let (shell_str, script_cmd) = if cfg!(windows) {
            ("cmd", "echo TETHER_BULK_JOB_OK")
        } else {
            ("sh", "echo TETHER_BULK_JOB_OK")
        };
        let save_body = serde_json::json!({
            "name": "Echo Verify",
            "description": "E2E bulk script check",
            "shell": shell_str,
            "script": script_cmd,
            "timeout_secs": 30
        })
        .to_string();
        let save_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/scripts HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                srv.session_cookie,
                save_body.len(),
                save_body
            ),
        );
        assert!(save_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", save_resp);
        let save_json: serde_json::Value =
            serde_json::from_str(save_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let script_id = save_json["script"]["id"].as_str().unwrap().to_string();

        let run_body = serde_json::json!({
            "script_id": script_id,
            "group_id": grp.id
        })
        .to_string();
        let run_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/jobs/run HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                srv.session_cookie,
                run_body.len(),
                run_body
            ),
        );
        assert!(run_resp.starts_with("HTTP/1.1 201 Created"), "resp={}", run_resp);
        let run_json: serde_json::Value =
            serde_json::from_str(run_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let job_id = run_json["job"]["id"].as_str().unwrap().to_string();

        assert!(
            wait_until(Duration::from_secs(10), || {
                srv.state
                    .jobs
                    .get_job(&job_id)
                    .map(|j| j.targets.iter().all(|t| t.status != "running"))
                    .unwrap_or(false)
            })
            .await,
            "Expected bulk script job to finish"
        );
        let finished_job = srv.state.jobs.get_job(&job_id).unwrap();
        assert_eq!(finished_job.targets[0].status, "ok");
        assert_eq!(finished_job.targets[0].exit_code, Some(0));
        assert!(
            finished_job.targets[0].stdout.contains("TETHER_BULK_JOB_OK"),
            "stdout={}",
            finished_job.targets[0].stdout
        );

        // 4. Verify Signed Remote Agent Self-Update (stream -> verify -> swap -> respawn -> cert promotion)
        let upd_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/keys/clients/{}/update HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Length: 0\r\n\r\n",
                key_rec.id, srv.http_addr, srv.session_cookie
            ),
        );
        assert!(upd_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", upd_resp);

        // Wait for upgraded client to reconnect and promote its new cert_sha256!
        assert!(
            wait_until(Duration::from_secs(15), || {
                let promoted = srv
                    .state
                    .pki
                    .read()
                    .ok()
                    .and_then(|g| g.client_keys().iter().find(|k| k.id == key_rec.id).cloned())
                    .map(|k| k.cert_sha256 != orig_cert_sha && k.pending_cert_sha256.is_none())
                    .unwrap_or(false);
                promoted && srv.state.sessions.is_online(&key_rec.id)
            })
            .await,
            "Expected self-updated agent to swap binary, reconnect, and promote new cert"
        );

        // Cleanly stop the respawned upgraded agent by revoking its test key!
        let _ = handle_revoke_client_key(&srv.state, &key_rec.id);
        let _ = wait_until(Duration::from_secs(4), || {
            !srv.state.sessions.is_online(&key_rec.id)
        })
        .await;
        let _ = child.kill();
        let _ = child.wait();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn device_meta_tags_notes_and_encrypted_backup_http_api() {
        let srv = spawn_test_server("meta_and_backup").await;

        let grp = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group("BackupGrp".to_string(), String::new(), None)
            .unwrap();
        let _ = srv
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &grp.id,
                "Finance-PC".to_string(),
                "primary".to_string(),
                srv.agent_addr.to_string(),
                None,
                DesktopCodec::Auto,
                false,
                test_host_client_template(),
            )
            .unwrap();

        let dev_id = format!("mtls_{}", sanitize_filename_segment("Finance-PC"));
        let meta_body = serde_json::json!({
            "tags": ["Prod", "finance", "prod"],
            "notes": "Second floor accounting desk"
        })
        .to_string();
        let meta_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/devices/{}/meta HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                dev_id,
                srv.http_addr,
                srv.session_cookie,
                meta_body.len(),
                meta_body
            ),
        );
        assert!(meta_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", meta_resp);

        let devs_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/devices HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, srv.session_cookie
            ),
        );
        let devs_json: serde_json::Value =
            serde_json::from_str(devs_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let dev = &devs_json["devices"][0];
        assert_eq!(dev["tags"], serde_json::json!(["prod", "finance"]));
        assert_eq!(dev["notes"], "Second floor accounting desk");

        // Export encrypted backup via HTTP API
        let exp_body = r#"{"passphrase":"SuperSecretBackupPassphrase99!"}"#;
        let exp_bytes = send_raw_bytes(
            srv.http_addr,
            &format!(
                "POST /api/backup/export HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                srv.session_cookie,
                exp_body.len(),
                exp_body
            ),
        );
        let split_pos = exp_bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let exp_hdrs = String::from_utf8_lossy(&exp_bytes[..split_pos]);
        assert!(exp_hdrs.starts_with("HTTP/1.1 200 OK"), "hdrs={}", exp_hdrs);
        let archive_str = String::from_utf8(exp_bytes[split_pos + 4..].to_vec()).unwrap();
        assert!(archive_str.contains("tether-backup-v1"));

        // Restore with wrong passphrase fails with 400
        let bad_restore = serde_json::json!({
            "passphrase": "WrongBackupPassphrase99!",
            "archive_json": archive_str
        })
        .to_string();
        let bad_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/backup/restore HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                srv.session_cookie,
                bad_restore.len(),
                bad_restore
            ),
        );
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"), "resp={}", bad_resp);

        // Restore with valid passphrase succeeds and snapshots prior files
        let ok_restore = serde_json::json!({
            "passphrase": "SuperSecretBackupPassphrase99!",
            "archive_json": archive_str
        })
        .to_string();
        let ok_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/backup/restore HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr,
                srv.session_cookie,
                ok_restore.len(),
                ok_restore
            ),
        );
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", ok_resp);
        assert!(ok_resp.contains("\"restart_required\":true"));
        assert!(ok_resp.contains("device_meta.json"));
        assert!(ok_resp.contains("pki_store.json"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_single_port_sni_multiplexes_https_and_mtls_agent_and_fallback_failover() {
        let temp_dir = unique_temp_dir("single_port_mux");
        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https_listener.local_addr().unwrap();
        let tls_mgr =
            ReloadableWebTls::load_or_generate(&temp_dir, https_addr, None, None, None).unwrap();

        let mk = Arc::new(MasterKey::load_or_create(&temp_dir).unwrap());
        let pki = Arc::new(RwLock::new(
            PkiStore::load_or_create(&temp_dir, Arc::clone(&mk)).unwrap(),
        ));
        let auth = Arc::new(AuthManager::load_or_create(&temp_dir, Arc::clone(&mk)).unwrap());
        let audit = Arc::new(AuditLog::open(&temp_dir).unwrap());
        let sessions = Arc::new(ActiveSessions::with_data_dir(&temp_dir));
        let templates = Arc::new(ClientTemplateRegistry::from_single(
            ClientTarget::host_default(),
            Arc::new(test_host_client_template().to_vec()),
        ));
        let runtime_cfg = ServerRuntimeConfig {
            bind_addr: https_addr.to_string(),
            agent_bind_addr: "127.0.0.1:0".to_string(),
            http_redirect_port: None,
            data_dir: temp_dir.clone(),
            no_tls: false,
            tls_cert: None,
            tls_key: None,
            client_templates_dir: None,
        };
        let state = Arc::new(AppState::new(
            https_addr.to_string(),
            "127.0.0.1:0".to_string(),
            true,
            Some(Arc::clone(&tls_mgr)),
            runtime_cfg,
            &temp_dir,
            Arc::clone(&pki),
            Arc::clone(&sessions),
            templates,
            auth,
            audit,
        ));
        let run_state = Arc::clone(&state);
        let run_tls = Arc::clone(&tls_mgr);
        tokio::spawn(async move { run_server(https_listener, Some(run_tls), run_state).await });

        // 1. Browser HTTPS request works on https_addr
        let cert_pem = fs::read_to_string(temp_dir.join("web_tls_cert.pem")).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(pem_to_single_cert_der(&cert_pem).unwrap()).unwrap();
        #[allow(deprecated)]
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(https_addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200 OK"));

        // 2. Mint a client with an unreachable primary address and fallback = https_addr (single-port SNI mux!).
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let grp = pki
            .write()
            .unwrap()
            .create_group("SinglePortMux".to_string(), String::new(), None)
            .unwrap();
        let (key_rec, exe_bytes) = pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &grp.id,
                "FirewallBox-443".to_string(),
                "mux".to_string(),
                dead_addr.to_string(),
                Some(https_addr.to_string()),
                DesktopCodec::JpegTiles,
                false,
                test_host_client_template(),
            )
            .unwrap();

        let exe_path = write_test_exe(&temp_dir, "mux_client", &exe_bytes);
        let out = ProcessCommand::new(&exe_path)
            .arg("--once")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "Expected client to failover from dead primary to single-port HTTPS SNI mux; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Verify server recorded the client last_seen_epoch from the SNI-multiplexed mTLS session!
        let rec = pki
            .read()
            .unwrap()
            .client_keys()
            .iter()
            .find(|k| k.id == key_rec.id)
            .cloned()
            .unwrap();
        assert!(rec.last_seen_epoch.is_some());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rbac_enforces_viewer_and_scoped_operator_http_and_ws() {
        let srv = spawn_test_server("rbac_http_ws").await;

        let grp_a = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group("GroupA".to_string(), String::new(), None)
            .unwrap();
        let grp_b = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group("GroupB".to_string(), String::new(), None)
            .unwrap();

        let (key_a, exe_a) = srv
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &grp_a.id,
                "NodeA".to_string(),
                "a".to_string(),
                srv.agent_addr.to_string(),
                None,
                DesktopCodec::JpegTiles,
                false,
                test_host_client_template(),
            )
            .unwrap();
        let (key_b, exe_b) = srv
            .state
            .pki
            .write()
            .unwrap()
            .mint_and_stamp_client(
                &grp_b.id,
                "NodeB".to_string(),
                "b".to_string(),
                srv.agent_addr.to_string(),
                None,
                DesktopCodec::JpegTiles,
                false,
                test_host_client_template(),
            )
            .unwrap();

        let path_a = write_test_exe(&srv.temp_dir, "node_a", &exe_a);
        let path_b = write_test_exe(&srv.temp_dir, "node_b", &exe_b);
        let mut child_a = ProcessCommand::new(&path_a).spawn().unwrap();
        let mut child_b = ProcessCommand::new(&path_b).spawn().unwrap();
        assert!(
            wait_until(Duration::from_secs(6), || {
                srv.state.sessions.is_online(&key_a.id) && srv.state.sessions.is_online(&key_b.id)
            })
            .await
        );

        // Admin creates an explicit all-groups Viewer, a fail-closed zero-group Viewer,
        // and Group-A / Group-B scoped Operators via POST /api/users
        let viewer_body = serde_json::json!({
            "username": "auditor_v",
            "password": "ViewerPassword123!",
            "role": "viewer",
            "all_groups": true,
            "allowed_group_ids": []
        })
        .to_string();
        let r1 = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/users HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr, srv.session_cookie, viewer_body.len(), viewer_body
            ),
        );
        assert!(r1.starts_with("HTTP/1.1 201 Created"), "r1={}", r1);

        let empty_viewer_body = serde_json::json!({
            "username": "empty_v",
            "password": "EmptyViewerPass123!",
            "role": "viewer",
            "allowed_group_ids": []
        })
        .to_string();
        let r_empty = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/users HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr, srv.session_cookie, empty_viewer_body.len(), empty_viewer_body
            ),
        );
        assert!(r_empty.starts_with("HTTP/1.1 201 Created"), "r_empty={}", r_empty);

        let op_body = serde_json::json!({
            "username": "tech_a",
            "password": "OperatorPassword123!",
            "role": "operator",
            "allowed_group_ids": [grp_a.id]
        })
        .to_string();
        let r2 = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/users HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr, srv.session_cookie, op_body.len(), op_body
            ),
        );
        assert!(r2.starts_with("HTTP/1.1 201 Created"), "r2={}", r2);

        let op_b_body = serde_json::json!({
            "username": "tech_b",
            "password": "OperatorBPassword123!",
            "role": "operator",
            "allowed_group_ids": [grp_b.id]
        })
        .to_string();
        let r2b = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/users HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr, srv.session_cookie, op_b_body.len(), op_b_body
            ),
        );
        assert!(r2b.starts_with("HTTP/1.1 201 Created"), "r2b={}", r2b);

        let login_cookie = |user: &str, pass: &str| -> String {
            let b = serde_json::json!({ "username": user, "password": pass }).to_string();
            let resp = send_raw(
                srv.http_addr,
                &format!(
                    "POST /api/auth/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    srv.http_addr, b.len(), b
                ),
            );
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "login failed: {}", resp);
            resp.lines()
                .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
                .unwrap()
                .split_once(':')
                .unwrap()
                .1
                .trim()
                .split(';')
                .next()
                .unwrap()
                .to_string()
        };

        let viewer_cookie = login_cookie("auditor_v", "ViewerPassword123!");
        let empty_viewer_cookie = login_cookie("empty_v", "EmptyViewerPass123!");
        let op_cookie = login_cookie("tech_a", "OperatorPassword123!");
        let op_b_cookie = login_cookie("tech_b", "OperatorBPassword123!");

        // Fail-closed: empty_v (all_groups=false, allowed_group_ids=[]) sees ZERO devices!
        let ev_devs = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/devices HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, empty_viewer_cookie
            ),
        );
        assert!(ev_devs.starts_with("HTTP/1.1 200 OK"));
        assert!(!ev_devs.contains("NodeA") && !ev_devs.contains("NodeB"));

        // Viewer gets 403 on GET /api/scripts and GET /api/jobs (deny-by-default Operator+ scoping)
        let v_scripts = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/scripts HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, viewer_cookie
            ),
        );
        assert!(v_scripts.starts_with("HTTP/1.1 403 Forbidden"), "v_scripts={}", v_scripts);
        let v_jobs = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/jobs HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, viewer_cookie
            ),
        );
        assert!(v_jobs.starts_with("HTTP/1.1 403 Forbidden"), "v_jobs={}", v_jobs);

        // Cross-group script & job isolation: tech_b saves a Group-B script and Admin runs a Group-B job;
        // tech_a (Group A only) must NOT see Group-B script or Group-B job output!
        let scr_b_body = serde_json::json!({
            "name": "GroupB-Secret-Script",
            "description": "Team B only",
            "shell": "sh",
            "script": "echo TOP_SECRET_GROUP_B",
            "timeout_secs": 30
        })
        .to_string();
        let scr_b_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/scripts HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr, op_b_cookie, scr_b_body.len(), scr_b_body
            ),
        );
        assert!(scr_b_resp.starts_with("HTTP/1.1 200 OK"), "scr_b={}", scr_b_resp);
        let scr_b_id = serde_json::from_str::<serde_json::Value>(scr_b_resp.split_once("\r\n\r\n").unwrap().1).unwrap()["script"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        // tech_a cannot see GroupB-Secret-Script on GET /api/scripts or delete it
        let op_a_scripts = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/scripts HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, op_cookie
            ),
        );
        assert!(op_a_scripts.starts_with("HTTP/1.1 200 OK"));
        assert!(!op_a_scripts.contains("GroupB-Secret-Script"));
        let op_a_del_b = send_raw(
            srv.http_addr,
            &format!(
                "DELETE /api/scripts/{} HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                scr_b_id, srv.http_addr, op_cookie
            ),
        );
        assert!(op_a_del_b.starts_with("HTTP/1.1 403 Forbidden"));

        // Record a Group-B job with sensitive stdout and verify tech_a cannot read it via /api/jobs or /api/jobs/{id}
        let job_b = srv
            .state
            .jobs
            .create_job(
                None,
                "SecretBJob".to_string(),
                ScriptShell::Sh,
                "echo secret".to_string(),
                30,
                "admin".to_string(),
                vec![JobTargetResult {
                    key_id: key_b.id.clone(),
                    device_name: "NodeB".to_string(),
                    group_id: grp_b.id.clone(),
                    group_name: "GroupB".to_string(),
                    status: "ok".to_string(),
                    exit_code: Some(0),
                    stdout: "SECRET_OUTPUT_GROUP_B".to_string(),
                    stderr: String::new(),
                    duration_ms: 10,
                    completed_at: Some(1),
                }],
            )
            .unwrap();
        let op_a_jobs = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/jobs HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, op_cookie
            ),
        );
        assert!(op_a_jobs.starts_with("HTTP/1.1 200 OK"));
        assert!(!op_a_jobs.contains("SECRET_OUTPUT_GROUP_B"));
        let op_a_job_b = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/jobs/{} HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                job_b.id, srv.http_addr, op_cookie
            ),
        );
        assert!(op_a_job_b.starts_with("HTTP/1.1 404 Not Found"));
        // Meanwhile tech_b DOES see Group B's job!
        let op_b_job_b = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/jobs/{} HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                job_b.id, srv.http_addr, op_b_cookie
            ),
        );
        assert!(op_b_job_b.starts_with("HTTP/1.1 200 OK"));
        assert!(op_b_job_b.contains("SECRET_OUTPUT_GROUP_B"));

        // Viewer can read /api/devices (sees both) but gets 403 on admin routes, scripts, and WS!
        let v_devs = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/devices HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, viewer_cookie
            ),
        );
        assert!(v_devs.starts_with("HTTP/1.1 200 OK"));
        assert!(v_devs.contains("NodeA") && v_devs.contains("NodeB"));

        let v_users = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/users HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, viewer_cookie
            ),
        );
        assert!(v_users.starts_with("HTTP/1.1 403 Forbidden"));

        let v_run_body = serde_json::json!({ "shell": "sh", "script": "echo hi", "group_id": grp_a.id }).to_string();
        let v_run = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/jobs/run HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr, viewer_cookie, v_run_body.len(), v_run_body
            ),
        );
        assert!(v_run.starts_with("HTTP/1.1 403 Forbidden"));

        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut ws_v = format!("ws://{}/ws/agent/{}", srv.http_addr, key_a.id)
            .into_client_request()
            .unwrap();
        ws_v.headers_mut().insert("Cookie", viewer_cookie.parse().unwrap());
        assert!(
            tokio_tungstenite::connect_async(ws_v).await.is_err(),
            "Viewer must be denied WebSocket remote control"
        );

        // Operator scoped to Group A sees ONLY NodeA in /api/devices, can open WS to NodeA, but is blocked from NodeB & Admin routes!
        let op_devs = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/devices HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, op_cookie
            ),
        );
        assert!(op_devs.starts_with("HTTP/1.1 200 OK"));
        assert!(op_devs.contains("NodeA"));
        assert!(!op_devs.contains("NodeB"), "Group B device leaked to Group A operator!");

        let op_audit = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/audit HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
                srv.http_addr, op_cookie
            ),
        );
        assert!(op_audit.starts_with("HTTP/1.1 403 Forbidden"));

        let mut ws_op_a = format!("ws://{}/ws/agent/{}", srv.http_addr, key_a.id)
            .into_client_request()
            .unwrap();
        ws_op_a.headers_mut().insert("Cookie", op_cookie.parse().unwrap());
        let (mut ws_a, _) = tokio_tungstenite::connect_async(ws_op_a).await.unwrap();
        let ready = match time::timeout(Duration::from_secs(5), ws_a.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            other => panic!("Expected session_ready for Group A operator, got {:?}", other),
        };
        assert!(ready.contains("session_ready"));
        let _ = ws_a.close(None).await;

        let mut ws_op_b = format!("ws://{}/ws/agent/{}", srv.http_addr, key_b.id)
            .into_client_request()
            .unwrap();
        ws_op_b.headers_mut().insert("Cookie", op_cookie.parse().unwrap());
        let (mut ws_b, _) = tokio_tungstenite::connect_async(ws_op_b).await.unwrap();
        let denied_b = match time::timeout(Duration::from_secs(5), ws_b.next()).await {
            Ok(Some(Ok(WsMessage::Text(t)))) => t.to_string(),
            other => panic!("Expected RBAC scope error for Group B, got {:?}", other),
        };
        assert!(
            denied_b.contains("not authorized for Key Group 'GroupB'"),
            "msg={}",
            denied_b
        );

        let _ = child_a.kill();
        let _ = child_b.kill();
        let _ = child_a.wait();
        let _ = child_b.wait();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_upload_hot_reloads_live_certificate() {
        let temp_dir = unique_temp_dir("tls_hot_reload");
        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https_listener.local_addr().unwrap();
        let tls_mgr =
            ReloadableWebTls::load_or_generate(&temp_dir, https_addr, None, None, None).unwrap();
        let initial_fp = tls_mgr.status().fingerprint_sha256;

        let mk = Arc::new(MasterKey::load_or_create(&temp_dir).unwrap());
        let pki = Arc::new(RwLock::new(
            PkiStore::load_or_create(&temp_dir, Arc::clone(&mk)).unwrap(),
        ));
        let auth = Arc::new(AuthManager::load_or_create(&temp_dir, Arc::clone(&mk)).unwrap());
        let (tok, _) = auth
            .setup_admin("tlsadmin", "TlsHotReloadPass123!", "127.0.0.1", Some("Test"))
            .unwrap();
        let cookie = format!("{}={}", auth::SESSION_COOKIE_NAME, tok);
        let audit = Arc::new(AuditLog::open(&temp_dir).unwrap());
        let sessions = Arc::new(ActiveSessions::with_data_dir(&temp_dir));
        let templates = Arc::new(ClientTemplateRegistry::from_single(
            ClientTarget::host_default(),
            Arc::new(Vec::new()),
        ));
        let runtime_cfg = ServerRuntimeConfig {
            bind_addr: https_addr.to_string(),
            agent_bind_addr: "127.0.0.1:0".to_string(),
            http_redirect_port: None,
            data_dir: temp_dir.clone(),
            no_tls: false,
            tls_cert: None,
            tls_key: None,
            client_templates_dir: None,
        };
        let state = Arc::new(AppState::new(
            https_addr.to_string(),
            "127.0.0.1:0".to_string(),
            true,
            Some(Arc::clone(&tls_mgr)),
            runtime_cfg,
            &temp_dir,
            pki,
            sessions,
            templates,
            auth,
            audit,
        ));
        let run_tls = Arc::clone(&tls_mgr);
        tokio::spawn(async move { run_server(https_listener, Some(run_tls), state).await });

        // Generate a brand-new cert/key PEM pair and upload via POST /api/tls/upload over HTTPS
        let cert_pem_1 = fs::read_to_string(temp_dir.join("web_tls_cert.pem")).unwrap();
        let new_kp = KeyPair::generate().unwrap();
        let new_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let new_cert = new_params.self_signed(&new_kp).unwrap();
        let new_cert_pem = new_cert.pem();
        let new_key_pem = new_kp.serialize_pem();

        let send_https = |trust_pem: &str, raw_req: &str| {
            let trust_pem = trust_pem.to_string();
            let raw_req = raw_req.to_string();
            async move {
                let mut roots = RootCertStore::empty();
                roots.add(pem_to_single_cert_der(&trust_pem).unwrap()).unwrap();
                #[allow(deprecated)]
                let cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
                let tcp = TcpStream::connect(https_addr).await.unwrap();
                let mut tls = connector
                    .connect(ServerName::try_from("localhost").unwrap(), tcp)
                    .await
                    .unwrap();
                tls.write_all(raw_req.as_bytes()).await.unwrap();
                let mut buf = Vec::new();
                tls.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).into_owned()
            }
        };

        let upload_body = serde_json::json!({
            "cert_pem": new_cert_pem,
            "key_pem": new_key_pem,
        })
        .to_string();
        let upload_resp = send_https(
            &cert_pem_1,
            &format!(
                "POST /api/tls/upload HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                cookie, upload_body.len(), upload_body
            ),
        )
        .await;
        assert!(upload_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", upload_resp);
        let new_fp = tls_mgr.status().fingerprint_sha256;
        assert_ne!(initial_fp, new_fp);

        // Immediately connect trusting ONLY the new certificate — proves live zero-restart hot-reload!
        let verify_resp = send_https(
            &new_cert_pem,
            "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(verify_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", verify_resp);
        assert!(verify_resp.contains("\"status\":\"healthy\""));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn gzip_template_lazy_decompression_and_isize_accuracy() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let raw: Vec<u8> = (0..200_000).map(|i| ((i * 17 + 3) % 97) as u8).collect();
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&raw).unwrap();
        let gz = enc.finish().unwrap();
        assert!(is_gzip_bytes(&gz));
        assert!(gz.len() < raw.len());
        assert_eq!(gzip_uncompressed_size_hint(&gz), raw.len());

        let reg = ClientTemplateRegistry::from_single(ClientTarget::FreebsdX64, Arc::new(gz.clone()));
        assert_eq!(reg.size_info(ClientTarget::FreebsdX64), Some((raw.len(), gz.len())));
        let decoded = reg.get(ClientTarget::FreebsdX64).expect("lazy decompress");
        assert_eq!(decoded.as_slice(), raw.as_slice());
        // Second call serves from cache identically
        let cached = reg.get(ClientTarget::FreebsdX64).expect("cache hit");
        assert_eq!(cached.as_slice(), raw.as_slice());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn android_profile_api_mints_verified_qr_and_tether_android_core_e2e() {
        use tether_android_core::{AndroidAgentHandle, AndroidHostCallbacks};
        use std::sync::atomic::AtomicBool;

        struct MockAndroidHost {
            states: Mutex<Vec<String>>,
            pointers: Mutex<Vec<(String, f64, f64)>>,
            clipboard: Mutex<String>,
            desktop_active: AtomicBool,
        }
        impl AndroidHostCallbacks for MockAndroidHost {
            fn on_state_changed(&self, state: &str, _detail: &str) {
                self.states.lock().unwrap().push(state.to_string());
            }
            fn on_desktop_control(&self, active: bool, _q: u8, _fps: u8) {
                self.desktop_active.store(active, Ordering::SeqCst);
            }
            fn on_pointer_event(&self, action: &str, nx: f64, ny: f64, _btn: u8, _dy: i32) {
                self.pointers.lock().unwrap().push((action.to_string(), nx, ny));
            }
            fn on_key_event(&self, _action: &str, _code: &str, _key: &str) {}
            fn on_clipboard_set(&self, text: &str) {
                *self.clipboard.lock().unwrap() = text.to_string();
            }
            fn on_clipboard_get(&self) -> Option<String> {
                Some(self.clipboard.lock().unwrap().clone())
            }
            fn on_telemetry_snapshot(&self) -> Option<tether_core::SystemTelemetry> {
                Some(tether_core::SystemTelemetry {
                    cpu_percent: 12.5,
                    mem_used_bytes: 2 * 1024 * 1024 * 1024,
                    mem_total_bytes: 8 * 1024 * 1024 * 1024,
                    disk_used_bytes: 20 * 1024 * 1024 * 1024,
                    disk_total_bytes: 128 * 1024 * 1024 * 1024,
                    system_uptime_secs: 3600,
                    local_ips: vec!["10.0.2.15".to_string()],
                    os_version: "Android 15 (API 35)".to_string(),
                })
            }
            fn on_device_model(&self) -> String {
                "Pixel-9-Test".to_string()
            }
        }

        let srv = spawn_test_server("android_e2e").await;
        let grp = srv
            .state
            .pki
            .write()
            .unwrap()
            .create_group("MobileFleet".to_string(), String::new(), None)
            .unwrap();

        let prof_body = serde_json::json!({
            "group_id": grp.id,
            "device_name": "Pixel-Field-01",
            "label": "android",
            "server_addr": srv.agent_addr.to_string(),
            "desktop_codec": "jpeg_tiles",
            "auto_persist": true
        })
        .to_string();
        let prof_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/keys/clients/generate-profile HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.http_addr, srv.session_cookie, prof_body.len(), prof_body
            ),
        );
        assert!(prof_resp.starts_with("HTTP/1.1 201 Created"), "resp={}", prof_resp);
        let prof_json: serde_json::Value =
            serde_json::from_str(prof_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let key_id = prof_json["client_key_id"].as_str().unwrap().to_string();
        let pairing_uri = prof_json["pairing_uri"].as_str().unwrap().to_string();
        assert!(pairing_uri.starts_with("tethercfg1:"));
        assert!(prof_json["qr_svg"].as_str().unwrap().contains("<svg"));

        // Verify tampered profile JSON is rejected
        let tampered_json = prof_json["profile_json"]
            .as_str()
            .unwrap()
            .replace("Pixel-Field-01", "Evil-Tampered");
        assert!(tether_core::verify_profile_input(&tampered_json).is_err());

        // Start real tether-android-core engine using the compact tethercfg1: pairing URI!
        let host = Arc::new(MockAndroidHost {
            states: Mutex::new(Vec::new()),
            pointers: Mutex::new(Vec::new()),
            clipboard: Mutex::new(String::new()),
            desktop_active: AtomicBool::new(false),
        });
        let storage_dir = srv.temp_dir.join("android_storage");
        fs::create_dir_all(&storage_dir).unwrap();
        let handle = AndroidAgentHandle::start(&pairing_uri, storage_dir, host.clone()).unwrap();

        assert!(
            wait_until(Duration::from_secs(6), || srv.state.sessions.is_online(&key_id)).await,
            "Android core agent must connect over mTLS 1.3"
        );

        // Push a synthetic JPEG frame -> server caches thumbnail and /api/devices reports os=android
        let sample_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0xFF, 0xD9];
        handle.push_screen_jpeg(720, 1280, sample_jpeg.clone());

        let dev_id = format!("mtls_{}", sanitize_filename_segment("Pixel-Field-01"));
        assert!(
            wait_until(Duration::from_secs(5), || {
                srv.state.sessions.get_thumbnail(&dev_id).is_some()
            })
            .await,
            "Server must cache Android screen thumbnail"
        );

        // Attach via WebSocket, start desktop, send pointer + clipboard events
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let ws_url = format!("ws://{}/ws/agent/{}", srv.http_addr, key_id);
        let mut ws_req = ws_url.into_client_request().unwrap();
        ws_req.headers_mut().insert("Cookie", srv.session_cookie.parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
        let _ = time::timeout(Duration::from_secs(5), ws.next()).await; // session_ready

        let start_desk = serde_json::to_string(&ServerMessage::DesktopStart {
            session_id: 9,
            monitor_index: 0,
            codec: DesktopCodec::JpegTiles,
            quality: 75,
            fps: 10,
            max_width: None,
        })
        .unwrap();
        ws.send(WsMessage::Text(start_desk.into())).await.unwrap();
        assert!(
            wait_until(Duration::from_secs(5), || host.desktop_active.load(Ordering::SeqCst)).await,
            "Android host callback must activate desktop capture"
        );

        let tap_msg = serde_json::to_string(&ServerMessage::InputEvent {
            session_id: 9,
            event: tether_core::RemoteInput::MouseDown {
                nx: 0.42,
                ny: 0.73,
                button: tether_core::MouseButtonKind::Left,
            },
        })
        .unwrap();
        ws.send(WsMessage::Text(tap_msg.into())).await.unwrap();

        let clip_msg = serde_json::to_string(&ServerMessage::ClipboardSet {
            req_id: 1,
            text: "HelloAndroidClipboard".to_string(),
        })
        .unwrap();
        ws.send(WsMessage::Text(clip_msg.into())).await.unwrap();

        assert!(
            wait_until(Duration::from_secs(5), || {
                !host.pointers.lock().unwrap().is_empty()
                    && host.clipboard.lock().unwrap().as_str() == "HelloAndroidClipboard"
            })
            .await,
            "Android host must receive normalized pointer and clipboard callbacks"
        );

        let _ = ws.close(None).await;

        // Revoking key disconnects and notifies Android host with 'revoked'
        let (code, _, _) = handle_revoke_client_key(&srv.state, &key_id);
        assert_eq!(code, 200);
        assert!(
            wait_until(Duration::from_secs(5), || {
                !srv.state.sessions.is_online(&key_id)
            })
            .await
        );
        handle.stop();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_update_status_rbac_and_invalid_upload_rejected() {
        let srv = spawn_test_server("srv_update").await;

        // 1. Unauthenticated request must be rejected with 401.
        let unauth = send_raw(
            srv.http_addr,
            "GET /api/server/update/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        // 2. Authenticated Admin status reports version, platform, and preserved data_dir.
        let st_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/server/update/status HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n",
                srv.session_cookie
            ),
        );
        assert!(st_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        let st_body = st_resp.split_once("\r\n\r\n").unwrap().1;
        let st_json: serde_json::Value = serde_json::from_str(st_body).unwrap();
        assert_eq!(st_json["current_version"], SERVER_VERSION);
        assert_eq!(st_json["update_in_progress"], false);
        assert!(!st_json["data_dir_preserved"].as_str().unwrap().is_empty());

        // 3. Create a key group first, then send an invalid update upload and confirm rejection
        // leaves key group intact and clears update_in_progress.
        let grp_body = r#"{"name":"PreserveMe"}"#;
        let grp_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/keys/groups HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.session_cookie,
                grp_body.len(),
                grp_body
            ),
        );
        assert!(grp_resp.starts_with("HTTP/1.1 201 Created\r\n"));

        let bogus = b"definitely not a valid zip or executable";
        let up_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/server/update/upload HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/octet-stream\r\nX-Tether-Sha256: 0000000000000000000000000000000000000000000000000000000000000000\r\nContent-Length: {}\r\n\r\n{}",
                srv.session_cookie,
                bogus.len(),
                String::from_utf8_lossy(bogus)
            ),
        );
        assert!(
            up_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "Expected 400 for mismatched SHA-256 upload, got: {}",
            up_resp
        );
        let up_body = up_resp.split_once("\r\n\r\n").unwrap().1;
        assert!(up_body.contains("SHA-256 mismatch"));

        // Confirm update_in_progress reset cleanly and PKI key group is untouched.
        assert!(!srv.state.update_in_progress.load(Ordering::SeqCst));
        let groups_resp = send_raw(
            srv.http_addr,
            &format!(
                "GET /api/keys/groups HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n",
                srv.session_cookie
            ),
        );
        assert!(groups_resp.contains("PreserveMe"));
        assert_eq!(
            route_policy("POST", "/api/server/update/apply"),
            RoutePolicy::Require(Role::Admin)
        );
        assert_eq!(
            route_policy("POST", "/api/server/update/upload"),
            RoutePolicy::Require(Role::Admin)
        );
        // Deny-by-default check: unclassified routes MUST return RoutePolicy::Deny
        assert_eq!(route_policy("GET", "/api/unclassified"), RoutePolicy::Deny);
        assert_eq!(route_policy("POST", "/api/devices"), RoutePolicy::Deny);
        assert_eq!(route_policy("GET", "/api/scripts"), RoutePolicy::Require(Role::Operator));
        assert_eq!(route_policy("GET", "/api/jobs"), RoutePolicy::Require(Role::Operator));
        assert_eq!(route_policy("GET", "/api/jobs/job_123"), RoutePolicy::Require(Role::Operator));
    }

    #[test]
    fn https_redirect_location_sanitizes_host_and_path() {
        assert_eq!(
            build_https_redirect_location(Some("192.168.1.50:8443"), "/", "0.0.0.0:8443", 8443),
            "https://192.168.1.50:8443/"
        );
        assert_eq!(
            build_https_redirect_location(Some("192.168.1.50:80"), "/settings.html", "0.0.0.0:443", 443),
            "https://192.168.1.50/settings.html"
        );
        assert_eq!(
            build_https_redirect_location(Some("[::1]:8080"), "/devices.html", "[::]:8443", 8443),
            "https://[::1]:8443/devices.html"
        );
        // Reject malicious Host / open-redirect target
        assert_eq!(
            build_https_redirect_location(
                Some("evil.com/foo@bar"),
                "//attacker.example/phish",
                "0.0.0.0:443",
                443
            ),
            "https://127.0.0.1/"
        );
        assert!(is_dedicated_agent_disabled("none"));
        assert!(is_dedicated_agent_disabled("OFF"));
        assert!(!is_dedicated_agent_disabled("0.0.0.0:8444"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_port_http_redirect_dedicated_redirect_and_pwa_assets() {
        // 1. Pre-auth PWA manifest & 512px icon served cleanly
        let srv = spawn_test_server_opts("pwa_assets", false).await;
        let manifest_resp = send_raw(
            srv.http_addr,
            &format!("GET /manifest.json HTTP/1.1\r\nHost: {}\r\n\r\n", srv.http_addr),
        );
        assert!(manifest_resp.starts_with("HTTP/1.1 200 OK"), "resp={}", manifest_resp);
        assert!(manifest_resp.contains("application/manifest+json"));
        let manifest_body = manifest_resp.split_once("\r\n\r\n").unwrap().1;
        let manifest_json: serde_json::Value = serde_json::from_str(manifest_body).unwrap();
        assert_eq!(manifest_json["short_name"], "TetherGuard");
        assert_eq!(manifest_json["start_url"], "/");

        let icon512 = send_raw_bytes(
            srv.http_addr,
            &format!("GET /icon-512.png HTTP/1.1\r\nHost: {}\r\n\r\n", srv.http_addr),
        );
        let h_end = icon512.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let icon_headers = String::from_utf8_lossy(&icon512[..h_end]);
        assert!(icon_headers.starts_with("HTTP/1.1 200 OK"));
        assert!(icon_headers.contains("image/png"));
        assert!(icon512[h_end + 4..].starts_with(b"\x89PNG"));

        // 2. Same-port plain HTTP on an HTTPS server returns 301 -> https://<host>:<port>/
        let temp_dir = std::env::temp_dir().join(format!(
            "tether_same_port_redir_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        let master_key = Arc::new(MasterKey::load_or_create(&temp_dir).unwrap());
        let pki = Arc::new(RwLock::new(
            PkiStore::load_or_create(&temp_dir, Arc::clone(&master_key)).unwrap(),
        ));
        let auth = Arc::new(AuthManager::load_or_create(&temp_dir, Arc::clone(&master_key)).unwrap());
        let audit = Arc::new(AuditLog::open(&temp_dir).unwrap());
        let sessions = Arc::new(ActiveSessions::with_data_dir(&temp_dir));
        let templates = Arc::new(ClientTemplateRegistry::from_single(
            ClientTarget::host_default(),
            Arc::new(test_host_client_template().to_vec()),
        ));
        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https_listener.local_addr().unwrap();
        let web_tls = ReloadableWebTls::load_or_generate(&temp_dir, https_addr, None, None, None).unwrap();
        let runtime_cfg = ServerRuntimeConfig {
            bind_addr: https_addr.to_string(),
            agent_bind_addr: "none".to_string(),
            http_redirect_port: None,
            data_dir: temp_dir.clone(),
            no_tls: false,
            tls_cert: None,
            tls_key: None,
            client_templates_dir: None,
        };
        let state = Arc::new(AppState::new(
            https_addr.to_string(),
            https_addr.to_string(),
            true,
            Some(Arc::clone(&web_tls)),
            runtime_cfg,
            &temp_dir,
            pki,
            sessions,
            templates,
            auth,
            audit,
        ));
        tokio::spawn(async move {
            run_server(https_listener, Some(web_tls), state).await;
        });

        let same_port_resp = send_raw(
            https_addr,
            &format!("GET /devices.html HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", https_addr.port()),
        );
        assert!(
            same_port_resp.starts_with("HTTP/1.1 301 Moved Permanently\r\n"),
            "Expected 301 on plain HTTP to HTTPS port, got: {}",
            same_port_resp
        );
        assert!(
            same_port_resp.contains(&format!(
                "Location: https://127.0.0.1:{}/devices.html\r\n",
                https_addr.port()
            )),
            "resp={}",
            same_port_resp
        );

        // 3. Dedicated --http-redirect-port listener redirects cleanly to HTTPS (omitting :443)
        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        tokio::spawn(async move {
            run_http_redirect_server(redir_listener, 443, "0.0.0.0:443".to_string(), None).await;
        });
        let redir_resp = send_raw(
            redir_addr,
            "GET / HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n",
        );
        assert!(
            redir_resp.starts_with("HTTP/1.1 301 Moved Permanently\r\n"),
            "resp={}",
            redir_resp
        );
        assert!(
            redir_resp.contains("Location: https://10.0.0.5/\r\n"),
            "resp={}",
            redir_resp
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_fleet_use_hostname_enrolls_multiple_pcs_independently() {
        let srv = spawn_test_server("fleet_auto_host").await;

        let grp_body = r#"{"name":"FleetRollout","permissions":["connect","heartbeat","inventory"]}"#;
        let grp_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/keys/groups HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.session_cookie,
                grp_body.len(),
                grp_body
            ),
        );
        assert!(grp_resp.starts_with("HTTP/1.1 201 Created\r\n"), "resp={}", grp_resp);
        let grp_json: serde_json::Value =
            serde_json::from_str(grp_resp.split_once("\r\n\r\n").unwrap().1).unwrap();
        let group_id = grp_json["group"]["id"].as_str().unwrap().to_string();

        // 1. Generate ONE reusable fleet installer with `use_hostname: true` and empty `device_name`.
        let gen_body = serde_json::json!({
            "group_id": group_id,
            "use_hostname": true,
            "label": "office-rollout",
            "server_addr": srv.agent_addr.to_string(),
        })
        .to_string();
        let gen_bytes = send_raw_bytes(
            srv.http_addr,
            &format!(
                "POST /api/keys/clients/generate HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                srv.session_cookie,
                gen_body.len(),
                gen_body
            ),
        );
        let h_end = gen_bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = String::from_utf8_lossy(&gen_bytes[..h_end]);
        assert!(headers.starts_with("HTTP/1.1 200 OK"), "headers={}", headers);
        assert!(headers.contains("tether-agent-fleet-"), "headers={}", headers);
        let exe_bytes = &gen_bytes[h_end + 4..];

        // Reusable fleet installer must NOT clutter /api/devices as a fake offline device.
        let dev0 = send_raw(
            srv.http_addr,
            &format!("GET /api/devices HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n", srv.session_cookie),
        );
        let dev0_json: serde_json::Value =
            serde_json::from_str(dev0.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(dev0_json["devices"].as_array().unwrap().len(), 0);

        let fleet_exe = srv.temp_dir.join(if cfg!(windows) {
            "fleet_installer.exe"
        } else {
            "fleet_installer"
        });
        fs::write(&fleet_exe, exe_bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&fleet_exe, fs::Permissions::from_mode(0o755));
        }

        let pc1_home = srv.temp_dir.join("pc1_home");
        let pc2_home = srv.temp_dir.join("pc2_home");
        fs::create_dir_all(&pc1_home).unwrap();
        fs::create_dir_all(&pc2_home).unwrap();

        let run_pc = |exe: PathBuf, home: PathBuf, host: &'static str| {
            tokio::task::spawn_blocking(move || {
                ProcessCommand::new(&exe)
                    .arg("--once")
                    .env("COMPUTERNAME", host)
                    .env("HOSTNAME", host)
                    .env("LOCALAPPDATA", &home)
                    .env("APPDATA", &home)
                    .env("HOME", &home)
                    .output()
                    .expect("spawn fleet agent")
            })
        };

        // 2. Run the EXACT SAME binary as two different computers.
        let out1 = run_pc(fleet_exe.clone(), pc1_home.clone(), "PC-ACCOUNTING")
            .await
            .unwrap();
        assert!(
            out1.status.success(),
            "PC-ACCOUNTING failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out1.stdout),
            String::from_utf8_lossy(&out1.stderr)
        );
        let out2 = run_pc(fleet_exe.clone(), pc2_home.clone(), "PC-RECEPTION")
            .await
            .unwrap();
        assert!(
            out2.status.success(),
            "PC-RECEPTION failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out2.stdout),
            String::from_utf8_lossy(&out2.stderr)
        );

        // 3. Both PCs now appear as separate devices named after their computer hostnames!
        let dev1 = send_raw(
            srv.http_addr,
            &format!("GET /api/devices HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n", srv.session_cookie),
        );
        let dev1_json: serde_json::Value =
            serde_json::from_str(dev1.split_once("\r\n\r\n").unwrap().1).unwrap();
        let names: Vec<&str> = dev1_json["devices"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|d| d["name"].as_str())
            .collect();
        assert!(names.contains(&"PC-ACCOUNTING"), "names={:?}", names);
        assert!(names.contains(&"PC-RECEPTION"), "names={:?}", names);
        assert_eq!(names.len(), 2);

        // 4. Re-running PC-ACCOUNTING reuses its saved local identity (no duplicate keys!).
        let out1_again = run_pc(fleet_exe.clone(), pc1_home.clone(), "PC-ACCOUNTING")
            .await
            .unwrap();
        assert!(out1_again.status.success());

        let clients_resp = send_raw(
            srv.http_addr,
            &format!("GET /api/keys/clients HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n", srv.session_cookie),
        );
        let clients_json: serde_json::Value =
            serde_json::from_str(clients_resp.split_once("\r\n\r\n").unwrap().1).unwrap();
        let clients = clients_json["clients"].as_array().unwrap();
        // 1 fleet installer key + 2 enrolled PC keys = 3 total.
        assert_eq!(clients.len(), 3, "clients={}", clients_json);
        let pc1_key_id = clients
            .iter()
            .find(|c| c["device_name"] == "PC-ACCOUNTING")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // 5. Revoking PC-ACCOUNTING blocks it permanently (even after deleting local identity cache),
        // while PC-RECEPTION continues connecting unaffected!
        let rev_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/keys/clients/{}/revoke HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Length: 0\r\n\r\n",
                pc1_key_id, srv.session_cookie
            ),
        );
        assert!(rev_resp.starts_with("HTTP/1.1 200 OK\r\n"), "rev={}", rev_resp);

        let out1_revoked = run_pc(fleet_exe.clone(), pc1_home.clone(), "PC-ACCOUNTING")
            .await
            .unwrap();
        assert!(!out1_revoked.status.success(), "Revoked PC-ACCOUNTING should be rejected");

        // Even on a second attempt after its local identity file was removed, machine_id blocks re-enrollment!
        let out1_reenroll = run_pc(fleet_exe.clone(), pc1_home.clone(), "PC-ACCOUNTING")
            .await
            .unwrap();
        assert!(!out1_reenroll.status.success(), "Revoked machine_id must not re-enroll");

        // PC-RECEPTION is completely unaffected.
        let out2_still_ok = run_pc(fleet_exe.clone(), pc2_home.clone(), "PC-RECEPTION")
            .await
            .unwrap();
        assert!(
            out2_still_ok.status.success(),
            "PC-RECEPTION should stay unaffected: stderr={}",
            String::from_utf8_lossy(&out2_still_ok.stderr)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_fleet_key_ttl_cap_and_revocation_preserve_enrolled_devices() {
        let srv = spawn_test_server("fleet_lifecycle").await;

        let grp_body = r#"{"name":"FleetLifecycle","permissions":["connect","heartbeat","inventory"]}"#;
        let grp_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/keys/groups HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.session_cookie,
                grp_body.len(),
                grp_body
            ),
        );
        assert!(grp_resp.starts_with("HTTP/1.1 201 Created\r\n"), "resp={}", grp_resp);
        let grp_json: serde_json::Value =
            serde_json::from_str(grp_resp.split_once("\r\n\r\n").unwrap().1).unwrap();
        let group_id = grp_json["group"]["id"].as_str().unwrap().to_string();

        // 0. Reject invalid max_enrollments = 0
        let bad_body = serde_json::json!({
            "group_id": group_id,
            "use_hostname": true,
            "max_enrollments": 0,
            "server_addr": srv.agent_addr.to_string(),
        })
        .to_string();
        let bad_resp = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/keys/clients/generate HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                srv.session_cookie,
                bad_body.len(),
                bad_body
            ),
        );
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"), "bad={}", bad_resp);

        let mint_fleet = |payload: serde_json::Value, filename: &str| -> (String, PathBuf) {
            let body = payload.to_string();
            let raw = send_raw_bytes(
                srv.http_addr,
                &format!(
                    "POST /api/keys/clients/generate HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    srv.session_cookie,
                    body.len(),
                    body
                ),
            );
            let h_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let headers = String::from_utf8_lossy(&raw[..h_end]);
            assert!(headers.starts_with("HTTP/1.1 200 OK"), "headers={}", headers);
            let key_id = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("X-Tether-Client-Key-Id") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .expect("X-Tether-Client-Key-Id header");
            let exe_path = srv.temp_dir.join(if cfg!(windows) {
                format!("{}.exe", filename)
            } else {
                filename.to_string()
            });
            fs::write(&exe_path, &raw[h_end + 4..]).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755));
            }
            (key_id, exe_path)
        };

        let run_pc = |exe: PathBuf, home: PathBuf, host: &'static str| {
            tokio::task::spawn_blocking(move || {
                ProcessCommand::new(&exe)
                    .arg("--once")
                    .env("COMPUTERNAME", host)
                    .env("HOSTNAME", host)
                    .env("LOCALAPPDATA", &home)
                    .env("APPDATA", &home)
                    .env("HOME", &home)
                    .output()
                    .expect("spawn fleet agent")
            })
        };

        // 1. Fleet key A: default TTL (24h) + max_enrollments = 1
        let (fleet_a_id, fleet_a_exe) = mint_fleet(
            serde_json::json!({
                "group_id": group_id,
                "use_hostname": true,
                "max_enrollments": 1,
                "label": "cap-test",
                "server_addr": srv.agent_addr.to_string(),
            }),
            "fleet_a",
        );

        // Fleet key B: Never expires (enrollment_ttl_hours = 0), unlimited cap
        let (fleet_b_id, fleet_b_exe) = mint_fleet(
            serde_json::json!({
                "group_id": group_id,
                "use_hostname": true,
                "enrollment_ttl_hours": 0,
                "label": "never-exp",
                "server_addr": srv.agent_addr.to_string(),
            }),
            "fleet_b",
        );

        // Fleet key C: 1h TTL for expiration test
        let (fleet_c_id, fleet_c_exe) = mint_fleet(
            serde_json::json!({
                "group_id": group_id,
                "use_hostname": true,
                "enrollment_ttl_hours": 1,
                "label": "ttl-test",
                "server_addr": srv.agent_addr.to_string(),
            }),
            "fleet_c",
        );

        // Verify /api/keys/clients exposes server_now_epoch, TTL defaults, and caps accurately
        let list0 = send_raw(
            srv.http_addr,
            &format!("GET /api/keys/clients HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n", srv.session_cookie),
        );
        let list0_json: serde_json::Value =
            serde_json::from_str(list0.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert!(list0_json["server_now_epoch"].as_u64().unwrap_or(0) > 1_700_000_000);
        let clients0 = list0_json["clients"].as_array().unwrap();
        let rec_a = clients0.iter().find(|c| c["id"] == fleet_a_id).unwrap();
        let created_a = rec_a["created_at"].as_u64().unwrap();
        let exp_a = rec_a["enrollment_expires_at"].as_u64().unwrap();
        assert_eq!(exp_a, created_a + 24 * 3600);
        assert_eq!(rec_a["max_enrollments"].as_u64(), Some(1));
        assert_eq!(rec_a["enrolled_count"].as_u64(), Some(0));

        let rec_b = clients0.iter().find(|c| c["id"] == fleet_b_id).unwrap();
        assert!(rec_b["enrollment_expires_at"].is_null(), "rec_b={}", rec_b);
        assert!(rec_b["max_enrollments"].is_null());

        // 2. Max enrollments cap enforcement: PC-ALPHA enrolls (1/1), PC-BETA is rejected!
        let alpha_home = srv.temp_dir.join("alpha_home");
        let beta_home = srv.temp_dir.join("beta_home");
        fs::create_dir_all(&alpha_home).unwrap();
        fs::create_dir_all(&beta_home).unwrap();

        let out_alpha = run_pc(fleet_a_exe.clone(), alpha_home.clone(), "PC-ALPHA")
            .await
            .unwrap();
        assert!(
            out_alpha.status.success(),
            "PC-ALPHA should enroll: stderr={}",
            String::from_utf8_lossy(&out_alpha.stderr)
        );

        let out_beta = run_pc(fleet_a_exe.clone(), beta_home.clone(), "PC-BETA")
            .await
            .unwrap();
        assert!(
            !out_beta.status.success(),
            "PC-BETA must be rejected once max_enrollments (1/1) is reached"
        );

        // Verify enrolled_count == 1 and PC-ALPHA stays connected cleanly
        let list1 = send_raw(
            srv.http_addr,
            &format!("GET /api/keys/clients HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n", srv.session_cookie),
        );
        let list1_json: serde_json::Value =
            serde_json::from_str(list1.split_once("\r\n\r\n").unwrap().1).unwrap();
        let rec_a_after = list1_json["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == fleet_a_id)
            .unwrap();
        assert_eq!(rec_a_after["enrolled_count"].as_u64(), Some(1));

        let out_alpha_again = run_pc(fleet_a_exe.clone(), alpha_home.clone(), "PC-ALPHA")
            .await
            .unwrap();
        assert!(out_alpha_again.status.success(), "PC-ALPHA should remain unaffected");

        // 3. Expired fleet key: enroll PC-GAMMA, expire fleet_c, reject PC-DELTA, verify PC-GAMMA unaffected!
        let gamma_home = srv.temp_dir.join("gamma_home");
        let delta_home = srv.temp_dir.join("delta_home");
        fs::create_dir_all(&gamma_home).unwrap();
        fs::create_dir_all(&delta_home).unwrap();

        let out_gamma = run_pc(fleet_c_exe.clone(), gamma_home.clone(), "PC-GAMMA")
            .await
            .unwrap();
        assert!(out_gamma.status.success(), "PC-GAMMA should enroll before expiry");

        assert!(srv
            .state
            .pki
            .write()
            .unwrap()
            .set_enrollment_expires_at_for_test(&fleet_c_id, Some(1)));

        let out_delta = run_pc(fleet_c_exe.clone(), delta_home.clone(), "PC-DELTA")
            .await
            .unwrap();
        assert!(
            !out_delta.status.success(),
            "PC-DELTA must be rejected after fleet key C expires"
        );

        let out_gamma_after_exp = run_pc(fleet_c_exe.clone(), gamma_home.clone(), "PC-GAMMA")
            .await
            .unwrap();
        assert!(
            out_gamma_after_exp.status.success(),
            "Already-enrolled PC-GAMMA must remain unaffected after fleet key expires: stderr={}",
            String::from_utf8_lossy(&out_gamma_after_exp.stderr)
        );

        // 4. Revoked fleet key: enroll PC-EPSILON, revoke fleet_b, reject PC-ZETA, verify PC-EPSILON unaffected!
        let eps_home = srv.temp_dir.join("eps_home");
        let zeta_home = srv.temp_dir.join("zeta_home");
        fs::create_dir_all(&eps_home).unwrap();
        fs::create_dir_all(&zeta_home).unwrap();

        let out_eps = run_pc(fleet_b_exe.clone(), eps_home.clone(), "PC-EPSILON")
            .await
            .unwrap();
        assert!(out_eps.status.success(), "PC-EPSILON should enroll before revocation");

        let rev_b = send_raw(
            srv.http_addr,
            &format!(
                "POST /api/keys/clients/{}/revoke HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Length: 0\r\n\r\n",
                fleet_b_id, srv.session_cookie
            ),
        );
        assert!(rev_b.starts_with("HTTP/1.1 200 OK\r\n"), "rev_b={}", rev_b);

        let out_zeta = run_pc(fleet_b_exe.clone(), zeta_home.clone(), "PC-ZETA")
            .await
            .unwrap();
        assert!(
            !out_zeta.status.success(),
            "PC-ZETA must be rejected after fleet key B is revoked"
        );

        let out_eps_after_rev = run_pc(fleet_b_exe.clone(), eps_home.clone(), "PC-EPSILON")
            .await
            .unwrap();
        assert!(
            out_eps_after_rev.status.success(),
            "Already-enrolled PC-EPSILON must remain unaffected after fleet key is revoked: stderr={}",
            String::from_utf8_lossy(&out_eps_after_rev.stderr)
        );

        // Final check: only the 3 legitimately enrolled computers exist in /api/devices
        let devs = send_raw(
            srv.http_addr,
            &format!("GET /api/devices HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n", srv.session_cookie),
        );
        let devs_json: serde_json::Value =
            serde_json::from_str(devs.split_once("\r\n\r\n").unwrap().1).unwrap();
        let names: Vec<&str> = devs_json["devices"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|d| d["name"].as_str())
            .collect();
        assert_eq!(names.len(), 3, "names={:?}", names);
        assert!(names.contains(&"PC-ALPHA"));
        assert!(names.contains(&"PC-GAMMA"));
        assert!(names.contains(&"PC-EPSILON"));
    }

    #[derive(Debug)]
    struct TestAcceptAnyServerCert;

    impl rustls::client::danger::ServerCertVerifier for TestAcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls_pki_types::CertificateDer<'_>,
            _intermediates: &[rustls_pki_types::CertificateDer<'_>],
            _server_name: &rustls_pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            #[allow(deprecated)]
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_alpn01_single_port_handshake_and_http01_redirect_coexistence() {
        let temp_dir = std::env::temp_dir().join(format!(
            "tether_acme_alpn_e2e_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();

        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https_listener.local_addr().unwrap();
        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();

        let master_key = Arc::new(MasterKey::load_or_create(&temp_dir).unwrap());
        let pki = Arc::new(RwLock::new(
            PkiStore::load_or_create(&temp_dir, Arc::clone(&master_key)).unwrap(),
        ));
        let auth = Arc::new(AuthManager::load_or_create(&temp_dir, Arc::clone(&master_key)).unwrap());
        let (admin_token, _) = auth
            .setup_admin("admin", "TestAdminPass123!", "127.0.0.1", None)
            .unwrap();
        let admin_cookie = format!("tether_session={}", admin_token);
        let audit = Arc::new(AuditLog::open(&temp_dir).unwrap());
        let templates = Arc::new(ClientTemplateRegistry::from_single(
            ClientTarget::host_default(),
            Arc::new(test_host_client_template().to_vec()),
        ));
        let sessions = Arc::new(ActiveSessions::with_data_dir(&temp_dir));
        let web_tls = ReloadableWebTls::load_or_generate_with_acme(
            &temp_dir,
            https_addr,
            None,
            None,
            true,
            None,
        )
        .unwrap();

        let challenges = Arc::new(AcmeChallengeStore::default());
        let acme_mgr = AcmeManager::new(
            temp_dir.clone(),
            AcmePersistedConfig::default(),
            443,
            true,
            Some(redir_addr.port()),
            false,
            Arc::clone(&challenges),
            Arc::clone(&web_tls),
            Arc::clone(&audit),
        );

        let runtime_cfg = ServerRuntimeConfig {
            bind_addr: https_addr.to_string(),
            agent_bind_addr: "none".to_string(),
            http_redirect_port: Some(redir_addr.port()),
            data_dir: temp_dir.clone(),
            no_tls: false,
            tls_cert: None,
            tls_key: None,
            client_templates_dir: None,
        };
        let state = Arc::new(
            AppState::new(
                https_addr.to_string(),
                https_addr.to_string(),
                true,
                Some(Arc::clone(&web_tls)),
                runtime_cfg,
                &temp_dir,
                pki,
                sessions,
                templates,
                auth,
                audit,
            )
            .with_acme(Some(Arc::clone(&acme_mgr))),
        );

        let run_tls = Arc::clone(&web_tls);
        let run_state = Arc::clone(&state);
        tokio::spawn(async move {
            run_server(https_listener, Some(run_tls), run_state).await;
        });

        let redir_chal = Arc::clone(&challenges);
        tokio::spawn(async move {
            run_http_redirect_server(
                redir_listener,
                https_addr.port(),
                https_addr.to_string(),
                Some(redir_chal),
            )
            .await;
        });

        // 1. Register an RFC 8738 IP TLS-ALPN-01 challenge for 107.174.158.3
        let target_ip = "107.174.158.3";
        let sni_arpa = acme::tls_alpn_sni_for_target(target_ip);
        let alpn_cfg = acme::build_tls_alpn01_server_config(target_ip, "tok_xyz.thumb_123").unwrap();
        challenges.insert_tls_alpn(sni_arpa.clone(), alpn_cfg);

        // Connect with ALPN = "acme-tls/1" and reverse-arpa SNI
        #[allow(deprecated)]
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestAcceptAnyServerCert))
        .with_no_client_auth();
        client_cfg.alpn_protocols = vec![ACME_TLS_ALPN_PROTO.to_vec()];

        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(https_addr).await.unwrap();
        let sni = rustls_pki_types::ServerName::try_from(sni_arpa.clone()).unwrap();
        let tls_stream = connector.connect(sni, tcp).await.unwrap();
        let (_, conn) = tls_stream.get_ref();
        assert_eq!(conn.alpn_protocol(), Some(ACME_TLS_ALPN_PROTO));
        let peer_certs = conn.peer_certificates().expect("peer validation cert");
        assert_eq!(peer_certs.len(), 1);
        // OID 1.3.6.1.5.5.7.1.31 (id-pe-acmeIdentifier) DER encoding: 06 08 2b 06 01 05 05 07 01 1f
        let acme_oid_der: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
        assert!(
            peer_certs[0]
                .as_ref()
                .windows(acme_oid_der.len())
                .any(|w| w == acme_oid_der),
            "TLS-ALPN-01 cert must contain id-pe-acmeIdentifier OID"
        );
        drop(tls_stream);
        challenges.remove_tls_alpn(&sni_arpa);

        // 2. HTTP redirect port answers ACME HTTP-01 challenges AND still 301-redirects normal requests
        challenges.insert("tok_http01".to_string(), "tok_http01.thumb_123".to_string());
        let chal_resp = send_raw(
            redir_addr,
            "GET /.well-known/acme-challenge/tok_http01 HTTP/1.1\r\nHost: 107.174.158.3\r\n\r\n",
        );
        assert!(chal_resp.starts_with("HTTP/1.1 200 OK\r\n"), "chal_resp={}", chal_resp);
        assert!(chal_resp.ends_with("tok_http01.thumb_123"), "chal_resp={}", chal_resp);

        let normal_redir = send_raw(
            redir_addr,
            "GET /dashboard HTTP/1.1\r\nHost: 107.174.158.3\r\n\r\n",
        );
        assert!(
            normal_redir.starts_with("HTTP/1.1 301 Moved Permanently\r\n"),
            "normal_redir={}",
            normal_redir
        );

        // 3. Normal HTTPS API still works on the same listener, and ACME config endpoints persist & validate
        #[allow(deprecated)]
        let https_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestAcceptAnyServerCert))
        .with_no_client_auth();
        let https_conn = tokio_rustls::TlsConnector::from(Arc::new(https_client_cfg));

        async fn https_req(
            conn: &tokio_rustls::TlsConnector,
            addr: SocketAddr,
            raw_req: &str,
        ) -> String {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let sni = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
            let mut stream = conn.connect(sni, tcp).await.unwrap();
            stream.write_all(raw_req.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            let mut out = Vec::new();
            let _ = time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
            String::from_utf8_lossy(&out).into_owned()
        }

        let status_resp = https_req(
            &https_conn,
            https_addr,
            &format!("GET /api/tls/status HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nConnection: close\r\n\r\n", admin_cookie),
        )
        .await;
        assert!(status_resp.starts_with("HTTP/1.1 200 OK\r\n"), "status_resp={}", status_resp);
        let st_json: serde_json::Value =
            serde_json::from_str(status_resp.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert!(st_json["not_after_epoch"].as_u64().unwrap_or(0) > 1_700_000_000);
        assert_eq!(st_json["acme"]["enabled"].as_bool(), Some(true));
        assert_eq!(st_json["acme"]["tls_alpn01_ready"].as_bool(), Some(true));

        // Reject private IP in /api/tls/acme/config
        let bad_body = r#"{"enabled":true,"domain":"192.168.1.5","email":"","staging":false}"#;
        let bad_resp = https_req(
            &https_conn,
            https_addr,
            &format!(
                "POST /api/tls/acme/config HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                admin_cookie, bad_body.len(), bad_body
            ),
        )
        .await;
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"), "bad_resp={}", bad_resp);

        // Save valid domain config and confirm persistence to acme_config.json
        let ok_body = r#"{"enabled":true,"domain":"tether.example.com","email":"ops@example.com","staging":true}"#;
        let ok_resp = https_req(
            &https_conn,
            https_addr,
            &format!(
                "POST /api/tls/acme/config HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                admin_cookie, ok_body.len(), ok_body
            ),
        )
        .await;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"), "ok_resp={}", ok_resp);
        let persisted = AcmePersistedConfig::load_or_default(&temp_dir);
        assert_eq!(persisted.domain, "tether.example.com");
        assert_eq!(persisted.email, "ops@example.com");
        assert!(persisted.staging);

        // Manual PEM upload pauses automatic Let's Encrypt so custom certs aren't overwritten
        let (up_cert, up_key) = web_tls::generate_self_signed_web_cert(https_addr.ip()).unwrap();
        let up_body = serde_json::json!({ "cert_pem": up_cert, "key_pem": up_key }).to_string();
        let up_resp = https_req(
            &https_conn,
            https_addr,
            &format!(
                "POST /api/tls/upload HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                admin_cookie, up_body.len(), up_body
            ),
        )
        .await;
        assert!(up_resp.starts_with("HTTP/1.1 200 OK\r\n"), "up_resp={}", up_resp);
        assert!(!acme_mgr.status_view().enabled);
        assert!(!AcmePersistedConfig::load_or_default(&temp_dir).enabled);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
