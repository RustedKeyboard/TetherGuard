use thiserror::Error;

/// Unified error type for `guard-agent` configuration, storage, DNS proxy, IPC, enforcement, and tunnel operations.
#[derive(Debug, Error)]
pub enum AgentError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("Policy error: {0}")]
    Policy(#[from] guard_policy::PolicyError),

    #[error("Crypto/envelope error: {0}")]
    Crypto(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Platform operation error: {0}")]
    Platform(String),

    #[error("DNS proxy error: {0}")]
    Dns(String),

    #[error("Helper IPC error: {0}")]
    Ipc(String),

    #[error("Tunnel error: {0}")]
    Tunnel(String),
}
