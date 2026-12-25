use thiserror::Error;

#[derive(Debug, Error)]
pub enum HelperError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("IPC protocol error: {0}")]
    Ipc(String),

    #[error("Snapshot capture error: {0}")]
    Capture(String),

    #[error("Platform error: {0}")]
    Platform(String),

    #[error("UI error: {0}")]
    Ui(String),

    #[error("Configuration error: {0}")]
    Config(String),
}
