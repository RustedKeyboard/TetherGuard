use thiserror::Error;

/// Unified error type for `guard-policy` parsing, validation, signing, scanning, and TOTP verification.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("Failed to parse policy JSON: {0}")]
    JsonParse(#[from] serde_json::Error),

    #[error("Failed to parse rules TOML: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("Unsupported {kind} schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion {
        kind: &'static str,
        found: u32,
        expected: u32,
    },

    #[error("Policy safety invariant violated: defaults.exempt_admin_accounts must be true")]
    AdminExemptionDisabled,

    #[error("Validation error in {field}: {reason}")]
    Validation { field: String, reason: String },

    #[error("Cannot bind exempt administrator or system account '{sid}': {reason}")]
    ExemptAccountBindingRefused { sid: String, reason: String },

    #[error("Invalid date '{value}': {reason}")]
    InvalidDate { value: String, reason: String },

    #[error("Invalid time '{value}': {reason}")]
    InvalidTime { value: String, reason: String },

    #[error("Invalid weekday '{value}'")]
    InvalidWeekday { value: String },

    #[error("Invalid recurrence rule '{value}': {reason}")]
    InvalidRecurrenceRule { value: String, reason: String },

    #[error("Invalid regex in rule '{rule_id}' ('{pattern}'): {source}")]
    InvalidRegex {
        rule_id: String,
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("Invalid Ed25519 signature or AllowInstalls token: {0}")]
    TokenVerification(String),

    #[error("TOTP error: {0}")]
    Totp(String),
}
