use crate::rules::Severity;
use crate::schema::{ChoreDefinition, UiaProbeConfig};
use serde::{Deserialize, Serialize};

/// Default Windows Named Pipe path shared by `guard-agent` (Session 0 server)
/// and `guard-helper` (user-session tray client).
pub const DEFAULT_HELPER_PIPE_NAME: &str = r"\\.\pipe\TetherGuardHelperV1";

/// Maximum single JSON-line IPC frame size (1 MiB) — accommodates alert-triggered
/// downscaled JPEG snapshots transmitted in-band while bounding memory usage.
pub const MAX_IPC_LINE_BYTES: usize = 1024 * 1024;

/// Maximum base64-encoded snapshot size accepted by `guard-agent` (700 KiB encoded ≈ 525 KiB raw JPEG).
pub const MAX_SNAPSHOT_BASE64_BYTES: usize = 700 * 1024;

/// Messages sent from the user-session `guard-helper` to the `LocalSystem` `guard-agent`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperToAgent {
    Hello {
        helper_version: String,
    },
    ActivityReport {
        active_window_title: String,
        active_process_name: String,
        idle_secs: u64,
        audio_playing: bool,
    },
    UiaTextSample {
        process_name: String,
        window_title: String,
        text: String,
    },
    OfflineTotpUnlockRequest {
        code: String,
        duration_minutes: u32,
    },
    ChoreCompletedRequest {
        chore_id: String,
    },
    SnapshotCaptured {
        alert_id: String,
        rule_id: String,
        jpeg_base64: String,
        width: u32,
        height: u32,
    },
    BonusTimeRequest {
        requested_minutes: u32,
        #[serde(default)]
        reason: String,
    },
    FlagToParent {
        #[serde(default)]
        note: String,
        #[serde(default)]
        jpeg_base64: Option<String>,
        #[serde(default)]
        width: u32,
        #[serde(default)]
        height: u32,
    },
    StatusRequest,
}

/// Messages pushed from `guard-agent` back to `guard-helper`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToHelper {
    StatusUpdate {
        profile_id: Option<String>,
        display_name: String,
        remaining_minutes: u32,
        curfew_active: bool,
        homework_mode_active: bool,
        trust_mode: bool,
        transparency_banner_required: bool,
        #[serde(default)]
        uia_probe: Option<UiaProbeConfig>,
        #[serde(default)]
        chores: Vec<ChoreDefinition>,
    },
    ToastNotification {
        title: String,
        body: String,
        severity: Severity,
    },
    UnlockResult {
        granted: bool,
        expires_at_epoch: Option<u64>,
        message: String,
    },
    ChoreResult {
        granted: bool,
        reward_minutes: u32,
        message: String,
    },
    SnapshotTrigger {
        alert_id: String,
        rule_id: String,
        reason: String,
    },
    RequestResult {
        ok: bool,
        message: String,
    },
    Error {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_status_update_is_backwards_compatible_without_optional_fields() {
        let legacy = r#"{"type":"status_update","profile_id":"kid_younger","display_name":"Younger Kid","remaining_minutes":45,"curfew_active":false,"homework_mode_active":false,"trust_mode":false,"transparency_banner_required":true}"#;
        let parsed: AgentToHelper = serde_json::from_str(legacy).expect("parse legacy status");
        match parsed {
            AgentToHelper::StatusUpdate {
                profile_id,
                uia_probe,
                chores,
                ..
            } => {
                assert_eq!(profile_id.as_deref(), Some("kid_younger"));
                assert!(uia_probe.is_none());
                assert!(chores.is_empty());
            }
            other => panic!("unexpected variant: {:?}", other),
        }
    }

    #[test]
    fn snapshot_captured_round_trips() {
        let msg = HelperToAgent::SnapshotCaptured {
            alert_id: "alert-1".to_string(),
            rule_id: "safety_self_harm".to_string(),
            jpeg_base64: "/9j/4AAQSkZJRg==".to_string(),
            width: 1280,
            height: 720,
        };
        let wire = serde_json::to_string(&msg).expect("serialize");
        let parsed: HelperToAgent = serde_json::from_str(&wire).expect("deserialize");
        assert_eq!(parsed, msg);
    }
}
