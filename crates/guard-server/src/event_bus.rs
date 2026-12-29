use guard_policy::{LockdownAction, Severity};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Canonical Phase 7 domain events persisted to SQLite BEFORE being broadcast on `EventBus`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum DomainEventKind {
    AlertTriggered,
    BudgetExpired,
    BonusRequested,
    ChoreSubmitted,
    InstallBlocked,
    UsbBlocked,
    TamperDetected,
    ClientOffline,
    KidFlagged,
    UnassignedAccountDetected,
}

impl DomainEventKind {
    /// Canonical string name stored in SQLite `events_alerts.event_kind` and sent over WebSocket/SSE.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AlertTriggered => "AlertTriggered",
            Self::BudgetExpired => "BudgetExpired",
            Self::BonusRequested => "BonusRequested",
            Self::ChoreSubmitted => "ChoreSubmitted",
            Self::InstallBlocked => "InstallBlocked",
            Self::UsbBlocked => "UsbBlocked",
            Self::TamperDetected => "TamperDetected",
            Self::ClientOffline => "ClientOffline",
            Self::KidFlagged => "KidFlagged",
            Self::UnassignedAccountDetected => "UnassignedAccountDetected",
        }
    }

    /// Default severity applied when an incoming event does not explicitly carry a severity field.
    pub fn default_severity(&self) -> Severity {
        match self {
            Self::AlertTriggered => Severity::High,
            Self::BudgetExpired => Severity::Low,
            Self::BonusRequested => Severity::Low,
            Self::ChoreSubmitted => Severity::Low,
            Self::InstallBlocked => Severity::Medium,
            Self::UsbBlocked => Severity::Medium,
            Self::TamperDetected => Severity::High,
            Self::ClientOffline => Severity::High,
            Self::KidFlagged => Severity::High,
            Self::UnassignedAccountDetected => Severity::Medium,
        }
    }

    /// Map an agent outbox `event_kind` string to its canonical `DomainEventKind` when applicable.
    pub fn from_outbox_kind(raw: &str) -> Option<Self> {
        match raw.trim() {
            "Alert" | "AlertTriggered" => Some(Self::AlertTriggered),
            "BudgetExpired" | "SessionLocked" => Some(Self::BudgetExpired),
            "BonusRequested" => Some(Self::BonusRequested),
            "ChoreSubmitted" | "ChoreCompleted" => Some(Self::ChoreSubmitted),
            "InstallBlocked" => Some(Self::InstallBlocked),
            "UsbBlocked" => Some(Self::UsbBlocked),
            "TamperDetected"
            | "ClockDriftTamper"
            | "TamperAttempt"
            | "RollbackOccurred"
            | "VpnInterfaceDetected"
            | "SafeModeBoot"
            | "UnexplainedAgentGap"
            | "VmWslEvasion" => Some(Self::TamperDetected),
            "ClientOffline" => Some(Self::ClientOffline),
            "KidFlagged" => Some(Self::KidFlagged),
            "UnassignedAccountDetected" | "UnassignedAccountDiscovered" => {
                Some(Self::UnassignedAccountDetected)
            }
            _ => None,
        }
    }

    /// All 10 canonical Phase 7 event kinds.
    pub const ALL: [DomainEventKind; 10] = [
        Self::AlertTriggered,
        Self::BudgetExpired,
        Self::BonusRequested,
        Self::ChoreSubmitted,
        Self::InstallBlocked,
        Self::UsbBlocked,
        Self::TamperDetected,
        Self::ClientOffline,
        Self::KidFlagged,
        Self::UnassignedAccountDetected,
    ];
}

/// Real-time control-plane events fanned out to Web UI SSE, WebSocket clients, and `NotificationSink`s.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    AlertRaised {
        id: i64,
        machine_id: String,
        profile_id: Option<String>,
        event_kind: String,
        severity: Severity,
        rule_id: Option<String>,
        alert_id: Option<String>,
        summary: String,
        created_at: u64,
    },
    SnapshotStored {
        alert_id: String,
        machine_id: String,
        profile_id: Option<String>,
        rule_id: String,
        width: u32,
        height: u32,
        created_at: u64,
    },
    MachineStatusChanged {
        machine_id: String,
        online: bool,
        agent_version: String,
        active_revision_id: Option<String>,
        last_seen_epoch: u64,
    },
    PolicyUpdated {
        revision_id: String,
        updated_by: String,
    },
    RulesUpdated {
        updated_by: String,
        rule_count: usize,
    },
    AccountDiscovered {
        machine_id: String,
        sid: String,
        username: String,
        profile_id: Option<String>,
    },
    AuditEntryAdded {
        seq: i64,
        actor_name: String,
        action: String,
        target: String,
        ts_epoch: u64,
    },
    KidTelemetryUpdated {
        machine_id: String,
        updated_at: u64,
    },
    ApprovalResolved {
        id: i64,
        decision: String,
        actor_name: String,
    },
    LockdownStatusUpdated {
        machine_id: String,
        request_id: String,
        action: LockdownAction,
        ok: bool,
        compliant: Option<bool>,
        summary: String,
        executed_at_epoch: u64,
    },
    AgentUpdateStatus {
        machine_id: String,
        version: Option<String>,
        stage: String,
        ok: bool,
        detail: String,
        updated_at: u64,
    },
}

/// Broadcast event hub inside `guard-server`.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<ServerEvent>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(64));
        Self { tx }
    }

    pub fn publish(&self, event: ServerEvent) {
        let _ = self.tx.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ServerEvent> {
        self.tx.subscribe()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(512)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_domain_events_cover_all_ten_variants() {
        assert_eq!(DomainEventKind::ALL.len(), 10);
        for kind in DomainEventKind::ALL {
            assert_eq!(DomainEventKind::from_outbox_kind(kind.as_str()), Some(kind));
        }
        assert_eq!(
            DomainEventKind::from_outbox_kind("ClockDriftTamper"),
            Some(DomainEventKind::TamperDetected)
        );
        assert_eq!(
            DomainEventKind::from_outbox_kind("UnassignedAccountDiscovered"),
            Some(DomainEventKind::UnassignedAccountDetected)
        );
    }
}
