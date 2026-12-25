//! `guard-agent`: Self-contained cross-platform parental control agent.
//!
//! Coordinates automatic OS account discovery & Administrator/root exemption, encrypted offline
//! SQLite storage (`tether-core::MasterKey`), embedded `hickory-server` DoH/DoT DNS proxy,
//! process/install/curfew/budget enforcement, local IPC with `guard-helper`, and
//! mTLS 1.3 reverse-tunnel communication with `guard-server`.

pub mod config;
pub mod dns_proxy;
pub mod enforcer;
pub mod error;
pub mod helper_ipc;
pub mod platform;
pub mod storage;
pub mod tunnel_client;
pub mod updater;

pub use config::{
    AgentConfig, DnsProxyConfig, DnsSinkholeMode, TunnelSettings, UpstreamDnsProtocol,
    DEFAULT_HELPER_PIPE_NAME, DEFAULT_SERVICE_NAME,
};
pub use dns_proxy::{
    DnsFailsafeGuard, DnsProxyEvent, DnsRuntimeState, GuardDnsHandler, HickoryUpstreamResolver,
    LocalClockFn, MockUpstreamResolver, RunningDnsProxy, UpstreamResolver,
};
pub use enforcer::{EnforcementEngine, SessionActivity, TickReport};
pub use error::AgentError;
pub use helper_ipc::{
    read_ipc_message, serve_ipc_stream, write_ipc_message, AgentToHelper, HelperToAgent,
    VerifiedIpcPeer, MAX_IPC_LINE_BYTES,
};
pub use platform::{
    compute_file_sha256_streaming, current_local_datetime, ActiveSession, HostPlatform,
    MockHostPlatform, MockHostState, RunningProcess,
};
#[cfg(target_os = "windows")]
pub use platform::windows::NativeHostPlatform;
#[cfg(target_os = "linux")]
pub use platform::linux::NativeHostPlatform;
#[cfg(target_os = "macos")]
pub use platform::macos::NativeHostPlatform;
pub use storage::{AgentStore, OutboxEvent, RollbackSnapshot};
pub use tunnel_client::{
    dispatch_server_command, extract_raw_stamped_trailer, load_tunnel_client_config,
    persist_stamped_trailer_to_data_dir, run_tunnel_loop, GuardAgentEvent, GuardServerCommand,
};
pub use updater::{verify_and_apply_signed_update, UpdateApplyResult};
