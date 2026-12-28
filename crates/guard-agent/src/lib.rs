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
pub mod helper_supervisor;
pub mod lockdown;
pub mod persistence;
pub mod platform;
pub mod remote_session;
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
pub use helper_supervisor::{
    HelperSpawner, HelperSupervisor, NativeHelperSpawner, SupervisedHelperHandle, SupervisorEvent,
};
pub use lockdown::{
    sanitize_extension_ids, sanitize_ip_list, sanitize_kid_accounts, sanitize_server_host,
    truncate_output_excerpt, LockdownRequestContext, LockdownRunner, MockLockdownRunner,
    NativeLockdownRunner, EMBEDDED_LOCKDOWN_SCRIPT,
};
pub use persistence::{
    agent_persistence_status, build_linux_agent_systemd_unit, build_macos_agent_plist,
    build_windows_user_agent_task_xml, cleanup_legacy_helper_task, detach_console_if_windows,
    ensure_auto_persistence_on_launch, install_agent_persistence, uninstall_agent_persistence,
    AgentInstallOutcome, AgentPersistenceStatus, AutoPersistAction,
};
pub use platform::{
    compute_file_sha256_streaming, current_local_datetime, is_vpn_or_tunnel_interface_name,
    ActiveSession, DownloadedFileInfo, HostBootInfo, HostPlatform, MockHostPlatform, MockHostState,
    NetworkInterfaceInfo, RunningProcess,
};
#[cfg(target_os = "windows")]
pub use platform::windows::NativeHostPlatform;
#[cfg(target_os = "linux")]
pub use platform::linux::NativeHostPlatform;
#[cfg(target_os = "macos")]
pub use platform::macos::NativeHostPlatform;
pub use storage::{AgentStore, OutboxEvent, RollbackSnapshot};
pub use tunnel_client::{
    connect_mtls_with_cached_fallback, dispatch_server_command, extract_raw_stamped_trailer,
    is_ip_literal_endpoint, load_stamped_client_config, load_tunnel_client_config,
    persist_stamped_trailer_to_data_dir, run_stamped_tunnel_loop, run_tunnel_loop,
    run_tunnel_loop_with_runner, split_host_port, warm_server_ip_cache, GuardAgentEvent,
    GuardServerCommand,
};
pub use updater::{
    cleanup_stale_update_backups, verify_and_apply_signed_update,
    verify_update_target_matches_host, PendingChunkedUpdate, UpdateApplyResult, MAX_UPDATE_BYTES,
};
