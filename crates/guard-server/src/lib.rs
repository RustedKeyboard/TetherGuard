pub mod actions;
pub mod adapters;
pub mod api;
pub mod auth;
pub mod bundled_assets;
pub mod config;
pub mod digest;
pub mod error;
pub mod event_bus;
pub mod persistence;
pub mod state;
pub mod storage;
pub mod templates;
pub mod tunnel_server;

use crate::adapters::AdapterManager;
use crate::api::build_router;
use crate::auth::now_unix_epoch;
use crate::config::ServerConfig;
use crate::error::ServerError;
use crate::persistence::{NativeServerPersistence, ServerPersistenceBackend, ServerRuntimeSpec};
use crate::state::AppState;
use crate::tunnel_server::{run_offline_watchdog, run_tunnel_listener};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Handle to a running `guard-server` instance (HTTP + mTLS tunnel + background tasks).
pub struct RunningServer {
    pub http_addr: SocketAddr,
    pub tunnel_addr: SocketAddr,
    pub state: AppState,
    pub shutdown: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningServer {
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

/// Start all self-contained `guard-server` listeners and background loops (plus any explicitly enabled optional adapters).
pub async fn start_server(
    config: ServerConfig,
    data_dir: PathBuf,
) -> Result<RunningServer, ServerError> {
    let runtime_spec = ServerRuntimeSpec::from_defaults(
        data_dir.clone(),
        config.server.http_bind.clone(),
        config.tunnel.bind_addr.clone(),
    );
    start_server_with_options(
        config,
        data_dir,
        runtime_spec,
        Arc::new(NativeServerPersistence),
    )
    .await
}

/// Start `guard-server` with an explicit `ServerRuntimeSpec` and `ServerPersistenceBackend`
/// (used by the CLI binary and persistence integration tests).
pub async fn start_server_with_options(
    config: ServerConfig,
    data_dir: PathBuf,
    runtime_spec: ServerRuntimeSpec,
    persistence: Arc<dyn ServerPersistenceBackend>,
) -> Result<RunningServer, ServerError> {
    let state = AppState::bootstrap_with_options(config, data_dir, runtime_spec, persistence)?;
    let http_listener = TcpListener::bind(&state.config.server.http_bind).await?;
    let http_addr = http_listener.local_addr()?;

    let tunnel_listener = TcpListener::bind(&state.config.tunnel.bind_addr).await?;
    let tunnel_addr = tunnel_listener.local_addr()?;

    let shutdown = CancellationToken::new();
    let mut tasks = Vec::new();

    // 1. Axum HTTP API + Embedded Web UI
    let router = build_router(state.clone());
    let http_sd = shutdown.child_token();
    tasks.push(tokio::spawn(async move {
        let server = axum::serve(
            http_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            http_sd.cancelled().await;
        });
        if let Err(e) = server.await {
            tracing::error!(error = %e, "HTTP server exited with error");
        }
    }));

    // 2. mTLS 1.3 Reverse-Tunnel Listener
    let tunnel_state = state.clone();
    let tunnel_sd = shutdown.child_token();
    tasks.push(tokio::spawn(async move {
        run_tunnel_listener(tunnel_listener, tunnel_state, tunnel_sd).await;
    }));

    // 3. Offline Watchdog
    let wd_state = state.clone();
    let wd_sd = shutdown.child_token();
    tasks.push(tokio::spawn(async move {
        run_offline_watchdog(wd_state, wd_sd).await;
    }));

    // 4. Retention Pruner Loop
    let prune_state = state.clone();
    let prune_sd = shutdown.child_token();
    tasks.push(tokio::spawn(async move {
        let hours = prune_state
            .config
            .storage
            .retention
            .prune_interval_hours
            .max(1);
        let mut ticker = tokio::time::interval(Duration::from_secs(hours * 3600));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = prune_sd.cancelled() => break,
                _ = ticker.tick() => {
                    match prune_state.store.prune_expired(
                        now_unix_epoch(),
                        &prune_state.config.storage.retention,
                    ) {
                        Ok(rep) => {
                            if rep.events_deleted > 0 || rep.snapshots_deleted > 0 || rep.audit_deleted > 0 {
                                tracing::info!(?rep, "Retention pruner completed");
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "Retention pruner failed"),
                    }
                }
            }
        }
    }));

    // 5. Registered Mobile Device Push Loop (zero outbound calls unless a device registered a token)
    let dev_store = state.store.clone();
    let dev_bus = state.event_bus.clone();
    let dev_sd = shutdown.child_token();
    tasks.push(tokio::spawn(async move {
        crate::adapters::push::run_registered_device_push_loop(dev_store, dev_bus, dev_sd).await;
    }));

    // 6. Weekly Family Digest Scheduler (100% self-contained; checks hourly, dispatches every 7 days)
    let digest_state = state.clone();
    let digest_sd = shutdown.child_token();
    tasks.push(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(3600));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate tick so server startup never fires a digest synchronously before setup.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = digest_sd.cancelled() => break,
                _ = ticker.tick() => {
                    let now = now_unix_epoch();
                    let due = match digest_state.store.get_last_weekly_digest_epoch() {
                        Ok(Some(last)) => now.saturating_sub(last) >= crate::digest::WEEKLY_DIGEST_INTERVAL_SECS,
                        Ok(None) => false,
                        Err(_) => false,
                    };
                    if due {
                        if let Err(e) = crate::digest::dispatch_weekly_digest(&digest_state, now, 7) {
                            tracing::warn!(error = %e, "Scheduled Weekly Family Digest dispatch failed");
                        }
                    }
                }
            }
        }
    }));

    // 7. Optional External Adapters (strictly disabled unless `enabled = true` in config)
    tasks.extend(AdapterManager::spawn_enabled(
        state.clone(),
        shutdown.child_token(),
    ));

    Ok(RunningServer {
        http_addr,
        tunnel_addr,
        state,
        shutdown,
        tasks,
    })
}
