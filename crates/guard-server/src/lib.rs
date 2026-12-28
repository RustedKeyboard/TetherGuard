pub mod acme;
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
pub mod strict_de;
pub mod templates;
pub mod tunnel_server;
pub mod web_tls;

use crate::acme::{AcmeChallengeStore, AcmeManager, AcmePersistedConfig, ACME_TLS_ALPN_PROTO};
use crate::adapters::AdapterManager;
use crate::api::build_router;
use crate::auth::now_unix_epoch;
use crate::config::{is_dedicated_tunnel_disabled, ServerConfig};
use crate::error::ServerError;
use crate::persistence::{NativeServerPersistence, ServerPersistenceBackend, ServerRuntimeSpec};
use crate::state::AppState;
use crate::tunnel_server::{
    handle_inspected_tunnel, run_offline_watchdog, run_tunnel_listener,
};
use crate::web_tls::ReloadableWebTls;
use axum::extract::ConnectInfo;
use axum::Router;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rustls::server::Acceptor;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tether_core::{parse_group_id_from_sni, HandshakeRateLimiter, InspectedClientHello};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time;
use tokio_rustls::LazyConfigAcceptor;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const MAX_CONCURRENT_WEB_CONNECTIONS: usize = 256;
const MAX_REDIRECT_HEADER_BYTES: usize = 16 * 1024;

/// Handle to a running `guard-server` instance (HTTPS/HTTP + mTLS tunnel + ACME + background tasks).
pub struct RunningServer {
    pub http_addr: SocketAddr,
    pub tunnel_addr: SocketAddr,
    pub dedicated_tunnel_listener: bool,
    pub tls_enabled: bool,
    pub http_redirect_addr: Option<SocketAddr>,
    pub state: AppState,
    pub shutdown: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningServer {
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        for mut task in self.tasks {
            tokio::select! {
                _ = &mut task => {}
                _ = tokio::time::sleep(Duration::from_secs(3)) => {
                    task.abort();
                    let _ = task.await;
                }
            }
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
    let base_state = AppState::bootstrap_with_options(config, data_dir, runtime_spec, persistence)?;
    let http_listener = TcpListener::bind(&base_state.config.server.http_bind).await?;
    let http_addr = http_listener.local_addr()?;

    let dedicated_tunnel_listener_opt =
        if is_dedicated_tunnel_disabled(&base_state.config.tunnel.bind_addr) {
            None
        } else {
            Some(TcpListener::bind(&base_state.config.tunnel.bind_addr).await?)
        };
    let dedicated_tunnel_listener = dedicated_tunnel_listener_opt.is_some();
    let tunnel_addr = match &dedicated_tunnel_listener_opt {
        Some(l) => l.local_addr()?,
        None => http_addr,
    };

    let shutdown = CancellationToken::new();
    let mut tasks = Vec::new();
    let tls_enabled = base_state.config.server.tls.enabled;
    let mut http_redirect_addr: Option<SocketAddr> = None;

    let state = if tls_enabled {
        let tls_cfg = &base_state.config.server.tls;
        let custom_cli_tls = tls_cfg.cert_path.is_some() || tls_cfg.key_path.is_some();
        let mut acme_cfg = AcmePersistedConfig::load_or_default(&base_state.data_dir);
        if !tls_cfg.auto_acme {
            acme_cfg.enabled = false;
        }
        if let Some(ref domain) = tls_cfg.acme_domain {
            acme_cfg.enabled = true;
            acme_cfg.domain = domain.clone();
        }
        if let Some(ref email) = tls_cfg.acme_email {
            acme_cfg.email = email.clone();
        }
        if tls_cfg.acme_http_port != 80 {
            acme_cfg.http_port = tls_cfg.acme_http_port;
        }
        if tls_cfg.acme_staging {
            acme_cfg.staging = true;
        }
        acme_cfg.sanitize();

        let acme_boot_active = !custom_cli_tls && acme_cfg.enabled;
        let acme_target_hint = if !acme_cfg.domain.is_empty() {
            Some(acme_cfg.domain.as_str())
        } else {
            acme_cfg.last_target.as_deref()
        };

        let web_tls = ReloadableWebTls::load_or_generate_with_acme(
            &base_state.data_dir,
            http_addr,
            tls_cfg.cert_path.as_ref(),
            tls_cfg.key_path.as_ref(),
            acme_boot_active,
            acme_target_hint,
        )
        .map_err(ServerError::Config)?;

        let acme_challenges = Arc::new(AcmeChallengeStore::default());

        // Optional plain HTTP -> HTTPS 301 redirect listener (also answers ACME HTTP-01 challenges).
        if let Some(redir_port) = tls_cfg.http_redirect_port {
            if redir_port != http_addr.port() {
                let redir_bind = SocketAddr::new(http_addr.ip(), redir_port);
                let redir_listener = TcpListener::bind(redir_bind).await?;
                let bound = redir_listener.local_addr()?;
                http_redirect_addr = Some(bound);
                let https_port = http_addr.port();
                let fallback_addr = http_addr.to_string();
                let chal_for_redir = Arc::clone(&acme_challenges);
                let redir_sd = shutdown.child_token();
                tasks.push(tokio::spawn(async move {
                    run_http_redirect_server(
                        redir_listener,
                        https_port,
                        fallback_addr,
                        Some(chal_for_redir),
                        redir_sd,
                    )
                    .await;
                }));
            }
        }

        let audit_state = base_state.clone();
        let audit_hook: crate::acme::AcmeAuditHook = Arc::new(move |action, target, detail| {
            let _ = audit_state.record_audit(
                "acme",
                "Let's Encrypt ACME",
                action,
                target,
                json!({ "detail": detail }),
            );
        });

        let acme_manager = AcmeManager::new(
            base_state.data_dir.clone(),
            acme_cfg,
            http_addr.port(),
            http_addr.ip().is_loopback(),
            http_redirect_addr.map(|a| a.port()),
            custom_cli_tls,
            Arc::clone(&acme_challenges),
            Arc::clone(&web_tls),
            audit_hook,
        );
        tasks.push(acme_manager.spawn_background_loop(shutdown.child_token()));

        base_state.with_tls(Some(web_tls), Some(acme_manager))
    } else {
        base_state
    };

    // 1. Axum Web UI + /api/v1/* Listener (HTTPS with ALPN/SNI multiplexing by default, or plain HTTP with --no-tls)
    let router = build_router(state.clone());
    let http_sd = shutdown.child_token();
    if let Some(web_tls) = state.web_tls.clone() {
        let https_state = state.clone();
        tasks.push(tokio::spawn(async move {
            run_https_server(http_listener, web_tls, https_state, router, http_sd).await;
        }));
    } else {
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
    }

    // 2. Dedicated mTLS 1.3 Reverse-Tunnel Listener (unless disabled via tunnel.bind_addr = "none")
    if let Some(tunnel_listener) = dedicated_tunnel_listener_opt {
        let tunnel_state = state.clone();
        let tunnel_sd = shutdown.child_token();
        tasks.push(tokio::spawn(async move {
            run_tunnel_listener(tunnel_listener, tunnel_state, tunnel_sd).await;
        }));
    }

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
    let dev_allowed_hosts = state.config.adapters.push.allowed_push_hosts.clone();
    let dev_sd = shutdown.child_token();
    tasks.push(tokio::spawn(async move {
        crate::adapters::push::run_registered_device_push_loop(
            dev_store,
            dev_bus,
            dev_allowed_hosts,
            dev_sd,
        )
        .await;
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
        dedicated_tunnel_listener,
        tls_enabled,
        http_redirect_addr,
        state,
        shutdown,
        tasks,
    })
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn run_https_server(
    listener: TcpListener,
    web_tls: Arc<ReloadableWebTls>,
    state: AppState,
    router: Router,
    shutdown: CancellationToken,
) {
    let local_https_port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or_else(|_| {
            state
                .config
                .server
                .http_bind
                .parse::<SocketAddr>()
                .map(|a| a.port())
                .unwrap_or(443)
        });
    let fallback_bind = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| state.config.server.http_bind.clone());
    let active = Arc::new(AtomicUsize::new(0));
    let sni_tunnel_limiter = Arc::new(Mutex::new(HandshakeRateLimiter::new(
        20,
        Duration::from_secs(60),
        Duration::from_secs(30),
    )));

    loop {
        let (socket, peer_addr) = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(error = %e, "HTTPS accept error");
                    time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };

        let current = active.fetch_add(1, Ordering::SeqCst) + 1;
        if current > MAX_CONCURRENT_WEB_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            drop(socket);
            continue;
        }

        let guard = ActiveConnGuard(Arc::clone(&active));
        let tls_mgr = Arc::clone(&web_tls);
        let st = state.clone();
        let router = router.clone();
        let fallback_bind = fallback_bind.clone();
        let limiter = Arc::clone(&sni_tunnel_limiter);
        let conn_sd = shutdown.child_token();

        tokio::spawn(async move {
            let _guard = guard;
            let _ = socket.set_nodelay(true);

            // Peek first byte before TLS handshake:
            // - 0x16 = TLS ClientHello (proceed to ALPN / SNI multiplexing / Web HTTPS)
            // - anything else (e.g. 'G' for GET) = plain HTTP on the HTTPS port -> 301 redirect to https://
            let mut first = [0u8; 1];
            match time::timeout(Duration::from_secs(10), socket.peek(&mut first)).await {
                Ok(Ok(1)) if first[0] != 0x16 => {
                    let chal = st.acme.as_ref().map(|m| m.challenges());
                    handle_plain_http_to_https_redirect(
                        socket,
                        local_https_port,
                        &fallback_bind,
                        chal.as_deref(),
                    )
                    .await;
                }
                Ok(Ok(1)) => {
                    // Single-port ALPN + SNI multiplexing: inspect ClientHello lazily.
                    // 1. ALPN `acme-tls/1` routes directly to active ACME TLS-ALPN-01 challenge cert.
                    // 2. Agent SNIs (`grp-*.tether.internal`) route directly to mTLS 1.3 tunnel.
                    // 3. Browser/API connections route to the live-reloadable Web TLS config + Axum.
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
                            let alpn_cfg = st.acme.as_ref().and_then(|m| {
                                m.challenges()
                                    .get_tls_alpn(start_handshake.client_hello().server_name())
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
                            return;
                        }

                        let maybe_group = start_handshake
                            .client_hello()
                            .server_name()
                            .and_then(|sni| {
                                parse_group_id_from_sni(sni)
                                    .map(|gid| (sni.to_string(), gid.to_string()))
                            });
                        if let Some((sni, group_id)) = maybe_group {
                            let inspected = InspectedClientHello {
                                start_handshake,
                                sni,
                                group_id,
                                peer_addr: peer_addr.to_string(),
                                peer_ip: peer_addr.ip().to_string(),
                            };
                            handle_inspected_tunnel(inspected, st, limiter, conn_sd).await;
                            return;
                        }

                        let web_cfg = tls_mgr.current_server_config();
                        if let Ok(Ok(tls_stream)) = time::timeout(
                            Duration::from_secs(10),
                            start_handshake.into_stream(web_cfg),
                        )
                        .await
                        {
                            let io = TokioIo::new(tls_stream);
                            let svc = service_fn(move |mut req: Request<Incoming>| {
                                req.extensions_mut().insert(ConnectInfo(peer_addr));
                                let app = router.clone();
                                async move { app.oneshot(req).await }
                            });
                            let builder = AutoConnBuilder::new(TokioExecutor::new());
                            let conn = builder.serve_connection_with_upgrades(io, svc);
                            let mut conn = pin!(conn);
                            tokio::select! {
                                _ = conn.as_mut() => {}
                                _ = conn_sd.cancelled() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = time::timeout(Duration::from_secs(2), conn.as_mut()).await;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        });
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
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
    mut socket: TcpStream,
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
                if find_header_end(&raw).is_some() || raw.len() >= MAX_REDIRECT_HEADER_BYTES {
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

    // Answer ACME HTTP-01 challenges directly on the redirect/plain-HTTP socket before redirecting.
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
    shutdown: CancellationToken,
) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let (socket, _) = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(error = %e, "HTTP redirect accept error");
                    time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };

        let current = active.fetch_add(1, Ordering::SeqCst) + 1;
        if current > MAX_CONCURRENT_WEB_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            drop(socket);
            continue;
        }
        let guard = ActiveConnGuard(Arc::clone(&active));
        let fallback = fallback_bind_addr.clone();
        let chal_clone = acme_challenges.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let _ = socket.set_nodelay(true);
            handle_plain_http_to_https_redirect(
                socket,
                https_port,
                &fallback,
                chal_clone.as_deref(),
            )
            .await;
        });
    }
}
