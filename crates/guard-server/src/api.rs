use crate::acme::UpdateAcmeConfigRequest;
use crate::actions::{
    execute_kid_action, resolve_approval_item, ActionActor, KidActionRequest,
    ResolveApprovalRequest,
};
use crate::adapters::discord::handle_discord_interaction;
use crate::auth::{
    authenticate_headers, authenticate_parent, build_clear_cookie_header,
    build_session_cookie_header, hash_password, mint_session_for_parent, now_unix_epoch,
    redeem_mobile_pairing, render_qr_svg, setup_initial_parent, start_mobile_pairing,
    AuthenticatedParent, ParentRole,
};
use crate::error::ServerError;
use crate::event_bus::ServerEvent;
use crate::state::AppState;
use crate::storage::{
    str_to_severity, DiscoveredAccountRecord, EncryptedBackupBundle, ParentRecord,
};
use crate::templates::{available_targets, host_default_target_id, load_agent_template};
use crate::tunnel_server::{
    broadcast_offline_totp_secret, broadcast_policy_update, broadcast_rules_update,
    credit_and_sync_pool_bonus, current_local_date_str, issue_and_push_allow_installs_token,
    push_bundled_update_to_machine, push_signed_agent_update, send_homework_toggle,
    BundledPushOutcome, RemoteViewerSink,
};
use axum::body::Bytes;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG,
    REFERRER_POLICY, SET_COOKIE, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use std::net::{IpAddr, SocketAddr};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use futures_util::stream::{Stream, StreamExt};
use guard_policy::{
    account_override_matches, bound_account_matches, evaluate_budget, find_account_override,
    is_builtin_admin_or_system_sid, is_default_windows_account_sid_or_name,
    is_exempt_admin_or_system, normalize_sid, parse_update_target, AccountOverride,
    AccountOverrideMode, AgentUpdateManifest, BindingSource, BoundAccount, DiscoveredAccount,
    DnsProxyConfig, GuardServerCommand, LocalDate, OfflineTotpVerifier, PolicyDocument,
    RulesDocument, SignedAgentUpdate,
};
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tether_core::{encode_profile_uri, sha256_hex, DesktopCodec, FrameType, ServerMessage, WireFrame};
use tokio::sync::mpsc;
use uuid::Uuid;

static NEXT_REMOTE_VIEWER_ID: AtomicU64 = AtomicU64::new(1);

#[derive(RustEmbed)]
#[folder = "ui/"]
struct EmbeddedUi;

const UI_CSP: &str = "default-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const REMOTE_UI_CSP: &str = "default-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'";

async fn apply_security_headers(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let is_remote_embed = req.uri().path() == "/remote.html";
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        X_FRAME_OPTIONS,
        HeaderValue::from_static(if is_remote_embed { "SAMEORIGIN" } else { "DENY" }),
    );
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if cookie_is_secure(&state) {
        headers.insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

/// Build the complete Axum router with all `/api/v1/*` endpoints, SSE/WebSocket streams,
/// and the zero-CDN embedded parent web dashboard.
pub fn build_router(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/auth/setup", post(auth_setup))
        .route("/api/v1/auth/login", post(auth_login))
        .route("/api/v1/auth/logout", post(auth_logout))
        .route("/api/v1/auth/me", get(auth_me))
        .route("/api/v1/auth/parents", post(auth_create_parent))
        .route("/api/v1/auth/pair", post(auth_pair))
        .route("/api/v1/auth/pairing/start", post(auth_pairing_start))
        .route("/api/v1/auth/pairing/redeem", post(auth_pairing_redeem))
        .route("/api/v1/auth/sessions", get(auth_list_sessions))
        .route(
            "/api/v1/auth/sessions/{token_sha256}/revoke",
            post(auth_revoke_session),
        )
        .route(
            "/api/v1/auth/push-token",
            post(auth_register_push_token).delete(auth_unregister_push_token),
        )
        .route("/api/v1/overview", get(get_overview))
        .route("/api/v1/kids", get(get_kids))
        .route("/api/v1/kids/{profile_id}/actions", post(post_kid_action))
        .route("/api/v1/kids/{profile_id}/bonus", post(post_kid_bonus))
        .route("/api/v1/kids/{profile_id}/homework", post(post_kid_homework))
        .route(
            "/api/v1/kids/{profile_id}/allow-installs",
            post(post_kid_allow_installs),
        )
        .route("/api/v1/accounts", get(get_accounts))
        .route("/api/v1/accounts/bind", post(post_bind_account))
        .route("/api/v1/accounts/unbind", post(post_unbind_account))
        .route("/api/v1/accounts/disposition", post(post_account_disposition))
        .route("/api/v1/policy", get(get_policy).put(put_policy))
        .route("/api/v1/profiles", post(post_create_profile))
        .route("/api/v1/profiles/{profile_id}", delete(delete_profile))
        .route("/api/v1/presets", get(get_age_presets))
        .route("/api/v1/presets/apply", post(post_apply_age_preset))
        .route("/api/v1/digest/weekly", get(get_weekly_digest))
        .route(
            "/api/v1/digest/weekly/dispatch",
            post(post_dispatch_weekly_digest),
        )
        .route("/api/v1/rules", get(get_rules).put(put_rules))
        .route("/api/v1/backup/export", post(post_backup_export))
        .route("/api/v1/backup/import", post(post_backup_import))
        .route("/api/v1/updates", get(get_updates))
        .route(
            "/api/v1/updates/publish",
            post(post_publish_update).layer(DefaultBodyLimit::max(96 * 1024 * 1024)),
        )
        .route("/api/v1/updates/push-bundled", post(post_push_bundled_update))
        .route("/api/v1/updates/auto-update", post(post_set_auto_update))
        .route("/api/v1/updates/{version}/push", post(post_push_update))
        .route("/api/v1/updates/{version}/binary", get(get_update_binary))
        .route("/api/v1/machines", get(get_machines))
        .route(
            "/api/v1/machines/groups",
            post(post_create_machine_group),
        )
        .route(
            "/api/v1/machines/groups/{group_id}",
            delete(delete_machine_group),
        )
        .route("/api/v1/machines/targets", get(get_machine_targets))
        .route("/api/v1/machines/generate-client", post(post_generate_client))
        .route("/api/v1/machines/enroll", post(post_enroll_machine))
        .route("/api/v1/machines/{key_id}", delete(delete_machine_key))
        .route(
            "/api/v1/machines/{key_id}/revoke",
            post(post_revoke_machine),
        )
        .route(
            "/api/v1/machines/{machine_id}/lockdown",
            post(post_machine_lockdown),
        )
        .route(
            "/api/v1/machines/{machine_id}/remote-ws",
            get(machine_remote_ws),
        )
        .route("/api/v1/alerts", get(get_alerts))
        .route("/api/v1/alerts/export", get(get_alerts_export))
        .route("/api/v1/alerts/ack-batch", post(post_ack_alerts_batch))
        .route("/api/v1/alerts/{id}/ack", post(post_ack_alert))
        .route(
            "/api/v1/alerts/{id}/approve-exe",
            post(post_approve_exe_from_alert),
        )
        .route("/api/v1/approvals", get(get_approvals))
        .route(
            "/api/v1/approvals/{id}/resolve",
            post(post_resolve_approval),
        )
        .route("/api/v1/snapshots", get(get_snapshots))
        .route(
            "/api/v1/snapshots/{alert_id}",
            delete(delete_snapshot),
        )
        .route(
            "/api/v1/snapshots/{alert_id}/image",
            get(get_snapshot_image),
        )
        .route("/api/v1/snapshots/{alert_id}/pin", post(post_pin_snapshot))
        .route("/api/v1/audit", get(get_audit))
        .route("/api/v1/offline-totp", get(get_offline_totp))
        .route("/api/v1/offline-totp/rotate", post(post_rotate_offline_totp))
        .route(
            "/api/v1/server/persistence",
            get(get_server_persistence).post(post_server_persistence),
        )
        .route("/api/v1/server/tls", get(get_server_tls))
        .route(
            "/api/v1/server/tls/acme/config",
            post(post_server_tls_acme_config),
        )
        .route(
            "/api/v1/server/tls/acme/provision",
            post(post_server_tls_acme_provision),
        )
        .route("/api/v1/server/tls/upload", post(post_server_tls_upload))
        .route("/api/v1/server/config-files", get(get_server_config_files))
        .route(
            "/api/v1/server/config-files/{file_id}",
            put(put_server_config_file),
        )
        .route("/api/v1/server/restart", post(post_server_restart))
        .route("/api/v1/events/stream", get(events_sse))
        .route("/api/v1/ws", get(events_ws));

    if state.config.adapters.discord.enabled {
        router = router.route(
            "/api/v1/adapters/discord/interactions",
            post(post_discord_interaction),
        );
    }

    if state.config.server.serve_embedded_ui {
        router = router
            .route("/", get(serve_index))
            .route("/remote.html", get(serve_remote))
            .route("/favicon.ico", get(serve_favicon))
            .route("/assets/{*path}", get(serve_asset));
    }

    router
        .layer(middleware::from_fn_with_state(
            state.clone(),
            apply_security_headers,
        ))
        .with_state(state)
}

fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
    is_mutation: bool,
    required_role: ParentRole,
) -> Result<AuthenticatedParent, ServerError> {
    let parent = authenticate_headers(&state.store, headers)?;
    if is_mutation && parent.via_cookie {
        let csrf_ok = headers
            .get("x-requested-with")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("TetherGuard"))
            .unwrap_or(false);
        if !csrf_ok {
            return Err(ServerError::Forbidden(
                "Missing X-Requested-With: TetherGuard CSRF header for cookie-authenticated mutation"
                    .to_string(),
            ));
        }
    }
    if !parent.has_role(required_role) {
        return Err(ServerError::Forbidden(format!(
            "Role '{}' does not have '{}' permission for this operation",
            parent.role,
            required_role.as_str()
        )));
    }
    Ok(parent)
}

fn extract_client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy_headers: bool,
) -> String {
    if trust_proxy_headers {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next().map(str::trim) {
                if let Ok(ip) = first.parse::<IpAddr>() {
                    return ip.to_string();
                }
            }
        }
        if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = xri.trim().parse::<IpAddr>() {
                return ip.to_string();
            }
        }
    }
    peer.map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn check_rate_limit(state: &AppState, keys: &[String], message: &str) -> Result<(), ServerError> {
    let retry_after = state
        .login_limiter
        .lock()
        .map_err(|_| ServerError::Internal("Login rate limiter mutex poisoned".to_string()))?
        .check_retry_after(keys);
    if let Some(retry_after_secs) = retry_after {
        return Err(ServerError::TooManyRequests {
            message: message.to_string(),
            retry_after_secs,
        });
    }
    Ok(())
}

fn record_rate_limit_failure(
    state: &AppState,
    keys: &[String],
    audit_action: &str,
    client_ip: &str,
    detail: serde_json::Value,
) {
    let outcome = state
        .login_limiter
        .lock()
        .ok()
        .map(|mut lim| lim.record_failure(keys));
    if let Some((true, true)) = outcome {
        let _ = state.record_audit("system", "System", audit_action, client_ip, detail);
    }
}

fn clear_rate_limit(state: &AppState, keys: &[String]) {
    if let Ok(mut lim) = state.login_limiter.lock() {
        lim.clear(keys);
    }
}

fn cookie_is_secure(state: &AppState) -> bool {
    state.web_tls.is_some()
        || state
            .config
            .server
            .public_url
            .trim()
            .to_ascii_lowercase()
            .starts_with("https://")
}

// ---------------------------------------------------------------------------
// Embedded Zero-CDN Web UI
// ---------------------------------------------------------------------------

async fn serve_index() -> Response {
    serve_embedded_file("index.html")
}

async fn serve_favicon() -> Response {
    serve_embedded_file("favicon.ico")
}

async fn serve_asset(AxumPath(path): AxumPath<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.contains("..") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    serve_embedded_file(clean)
}

fn embedded_short_hash(path: &str) -> Option<String> {
    let asset = EmbeddedUi::get(path)?;
    let hash = asset.metadata.sha256_hash();
    Some(hex::encode(&hash[..6]))
}

async fn serve_remote() -> Response {
    serve_embedded_file("remote.html")
}

fn serve_embedded_file(path: &str) -> Response {
    let Some(asset) = EmbeddedUi::get(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let hash_hex = hex::encode(&asset.metadata.sha256_hash()[..6]);
    let content_type = if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".png") {
        "image/png"
    } else {
        "application/octet-stream"
    };

    let body_bytes = if path == "index.html" {
        let mut html = String::from_utf8_lossy(&asset.data).into_owned();
        if let Some(css_h) = embedded_short_hash("styles.css") {
            html = html.replace(
                "href=\"/assets/styles.css\"",
                &format!("href=\"/assets/styles.css?v={}\"", css_h),
            );
        }
        if let Some(js_h) = embedded_short_hash("app.js") {
            html = html.replace(
                "src=\"/assets/app.js\"",
                &format!("src=\"/assets/app.js?v={}\"", js_h),
            );
        }
        html.into_bytes()
    } else if path == "remote.html" {
        let mut html = String::from_utf8_lossy(&asset.data).into_owned();
        if let Some(h) = embedded_short_hash("styles.css") {
            html = html.replace(
                "href=\"/assets/styles.css\"",
                &format!("href=\"/assets/styles.css?v={}\"", h),
            );
        }
        if let Some(h) = embedded_short_hash("vendor/xterm.css") {
            html = html.replace(
                "href=\"/assets/vendor/xterm.css\"",
                &format!("href=\"/assets/vendor/xterm.css?v={}\"", h),
            );
        }
        if let Some(h) = embedded_short_hash("vendor/xterm.js") {
            html = html.replace(
                "src=\"/assets/vendor/xterm.js\"",
                &format!("src=\"/assets/vendor/xterm.js?v={}\"", h),
            );
        }
        if let Some(h) = embedded_short_hash("vendor/xterm-addon-fit.js") {
            html = html.replace(
                "src=\"/assets/vendor/xterm-addon-fit.js\"",
                &format!("src=\"/assets/vendor/xterm-addon-fit.js?v={}\"", h),
            );
        }
        if let Some(h) = embedded_short_hash("remote.js") {
            html = html.replace(
                "src=\"/assets/remote.js\"",
                &format!("src=\"/assets/remote.js?v={}\"", h),
            );
        }
        html.into_bytes()
    } else {
        asset.data.into_owned()
    };

    let mut resp = Response::new(axum::body::Body::from(body_bytes));
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(etag_val) = HeaderValue::from_str(&format!("\"{}\"", hash_hex)) {
        headers.insert(ETAG, etag_val);
    }
    if path.ends_with(".html") || path.ends_with(".js") || path.ends_with(".css") {
        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("no-cache, must-revalidate"),
        );
    }
    if path.ends_with(".html") {
        let csp = if path == "remote.html" {
            REMOTE_UI_CSP
        } else {
            UI_CSP
        };
        headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
    }
    resp
}

// ---------------------------------------------------------------------------
// Health & Authentication
// ---------------------------------------------------------------------------

fn is_loopback_request(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy_headers: bool,
) -> bool {
    let peer_loopback = peer.map(|p| p.ip().is_loopback()).unwrap_or(false);
    let client_ip = extract_client_ip(headers, peer, trust_proxy_headers);
    let client_loopback = client_ip
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false);
    peer_loopback && client_loopback
}

async fn health(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let setup_required = state.store.count_parents()? == 0;
    let is_loopback = is_loopback_request(
        &headers,
        peer.map(|p| p.0 .0),
        state.config.server.trust_proxy_headers,
    );
    Ok(Json(json!({
        "ok": true,
        "setup_required": setup_required,
        "setup_token_required": setup_required && !is_loopback,
    })))
}

#[derive(Deserialize)]
struct SetupRequest {
    id: String,
    display_name: String,
    password: String,
    #[serde(default)]
    enable_mfa: bool,
    #[serde(default)]
    setup_token: Option<String>,
}

async fn auth_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<SetupRequest>,
) -> Result<Response, ServerError> {
    let peer_addr = peer.map(|p| p.0 .0);
    let client_ip = extract_client_ip(
        &headers,
        peer_addr,
        state.config.server.trust_proxy_headers,
    );
    let rate_keys = vec![format!("setup_ip:{}", client_ip)];
    check_rate_limit(
        &state,
        &rate_keys,
        "Too many failed setup attempts; please try again later",
    )?;

    if !is_loopback_request(&headers, peer_addr, state.config.server.trust_proxy_headers) {
        let supplied = req
            .setup_token
            .as_deref()
            .or_else(|| headers.get("x-setup-token").and_then(|v| v.to_str().ok()))
            .map(str::trim)
            .unwrap_or("");
        let expected = state
            .setup_token
            .lock()
            .map_err(|_| ServerError::Internal("Setup token mutex poisoned".to_string()))?
            .clone();
        let valid = match expected {
            Some(ref exp) if !supplied.is_empty() => {
                constant_time_eq::constant_time_eq(supplied.as_bytes(), exp.as_bytes())
            }
            _ => false,
        };
        if !valid {
            record_rate_limit_failure(
                &state,
                &rate_keys,
                "setup_rate_limited",
                &client_ip,
                json!({ "reason": "invalid_or_missing_setup_token" }),
            );
            return Err(ServerError::Forbidden(
                "First-run setup from a non-loopback address requires the one-time setup token (see server console or <data-dir>/setup.token)"
                    .to_string(),
            ));
        }
    }

    let (parent, otpauth_uri, qr_svg) = setup_initial_parent(
        &state.store,
        &req.id,
        &req.display_name,
        &req.password,
        req.enable_mfa,
    )?;

    if let Ok(mut tok_slot) = state.setup_token.lock() {
        *tok_slot = None;
    }
    let _ = std::fs::remove_file(state.data_dir.join("setup.token"));
    clear_rate_limit(&state, &rate_keys);

    let now = now_unix_epoch();
    let (raw_token, expires_at) = mint_session_for_parent(
        &state.store,
        &parent.id,
        "Initial Setup Browser",
        state.config.auth.session_ttl_hours,
        now,
    )?;

    let _ = state.record_audit(
        &parent.id,
        &parent.display_name,
        "parent_setup",
        &parent.id,
        json!({ "mfa_enabled": req.enable_mfa }),
    );

    let cookie = build_session_cookie_header(
        &raw_token,
        state.config.auth.session_ttl_hours * 3600,
        cookie_is_secure(&state),
    );
    let mut resp = Json(json!({
        "parent": {
            "id": parent.id,
            "display_name": parent.display_name,
            "role": parent.role,
            "mfa_enabled": parent.totp_secret_base32.is_some(),
        },
        "token": raw_token,
        "expires_at": expires_at,
        "totp_secret_base32": parent.totp_secret_base32,
        "otpauth_uri": otpauth_uri,
        "qr_svg": qr_svg,
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct LoginRequest {
    id: String,
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default = "default_device_label")]
    device_label: String,
}

fn default_device_label() -> String {
    "Web Browser".to_string()
}

async fn auth_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ServerError> {
    let client_ip = extract_client_ip(
        &headers,
        peer.map(|p| p.0 .0),
        state.config.server.trust_proxy_headers,
    );
    let mut keys = vec![format!("ip:{}", client_ip)];
    let norm_id = req.id.trim().to_ascii_lowercase();
    if !norm_id.is_empty() {
        keys.push(format!("acct:{}", norm_id));
    }

    check_rate_limit(
        &state,
        &keys,
        "Too many failed login attempts; please try again later",
    )?;

    let (parent, raw_token, expires_at) = match authenticate_parent(
        &state.store,
        &req.id,
        &req.password,
        req.totp_code.as_deref(),
        &req.device_label,
        state.config.auth.session_ttl_hours,
        state.config.auth.require_mfa,
    ) {
        Ok(ok) => ok,
        Err(ServerError::Unauthorized(msg)) => {
            record_rate_limit_failure(
                &state,
                &keys,
                "login_rate_limited",
                &client_ip,
                json!({ "account_id": norm_id }),
            );
            return Err(ServerError::Unauthorized(msg));
        }
        Err(e) => return Err(e),
    };

    clear_rate_limit(&state, &keys);

    let _ = state.record_audit(
        &parent.id,
        &parent.display_name,
        "parent_login",
        &parent.id,
        json!({ "device_label": req.device_label, "client_ip": client_ip }),
    );

    let cookie = build_session_cookie_header(
        &raw_token,
        state.config.auth.session_ttl_hours * 3600,
        cookie_is_secure(&state),
    );
    let mut resp = Json(json!({
        "parent": {
            "id": parent.id,
            "display_name": parent.display_name,
            "role": parent.role,
        },
        "token": raw_token,
        "expires_at": expires_at,
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ServerError> {
    if let Ok(parent) = authenticate_headers(&state.store, &headers) {
        if parent.via_cookie {
            let csrf_ok = headers
                .get("x-requested-with")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.eq_ignore_ascii_case("TetherGuard"))
                .unwrap_or(false);
            if !csrf_ok {
                return Err(ServerError::Forbidden(
                    "Missing X-Requested-With: TetherGuard CSRF header for cookie-authenticated logout"
                        .to_string(),
                ));
            }
        }
        let _ = state.store.revoke_session(&parent.session_token_sha256);
        let _ = state
            .revoked_sessions_tx
            .send(parent.session_token_sha256.clone());
        let _ = state.record_audit(
            &parent.id,
            &parent.display_name,
            "parent_logout",
            &parent.id,
            json!({}),
        );
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&build_clear_cookie_header()) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn auth_me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let parent = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let parents: Vec<_> = state
        .store
        .list_parents_public()?
        .into_iter()
        .map(|(id, display_name, role)| json!({ "id": id, "display_name": display_name, "role": role }))
        .collect();
    Ok(Json(json!({
        "id": parent.id,
        "display_name": parent.display_name,
        "role": parent.role,
        "parents": parents,
    })))
}

#[derive(Deserialize)]
struct CreateParentRequest {
    id: String,
    display_name: String,
    password: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    enable_mfa: bool,
}

fn default_role() -> String {
    "admin".to_string()
}

async fn auth_create_parent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateParentRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let parsed_role = ParentRole::parse_strict(&req.role)?;
    let clean_id = req.id.trim().to_string();
    if clean_id.is_empty() || clean_id.len() > 64 {
        return Err(ServerError::BadRequest("Invalid parent id".to_string()));
    }
    if state.store.get_parent(&clean_id)?.is_some() {
        return Err(ServerError::Conflict(format!(
            "Parent '{}' already exists",
            clean_id
        )));
    }
    let password_hash = hash_password(&req.password)?;
    let (totp_secret, otpauth_uri, qr_svg) = if req.enable_mfa {
        let secret = OfflineTotpVerifier::generate_secret_base32()?;
        let verifier =
            OfflineTotpVerifier::from_base32_secret(&secret, state.offline_totp_config.clone())?;
        let uri = verifier.otpauth_uri("TetherGuard", &clean_id);
        let qr = render_qr_svg(&uri)?;
        (Some(secret), Some(uri), Some(qr))
    } else {
        (None, None, None)
    };
    let rec = ParentRecord {
        id: clean_id.clone(),
        display_name: req.display_name.trim().to_string(),
        role: parsed_role.as_str().to_string(),
        password_hash,
        totp_secret_base32: totp_secret.clone(),
        totp_last_step: None,
        created_at: now_unix_epoch(),
    };
    state.store.create_parent(&rec)?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "create_parent",
        &clean_id,
        json!({ "role": rec.role, "mfa_enabled": req.enable_mfa }),
    )?;

    Ok(Json(json!({
        "id": rec.id,
        "display_name": rec.display_name,
        "role": rec.role,
        "totp_secret_base32": totp_secret,
        "otpauth_uri": otpauth_uri,
        "qr_svg": qr_svg,
    })))
}

async fn auth_pairing_start(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Viewer)?;
    let (token, pairing_uri, qr_svg, expires_at) = start_mobile_pairing(
        &state.store,
        &actor.id,
        &state.config.server.public_url,
        state.config.auth.pairing_token_ttl_secs,
    )?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "mobile_pairing_start",
        &actor.id,
        json!({ "expires_at": expires_at }),
    )?;
    Ok(Json(json!({
        "token": token,
        "pairing_uri": pairing_uri,
        "qr_svg": qr_svg,
        "expires_at": expires_at,
    })))
}

#[derive(Deserialize)]
struct RedeemPairingRequest {
    token: String,
    #[serde(default = "default_mobile_label")]
    device_label: String,
}

fn default_mobile_label() -> String {
    "Parent Mobile App".to_string()
}

async fn auth_pairing_redeem(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<RedeemPairingRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let client_ip = extract_client_ip(
        &headers,
        peer.map(|p| p.0 .0),
        state.config.server.trust_proxy_headers,
    );
    let keys = vec![format!("pair_ip:{}", client_ip)];
    check_rate_limit(
        &state,
        &keys,
        "Too many invalid pairing attempts; please try again later",
    )?;
    let (parent, session_token, expires_at) = match redeem_mobile_pairing(
        &state.store,
        &req.token,
        &req.device_label,
        state.config.auth.session_ttl_hours,
    ) {
        Ok(ok) => ok,
        Err(ServerError::Unauthorized(msg)) => {
            record_rate_limit_failure(
                &state,
                &keys,
                "pairing_rate_limited",
                &client_ip,
                json!({}),
            );
            return Err(ServerError::Unauthorized(msg));
        }
        Err(e) => return Err(e),
    };
    clear_rate_limit(&state, &keys);
    let _ = state.record_audit(
        &parent.id,
        &parent.display_name,
        "mobile_pairing_redeem",
        &parent.id,
        json!({ "device_label": req.device_label }),
    );
    Ok(Json(json!({
        "parent": {
            "id": parent.id,
            "display_name": parent.display_name,
            "role": parent.role,
        },
        "token": session_token,
        "token_sha256": sha256_hex(session_token.as_bytes()),
        "expires_at": expires_at,
    })))
}

#[derive(Deserialize, Default)]
struct PairRequest {
    #[serde(default)]
    token: Option<String>,
    #[serde(default = "default_mobile_label")]
    device_label: String,
}

/// Mobile-ready `/api/v1/auth/pair` endpoint:
/// - When `token` is omitted: authenticated parent generates a short-lived QR pairing payload.
/// - When `token` is supplied: unauthenticated mobile client redeems the single-use token for a
///   revocable Bearer session token.
async fn auth_pair(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    payload: Option<Json<PairRequest>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let req = payload.map(|j| j.0).unwrap_or_default();
    if let Some(raw_token) = req.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let client_ip = extract_client_ip(
            &headers,
            peer.map(|p| p.0 .0),
            state.config.server.trust_proxy_headers,
        );
        let keys = vec![format!("pair_ip:{}", client_ip)];
        check_rate_limit(
            &state,
            &keys,
            "Too many invalid pairing attempts; please try again later",
        )?;
        let (parent, session_token, expires_at) = match redeem_mobile_pairing(
            &state.store,
            raw_token,
            &req.device_label,
            state.config.auth.session_ttl_hours,
        ) {
            Ok(ok) => ok,
            Err(ServerError::Unauthorized(msg)) => {
                record_rate_limit_failure(
                    &state,
                    &keys,
                    "pairing_rate_limited",
                    &client_ip,
                    json!({}),
                );
                return Err(ServerError::Unauthorized(msg));
            }
            Err(e) => return Err(e),
        };
        clear_rate_limit(&state, &keys);
        let token_sha256 = sha256_hex(session_token.as_bytes());
        let _ = state.record_audit(
            &parent.id,
            &parent.display_name,
            "mobile_pair_redeem",
            &token_sha256,
            json!({ "device_label": req.device_label }),
        );
        return Ok(Json(json!({
            "mode": "redeemed",
            "parent": {
                "id": parent.id,
                "display_name": parent.display_name,
                "role": parent.role,
            },
            "token": session_token,
            "token_sha256": token_sha256,
            "expires_at": expires_at,
        })));
    }

    let actor = require_auth(&state, &headers, true, ParentRole::Viewer)?;
    let (token, pairing_uri, qr_svg, expires_at) = start_mobile_pairing(
        &state.store,
        &actor.id,
        &state.config.server.public_url,
        state.config.auth.pairing_token_ttl_secs,
    )?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "mobile_pair_start",
        &actor.id,
        json!({ "expires_at": expires_at }),
    )?;
    Ok(Json(json!({
        "mode": "challenge",
        "token": token,
        "pairing_uri": pairing_uri,
        "qr_svg": qr_svg,
        "expires_at": expires_at,
    })))
}

async fn auth_list_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let filter = if actor.has_role(ParentRole::Admin) {
        None
    } else {
        Some(actor.id.as_str())
    };
    let sessions = state.store.list_sessions(filter)?;
    Ok(Json(json!({ "sessions": sessions })))
}

async fn auth_revoke_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(token_sha256): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Viewer)?;
    let Some(sess) = state.store.get_session(&token_sha256)? else {
        return Err(ServerError::NotFound(format!(
            "Active session '{}' not found",
            token_sha256
        )));
    };
    if !actor.has_role(ParentRole::Admin) && sess.parent_id != actor.id {
        return Err(ServerError::Forbidden(
            "Cannot revoke another parent's session".to_string(),
        ));
    }
    let changed = state.store.revoke_session_returning_changed(&token_sha256)?;
    if !changed {
        return Err(ServerError::NotFound(format!(
            "Active session '{}' not found",
            token_sha256
        )));
    }
    let _ = state.revoked_sessions_tx.send(token_sha256.clone());
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "revoke_parent_session",
        &token_sha256,
        json!({}),
    )?;
    Ok(Json(json!({
        "revoked": true,
        "token_sha256": token_sha256,
    })))
}

#[derive(Deserialize)]
struct RegisterPushTokenRequest {
    #[serde(default = "default_push_provider")]
    provider: String,
    #[serde(default)]
    endpoint: String,
}

fn default_push_provider() -> String {
    "unifiedpush".to_string()
}

async fn auth_register_push_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterPushTokenRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Viewer)?;
    let clean_provider = req.provider.trim().to_ascii_lowercase();
    let clean_provider = if clean_provider.is_empty() {
        "unifiedpush".to_string()
    } else {
        clean_provider
    };
    let clean_endpoint = req.endpoint.trim().to_string();

    if clean_endpoint.is_empty() {
        let _ = state.store.delete_push_token(&actor.session_token_sha256)?;
        let _ = state.record_audit(
            &actor.id,
            &actor.display_name,
            "unregister_push_token",
            &actor.session_token_sha256,
            json!({ "provider": clean_provider }),
        );
        return Ok(Json(json!({
            "registered": false,
            "provider": clean_provider,
            "endpoint": "",
        })));
    }

    crate::adapters::push::validate_push_endpoint_url(
        &clean_endpoint,
        &state.config.adapters.push.allowed_push_hosts,
    )?;

    state.store.upsert_push_token(
        &actor.session_token_sha256,
        &actor.id,
        &clean_provider,
        &clean_endpoint,
        now_unix_epoch(),
    )?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "register_push_token",
        &actor.session_token_sha256,
        json!({ "provider": clean_provider }),
    )?;
    Ok(Json(json!({
        "registered": true,
        "provider": clean_provider,
        "endpoint": clean_endpoint,
    })))
}

async fn auth_unregister_push_token(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Viewer)?;
    let _ = state.store.delete_push_token(&actor.session_token_sha256)?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "unregister_push_token",
        &actor.session_token_sha256,
        json!({}),
    )?;
    Ok(Json(json!({
        "unregistered": true,
    })))
}

// ---------------------------------------------------------------------------
// Overview & Kid Quick Actions
// ---------------------------------------------------------------------------

async fn get_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let (policy, rev) = state.current_policy()?;
    let machines = state.store.list_machines()?;
    let alerts = state.store.list_alert_events(200)?;
    let unacked = alerts.iter().filter(|a| !a.acknowledged).count();
    let pending_approvals = state.store.list_pending_approvals(200)?;
    let discovered_accounts = state.store.list_discovered_accounts(None, false)?;
    let unassigned_count = discovered_accounts
        .iter()
        .filter(|a| {
            is_default_windows_account_sid_or_name(&a.os_user_id, &a.username).is_none()
                && classify_discovered_account(&policy, a).0 == "unassigned"
        })
        .count();
    let snaps = state.store.list_snapshots(200)?;
    let audit_valid = state.store.verify_audit_chain()?;

    let live_map = state.live_kid_statuses.read().await.clone();
    let mut kid_live_status = serde_json::Map::new();
    for prof in &policy.profiles {
        let mut active_pcs: Vec<String> = Vec::new();
        let mut remaining_minutes: Option<u32> = None;
        let mut time_bank_minutes: Option<u32> = None;
        let mut used_minutes: Option<u32> = None;
        let mut active_app: Option<String> = None;
        let mut mic_active = false;
        let mut cam_active = false;
        let mut is_locked = false;
        let mut curfew_active = false;
        let mut homework_mode_active = prof.homework_mode.enabled_manual;

        for (machine_id, statuses) in &live_map {
            for st in statuses {
                if st.profile_id == prof.profile_id {
                    if !active_pcs.contains(machine_id) {
                        active_pcs.push(machine_id.clone());
                    }
                    remaining_minutes = Some(
                        remaining_minutes
                            .map_or(st.remaining_minutes, |prev| prev.min(st.remaining_minutes)),
                    );
                    time_bank_minutes = Some(
                        time_bank_minutes
                            .map_or(st.time_bank_minutes, |prev| prev.max(st.time_bank_minutes)),
                    );
                    used_minutes = Some(
                        used_minutes.map_or(st.used_minutes, |prev| prev.max(st.used_minutes)),
                    );
                    if active_app.is_none() {
                        active_app = st.active_app.clone();
                    }
                    mic_active |= st.mic_active;
                    cam_active |= st.cam_active;
                    is_locked |= st.is_locked;
                    curfew_active |= st.curfew_active;
                    homework_mode_active |= st.homework_mode_active;
                }
            }
        }
        active_pcs.sort();

        // Prefer authoritative cross-device pooled totals from `profile_daily_pool` when present.
        let today_str = current_local_date_str();
        if let Ok(Some(pool)) = state
            .store
            .get_profile_daily_pool(&prof.profile_id, &today_str)
        {
            if let Ok(today_date) = LocalDate::parse(&today_str) {
                let eval = evaluate_budget(
                    &policy.defaults,
                    prof,
                    today_date,
                    &pool.to_budget_state(),
                );
                used_minutes = Some(eval.used_minutes);
                remaining_minutes = Some(eval.remaining_minutes);
                time_bank_minutes = Some(pool.banked_minutes);
            }
        }

        let mut bound_pcs: Vec<String> = discovered_accounts
            .iter()
            .filter(|a| a.bound_profile_id.as_deref() == Some(prof.profile_id.as_str()))
            .map(|a| a.machine_id.clone())
            .collect();
        for b in &prof.bound_accounts {
            if !b.machine_id.is_empty() && !bound_pcs.contains(&b.machine_id) {
                bound_pcs.push(b.machine_id.clone());
            }
        }
        bound_pcs.sort();
        bound_pcs.dedup();

        kid_live_status.insert(
            prof.profile_id.clone(),
            json!({
                "online": !active_pcs.is_empty(),
                "active_pcs": active_pcs,
                "bound_pcs": bound_pcs,
                "remaining_minutes": remaining_minutes,
                "time_bank_minutes": time_bank_minutes,
                "used_minutes": used_minutes,
                "active_app": active_app,
                "mic_active": mic_active,
                "cam_active": cam_active,
                "is_locked": is_locked,
                "curfew_active": curfew_active,
                "homework_mode_active": homework_mode_active,
            }),
        );
    }

    Ok(Json(json!({
        "policy_revision_id": rev,
        "signing_pubkey_hex": state.signing_key.public_key_hex(),
        "machines": machines,
        "profiles": policy.profiles,
        "kid_live_status": kid_live_status,
        "recent_alerts_count": alerts.len(),
        "unacked_alerts_count": unacked,
        "pending_approvals_count": pending_approvals.len(),
        "unassigned_accounts_count": unassigned_count,
        "snapshots_count": snaps.len(),
        "audit_chain_valid": audit_valid,
        "adapters": {
            "discord_enabled": state.config.adapters.discord.enabled,
            "home_assistant_enabled": state.config.adapters.home_assistant.enabled,
            "adguard_home_enabled": state.config.adapters.adguard_home.enabled,
            "push_enabled": state.config.adapters.push.enabled,
            "router_enabled": state.config.adapters.router.enabled,
            "ai_triage_enabled": state.config.adapters.ai_triage.enabled,
        }
    })))
}

async fn get_kids(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let (policy, rev) = state.current_policy()?;
    Ok(Json(json!({
        "revision_id": rev,
        "profiles": policy.profiles,
    })))
}

#[derive(Deserialize)]
struct BonusRequest {
    minutes: u32,
    #[serde(default)]
    machine_id: Option<String>,
}

async fn post_kid_bonus(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(profile_id): AxumPath<String>,
    Json(req): Json<BonusRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Operator)?;
    if req.minutes == 0 || req.minutes > 480 {
        return Err(ServerError::BadRequest(
            "minutes must be between 1 and 480".to_string(),
        ));
    }
    let (policy, _) = state.current_policy()?;
    if policy.profile(&profile_id).is_none() {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    }
    let delivered = credit_and_sync_pool_bonus(
        &state,
        &profile_id,
        req.minutes,
        false,
        req.machine_id.as_deref(),
    )
    .await;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "grant_bonus_minutes",
        &profile_id,
        json!({ "minutes": req.minutes, "delivered_machines": delivered }),
    )?;
    Ok(Json(json!({
        "profile_id": profile_id,
        "minutes": req.minutes,
        "delivered_machines": delivered,
    })))
}

#[derive(Deserialize)]
struct HomeworkRequest {
    enabled: bool,
    #[serde(default)]
    machine_id: Option<String>,
}

async fn post_kid_homework(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(profile_id): AxumPath<String>,
    Json(req): Json<HomeworkRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Operator)?;
    let (mut policy, _) = state.current_policy()?;
    let Some(profile) = policy.profile_mut(&profile_id) else {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    };
    profile.homework_mode.enabled_manual = req.enabled;
    let new_rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&policy, &new_rev, now_unix_epoch())?;

    let delivered =
        send_homework_toggle(&state, &profile_id, req.enabled, req.machine_id.as_deref()).await;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "toggle_homework_mode",
        &profile_id,
        json!({ "enabled": req.enabled, "revision_id": new_rev, "delivered_machines": delivered }),
    )?;
    Ok(Json(json!({
        "profile_id": profile_id,
        "enabled": req.enabled,
        "revision_id": new_rev,
        "delivered_machines": delivered,
    })))
}

#[derive(Deserialize)]
struct AllowInstallsRequest {
    machine_id: String,
    #[serde(default = "default_allow_mins")]
    duration_minutes: u64,
    #[serde(default = "default_allow_reason")]
    reason: String,
    #[serde(default)]
    allowed_sha256: Option<String>,
}

fn default_allow_mins() -> u64 {
    30
}
fn default_allow_reason() -> String {
    "Parent-approved software install".to_string()
}

async fn post_kid_allow_installs(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(profile_id): AxumPath<String>,
    Json(req): Json<AllowInstallsRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let (policy, _) = state.current_policy()?;
    if policy.profile(&profile_id).is_none() {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    }
    if req.machine_id.trim().is_empty() {
        return Err(ServerError::BadRequest(
            "machine_id cannot be empty".to_string(),
        ));
    }

    let (token, delivered) = issue_and_push_allow_installs_token(
        &state,
        &profile_id,
        req.machine_id.trim(),
        &actor.id,
        req.duration_minutes,
        &req.reason,
        req.allowed_sha256,
    )
    .await?;

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "issue_allow_installs_token",
        &format!("{}:{}", req.machine_id.trim(), profile_id),
        json!({ "duration_minutes": req.duration_minutes, "reason": req.reason, "delivered": delivered }),
    )?;

    Ok(Json(json!({
        "token": token,
        "delivered": delivered,
        "signing_pubkey_hex": state.signing_key.public_key_hex(),
    })))
}

// ---------------------------------------------------------------------------
// Policy & Rules
// ---------------------------------------------------------------------------

async fn get_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let (policy, rev) = state.current_policy()?;
    let dns_config = state.current_dns_config()?;
    Ok(Json(json!({
        "revision_id": rev,
        "policy": policy,
        "dns_config": dns_config,
    })))
}

#[derive(Deserialize)]
struct PutPolicyRequest {
    policy: PolicyDocument,
    #[serde(default)]
    dns_config: Option<DnsProxyConfig>,
}

async fn put_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PutPolicyRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    req.policy.validate()?;

    let now = now_unix_epoch();
    let rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&req.policy, &rev, now)?;
    if let Some(ref dns) = req.dns_config {
        state.store.save_dns_config(dns, now)?;
    }

    let dns_to_push = req
        .dns_config
        .or_else(|| state.current_dns_config().ok());
    let pushed = broadcast_policy_update(&state, &rev, req.policy, dns_to_push).await;

    state.event_bus.publish(ServerEvent::PolicyUpdated {
        revision_id: rev.clone(),
        updated_by: actor.display_name.clone(),
    });
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "update_policy",
        &rev,
        json!({ "pushed_machines": pushed }),
    )?;

    Ok(Json(json!({
        "revision_id": rev,
        "pushed_machines": pushed,
    })))
}

async fn get_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let rules_toml = state.current_rules_toml()?;
    let parsed = RulesDocument::from_toml_str(&rules_toml)?;
    Ok(Json(json!({
        "rules_toml": rules_toml,
        "rule_count": parsed.rules.len(),
    })))
}

#[derive(Deserialize)]
struct PutRulesRequest {
    rules_toml: String,
}

async fn put_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PutRulesRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let parsed = RulesDocument::from_toml_str(&req.rules_toml)?;
    state
        .store
        .save_rules_toml(&req.rules_toml, now_unix_epoch())?;
    let pushed = broadcast_rules_update(&state, req.rules_toml).await;

    state.event_bus.publish(ServerEvent::RulesUpdated {
        updated_by: actor.display_name.clone(),
        rule_count: parsed.rules.len(),
    });
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "update_rules",
        "rules.toml",
        json!({ "rule_count": parsed.rules.len(), "pushed_machines": pushed }),
    )?;

    Ok(Json(json!({
        "rule_count": parsed.rules.len(),
        "pushed_machines": pushed,
    })))
}

// ---------------------------------------------------------------------------
// Machines & PKI Enrollment / Revocation
// ---------------------------------------------------------------------------

fn detect_reverse_proxy(headers: &HeaderMap) -> (bool, Option<&'static str>) {
    if headers.contains_key("cf-ray") || headers.contains_key("cf-connecting-ip") {
        return (true, Some("Cloudflare"));
    }
    const PROXY_HEADERS: &[&str] = &[
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "forwarded",
        "via",
    ];
    if PROXY_HEADERS.iter().any(|h| headers.contains_key(*h)) {
        return (true, Some("Reverse Proxy"));
    }
    (false, None)
}

async fn get_machines(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let (behind_reverse_proxy, reverse_proxy_provider) = detect_reverse_proxy(&headers);
    let machines = state.store.list_machines()?;
    let online_ids = state.agents.online_machine_ids().await;
    let online_key_ids = state.agents.online_key_ids().await;
    let (keys, groups) = {
        let pki = state
            .pki
            .lock()
            .map_err(|_| ServerError::Internal("PKI mutex poisoned".to_string()))?;
        let keys = pki.client_keys().to_vec();
        let groups = pki.list_groups_public(|kid| online_key_ids.contains(kid));
        (keys, groups)
    };
    let live_kid_statuses = state.live_kid_statuses.read().await.clone();
    let lockdown_statuses = state.lockdown_statuses.read().await.clone();
    let agent_update_statuses = state.agent_update_statuses.read().await.clone();
    let auto_update_on_connect = state
        .store
        .load_auto_update_on_connect()
        .unwrap_or(false);
    Ok(Json(json!({
        "machines": machines,
        "online_machine_ids": online_ids,
        "live_kid_statuses": live_kid_statuses,
        "lockdown_statuses": lockdown_statuses,
        "agent_update_statuses": agent_update_statuses,
        "server_version": env!("CARGO_PKG_VERSION"),
        "auto_update_on_connect": auto_update_on_connect,
        "keys": keys,
        "groups": groups,
        "signing_pubkey_hex": state.signing_key.public_key_hex(),
        "available_targets": available_targets(Some(&state.data_dir)),
        "tls_enabled": state.web_tls.is_some(),
        "behind_reverse_proxy": behind_reverse_proxy,
        "reverse_proxy_provider": reverse_proxy_provider,
        "http_bind": state.config.server.http_bind,
        "tunnel_bind": state.config.tunnel.bind_addr,
        "dedicated_tunnel_port": !crate::config::is_dedicated_tunnel_disabled(&state.config.tunnel.bind_addr),
        "server_now_epoch": now_unix_epoch(),
    })))
}

async fn get_machine_targets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    Ok(Json(json!({
        "targets": available_targets(Some(&state.data_dir)),
    })))
}

#[derive(Deserialize)]
struct CreateKeyGroupRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    permissions: Option<Vec<String>>,
}

async fn post_create_machine_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateKeyGroupRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let group = {
        let mut pki = state
            .pki
            .lock()
            .map_err(|_| ServerError::Internal("PKI mutex poisoned".to_string()))?;
        pki.create_group(req.name, req.description, req.permissions)
            .map_err(ServerError::BadRequest)?
    };
    let public_view = json!({
        "id": group.id,
        "name": group.name,
        "description": group.description,
        "permissions": group.permissions,
        "created_at": group.created_at,
        "ca_fingerprint_sha256": group.ca_fingerprint_sha256,
        "server_sni": tether_core::group_sni(&group.id),
        "client_key_count": 0,
        "active_key_count": 0,
        "online_count": 0,
    });
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "create_key_group",
        &group.id,
        json!({ "name": group.name }),
    )?;
    Ok((StatusCode::CREATED, Json(json!({ "group": public_view }))))
}

async fn delete_machine_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(group_id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let removed_client_keys = {
        let mut pki = state
            .pki
            .lock()
            .map_err(|_| ServerError::Internal("PKI mutex poisoned".to_string()))?;
        pki.delete_group(&group_id)
            .map_err(ServerError::NotFound)?
    };
    let disconnected = state.agents.disconnect_by_group_id(&group_id).await;
    for mid in &disconnected {
        let _ = state.store.set_machine_offline(mid);
    }
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "delete_key_group",
        &group_id,
        json!({
            "removed_client_keys": removed_client_keys,
            "disconnected_machines": disconnected,
        }),
    )?;
    Ok(Json(json!({
        "group_id": group_id,
        "removed_client_keys": removed_client_keys,
        "disconnected_machines": disconnected,
    })))
}

#[derive(Deserialize)]
struct GenerateClientRequest {
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    use_hostname: bool,
    #[serde(default)]
    enrollment_ttl_hours: Option<u64>,
    #[serde(default)]
    max_enrollments: Option<u32>,
    #[serde(default = "default_machine_label")]
    label: String,
    #[serde(default)]
    server_addr: Option<String>,
    #[serde(default)]
    fallback_server_addr: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default = "default_client_target")]
    target: String,
    #[serde(default = "default_true_bool")]
    auto_persist: bool,
}

fn default_true_bool() -> bool {
    true
}

fn default_client_target() -> String {
    host_default_target_id().to_string()
}

fn sanitize_download_segment(raw: &str) -> String {
    let s: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        "client".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

async fn post_generate_client(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GenerateClientRequest>,
) -> Result<Response, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let device_name = req.device_name.trim().to_string();
    if !req.use_hostname && device_name.is_empty() {
        return Err(ServerError::BadRequest(
            "device_name must not be empty (or set use_hostname: true for a reusable fleet installer)"
                .to_string(),
        ));
    }
    let group_id = match req.group_id {
        Some(g) if !g.trim().is_empty() => g.trim().to_string(),
        _ => state.default_group_id()?,
    };
    let server_addr = req
        .server_addr
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| state.config.tunnel.bind_addr.clone());

    let (target, template_bytes) = load_agent_template(&req.target, Some(&state.data_dir))?;

    let (key_record, stamped_exe) = {
        let mut pki = state
            .pki
            .lock()
            .map_err(|_| ServerError::Internal("PKI mutex poisoned".to_string()))?;
        pki.mint_and_stamp_client_ex(
            &group_id,
            device_name,
            req.label.trim().to_string(),
            server_addr.clone(),
            req.fallback_server_addr.clone(),
            DesktopCodec::Auto,
            req.auto_persist,
            req.use_hostname,
            req.enrollment_ttl_hours,
            req.max_enrollments,
            &template_bytes,
        )
        .map_err(ServerError::BadRequest)?
    };

    let sha256 = sha256_hex(&stamped_exe);
    let safe_dev = if key_record.is_enrollment_key {
        let short_id = key_record
            .id
            .strip_prefix("key_")
            .unwrap_or(&key_record.id);
        format!("fleet-{}", sanitize_download_segment(short_id))
    } else {
        sanitize_download_segment(&key_record.device_name)
    };
    let ext = if target.os_name() == "windows" { ".exe" } else { "" };
    let filename = format!("guard-agent-{}-{}{}", safe_dev, target.id(), ext);

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "generate_signed_client",
        &key_record.id,
        json!({
            "device_name": key_record.device_name,
            "group_id": group_id,
            "target": target.id(),
            "server_addr": server_addr,
            "fallback_server_addr": key_record.fallback_server_addr,
            "auto_persist": key_record.auto_persist,
            "use_hostname": key_record.is_enrollment_key,
            "enrollment_expires_at": key_record.enrollment_expires_at,
            "max_enrollments": key_record.max_enrollments,
            "sha256": sha256,
            "size_bytes": stamped_exe.len(),
        }),
    )?;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp_headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", filename)) {
        resp_headers.insert(CONTENT_DISPOSITION, cd);
    }
    if let Ok(v) = HeaderValue::from_str(&key_record.id) {
        resp_headers.insert(HeaderName::from_static("x-tetherguard-key-id"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&key_record.group_id) {
        resp_headers.insert(HeaderName::from_static("x-tetherguard-group-id"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&key_record.cert_sha256) {
        resp_headers.insert(HeaderName::from_static("x-tetherguard-cert-sha256"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&sha256) {
        resp_headers.insert(HeaderName::from_static("x-tetherguard-sha256"), v);
    }
    if let Ok(v) = HeaderValue::from_str(target.id()) {
        resp_headers.insert(HeaderName::from_static("x-tetherguard-target"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&filename) {
        resp_headers.insert(HeaderName::from_static("x-tetherguard-filename"), v);
    }

    Ok((StatusCode::OK, resp_headers, stamped_exe).into_response())
}

#[derive(Deserialize)]
struct EnrollMachineRequest {
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    use_hostname: bool,
    #[serde(default)]
    enrollment_ttl_hours: Option<u64>,
    #[serde(default)]
    max_enrollments: Option<u32>,
    #[serde(default = "default_machine_label")]
    label: String,
    #[serde(default)]
    server_addr: Option<String>,
    #[serde(default)]
    fallback_server_addr: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default = "default_true_bool")]
    auto_persist: bool,
}

fn default_machine_label() -> String {
    "TetherGuard Agent".to_string()
}

async fn post_enroll_machine(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EnrollMachineRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let device_name = req.device_name.trim().to_string();
    if !req.use_hostname && device_name.is_empty() {
        return Err(ServerError::BadRequest(
            "device_name must not be empty (or set use_hostname: true for a reusable fleet profile)"
                .to_string(),
        ));
    }
    let group_id = match req.group_id {
        Some(g) if !g.trim().is_empty() => g.trim().to_string(),
        _ => state.default_group_id()?,
    };
    let server_addr = req
        .server_addr
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| state.config.tunnel.bind_addr.clone());

    let (key_record, signed_profile) = {
        let mut pki = state
            .pki
            .lock()
            .map_err(|_| ServerError::Internal("PKI mutex poisoned".to_string()))?;
        pki.mint_signed_profile_ex(
            &group_id,
            device_name,
            req.label.trim().to_string(),
            server_addr,
            req.fallback_server_addr,
            DesktopCodec::Auto,
            req.auto_persist,
            req.use_hostname,
            req.enrollment_ttl_hours,
            req.max_enrollments,
        )
        .map_err(ServerError::BadRequest)?
    };

    let profile_uri = encode_profile_uri(&signed_profile).map_err(ServerError::Crypto)?;
    let profile_json = serde_json::to_string_pretty(&signed_profile)?;
    let qr_svg = render_qr_svg(&profile_uri).unwrap_or_default();
    let short_id = key_record
        .id
        .strip_prefix("key_")
        .unwrap_or(&key_record.id);
    let safe_dev = if key_record.is_enrollment_key {
        "fleet".to_string()
    } else {
        sanitize_download_segment(&key_record.device_name)
    };
    let filename = format!("tetherguard-profile-{}-{}.tethercfg", safe_dev, short_id);

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "enroll_machine",
        &key_record.id,
        json!({
            "device_name": key_record.device_name,
            "group_id": group_id,
            "auto_persist": key_record.auto_persist,
            "use_hostname": key_record.is_enrollment_key,
            "enrollment_expires_at": key_record.enrollment_expires_at,
            "max_enrollments": key_record.max_enrollments,
            "fallback_server_addr": key_record.fallback_server_addr,
        }),
    )?;

    Ok(Json(json!({
        "key_record": key_record,
        "profile_uri": profile_uri,
        "profile_json": profile_json,
        "qr_svg": qr_svg,
        "filename": filename,
        "signing_pubkey_hex": state.signing_key.public_key_hex(),
    })))
}

async fn post_revoke_machine(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(key_id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let revoked_rec = {
        let mut pki = state
            .pki
            .lock()
            .map_err(|_| ServerError::Internal("PKI mutex poisoned".to_string()))?;
        pki.revoke_client_key(&key_id)
            .map_err(ServerError::NotFound)?
    };

    let disconnected = state.agents.disconnect_by_key_id(&key_id).await;
    for mid in &disconnected {
        let _ = state.store.set_machine_offline(mid);
    }

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "revoke_machine_key",
        &key_id,
        json!({ "device_name": revoked_rec.device_name, "disconnected_machines": disconnected }),
    )?;

    Ok(Json(json!({
        "key_record": revoked_rec,
        "disconnected_machines": disconnected,
    })))
}

#[derive(Deserialize)]
struct MachineLockdownRequest {
    action: guard_policy::LockdownAction,
    #[serde(default)]
    allow_lan_dns: bool,
    #[serde(default)]
    block_all_downloads: bool,
    #[serde(default)]
    allowed_extension_ids: Vec<String>,
}

async fn post_machine_lockdown(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(machine_id): AxumPath<String>,
    Json(req): Json<MachineLockdownRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let mid = machine_id.trim().to_string();
    if mid.is_empty() {
        return Err(ServerError::BadRequest(
            "machine_id must not be empty".to_string(),
        ));
    }

    let (policy, _) = state.current_policy()?;
    let accounts = state.store.list_discovered_accounts(Some(&mid), false)?;
    let mut kid_accounts: Vec<String> = Vec::new();
    let mut exempt_admin_accounts: Vec<String> = Vec::new();
    for acct in &accounts {
        if is_default_windows_account_sid_or_name(&acct.os_user_id, &acct.username).is_some() {
            continue;
        }
        let (status, _) = classify_discovered_account(&policy, acct);
        let u = acct.username.trim();
        let label = if !u.is_empty() {
            u
        } else {
            acct.os_user_id.trim()
        };
        if label.is_empty() {
            continue;
        }
        match status {
            "bound" => {
                if !u.is_empty() && !kid_accounts.iter().any(|x| x.eq_ignore_ascii_case(u)) {
                    kid_accounts.push(u.to_string());
                }
            }
            "exempt_admin" => {
                if !exempt_admin_accounts
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(label))
                {
                    exempt_admin_accounts.push(label.to_string());
                }
            }
            _ => {}
        }
    }
    for ov in &policy.account_overrides {
        if ov.mode != AccountOverrideMode::ExemptAdmin {
            continue;
        }
        let norm_sid = normalize_sid(&ov.sid);
        if !account_override_matches(ov, &mid, &norm_sid) {
            continue;
        }
        let label = if !ov.username.trim().is_empty() {
            ov.username.trim()
        } else {
            ov.sid.trim()
        };
        if !label.is_empty()
            && !exempt_admin_accounts
                .iter()
                .any(|x| x.eq_ignore_ascii_case(label))
        {
            exempt_admin_accounts.push(label.to_string());
        }
    }

    let request_id = format!("ld-{}", Uuid::new_v4().simple());
    let cmd = guard_policy::GuardServerCommand::RunLockdown {
        request_id: request_id.clone(),
        action: req.action,
        kid_accounts: kid_accounts.clone(),
        exempt_admin_accounts: exempt_admin_accounts.clone(),
        allow_lan_dns: req.allow_lan_dns,
        block_all_downloads: req.block_all_downloads,
        allowed_extension_ids: req.allowed_extension_ids.clone(),
    };

    let delivered = state.agents.send_to_machine(&mid, cmd).await;
    if !delivered {
        return Err(ServerError::Conflict(format!(
            "Machine '{}' is offline; connect the agent before running remote lockdown.",
            mid
        )));
    }

    state.record_audit(
        &actor.id,
        &actor.display_name,
        &format!("lockdown.{}", req.action.as_str()),
        &mid,
        json!({
            "request_id": request_id,
            "action": req.action.as_str(),
            "kid_accounts": kid_accounts,
            "exempt_admin_accounts": exempt_admin_accounts,
            "allow_lan_dns": req.allow_lan_dns,
            "block_all_downloads": req.block_all_downloads,
            "allowed_extension_ids": req.allowed_extension_ids,
        }),
    )?;

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "request_id": request_id,
            "machine_id": mid,
            "action": req.action,
            "kid_accounts": kid_accounts,
        })),
    ))
}

async fn delete_machine_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(key_id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    {
        let mut pki = state
            .pki
            .lock()
            .map_err(|_| ServerError::Internal("PKI mutex poisoned".to_string()))?;
        pki.delete_client_key(&key_id)
            .map_err(ServerError::NotFound)?;
    }

    let disconnected = state.agents.disconnect_by_key_id(&key_id).await;
    for mid in &disconnected {
        let _ = state.store.set_machine_offline(mid);
    }

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "delete_machine_key",
        &key_id,
        json!({ "disconnected_machines": disconnected }),
    )?;

    Ok(Json(json!({
        "key_id": key_id,
        "disconnected_machines": disconnected,
    })))
}

// ---------------------------------------------------------------------------
// Alerts, Encrypted Snapshots, Audit & Offline TOTP
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LimitQuery {
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_limit() -> usize {
    100
}

async fn get_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LimitQuery>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let alerts = state.store.list_alert_events(q.limit)?;
    Ok(Json(json!({ "alerts": alerts })))
}

async fn post_ack_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Operator)?;
    let updated = state.store.acknowledge_alert(id, &actor.display_name)?;
    if !updated {
        return Err(ServerError::NotFound(format!("Alert #{} not found", id)));
    }
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "acknowledge_alert",
        &id.to_string(),
        json!({}),
    )?;
    Ok(Json(json!({ "ok": true, "id": id })))
}

#[derive(Deserialize)]
struct AckAlertsBatchRequest {
    ids: Vec<i64>,
}

async fn post_ack_alerts_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AckAlertsBatchRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Operator)?;
    if req.ids.is_empty() {
        return Err(ServerError::BadRequest("ids must not be empty".to_string()));
    }
    let count = state
        .store
        .acknowledge_alerts_batch(&req.ids, &actor.display_name)?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "acknowledge_alerts_batch",
        &format!("{} alerts", req.ids.len()),
        json!({ "requested_ids": req.ids.len(), "acknowledged_count": count }),
    )?;
    Ok(Json(json!({
        "ok": true,
        "acknowledged_count": count,
    })))
}

#[derive(Deserialize, Default)]
struct ExportAlertsQuery {
    #[serde(default = "default_export_format")]
    format: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    unacked_only: bool,
    #[serde(default = "default_export_limit")]
    limit: usize,
}

fn default_export_format() -> String {
    "csv".to_string()
}

fn default_export_limit() -> usize {
    5000
}

fn csv_escape_cell(raw: &str) -> String {
    // Defend against spreadsheet formula injection when opened in Excel/Sheets.
    let safe = if matches!(raw.as_bytes().first(), Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')) {
        format!("'{}", raw)
    } else {
        raw.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

fn format_utc_iso_epoch(epoch: u64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(epoch as i64) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.year(),
            dt.month() as u8,
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        ),
        Err(_) => epoch.to_string(),
    }
}

async fn get_alerts_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ExportAlertsQuery>,
) -> Result<Response, ServerError> {
    let actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let fmt = q.format.trim().to_ascii_lowercase();
    if fmt != "csv" && fmt != "json" {
        return Err(ServerError::BadRequest(
            "format must be 'csv' or 'json'".to_string(),
        ));
    }
    let sev = q
        .severity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str_to_severity);
    let kind = q
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));

    let alerts = state
        .store
        .list_alert_events_filtered(sev, kind, q.unacked_only, q.limit)?;
    let now = now_unix_epoch();
    let stamp = format_utc_iso_epoch(now).replace([':', '-'], "");

    let _ = state.record_audit(
        &actor.id,
        &actor.display_name,
        "export_alerts_log",
        &fmt,
        json!({
            "count": alerts.len(),
            "severity": q.severity,
            "kind": q.kind,
            "unacked_only": q.unacked_only,
        }),
    );

    if fmt == "json" {
        let body = serde_json::to_vec_pretty(&json!({
            "exported_at_epoch": now,
            "exported_at_utc": format_utc_iso_epoch(now),
            "filters": {
                "severity": q.severity.unwrap_or_else(|| "all".to_string()),
                "kind": q.kind.unwrap_or_else(|| "all".to_string()),
                "unacked_only": q.unacked_only,
            },
            "count": alerts.len(),
            "alerts": alerts,
        }))?;
        let mut resp = Response::new(axum::body::Body::from(body));
        let h = resp.headers_mut();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Ok(cd) = HeaderValue::from_str(&format!(
            "attachment; filename=\"tetherguard-alerts-{}.json\"",
            stamp
        )) {
            h.insert(CONTENT_DISPOSITION, cd);
        }
        return Ok(resp);
    }

    let mut csv = String::from(
        "id,created_at_utc,severity,event_kind,machine_id,profile_id,rule_id,app_name,exe_path,domain,summary,acknowledged,acked_by\r\n",
    );
    for a in &alerts {
        let p = &a.payload_json;
        let exe_path = p
            .get("exe_path")
            .or_else(|| p.get("file_path"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let app_name = p
            .get("app_name")
            .or_else(|| p.get("file_name"))
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| {
                if exe_path.is_empty() {
                    ""
                } else {
                    guard_policy::extract_basename(exe_path)
                }
            });
        let domain = p.get("domain").and_then(|v| v.as_str()).unwrap_or("");
        let summary = p
            .get("summary")
            .or_else(|| p.get("reason"))
            .or_else(|| p.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let row = [
            a.id.to_string(),
            format_utc_iso_epoch(a.created_at),
            format!("{:?}", a.severity),
            a.event_kind.clone(),
            a.machine_id.clone(),
            a.profile_id.clone().unwrap_or_default(),
            a.rule_id.clone().unwrap_or_default(),
            app_name.to_string(),
            exe_path.to_string(),
            domain.to_string(),
            summary.to_string(),
            a.acknowledged.to_string(),
            a.acked_by.clone().unwrap_or_default(),
        ];
        csv.push_str(
            &row.iter()
                .map(|c| csv_escape_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        csv.push_str("\r\n");
    }

    let mut resp = Response::new(axum::body::Body::from(csv));
    let h = resp.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(cd) = HeaderValue::from_str(&format!(
        "attachment; filename=\"tetherguard-alerts-{}.csv\"",
        stamp
    )) {
        h.insert(CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

#[derive(Deserialize, Default)]
struct ApproveExeFromAlertRequest {
    /// `"profile"` (default) or `"global"` (all kid profiles).
    #[serde(default = "default_approve_scope")]
    scope: String,
    /// `"exact_path"` (default) or `"basename"`.
    #[serde(default = "default_match_mode")]
    match_mode: String,
    /// Also allow in Homework Mode (for profile scope; global apps already work in Homework Mode).
    #[serde(default = "default_true_bool")]
    include_homework: bool,
    /// Automatically acknowledge all unacknowledged alerts matching this exe.
    #[serde(default = "default_true_bool")]
    acknowledge_matching: bool,
}

fn default_approve_scope() -> String {
    "profile".to_string()
}

fn default_match_mode() -> String {
    "exact_path".to_string()
}

async fn post_approve_exe_from_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    payload: Option<Json<ApproveExeFromAlertRequest>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let req = payload.map(|j| j.0).unwrap_or_default();

    let Some(ev) = state.store.get_alert_event(id)? else {
        return Err(ServerError::NotFound(format!("Alert #{} not found", id)));
    };
    let p = &ev.payload_json;
    let exe_path = p
        .get("exe_path")
        .or_else(|| p.get("file_path"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let app_name = p
        .get("app_name")
        .or_else(|| p.get("file_name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            exe_path
                .as_deref()
                .map(guard_policy::extract_basename)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    let sha256 = p
        .get("sha256")
        .or_else(|| p.get("file_sha256"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|s| s.to_ascii_lowercase());

    if exe_path.is_none() && app_name.is_none() {
        return Err(ServerError::BadRequest(
            "This alert does not contain an executable path or application name".to_string(),
        ));
    }

    let match_mode = req.match_mode.trim().to_ascii_lowercase();
    let chosen_pattern = if match_mode == "basename" {
        app_name
            .clone()
            .or_else(|| exe_path.clone())
            .unwrap_or_default()
    } else {
        exe_path
            .clone()
            .or_else(|| app_name.clone())
            .unwrap_or_default()
    };
    let display_name = app_name.clone().unwrap_or_else(|| chosen_pattern.clone());
    let is_install_block = ev.event_kind == "InstallBlocked";

    let mut scope = req.scope.trim().to_ascii_lowercase();
    if scope != "profile" && scope != "global" {
        return Err(ServerError::BadRequest(
            "scope must be 'profile' or 'global'".to_string(),
        ));
    }

    let (mut policy, _) = state.current_policy()?;
    let target_profile_id = ev
        .profile_id
        .clone()
        .or_else(|| {
            p.get("profile_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .filter(|pid| policy.profile(pid).is_some());

    if scope == "profile" && target_profile_id.is_none() {
        scope = "global".to_string();
    }

    if scope == "global" {
        if !policy
            .defaults
            .global_allowed_apps
            .iter()
            .any(|g| g.trim().eq_ignore_ascii_case(&chosen_pattern))
        {
            policy
                .defaults
                .global_allowed_apps
                .push(chosen_pattern.clone());
        }
        if is_install_block {
            if let Some(ref h) = sha256 {
                if !policy
                    .defaults
                    .install_blocker
                    .global_whitelist
                    .sha256_hashes
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(h))
                {
                    policy
                        .defaults
                        .install_blocker
                        .global_whitelist
                        .sha256_hashes
                        .push(h.clone());
                }
            }
            if let Some(ref ep) = exe_path {
                if !policy
                    .defaults
                    .install_blocker
                    .global_whitelist
                    .path_globs
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(ep))
                {
                    policy
                        .defaults
                        .install_blocker
                        .global_whitelist
                        .path_globs
                        .push(ep.clone());
                }
            }
        }
    } else if let Some(ref pid) = target_profile_id {
        if let Some(prof) = policy.profile_mut(pid) {
            // Remove any conflicting explicit blocked rule matching this executable.
            let candidate_for_match = exe_path.as_deref().unwrap_or(&chosen_pattern);
            prof.app_rules.blocked.retain(|r| {
                !guard_policy::path_glob_matches(&r.path_glob, candidate_for_match)
            });

            if !prof
                .app_rules
                .always_allowed
                .iter()
                .any(|r| r.path_glob.trim().eq_ignore_ascii_case(&chosen_pattern))
            {
                prof.app_rules.always_allowed.push(guard_policy::AppRule {
                    name: display_name.clone(),
                    path_glob: chosen_pattern.clone(),
                    cmdline_glob: None,
                    parent_path_glob: None,
                });
            }

            let was_hw = p
                .get("matched_rule")
                .and_then(|v| v.as_str())
                .is_some_and(|r| r == "homework_mode");
            if req.include_homework || was_hw {
                if !prof
                    .homework_mode
                    .allowed_apps
                    .iter()
                    .any(|a| a.trim().eq_ignore_ascii_case(&chosen_pattern))
                {
                    prof.homework_mode.allowed_apps.push(chosen_pattern.clone());
                }
            }

            if is_install_block {
                if let Some(ref h) = sha256 {
                    if !prof
                        .install_whitelist
                        .sha256_hashes
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(h))
                    {
                        prof.install_whitelist.sha256_hashes.push(h.clone());
                    }
                }
                if let Some(ref ep) = exe_path {
                    if !prof
                        .install_whitelist
                        .path_globs
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(ep))
                    {
                        prof.install_whitelist.path_globs.push(ep.clone());
                    }
                }
            }
        }
    }

    policy.validate()?;
    let now = now_unix_epoch();
    let new_rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&policy, &new_rev, now)?;
    let dns_cfg = state.current_dns_config().ok();
    let pushed_machines = broadcast_policy_update(&state, &new_rev, policy, dns_cfg).await;
    state.event_bus.publish(ServerEvent::PolicyUpdated {
        revision_id: new_rev.clone(),
        updated_by: actor.display_name.clone(),
    });

    let ack_label = format!("approved by {}", actor.display_name);
    let mut acknowledged_count = 0usize;
    if !ev.acknowledged && state.store.acknowledge_alert(id, &ack_label)? {
        acknowledged_count += 1;
    }
    if req.acknowledge_matching {
        let match_profile = if scope == "global" {
            None
        } else {
            target_profile_id.as_deref()
        };
        acknowledged_count += state.store.acknowledge_matching_exe_alerts(
            match_profile,
            exe_path.as_deref(),
            app_name.as_deref(),
            &ack_label,
        )?;
    }

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "approve_exe_from_alert",
        &chosen_pattern,
        json!({
            "alert_id": id,
            "scope": scope,
            "profile_id": target_profile_id,
            "match_mode": match_mode,
            "include_homework": req.include_homework,
            "sha256": sha256,
            "revision_id": new_rev,
            "pushed_machines": pushed_machines,
            "acknowledged_count": acknowledged_count,
        }),
    )?;

    Ok(Json(json!({
        "ok": true,
        "alert_id": id,
        "scope": scope,
        "profile_id": target_profile_id,
        "pattern": chosen_pattern,
        "revision_id": new_rev,
        "pushed_machines": pushed_machines,
        "acknowledged_count": acknowledged_count,
    })))
}

async fn get_snapshots(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let snapshots = state.store.list_snapshots(100)?;
    Ok(Json(json!({ "snapshots": snapshots })))
}

async fn get_snapshot_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(alert_id): AxumPath<String>,
) -> Result<Response, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let jpeg = state
        .store
        .load_snapshot_jpeg(&alert_id)?
        .ok_or_else(|| ServerError::NotFound(format!("Snapshot '{}' not found", alert_id)))?;
    let mut resp = Response::new(axum::body::Body::from(jpeg));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("image/jpeg"));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    Ok(resp)
}

#[derive(Deserialize)]
struct PinRequest {
    pinned: bool,
}

async fn post_pin_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(alert_id): AxumPath<String>,
    Json(req): Json<PinRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Operator)?;
    let updated = state.store.set_snapshot_pinned(&alert_id, req.pinned)?;
    if !updated {
        return Err(ServerError::NotFound(format!(
            "Snapshot '{}' not found",
            alert_id
        )));
    }
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "pin_snapshot",
        &alert_id,
        json!({ "pinned": req.pinned }),
    )?;
    Ok(Json(json!({ "alert_id": alert_id, "pinned": req.pinned })))
}

async fn delete_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(alert_id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let deleted = state.store.delete_unpinned_snapshot(&alert_id)?;
    if !deleted {
        return Err(ServerError::NotFound(format!(
            "Snapshot '{}' not found",
            alert_id
        )));
    }
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "dismiss_snapshot",
        &alert_id,
        json!({}),
    )?;
    Ok(Json(json!({ "deleted": true, "alert_id": alert_id })))
}

// ---------------------------------------------------------------------------
// Approval Queue (`GET /api/v1/approvals` & `POST /api/v1/approvals/{id}/resolve`)
// ---------------------------------------------------------------------------

async fn get_approvals(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LimitQuery>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let (policy, _) = state.current_policy()?;
    let pending = state.store.list_pending_approvals(q.limit)?;
    let items: Vec<serde_json::Value> = pending
        .into_iter()
        .map(|rec| {
            let p = &rec.payload_json;
            let requested_minutes = p
                .get("requested_minutes")
                .or_else(|| p.get("minutes"))
                .and_then(|v| v.as_u64());
            let chore_id = p
                .get("chore_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let chore_reward = chore_id.as_deref().and_then(|cid| {
                rec.profile_id
                    .as_deref()
                    .and_then(|pid| policy.profile(pid))
                    .and_then(|prof| prof.chores.iter().find(|c| c.id == cid))
                    .map(|c| c.reward_minutes as u64)
            }).or_else(|| p.get("reward_minutes").and_then(|v| v.as_u64()));
            let chore_label = chore_id.as_deref().and_then(|cid| {
                rec.profile_id
                    .as_deref()
                    .and_then(|pid| policy.profile(pid))
                    .and_then(|prof| prof.chores.iter().find(|c| c.id == cid))
                    .map(|c| c.label.clone())
            }).or_else(|| p.get("label").and_then(|v| v.as_str()).map(str::to_string));

            json!({
                "id": rec.id,
                "event_kind": rec.event_kind,
                "machine_id": rec.machine_id,
                "profile_id": rec.profile_id,
                "severity": rec.severity,
                "created_at": rec.created_at,
                "payload_json": rec.payload_json,
                "requested_minutes": requested_minutes,
                "chore_id": chore_id,
                "chore_label": chore_label,
                "reward_minutes": chore_reward,
                "exe_path": p.get("exe_path").or_else(|| p.get("file_path")).and_then(|v| v.as_str()),
                "file_name": p.get("file_name").and_then(|v| v.as_str()),
                "sha256": p.get("sha256").or_else(|| p.get("file_sha256")).and_then(|v| v.as_str()),
                "verified_publisher": p.get("verified_publisher").and_then(|v| v.as_str()),
                "file_size_bytes": p.get("file_size_bytes").and_then(|v| v.as_u64()),
                "quarantine_scope": p.get("quarantine_scope").and_then(|v| v.as_str()),
                "source": p.get("source").and_then(|v| v.as_str()),
                "usb_serial": p.get("serial_number").or_else(|| p.get("serial")).and_then(|v| v.as_str()),
                "usb_hardware_id": p.get("hardware_id").and_then(|v| v.as_str()),
                "usb_label": p.get("label").or_else(|| p.get("device_name")).and_then(|v| v.as_str()),
                "domain": p.get("domain").and_then(|v| v.as_str()),
                "reason": p.get("reason").or_else(|| p.get("summary")).or_else(|| p.get("message")).and_then(|v| v.as_str()),
            })
        })
        .collect();
    Ok(Json(json!({ "approvals": items })))
}

async fn post_resolve_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<ResolveApprovalRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let parent = require_auth(&state, &headers, true, ParentRole::Operator)?;
    if req.decision.trim().eq_ignore_ascii_case("approve") {
        if let Some(ev) = state.store.get_alert_event(id)? {
            if matches!(
                ev.event_kind.as_str(),
                "InstallBlocked" | "UsbBlocked" | "DnsBlocked"
            ) && !parent.has_role(ParentRole::Admin)
            {
                return Err(ServerError::Forbidden(format!(
                    "Role '{}' cannot approve '{}' security exceptions (requires 'admin')",
                    parent.role, ev.event_kind
                )));
            }
        }
    }
    let actor = ActionActor::from(&parent);
    let result = resolve_approval_item(&state, &actor, id, req).await?;
    Ok(Json(result))
}

async fn post_discord_interaction(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ServerError> {
    let response = handle_discord_interaction(&state, &headers, &body).await?;
    Ok(Json(response))
}

async fn get_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LimitQuery>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let entries = state.store.list_audit(q.limit)?;
    let chain_valid = state.store.verify_audit_chain()?;
    Ok(Json(json!({
        "entries": entries,
        "chain_valid": chain_valid,
    })))
}

async fn get_offline_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Admin)?;
    let secret = state.current_offline_totp_secret()?;
    let verifier =
        OfflineTotpVerifier::from_base32_secret(&secret, state.offline_totp_config.clone())?;
    let uri = verifier.otpauth_uri("TetherGuard-Offline", "FamilyOverride");
    let qr_svg = render_qr_svg(&uri)?;
    Ok(Json(json!({
        "secret_base32": secret,
        "otpauth_uri": uri,
        "qr_svg": qr_svg,
        "digits": state.offline_totp_config.digits,
        "step_secs": state.offline_totp_config.step_secs,
    })))
}

async fn post_rotate_offline_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let secret = OfflineTotpVerifier::generate_secret_base32()?;
    state
        .store
        .save_offline_totp_secret(&secret, now_unix_epoch())?;
    let pushed = broadcast_offline_totp_secret(&state, secret.clone()).await;

    let verifier =
        OfflineTotpVerifier::from_base32_secret(&secret, state.offline_totp_config.clone())?;
    let uri = verifier.otpauth_uri("TetherGuard-Offline", "FamilyOverride");
    let qr_svg = render_qr_svg(&uri)?;

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "rotate_offline_totp",
        "offline_totp",
        json!({ "pushed_machines": pushed }),
    )?;

    Ok(Json(json!({
        "secret_base32": secret,
        "otpauth_uri": uri,
        "qr_svg": qr_svg,
        "pushed_machines": pushed,
    })))
}

// ---------------------------------------------------------------------------
// Live SSE & WebSocket Event Streams
// ---------------------------------------------------------------------------

async fn events_sse(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ServerError> {
    let actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let rx = state.event_bus.subscribe();
    let revoked_rx = state.revoked_sessions_tx.subscribe();
    let session_hash = actor.session_token_sha256;
    let stream = futures_util::stream::unfold(
        (rx, revoked_rx, session_hash),
        |(mut rx, mut revoked_rx, session_hash)| async move {
            loop {
                tokio::select! {
                    biased;
                    rev = revoked_rx.recv() => {
                        match rev {
                            Ok(h) if h == session_hash => return None,
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            _ => continue,
                        }
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok(ev) => {
                                if let Ok(json_str) = serde_json::to_string(&ev) {
                                    return Some((
                                        Ok(SseEvent::default().data(json_str)),
                                        (rx, revoked_rx, session_hash),
                                    ));
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                }
            }
        },
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

async fn events_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ServerError> {
    if !is_same_origin_ws(&headers, state.config.server.trust_proxy_headers, false) {
        return Err(ServerError::Forbidden(
            "Cross-origin WebSocket upgrade rejected".to_string(),
        ));
    }
    let actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    if actor.via_cookie
        && !is_same_origin_ws(&headers, state.config.server.trust_proxy_headers, true)
    {
        return Err(ServerError::Forbidden(
            "Cookie-authenticated WebSocket requires a same-origin Origin header".to_string(),
        ));
    }
    let bus = state.event_bus.clone();
    let restart_requested = state.restart_requested.clone();
    let restart_notify = state.restart_notify.clone();
    let revoked_rx = state.revoked_sessions_tx.subscribe();
    let session_hash = actor.session_token_sha256;
    Ok(ws.on_upgrade(move |socket| {
        drive_ws(
            socket,
            bus,
            restart_requested,
            restart_notify,
            revoked_rx,
            session_hash,
        )
    }))
}

async fn drive_ws(
    mut socket: WebSocket,
    bus: crate::event_bus::EventBus,
    restart_requested: std::sync::Arc<std::sync::atomic::AtomicBool>,
    restart_notify: std::sync::Arc<tokio::sync::Notify>,
    mut revoked_rx: tokio::sync::broadcast::Receiver<String>,
    session_hash: String,
) {
    let mut rx = bus.subscribe();
    loop {
        if restart_requested.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = socket.send(WsMessage::Close(None)).await;
            break;
        }
        tokio::select! {
            biased;
            rev = revoked_rx.recv() => {
                if let Ok(h) = rev {
                    if h == session_hash {
                        let _ = socket.send(WsMessage::Close(None)).await;
                        break;
                    }
                }
            }
            _ = restart_notify.notified() => {
                if restart_requested.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = socket.send(WsMessage::Close(None)).await;
                    break;
                }
            }
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        if let Ok(text) = serde_json::to_string(&ev) {
                            if socket.send(WsMessage::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(WsMessage::Ping(p))) => {
                        if socket.send(WsMessage::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

/// Helper for tests or internal callers to inspect the event bus cleanly.
pub fn publish_event(state: &AppState, event: ServerEvent) {
    state.event_bus.publish(event);
}

// ---------------------------------------------------------------------------
// Unified Kid Action Endpoint (`POST /api/v1/kids/{profile_id}/actions`)
// ---------------------------------------------------------------------------

async fn post_kid_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(profile_id): AxumPath<String>,
    Json(req): Json<KidActionRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let required_role = match &req {
        KidActionRequest::AllowInstalls { .. }
        | KidActionRequest::ToggleTrustMode { .. }
        | KidActionRequest::UpdateHardwareControls { .. } => ParentRole::Admin,
        KidActionRequest::Lock { .. }
        | KidActionRequest::GrantBonus { .. }
        | KidActionRequest::ToggleHomework { .. }
        | KidActionRequest::ToggleHoliday { .. }
        | KidActionRequest::RequestSnapshot { .. } => ParentRole::Operator,
    };
    let actor = ActionActor::from(&require_auth(&state, &headers, true, required_role)?);
    let result = execute_kid_action(&state, &actor, &profile_id, req).await?;
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// Discovered Accounts & Manual SID Bind / Unbind
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct AccountsQuery {
    #[serde(default)]
    machine_id: Option<String>,
    #[serde(default)]
    unassigned: bool,
}

/// Classify a discovered account against the active policy into `(status, exempt_source)`.
/// `exempt_source` is `Some("os")` for OS-detected Administrators, `Some("manual")` for manual
/// `policy.account_overrides`, and `None` for bound or unassigned accounts.
fn classify_discovered_account(
    policy: &PolicyDocument,
    a: &DiscoveredAccountRecord,
) -> (&'static str, Option<&'static str>) {
    let check = DiscoveredAccount {
        sid: a.os_user_id.clone(),
        username: a.username.clone(),
        machine_id: a.machine_id.clone(),
        is_admin: a.is_admin,
        group_sids: a.group_sids.clone(),
    };
    if a.is_admin || is_exempt_admin_or_system(&check).is_some() {
        return ("exempt_admin", Some("os"));
    }
    if let Some(ov) = find_account_override(policy, &a.machine_id, &a.os_user_id) {
        return match ov.mode {
            AccountOverrideMode::ExemptAdmin => ("exempt_admin", Some("manual")),
            AccountOverrideMode::Ignored => ("ignored", Some("manual")),
        };
    }
    if a.bound_profile_id.is_some() {
        ("bound", None)
    } else {
        ("unassigned", None)
    }
}

async fn get_accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AccountsQuery>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let (policy, _) = state.current_policy()?;
    let accounts = state
        .store
        .list_discovered_accounts(q.machine_id.as_deref(), false)?;
    let machines = state.store.list_machines().unwrap_or_default();
    let mut items: Vec<serde_json::Value> = Vec::new();
    for a in accounts {
        if is_default_windows_account_sid_or_name(&a.os_user_id, &a.username).is_some() {
            continue;
        }
        let (status, exempt_source) = classify_discovered_account(&policy, &a);
        if q.unassigned && status != "unassigned" {
            continue;
        }
        let machine = machines.iter().find(|m| m.machine_id == a.machine_id);
        let os_family = a.os_family.or_else(|| machine.and_then(|m| m.os_family));
        let arch = machine.and_then(|m| m.arch.clone());
        items.push(json!({
            "machine_id": a.machine_id,
            "os_user_id": a.os_user_id,
            "os_family": os_family,
            "arch": arch,
            "username": a.username,
            "display_name": a.display_name,
            "is_admin": a.is_admin,
            "group_sids": a.group_sids,
            "bound_profile_id": a.bound_profile_id,
            "status": status,
            "exempt_source": exempt_source,
            "last_seen_epoch": a.last_seen_epoch,
        }));
    }
    Ok(Json(json!({ "accounts": items })))
}

#[derive(Deserialize)]
struct BindAccountRequest {
    machine_id: String,
    #[serde(alias = "windows_sid")]
    os_user_id: String,
    profile_id: String,
    #[serde(default)]
    username: Option<String>,
}

async fn post_bind_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BindAccountRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let machine_id = req.machine_id.trim();
    let norm_sid = normalize_sid(&req.os_user_id);
    let profile_id = req.profile_id.trim();

    if machine_id.is_empty() || norm_sid.is_empty() || profile_id.is_empty() {
        return Err(ServerError::BadRequest(
            "machine_id, os_user_id, and profile_id are required".to_string(),
        ));
    }

    // Safety Invariant: NEVER bind built-in or discovered OS Administrator/root accounts.
    if let Some(reason) = is_builtin_admin_or_system_sid(&norm_sid) {
        return Err(ServerError::BadRequest(format!(
            "Refused to bind protected OS account '{}': {}",
            norm_sid, reason
        )));
    }
    let existing = state.store.get_discovered_account(machine_id, &norm_sid)?;
    if let Some(ref rec) = existing {
        let check = DiscoveredAccount {
            sid: rec.os_user_id.clone(),
            username: rec.username.clone(),
            machine_id: rec.machine_id.clone(),
            is_admin: rec.is_admin,
            group_sids: rec.group_sids.clone(),
        };
        if let Some(reason) = is_exempt_admin_or_system(&check) {
            return Err(ServerError::BadRequest(format!(
                "Refused to bind OS Administrator account '{}': {}",
                norm_sid, reason
            )));
        }
    }

    let (mut policy, _) = state.current_policy()?;
    if policy.profile(profile_id).is_none() {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    }
    let check_name = req
        .username
        .as_deref()
        .or_else(|| existing.as_ref().map(|e| e.username.as_str()))
        .unwrap_or("");
    if let Some(reason) = is_default_windows_account_sid_or_name(&norm_sid, check_name) {
        return Err(ServerError::BadRequest(format!(
            "Refused to bind built-in default Windows account '{}': {}",
            norm_sid, reason
        )));
    }
    if let Some(ov) = find_account_override(&policy, machine_id, &norm_sid) {
        let label = match ov.mode {
            AccountOverrideMode::ExemptAdmin => "Exempt Admin",
            AccountOverrideMode::Ignored => "Ignored",
        };
        return Err(ServerError::BadRequest(format!(
            "Account '{}' is manually marked as {}; clear that override before binding to a kid profile.",
            norm_sid, label
        )));
    }

    // Remove any existing binding of this (machine_id, os_user_id) on another profile first,
    // without disturbing identical numeric UIDs (e.g., 1000 / 501) bound on other household PCs.
    for p in &mut policy.profiles {
        p.bound_accounts
            .retain(|b| !bound_account_matches(b, machine_id, &norm_sid));
    }

    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| existing.as_ref().map(|e| e.username.clone()))
        .unwrap_or_else(|| norm_sid.clone());

    let now = now_unix_epoch();
    if let Some(target_profile) = policy.profile_mut(profile_id) {
        target_profile.bound_accounts.push(BoundAccount {
            sid: norm_sid.clone(),
            username: username.clone(),
            machine_id: machine_id.to_string(),
            bound_at: format!("{}", now),
            source: BindingSource::Manual,
        });
    }
    policy.validate()?;

    let new_rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&policy, &new_rev, now)?;
    let _ = state
        .store
        .set_discovered_account_binding(machine_id, &norm_sid, Some(profile_id));

    let dns_cfg = state.current_dns_config().ok();
    let pushed = broadcast_policy_update(&state, &new_rev, policy, dns_cfg).await;

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "bind_account",
        &format!("{}:{}", machine_id, norm_sid),
        json!({
            "profile_id": profile_id,
            "username": username,
            "revision_id": new_rev,
            "pushed_machines": pushed,
        }),
    )?;

    Ok(Json(json!({
        "bound": true,
        "machine_id": machine_id,
        "os_user_id": norm_sid,
        "profile_id": profile_id,
        "revision_id": new_rev,
        "pushed_machines": pushed,
    })))
}

#[derive(Deserialize)]
struct UnbindAccountRequest {
    machine_id: String,
    #[serde(alias = "windows_sid")]
    os_user_id: String,
}

async fn post_unbind_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UnbindAccountRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let machine_id = req.machine_id.trim();
    let norm_sid = normalize_sid(&req.os_user_id);
    if machine_id.is_empty() || norm_sid.is_empty() {
        return Err(ServerError::BadRequest(
            "machine_id and os_user_id are required".to_string(),
        ));
    }

    let (mut policy, _) = state.current_policy()?;
    let mut removed_from: Option<String> = None;
    for p in &mut policy.profiles {
        let before = p.bound_accounts.len();
        p.bound_accounts
            .retain(|b| !bound_account_matches(b, machine_id, &norm_sid));
        if p.bound_accounts.len() != before {
            removed_from = Some(p.profile_id.clone());
        }
    }

    let now = now_unix_epoch();
    let new_rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&policy, &new_rev, now)?;
    let _ = state
        .store
        .set_discovered_account_binding(machine_id, &norm_sid, None);

    let dns_cfg = state.current_dns_config().ok();
    let pushed = broadcast_policy_update(&state, &new_rev, policy, dns_cfg).await;

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "unbind_account",
        &format!("{}:{}", machine_id, norm_sid),
        json!({
            "previous_profile_id": removed_from,
            "revision_id": new_rev,
            "pushed_machines": pushed,
        }),
    )?;

    Ok(Json(json!({
        "unbound": true,
        "machine_id": machine_id,
        "os_user_id": norm_sid,
        "previous_profile_id": removed_from,
        "revision_id": new_rev,
        "pushed_machines": pushed,
    })))
}

#[derive(Deserialize)]
struct AccountDispositionRequest {
    machine_id: String,
    #[serde(alias = "windows_sid")]
    os_user_id: String,
    disposition: String,
    #[serde(default)]
    username: Option<String>,
}

async fn post_account_disposition(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AccountDispositionRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let machine_id = req.machine_id.trim();
    let norm_sid = normalize_sid(&req.os_user_id);
    let disp = req.disposition.trim().to_ascii_lowercase();
    if machine_id.is_empty() || norm_sid.is_empty() {
        return Err(ServerError::BadRequest(
            "machine_id and os_user_id are required".to_string(),
        ));
    }
    let override_mode = match disp.as_str() {
        "exempt_admin" => Some(AccountOverrideMode::ExemptAdmin),
        "ignored" => Some(AccountOverrideMode::Ignored),
        "unassigned" => None,
        _ => {
            return Err(ServerError::BadRequest(
                "disposition must be 'exempt_admin', 'ignored', or 'unassigned'".to_string(),
            ));
        }
    };

    // Safety Invariant: OS Administrators & built-in system accounts cannot be downgraded or overridden.
    if let Some(reason) = is_builtin_admin_or_system_sid(&norm_sid) {
        return Err(ServerError::BadRequest(format!(
            "OS Administrator/system account '{}' cannot be modified: {}",
            norm_sid, reason
        )));
    }
    let existing = state.store.get_discovered_account(machine_id, &norm_sid)?;
    if let Some(ref rec) = existing {
        let check = DiscoveredAccount {
            sid: rec.os_user_id.clone(),
            username: rec.username.clone(),
            machine_id: rec.machine_id.clone(),
            is_admin: rec.is_admin,
            group_sids: rec.group_sids.clone(),
        };
        if let Some(reason) = is_exempt_admin_or_system(&check) {
            return Err(ServerError::BadRequest(format!(
                "OS Administrator account '{}' cannot be modified: {}",
                norm_sid, reason
            )));
        }
    }

    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| existing.as_ref().map(|e| e.username.clone()))
        .unwrap_or_else(|| norm_sid.clone());

    let now = now_unix_epoch();
    let (mut policy, _) = state.current_policy()?;
    policy
        .account_overrides
        .retain(|ov| !account_override_matches(ov, machine_id, &norm_sid));

    if let Some(mode) = override_mode {
        for p in &mut policy.profiles {
            p.bound_accounts
                .retain(|b| !bound_account_matches(b, machine_id, &norm_sid));
        }
        let _ = state
            .store
            .set_discovered_account_binding(machine_id, &norm_sid, None);
        policy.account_overrides.push(AccountOverride {
            sid: norm_sid.clone(),
            username: username.clone(),
            machine_id: machine_id.to_string(),
            mode,
            updated_at: format!("{}", now),
            updated_by: actor.display_name.clone(),
        });
    }
    policy.validate()?;

    let new_rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&policy, &new_rev, now)?;
    let dns_cfg = state.current_dns_config().ok();
    let pushed = broadcast_policy_update(&state, &new_rev, policy, dns_cfg).await;

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "set_account_disposition",
        &format!("{}:{}", machine_id, norm_sid),
        json!({
            "disposition": disp,
            "username": username,
            "revision_id": new_rev,
            "pushed_machines": pushed,
        }),
    )?;

    Ok(Json(json!({
        "ok": true,
        "machine_id": machine_id,
        "os_user_id": norm_sid,
        "disposition": disp,
        "revision_id": new_rev,
        "pushed_machines": pushed,
    })))
}

// ---------------------------------------------------------------------------
// On-Demand Remote Control WebSocket Bridge (Desktop + Terminal + Files)
// ---------------------------------------------------------------------------

fn is_same_origin_ws(
    headers: &HeaderMap,
    trust_proxy_headers: bool,
    require_origin: bool,
) -> bool {
    if let Some(sfs) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        if sfs.trim().eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }
    let Some(origin_raw) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return !require_origin;
    };
    let origin_trim = origin_raw.trim();
    if origin_trim.is_empty() || origin_trim.eq_ignore_ascii_case("null") {
        return false;
    }
    let origin_authority = origin_trim
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
        .unwrap_or(origin_trim);
    let host_raw = if trust_proxy_headers {
        headers
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .or_else(|| headers.get("host").and_then(|v| v.to_str().ok()))
    } else {
        headers.get("host").and_then(|v| v.to_str().ok())
    };
    let Some(host_trim) = host_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    origin_authority.eq_ignore_ascii_case(host_trim)
}

fn is_allowed_remote_server_message(msg: &ServerMessage) -> bool {
    matches!(
        msg,
        ServerMessage::DesktopStart { .. }
            | ServerMessage::DesktopUpdate { .. }
            | ServerMessage::DesktopRequestKeyframe { .. }
            | ServerMessage::DesktopStop { .. }
            | ServerMessage::DesktopListMonitors { .. }
            | ServerMessage::ClipboardGet { .. }
            | ServerMessage::ClipboardSet { .. }
            | ServerMessage::InputEvent { .. }
            | ServerMessage::FsListDrives { .. }
            | ServerMessage::FsListDir { .. }
            | ServerMessage::FsMkdir { .. }
            | ServerMessage::FsRename { .. }
            | ServerMessage::FsDelete { .. }
            | ServerMessage::FsDownloadStart { .. }
            | ServerMessage::FsUploadStart { .. }
            | ServerMessage::FsTransferCancel { .. }
            | ServerMessage::TermOpen { .. }
            | ServerMessage::TermResize { .. }
            | ServerMessage::TermClose { .. }
    )
}

async fn machine_remote_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(machine_id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, ServerError> {
    if !is_same_origin_ws(&headers, state.config.server.trust_proxy_headers, false) {
        return Err(ServerError::Forbidden(
            "Cross-origin WebSocket upgrade rejected".to_string(),
        ));
    }
    let actor = require_auth(&state, &headers, false, ParentRole::Admin)?;
    if actor.via_cookie
        && !is_same_origin_ws(&headers, state.config.server.trust_proxy_headers, true)
    {
        return Err(ServerError::Forbidden(
            "Cookie-authenticated WebSocket requires a same-origin Origin header".to_string(),
        ));
    }
    let mid = machine_id.trim().to_string();
    if mid.is_empty() {
        return Err(ServerError::BadRequest(
            "machine_id must not be empty".to_string(),
        ));
    }
    let online = state
        .agents
        .online_machine_ids()
        .await
        .iter()
        .any(|m| m == &mid);
    if !online {
        return Err(ServerError::Conflict(format!(
            "Machine '{}' is offline; connect the agent before starting Remote Control.",
            mid
        )));
    }
    Ok(ws.on_upgrade(move |socket| drive_remote_ws(socket, state, mid, actor)))
}

async fn drive_remote_ws(
    mut socket: WebSocket,
    state: AppState,
    machine_id: String,
    actor: AuthenticatedParent,
) {
    let viewer_id = NEXT_REMOTE_VIEWER_ID.fetch_add(1, Ordering::Relaxed);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<WireFrame>(128);
    let (video_tx, mut video_rx) = mpsc::channel::<WireFrame>(8);
    if !state
        .agents
        .attach_remote_viewer(
            &machine_id,
            RemoteViewerSink {
                viewer_id,
                ctrl_tx,
                video_tx,
            },
        )
        .await
    {
        let _ = socket
            .send(WsMessage::Text(
                json!({
                    "type": "agent_disconnected",
                    "message": "Agent disconnected before session attached"
                })
                .to_string()
                .into(),
            ))
            .await;
        return;
    }

    let _ = state.record_audit(
        &actor.id,
        &actor.display_name,
        "remote_session.started",
        &machine_id,
        json!({ "viewer_id": viewer_id }),
    );

    let machine_rec = state.store.get_machine(&machine_id).ok().flatten();
    let ready = json!({
        "type": "session_ready",
        "machine_id": machine_id,
        "os_family": machine_rec.as_ref().and_then(|m| m.os_family),
        "arch": machine_rec.as_ref().and_then(|m| m.arch.clone()),
    });
    if socket
        .send(WsMessage::Text(ready.to_string().into()))
        .await
        .is_err()
    {
        state
            .agents
            .detach_remote_viewer(&machine_id, viewer_id)
            .await;
        let _ = state.record_audit(
            &actor.id,
            &actor.display_name,
            "remote_session.ended",
            &machine_id,
            json!({ "viewer_id": viewer_id }),
        );
        return;
    }

    let mut active_desktop_sessions: HashSet<u32> = HashSet::new();
    let mut active_term_sessions: HashSet<u32> = HashSet::new();
    let mut active_transfers: HashSet<u32> = HashSet::new();
    let mut revoked_rx = state.revoked_sessions_tx.subscribe();

    loop {
        tokio::select! {
            biased;
            rev = revoked_rx.recv() => {
                if let Ok(h) = rev {
                    if h == actor.session_token_sha256 {
                        let _ = socket.send(WsMessage::Close(None)).await;
                        break;
                    }
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(WsMessage::Text(text))) => {
                        let msg: ServerMessage = match serde_json::from_str(&text) {
                            Ok(m) => m,
                            Err(e) => {
                                let _ = socket
                                    .send(WsMessage::Text(
                                        json!({
                                            "type": "error",
                                            "message": format!("Invalid command JSON: {}", e)
                                        })
                                        .to_string()
                                        .into(),
                                    ))
                                    .await;
                                continue;
                            }
                        };
                        if !is_allowed_remote_server_message(&msg) {
                            let _ = socket
                                .send(WsMessage::Text(
                                    json!({
                                        "type": "error",
                                        "message": "Command is not permitted on remote-ws"
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                            continue;
                        }
                        match &msg {
                            ServerMessage::DesktopStart { session_id, .. } => {
                                active_desktop_sessions.insert(*session_id);
                            }
                            ServerMessage::DesktopStop { session_id } => {
                                active_desktop_sessions.remove(session_id);
                            }
                            ServerMessage::TermOpen { session_id, shell, .. } => {
                                active_term_sessions.insert(*session_id);
                                let _ = state.record_audit(
                                    &actor.id,
                                    &actor.display_name,
                                    "remote_terminal.opened",
                                    &machine_id,
                                    json!({
                                        "session_id": session_id,
                                        "shell": shell.as_deref().unwrap_or("default"),
                                    }),
                                );
                            }
                            ServerMessage::TermClose { session_id } => {
                                active_term_sessions.remove(session_id);
                            }
                            ServerMessage::FsDownloadStart { transfer_id, path } => {
                                active_transfers.insert(*transfer_id);
                                let _ = state.record_audit(
                                    &actor.id,
                                    &actor.display_name,
                                    "remote_fs.download",
                                    &machine_id,
                                    json!({ "transfer_id": transfer_id, "path": path }),
                                );
                            }
                            ServerMessage::FsUploadStart { transfer_id, dir, filename, total_size } => {
                                active_transfers.insert(*transfer_id);
                                let _ = state.record_audit(
                                    &actor.id,
                                    &actor.display_name,
                                    "remote_fs.upload",
                                    &machine_id,
                                    json!({
                                        "transfer_id": transfer_id,
                                        "dir": dir,
                                        "filename": filename,
                                        "total_size": total_size,
                                    }),
                                );
                            }
                            ServerMessage::FsDelete { path, recursive, .. } => {
                                let _ = state.record_audit(
                                    &actor.id,
                                    &actor.display_name,
                                    "remote_fs.delete",
                                    &machine_id,
                                    json!({ "path": path, "recursive": recursive }),
                                );
                            }
                            ServerMessage::FsRename { from, to, .. } => {
                                let _ = state.record_audit(
                                    &actor.id,
                                    &actor.display_name,
                                    "remote_fs.rename",
                                    &machine_id,
                                    json!({ "from": from, "to": to }),
                                );
                            }
                            ServerMessage::FsMkdir { path, .. } => {
                                let _ = state.record_audit(
                                    &actor.id,
                                    &actor.display_name,
                                    "remote_fs.mkdir",
                                    &machine_id,
                                    json!({ "path": path }),
                                );
                            }
                            ServerMessage::FsTransferCancel { transfer_id } => {
                                active_transfers.remove(transfer_id);
                            }
                            _ => {}
                        }
                        if !state
                            .agents
                            .send_to_machine(&machine_id, GuardServerCommand::RemoteSession { message: msg })
                            .await
                        {
                            let _ = socket
                                .send(WsMessage::Text(
                                    json!({
                                        "type": "agent_disconnected",
                                        "message": "Agent disconnected"
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Binary(bin))) => {
                        let Ok(frame) = WireFrame::from_ws_binary(&bin) else {
                            continue;
                        };
                        if !matches!(frame.frame_type, FrameType::TerminalData | FrameType::FileChunk) {
                            continue;
                        }
                        if !state.agents.send_raw_to_machine(&machine_id, frame).await {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Ping(p))) => {
                        let _ = socket.send(WsMessage::Pong(p)).await;
                    }
                    Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            maybe_ctrl = ctrl_rx.recv() => {
                match maybe_ctrl {
                    Some(frame) => {
                        let send_res = match frame.frame_type {
                            FrameType::ControlJson => {
                                let text = String::from_utf8_lossy(&frame.payload).into_owned();
                                socket.send(WsMessage::Text(text.into())).await
                            }
                            FrameType::DesktopFrame | FrameType::TerminalData | FrameType::FileChunk => {
                                socket.send(WsMessage::Binary(frame.to_ws_binary().into())).await
                            }
                            _ => Ok(()),
                        };
                        if send_res.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = socket
                            .send(WsMessage::Text(
                                json!({
                                    "type": "agent_disconnected",
                                    "message": "Agent disconnected"
                                })
                                .to_string()
                                .into(),
                            ))
                            .await;
                        break;
                    }
                }
            }
            maybe_video = video_rx.recv() => {
                match maybe_video {
                    Some(frame) => {
                        if socket.send(WsMessage::Binary(frame.to_ws_binary().into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }

    state
        .agents
        .detach_remote_viewer(&machine_id, viewer_id)
        .await;
    for sid in active_desktop_sessions {
        let _ = state
            .agents
            .send_to_machine(
                &machine_id,
                GuardServerCommand::RemoteSession {
                    message: ServerMessage::DesktopStop { session_id: sid },
                },
            )
            .await;
    }
    for sid in active_term_sessions {
        let _ = state
            .agents
            .send_to_machine(
                &machine_id,
                GuardServerCommand::RemoteSession {
                    message: ServerMessage::TermClose { session_id: sid },
                },
            )
            .await;
    }
    for tid in active_transfers {
        let _ = state
            .agents
            .send_to_machine(
                &machine_id,
                GuardServerCommand::RemoteSession {
                    message: ServerMessage::FsTransferCancel { transfer_id: tid },
                },
            )
            .await;
    }
    let _ = state.record_audit(
        &actor.id,
        &actor.display_name,
        "remote_session.ended",
        &machine_id,
        json!({ "viewer_id": viewer_id }),
    );
}

// ---------------------------------------------------------------------------
// One-Click Encrypted Backup Export & Import
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct BackupExportRequest {
    #[serde(default)]
    passphrase: Option<String>,
}

async fn post_backup_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<BackupExportRequest>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let req = payload.map(|j| j.0).unwrap_or_default();
    let now = now_unix_epoch();
    let bundle = state
        .store
        .export_encrypted_backup(req.passphrase.as_deref(), now)?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "export_backup",
        "server_backup",
        json!({ "kdf": bundle.kdf }),
    )?;
    Ok(Json(json!({ "backup": bundle })))
}

#[derive(Deserialize)]
struct BackupImportRequest {
    backup: EncryptedBackupBundle,
    #[serde(default)]
    passphrase: Option<String>,
}

async fn post_backup_import(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BackupImportRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let now = now_unix_epoch();
    let restored =
        state
            .store
            .import_encrypted_backup(&req.backup, req.passphrase.as_deref(), now)?;

    let pushed_policy = broadcast_policy_update(
        &state,
        &restored.policy_revision_id,
        restored.policy.clone(),
        Some(restored.dns_config.clone()),
    )
    .await;
    let pushed_rules = if !restored.rules_toml.trim().is_empty() {
        broadcast_rules_update(&state, restored.rules_toml.clone()).await
    } else {
        Vec::new()
    };

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "import_backup",
        &restored.policy_revision_id,
        json!({
            "restored_accounts": restored.discovered_accounts.len(),
            "pushed_policy_machines": pushed_policy,
            "pushed_rules_machines": pushed_rules,
        }),
    )?;

    Ok(Json(json!({
        "restored": true,
        "policy_revision_id": restored.policy_revision_id,
        "restored_accounts": restored.discovered_accounts.len(),
        "pushed_policy_machines": pushed_policy,
    })))
}

// ---------------------------------------------------------------------------
// Ed25519 Signed Agent Update Distribution
// ---------------------------------------------------------------------------

async fn get_updates(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let updates = state.store.list_agent_updates()?;
    let auto_update_on_connect = state
        .store
        .load_auto_update_on_connect()
        .unwrap_or(false);
    let agent_update_statuses = state.agent_update_statuses.read().await.clone();
    Ok(Json(json!({
        "server_version": env!("CARGO_PKG_VERSION"),
        "signing_pubkey_hex": state.signing_key.public_key_hex(),
        "auto_update_on_connect": auto_update_on_connect,
        "bundled_targets": available_targets(Some(&state.data_dir)),
        "agent_update_statuses": agent_update_statuses,
        "updates": updates,
    })))
}

#[derive(Deserialize, Default)]
struct PushBundledUpdateRequest {
    #[serde(default)]
    machine_id: Option<String>,
    #[serde(default)]
    force: bool,
}

async fn post_push_bundled_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Option<Json<PushBundledUpdateRequest>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let req = payload.map(|j| j.0).unwrap_or_default();

    let target_machines: Vec<String> = match req
        .machine_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(mid) => vec![mid.to_string()],
        None => state.agents.online_machine_ids().await,
    };

    let mut pushed_machines = Vec::new();
    let mut skipped_machines = Vec::new();

    for mid in target_machines {
        match push_bundled_update_to_machine(&state, &mid, req.force).await? {
            BundledPushOutcome::Pushed {
                machine_id,
                target,
                version,
            } => {
                pushed_machines.push(json!({
                    "machine_id": machine_id,
                    "target": target,
                    "version": version,
                }));
            }
            BundledPushOutcome::Skipped(skip) => {
                skipped_machines.push(skip);
            }
        }
    }

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "push_bundled_agent_update",
        env!("CARGO_PKG_VERSION"),
        json!({
            "machine_id": req.machine_id,
            "force": req.force,
            "pushed_count": pushed_machines.len(),
            "skipped_count": skipped_machines.len(),
        }),
    )?;

    Ok(Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "pushed_machines": pushed_machines,
        "skipped_machines": skipped_machines,
    })))
}

#[derive(Deserialize)]
struct SetAutoUpdateRequest {
    enabled: bool,
}

async fn post_set_auto_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SetAutoUpdateRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let now = now_unix_epoch();
    state
        .store
        .save_auto_update_on_connect(req.enabled, now)?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "set_auto_update_on_connect",
        "updates",
        json!({ "enabled": req.enabled }),
    )?;
    Ok(Json(json!({
        "ok": true,
        "auto_update_on_connect": req.enabled,
    })))
}

#[derive(Deserialize)]
struct PublishUpdateRequest {
    version: String,
    #[serde(default = "default_update_target")]
    target: String,
    #[serde(default)]
    release_notes: String,
    binary_base64: String,
}

fn default_update_target() -> String {
    "windows-x64".to_string()
}

async fn post_publish_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PublishUpdateRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let version = req.version.trim();
    if version.is_empty() || version.len() > 64 {
        return Err(ServerError::BadRequest(
            "Invalid update version".to_string(),
        ));
    }
    let binary_bytes = BASE64
        .decode(req.binary_base64.trim())
        .map_err(|e| ServerError::BadRequest(format!("Invalid binary_base64: {}", e)))?;
    if binary_bytes.is_empty() {
        return Err(ServerError::BadRequest(
            "Update binary cannot be empty".to_string(),
        ));
    }

    let (canonical_target, os_family, arch) = parse_update_target(&req.target).ok_or_else(|| {
        ServerError::BadRequest(format!(
            "Unsupported agent update target '{}' (supported: windows-x64, windows-arm64, linux-x64, linux-arm64, macos-arm64, macos-x64)",
            req.target.trim()
        ))
    })?;

    let now = now_unix_epoch();
    let manifest = AgentUpdateManifest {
        version: version.to_string(),
        target: canonical_target.to_string(),
        os_family,
        arch: arch.to_string(),
        sha256_hex: sha256_hex(&binary_bytes),
        size_bytes: binary_bytes.len() as u64,
        download_path: format!("/api/v1/updates/{}/binary?target={}", version, canonical_target),
        released_at_epoch: now,
        expires_at_epoch: Some(now.saturating_add(7 * 24 * 3600)),
        release_notes: req.release_notes.trim().to_string(),
    };
    let signed = SignedAgentUpdate::sign(&manifest, &state.signing_key)?;
    let stored = state
        .store
        .save_agent_update(&manifest, &signed, &binary_bytes)?;

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "publish_agent_update",
        &format!("{} ({})", version, canonical_target),
        json!({
            "target": manifest.target,
            "os_family": manifest.os_family.as_str(),
            "arch": manifest.arch,
            "sha256_hex": manifest.sha256_hex,
            "size_bytes": manifest.size_bytes,
        }),
    )?;

    Ok(Json(json!({
        "update": stored,
        "signing_pubkey_hex": state.signing_key.public_key_hex(),
    })))
}

#[derive(Deserialize, Default)]
struct PushUpdateRequest {
    #[serde(default)]
    machine_id: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    inline_payload: bool,
}

async fn post_push_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(version): AxumPath<String>,
    payload: Option<Json<PushUpdateRequest>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let req = payload.map(|j| j.0).unwrap_or_default();
    let canonical_target = match req.target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => Some(
            parse_update_target(t)
                .map(|(canon, _, _)| canon)
                .unwrap_or(t),
        ),
        None => None,
    };
    let Some((meta, bytes)) = state
        .store
        .load_agent_update_binary(&version, canonical_target)?
    else {
        return Err(ServerError::NotFound(format!(
            "Agent update '{}'{} not found",
            version,
            canonical_target
                .map(|t| format!(" (target '{}')", t))
                .unwrap_or_default()
        )));
    };

    if let Some(mid) = req.machine_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(machine) = state.store.get_machine(mid)? {
            if let Some(m_os) = machine.os_family {
                if m_os != meta.os_family {
                    return Err(ServerError::BadRequest(format!(
                        "Refused to push {} update to '{}' running {}",
                        meta.target,
                        mid,
                        m_os.as_str()
                    )));
                }
            }
        }
    }

    let inline = if req.inline_payload {
        Some(bytes)
    } else {
        None
    };
    let delivered = push_signed_agent_update(
        &state,
        meta.signed.clone(),
        inline,
        req.machine_id.as_deref(),
        Some(meta.os_family),
        Some(meta.arch.as_str()),
    )
    .await;

    let now = now_unix_epoch();
    for mid in &delivered {
        let view = crate::state::AgentUpdateStatusView {
            machine_id: mid.clone(),
            version: Some(version.clone()),
            stage: "pushing".to_string(),
            ok: true,
            detail: format!("Streaming signed v{} ({}) over mTLS...", version, meta.target),
            updated_at: now,
        };
        {
            let mut statuses = state.agent_update_statuses.write().await;
            statuses.insert(mid.clone(), view.clone());
        }
        state.event_bus.publish(ServerEvent::AgentUpdateStatus {
            machine_id: view.machine_id,
            version: view.version,
            stage: view.stage,
            ok: view.ok,
            detail: view.detail,
            updated_at: view.updated_at,
        });
    }

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "push_agent_update",
        &format!("{} ({})", version, meta.target),
        json!({
            "target": meta.target,
            "os_family": meta.os_family.as_str(),
            "arch": meta.arch,
            "delivered_machines": delivered,
            "inline_payload": req.inline_payload,
        }),
    )?;

    Ok(Json(json!({
        "version": version,
        "target": meta.target,
        "os_family": meta.os_family,
        "arch": meta.arch,
        "signed": meta.signed,
        "delivered_machines": delivered,
    })))
}

#[derive(Deserialize, Default)]
struct UpdateTargetQuery {
    #[serde(default)]
    target: Option<String>,
}

async fn get_update_binary(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(version): AxumPath<String>,
    Query(q): Query<UpdateTargetQuery>,
) -> Result<Response, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Admin)?;
    let canonical_target = match q.target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => Some(
            parse_update_target(t)
                .map(|(canon, _, _)| canon)
                .unwrap_or(t),
        ),
        None => None,
    };
    let Some((meta, bytes)) = state
        .store
        .load_agent_update_binary(&version, canonical_target)?
    else {
        return Err(ServerError::NotFound(format!(
            "Agent update '{}' not found",
            version
        )));
    };

    let mut resp = Response::new(axum::body::Body::from(bytes));
    let hdrs = resp.headers_mut();
    hdrs.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    hdrs.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hdrs.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(v) = HeaderValue::from_str(&meta.sha256_hex) {
        hdrs.insert(HeaderName::from_static("x-tetherguard-sha256"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&meta.signed.signature_hex) {
        hdrs.insert(HeaderName::from_static("x-tetherguard-signature"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&meta.target) {
        hdrs.insert(HeaderName::from_static("x-tetherguard-target"), v);
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct ToggleServerPersistenceRequest {
    enabled: bool,
}

async fn get_server_persistence(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Admin)?;
    let backend = state.persistence.clone();
    let spec = state.runtime_spec.clone();
    let status = tokio::task::spawn_blocking(move || backend.status(&spec))
        .await
        .map_err(|e| ServerError::Internal(format!("Persistence status task failed: {}", e)))?;
    Ok(Json(json!({
        "status": status,
        "runtime": {
            "http_bind": state.config.server.http_bind,
            "tunnel_bind": state.config.tunnel.bind_addr,
            "tls_enabled": state.web_tls.is_some(),
            "data_dir": state.data_dir.to_string_lossy(),
            "signing_pubkey_hex": state.signing_key.public_key_hex(),
        }
    })))
}

async fn post_server_persistence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ToggleServerPersistenceRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let backend = state.persistence.clone();
    let spec = state.runtime_spec.clone();
    let enabled = req.enabled;
    let result = tokio::task::spawn_blocking(move || {
        let msg = if enabled {
            // Do not start a second server process over the currently running sockets;
            // register boot/logon auto-start persistence cleanly.
            backend.install(&spec, false)?
        } else {
            backend.uninstall(&spec)?
        };
        let status = backend.status(&spec);
        Ok::<_, String>((msg, status))
    })
    .await
    .map_err(|e| ServerError::Internal(format!("Persistence toggle task failed: {}", e)))?;

    let (message, status) = result.map_err(ServerError::BadRequest)?;
    let action_name = if enabled {
        "server_persistence_enabled"
    } else {
        "server_persistence_disabled"
    };
    state.record_audit(
        &actor.id,
        &actor.display_name,
        action_name,
        &status.service_or_task_name,
        json!({
            "enabled": enabled,
            "installed": status.installed,
            "mechanism": status.mechanism,
            "message": message,
        }),
    )?;

    Ok(Json(json!({
        "ok": true,
        "message": message,
        "status": status,
    })))
}

#[derive(Deserialize)]
struct UploadTlsRequest {
    cert_pem: String,
    key_pem: String,
}

async fn get_server_tls(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Admin)?;
    let acme_view = state.acme.as_ref().map(|m| m.status_view());
    if let Some(ref mgr) = state.web_tls {
        let st = mgr.status();
        Ok(Json(json!({
            "enabled": st.enabled,
            "mode": st.mode,
            "source": st.source,
            "fingerprint_sha256": st.fingerprint_sha256,
            "acme_domain": st.acme_domain,
            "not_before_epoch": st.not_before_epoch,
            "not_after_epoch": st.not_after_epoch,
            "last_updated_epoch": st.last_updated_epoch,
            "acme": acme_view,
        })))
    } else {
        Ok(Json(json!({
            "enabled": false,
            "mode": "plaintext",
            "source": "disabled (--no-tls)",
            "fingerprint_sha256": "",
            "acme_domain": null,
            "not_before_epoch": null,
            "not_after_epoch": null,
            "last_updated_epoch": 0,
            "acme": null,
        })))
    }
}

async fn post_server_tls_acme_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateAcmeConfigRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let acme_mgr = state.acme.as_ref().ok_or_else(|| {
        ServerError::BadRequest(
            "HTTPS TLS is not enabled on this server instance (restart without --no-tls)"
                .to_string(),
        )
    })?;

    let av = acme_mgr.update_config(req).map_err(ServerError::BadRequest)?;
    let target_label = if av.domain.is_empty() {
        "auto_ip"
    } else {
        av.domain.as_str()
    };
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "tls.acme_config_updated",
        target_label,
        json!({
            "enabled": av.enabled,
            "domain": av.domain,
            "staging": av.staging,
            "http_port": av.http_port,
        }),
    )?;

    let tls_view = state.web_tls.as_ref().map(|m| m.status());
    Ok(Json(json!({
        "ok": true,
        "tls": tls_view,
        "acme": av,
    })))
}

async fn post_server_tls_acme_provision(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let acme_mgr = state.acme.as_ref().ok_or_else(|| {
        ServerError::BadRequest(
            "HTTPS TLS is not enabled on this server instance (restart without --no-tls)"
                .to_string(),
        )
    })?;

    match acme_mgr.run_check_once(true, true).await {
        Ok(renewed) => {
            let tls_view = state.web_tls.as_ref().map(|m| m.status());
            let av = acme_mgr.status_view();
            let _ = state.record_audit(
                &actor.id,
                &actor.display_name,
                "tls.acme_provision_triggered",
                av.active_target.as_deref().unwrap_or("auto_ip"),
                json!({ "renewed": renewed, "state": av.state }),
            );
            Ok(Json(json!({
                "ok": true,
                "renewed": renewed,
                "tls": tls_view,
                "acme": av,
            })))
        }
        Err(e) => Err(ServerError::BadRequest(e)),
    }
}

async fn post_server_tls_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadTlsRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let mgr = state.web_tls.as_ref().ok_or_else(|| {
        ServerError::BadRequest(
            "HTTPS TLS is not enabled on this server instance (restart without --no-tls)"
                .to_string(),
        )
    })?;

    let st = mgr
        .reload_from_pem(
            &req.cert_pem,
            &req.key_pem,
            "uploaded",
            "Uploaded via Settings API",
            None,
            "web_tls_cert.pem",
            "web_tls_key.pem",
        )
        .map_err(ServerError::BadRequest)?;

    if let Some(ref acme_mgr) = state.acme {
        acme_mgr.disable_for_custom_upload();
    }

    state.record_audit(
        &actor.id,
        &actor.display_name,
        "tls.certificate_reloaded",
        "web_tls",
        json!({
            "fingerprint_sha256": st.fingerprint_sha256,
            "mode": st.mode,
        }),
    )?;

    let acme_view = state.acme.as_ref().map(|m| m.status_view());
    Ok(Json(json!({
        "ok": true,
        "tls": st,
        "acme": acme_view,
    })))
}

// ---------------------------------------------------------------------------
// Direct Config & JSON/TOML File Editor + Graceful Server Restart
// ---------------------------------------------------------------------------

fn key_setting_meta(
    key: &str,
    section: &str,
    label: &str,
    description: &str,
    category: &str,
) -> serde_json::Value {
    json!({
        "key": key,
        "section": section,
        "label": label,
        "description": description,
        "category": category,
    })
}

fn config_toml_key_settings() -> Vec<serde_json::Value> {
    vec![
        key_setting_meta("http_bind", "[server]", "HTTP/HTTPS Bind", "Web UI & API listen address (host:port)", "Network"),
        key_setting_meta("public_url", "[server]", "Public URL", "External URL used for QR pairing & webhook links", "Network"),
        key_setting_meta("trust_proxy_headers", "[server]", "Trust Proxy Headers", "Trust X-Forwarded-* headers from a reverse proxy", "Security"),
        key_setting_meta("enabled", "[server.tls] / [adapters.*]", "Enabled Toggle", "Enable HTTPS/TLS, DNS proxy, or optional external adapters", "Core"),
        key_setting_meta("auto_acme", "[server.tls]", "Auto Let's Encrypt", "Automatic Let's Encrypt HTTPS certificate provisioning", "TLS"),
        key_setting_meta("acme_domain", "[server.tls]", "ACME Domain", "Domain or public IP for Let's Encrypt certificate", "TLS"),
        key_setting_meta("http_redirect_port", "[server.tls]", "HTTP Redirect Port", "Plain HTTP redirect & ACME HTTP-01 fallback port", "TLS"),
        key_setting_meta("bind_addr", "[tunnel]", "Agent Tunnel Bind", "Dedicated mTLS agent port (or \"none\" for single-port 443 SNI)", "Tunnel"),
        key_setting_meta("require_mfa", "[auth]", "Require MFA", "Require TOTP MFA for parent logins", "Security"),
        key_setting_meta("session_ttl_hours", "[auth]", "Session TTL (hrs)", "Parent session lifetime in hours", "Security"),
        key_setting_meta("offline_alert_grace_secs", "[agent_defaults]", "Offline Grace (s)", "Seconds before a missing heartbeat triggers an alert", "Agents"),
        key_setting_meta("upstream_url", "[agent_defaults.dns_proxy]", "Upstream DNS URL", "Default encrypted DoH/DoT upstream resolver URL", "DNS"),
        key_setting_meta("min_severity", "[adapters.*]", "Min Alert Severity", "Minimum severity forwarded to external adapters", "Adapters"),
    ]
}

fn policy_json_key_settings() -> Vec<serde_json::Value> {
    vec![
        key_setting_meta("exempt_admin_accounts", "defaults", "Exempt Admin Accounts", "Windows Admin safety invariant (must stay true)", "Safety"),
        key_setting_meta("timezone", "defaults", "Timezone", "Household timezone for curfews & daily reset", "Schedule"),
        key_setting_meta("profile_id", "profiles", "Profile ID", "Unique kid profile identifier", "Profile"),
        key_setting_meta("display_name", "profiles", "Display Name", "Kid profile display name", "Profile"),
        key_setting_meta("weekday_minutes", "budget", "Weekday Minutes", "Mon-Fri daily screen-time budget (minutes)", "Screen Time"),
        key_setting_meta("weekend_minutes", "budget", "Weekend Minutes", "Sat-Sun daily screen-time budget (minutes)", "Screen Time"),
        key_setting_meta("curfews", "profiles", "Curfews", "Scheduled bedtimes & lockout windows", "Schedule"),
        key_setting_meta("homework_mode", "profiles", "Homework Mode", "Strict allowlist-only study mode settings", "Focus"),
        key_setting_meta("blocked_domains", "web_filter", "Blocked Domains", "Explicitly blocked domain names", "Web Filter"),
        key_setting_meta("blocked_processes", "app_filter", "Blocked Processes", "Blocked executable names", "App Filter"),
        key_setting_meta("trust_mode", "profiles", "Trust Mode", "Toggle strict blocking vs audit/trust mode", "Enforcement"),
        key_setting_meta("block_usb_storage", "usb_control", "Block USB Storage", "Block removable USB storage drives", "Hardware"),
        key_setting_meta("machine_overrides", "profiles", "Device Overrides", "Per-computer schedule/filter overrides", "Per-PC"),
        key_setting_meta("bound_accounts", "profiles", "Bound Accounts", "OS user accounts bound to this profile", "Accounts"),
    ]
}

fn rules_toml_key_settings() -> Vec<serde_json::Value> {
    vec![
        key_setting_meta("schema_version", "root", "Schema Version", "Safety rules schema version", "Schema"),
        key_setting_meta("id", "[[rules]]", "Rule ID", "Unique safety rule identifier", "Rule"),
        key_setting_meta("severity", "[[rules]]", "Severity", "Alert severity (Low, Medium, High, Critical)", "Alerting"),
        key_setting_meta("enabled", "[[rules]]", "Enabled", "Toggle rule evaluation on or off", "Rule"),
        key_setting_meta("keywords", "[[rules]]", "Keywords", "Keyword trigger list", "Detection"),
        key_setting_meta("regex_patterns", "[[rules]]", "Regex Patterns", "Regular expression trigger patterns", "Detection"),
        key_setting_meta("capture_snapshot", "[[rules]]", "Capture Snapshot", "Capture encrypted screenshot on rule trigger", "Privacy"),
        key_setting_meta("notify_parent", "[[rules]]", "Notify Parent", "Push real-time parent notification on trigger", "Alerting"),
        key_setting_meta("cooldown_secs", "[[rules]]", "Cooldown (s)", "Minimum seconds between repeat alerts", "Rate Limit"),
    ]
}

fn dns_config_key_settings() -> Vec<serde_json::Value> {
    vec![
        key_setting_meta("enabled", "root", "Enabled", "Enable local agent DNS filtering proxy", "DNS"),
        key_setting_meta("listen_addr", "root", "Listen Address", "Local DNS proxy bind address (127.0.0.1:53)", "Network"),
        key_setting_meta("upstream_protocol", "root", "Upstream Protocol", "Encrypted DNS protocol (doh or dot)", "Upstream"),
        key_setting_meta("upstream_url", "root", "Upstream URL", "Encrypted upstream DNS endpoint URL", "Upstream"),
        key_setting_meta("upstream_bootstrap_ips", "root", "Bootstrap IPs", "Bootstrap IPs used to resolve upstream hostname", "Upstream"),
        key_setting_meta("failsafe_fallback_dns", "root", "Failsafe DNS", "Fallback resolvers applied on clean agent stop", "Safety"),
        key_setting_meta("always_exempt_domains", "root", "Always Exempt Domains", "Domains never sinkholed (server & upstream)", "Safety"),
    ]
}

fn schedule_delayed_restart(state: &AppState) {
    let st = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        st.request_restart();
    });
}

fn load_config_toml_text(state: &AppState) -> (String, String, bool) {
    let path = state.active_config_path();
    if path.is_file() {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            return (raw, path.display().to_string(), true);
        }
    }
    let rendered = match toml::to_string_pretty(&*state.config) {
        Ok(s) => format!(
            "# TetherGuard server configuration (active runtime defaults)\n# Saving writes this file to: {}\n\n{}",
            path.display(),
            s
        ),
        Err(_) => crate::bundled_assets::DEFAULT_CONFIG_TOML.to_string(),
    };
    (rendered, path.display().to_string(), false)
}

fn write_config_toml_atomic(path: &std::path::Path, content: &str) -> Result<(), ServerError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("toml.tmp");
    std::fs::write(&tmp_path, content.as_bytes())?;
    if let Err(rename_err) = std::fs::rename(&tmp_path, path) {
        // On Windows, replacing an existing file via rename can fail if target exists; write directly as fallback.
        let _ = std::fs::remove_file(&tmp_path);
        std::fs::write(path, content.as_bytes()).map_err(|_| ServerError::Io(rename_err))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

async fn get_server_config_files(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Admin)?;
    let (config_toml, config_path, config_exists_on_disk) = load_config_toml_text(&state);
    let (policy, policy_rev) = state.current_policy()?;
    let policy_json = serde_json::to_string_pretty(&policy)?;
    let rules_toml = state.current_rules_toml()?;
    let dns_cfg = state.current_dns_config()?;
    let dns_json = serde_json::to_string_pretty(&dns_cfg)?;

    Ok(Json(json!({
        "active_config_path": config_path,
        "files": [
            {
                "id": "config.toml",
                "filename": "config.toml",
                "format": "toml",
                "requires_restart": true,
                "exists_on_disk": config_exists_on_disk,
                "disk_path": config_path,
                "description": "Server listeners, HTTPS/ACME TLS, storage retention, auth, agent defaults, and optional external adapters.",
                "content": config_toml,
                "key_settings": config_toml_key_settings(),
            },
            {
                "id": "policy.json",
                "filename": "policy.json",
                "format": "json",
                "requires_restart": false,
                "exists_on_disk": true,
                "disk_path": format!("Encrypted SQLite (live revision: {})", policy_rev),
                "description": "Kid profiles, budgets, curfews, homework mode, web/app filters, USB controls, and per-device overrides (hot-pushes to connected agents).",
                "content": policy_json,
                "key_settings": policy_json_key_settings(),
            },
            {
                "id": "rules.toml",
                "filename": "rules.toml",
                "format": "toml",
                "requires_restart": false,
                "exists_on_disk": true,
                "disk_path": "Encrypted SQLite (active safety rules)",
                "description": "Safety detection rules, severity levels, keyword/regex triggers, and slang lexicon (hot-pushes to connected agents).",
                "content": rules_toml,
                "key_settings": rules_toml_key_settings(),
            },
            {
                "id": "dns_config.json",
                "filename": "dns_config.json",
                "format": "json",
                "requires_restart": false,
                "exists_on_disk": true,
                "disk_path": "Encrypted SQLite (active agent DNS proxy config)",
                "description": "Embedded agent DNS proxy settings: DoH/DoT upstream, bootstrap IPs, failsafe resolvers, and exempt domains (hot-pushes to connected agents).",
                "content": dns_json,
                "key_settings": dns_config_key_settings(),
            }
        ]
    })))
}

#[derive(Deserialize)]
struct PutConfigFileRequest {
    content: String,
    #[serde(default)]
    validate_only: bool,
    #[serde(default)]
    restart: bool,
}

fn reject_unknown_fields(file_label: &str, unknown: Vec<String>) -> Result<(), ServerError> {
    if !unknown.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "Invalid {}: unknown or misspelled setting(s): {}",
            file_label,
            unknown.join(", ")
        )));
    }
    Ok(())
}

async fn put_server_config_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(file_id): AxumPath<String>,
    Json(req): Json<PutConfigFileRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let now = now_unix_epoch();

    let mut revision_id: Option<String> = None;
    let mut pushed_machines: Option<Vec<String>> = None;
    let mut rule_count: Option<usize> = None;
    let requires_restart: bool;
    let mut message: String;

    match file_id.as_str() {
        "config.toml" => {
            requires_restart = true;
            let parsed = crate::config::ServerConfig::from_toml_str(&req.content)
                .map_err(|e| ServerError::BadRequest(format!("Invalid config.toml: {}", e)))?;
            let unknown =
                crate::strict_de::find_unknown_toml_fields::<crate::config::ServerConfig>(
                    &req.content,
                )
                .map_err(|e| ServerError::BadRequest(format!("Invalid config.toml: {}", e)))?;
            reject_unknown_fields("config.toml", unknown)?;
            parsed.server.http_bind.trim().parse::<SocketAddr>().map_err(|e| {
                ServerError::BadRequest(format!(
                    "Invalid server.http_bind '{}': {}",
                    parsed.server.http_bind, e
                ))
            })?;
            if !crate::config::is_dedicated_tunnel_disabled(&parsed.tunnel.bind_addr) {
                parsed
                    .tunnel
                    .bind_addr
                    .trim()
                    .parse::<SocketAddr>()
                    .map_err(|e| {
                        ServerError::BadRequest(format!(
                            "Invalid tunnel.bind_addr '{}': {} (use host:port or \"none\")",
                            parsed.tunnel.bind_addr, e
                        ))
                    })?;
            }
            if !req.validate_only {
                let path = state.active_config_path();
                write_config_toml_atomic(&path, &req.content)?;
                message = format!("Saved config.toml to {}.", path.display());
            } else {
                message = "config.toml is valid.".to_string();
            }
        }
        "policy.json" => {
            requires_restart = false;
            let parsed = PolicyDocument::from_json_str(&req.content)
                .map_err(|e| ServerError::BadRequest(format!("Invalid policy.json: {}", e)))?;
            let unknown =
                crate::strict_de::find_unknown_json_fields::<PolicyDocument>(&req.content)
                    .map_err(|e| ServerError::BadRequest(format!("Invalid policy.json: {}", e)))?;
            reject_unknown_fields("policy.json", unknown)?;
            if !req.validate_only {
                let rev = format!("rev-{}", Uuid::new_v4().simple());
                state.store.save_policy(&parsed, &rev, now)?;
                let dns_cfg = state.current_dns_config().ok();
                let pushed = broadcast_policy_update(&state, &rev, parsed, dns_cfg).await;
                let pushed_len = pushed.len();
                state.event_bus.publish(ServerEvent::PolicyUpdated {
                    revision_id: rev.clone(),
                    updated_by: actor.display_name.clone(),
                });
                revision_id = Some(rev.clone());
                pushed_machines = Some(pushed);
                message = format!(
                    "Saved policy.json (revision {}) and pushed to {} online agent(s).",
                    rev, pushed_len
                );
            } else {
                message = format!(
                    "policy.json is valid ({} profile(s)).",
                    parsed.profiles.len()
                );
            }
        }
        "rules.toml" => {
            requires_restart = false;
            let parsed = RulesDocument::from_toml_str(&req.content)
                .map_err(|e| ServerError::BadRequest(format!("Invalid rules.toml: {}", e)))?;
            let unknown =
                crate::strict_de::find_unknown_toml_fields::<RulesDocument>(&req.content)
                    .map_err(|e| ServerError::BadRequest(format!("Invalid rules.toml: {}", e)))?;
            reject_unknown_fields("rules.toml", unknown)?;
            let count = parsed.rules.len();
            rule_count = Some(count);
            if !req.validate_only {
                state.store.save_rules_toml(&req.content, now)?;
                let pushed = broadcast_rules_update(&state, req.content.clone()).await;
                let pushed_len = pushed.len();
                state.event_bus.publish(ServerEvent::RulesUpdated {
                    updated_by: actor.display_name.clone(),
                    rule_count: count,
                });
                pushed_machines = Some(pushed);
                message = format!(
                    "Saved rules.toml ({} rule(s)) and pushed to {} online agent(s).",
                    count, pushed_len
                );
            } else {
                message = format!("rules.toml is valid ({} rule(s)).", count);
            }
        }
        "dns_config.json" => {
            requires_restart = false;
            let parsed: DnsProxyConfig = serde_json::from_str(&req.content)
                .map_err(|e| ServerError::BadRequest(format!("Invalid dns_config.json: {}", e)))?;
            let unknown =
                crate::strict_de::find_unknown_json_fields::<DnsProxyConfig>(&req.content).map_err(
                    |e| ServerError::BadRequest(format!("Invalid dns_config.json: {}", e)),
                )?;
            reject_unknown_fields("dns_config.json", unknown)?;
            if parsed.listen_addr.trim().is_empty() {
                return Err(ServerError::BadRequest(
                    "dns_config.json: listen_addr cannot be empty".to_string(),
                ));
            }
            if parsed.enabled {
                let up = parsed.upstream_url.trim();
                if up.is_empty() {
                    return Err(ServerError::BadRequest(
                        "dns_config.json: upstream_url cannot be empty when enabled = true"
                            .to_string(),
                    ));
                }
                let lower = up.to_ascii_lowercase();
                if !(lower.starts_with("https://")
                    || lower.starts_with("tls://")
                    || lower.contains('.'))
                {
                    return Err(ServerError::BadRequest(format!(
                        "dns_config.json: upstream_url '{}' must be a valid DoH (https://...), DoT (tls://...), or hostname",
                        up
                    )));
                }
            }
            if !req.validate_only {
                state.store.save_dns_config(&parsed, now)?;
                let (policy, rev) = state.current_policy()?;
                let pushed = broadcast_policy_update(&state, &rev, policy, Some(parsed)).await;
                let pushed_len = pushed.len();
                revision_id = Some(rev);
                pushed_machines = Some(pushed);
                message = format!(
                    "Saved dns_config.json and pushed to {} online agent(s).",
                    pushed_len
                );
            } else {
                message = "dns_config.json is valid.".to_string();
            }
        }
        other => {
            return Err(ServerError::NotFound(format!(
                "Unknown config file '{}'. Expected one of: config.toml, policy.json, rules.toml, dns_config.json",
                other
            )));
        }
    }

    let restarting = !req.validate_only && req.restart;
    if !req.validate_only {
        state.record_audit(
            &actor.id,
            &actor.display_name,
            "update_config_file",
            &file_id,
            json!({
                "bytes": req.content.len(),
                "restart": restarting,
                "revision_id": revision_id,
                "pushed_machines": pushed_machines,
                "rule_count": rule_count,
            }),
        )?;
        if restarting {
            message.push_str(" Server restart initiated.");
            schedule_delayed_restart(&state);
        }
    }

    Ok(Json(json!({
        "ok": true,
        "file_id": file_id,
        "validated": true,
        "saved": !req.validate_only,
        "restarting": restarting,
        "requires_restart": requires_restart,
        "revision_id": revision_id,
        "pushed_machines": pushed_machines,
        "rule_count": rule_count,
        "message": message,
    })))
}

async fn post_server_restart(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "restart_server",
        "guard-server",
        json!({ "source": "web_ui" }),
    )?;
    schedule_delayed_restart(&state);
    Ok(Json(json!({
        "ok": true,
        "restarting": true,
        "message": "Server restart initiated.",
    })))
}

// ---------------------------------------------------------------------------
// Phase 14: Age-Tiered Starter Presets & Weekly Family Digests
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateProfileRequest {
    profile_id: String,
    display_name: String,
    #[serde(default)]
    auto_match_usernames: Vec<String>,
    #[serde(default)]
    preset_id: Option<String>,
    #[serde(default)]
    clone_from_profile_id: Option<String>,
}

async fn post_create_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateProfileRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let pid = req.profile_id.trim();
    if pid.is_empty()
        || pid.len() > 64
        || !pid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ServerError::BadRequest(
            "profile_id must be 1-64 chars containing only letters, digits, '_', or '-'".to_string(),
        ));
    }
    let display_name = req.display_name.trim();
    let eff_name = if display_name.is_empty() {
        pid
    } else {
        display_name
    };
    let usernames: Vec<String> = req
        .auto_match_usernames
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let (mut policy, _) = state.current_policy()?;
    if policy.profile(pid).is_some() {
        return Err(ServerError::BadRequest(format!(
            "Profile '{}' already exists",
            pid
        )));
    }

    let source_kind = if let Some(preset_id) = req
        .preset_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let prof = guard_policy::build_profile_from_preset(preset_id, pid, eff_name, usernames)?;
        policy.profiles.push(prof);
        format!("preset:{}", preset_id)
    } else if let Some(clone_id) = req
        .clone_from_profile_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut cloned = policy
            .profile(clone_id)
            .cloned()
            .ok_or_else(|| ServerError::NotFound(format!("Source profile '{}' not found", clone_id)))?;
        cloned.profile_id = pid.to_string();
        cloned.display_name = eff_name.to_string();
        cloned.auto_match_usernames = usernames;
        cloned.bound_accounts.clear();
        policy.profiles.push(cloned);
        format!("clone:{}", clone_id)
    } else {
        let enabled_services: std::collections::BTreeMap<String, bool> = policy
            .service_bundles
            .keys()
            .map(|k| (k.clone(), true))
            .collect();
        let blank = guard_policy::KidProfile {
            profile_id: pid.to_string(),
            display_name: eff_name.to_string(),
            auto_match_usernames: usernames,
            bound_accounts: Vec::new(),
            trust_mode: false,
            holiday_override_active: false,
            holiday_date_ranges: Vec::new(),
            budgets: guard_policy::BudgetConfig {
                weekday_minutes: 90,
                weekend_minutes: 150,
                time_bank: guard_policy::TimeBankConfig {
                    enabled: true,
                    rollover_percent: 50,
                    max_bank_minutes: 60,
                },
            },
            curfews: guard_policy::CurfewConfig {
                weekday: guard_policy::CurfewWindow {
                    allow_start: "07:00".to_string(),
                    allow_end: "20:30".to_string(),
                },
                weekend: guard_policy::CurfewWindow {
                    allow_start: "07:30".to_string(),
                    allow_end: "22:00".to_string(),
                },
                recurrence_overrides: Vec::new(),
            },
            homework_mode: guard_policy::HomeworkModeConfig {
                enabled_manual: false,
                schedules: Vec::new(),
                allowed_apps: Vec::new(),
                allowed_service_bundles: Vec::new(),
                allowed_domains: Vec::new(),
            },
            app_rules: guard_policy::AppRulesConfig::default(),
            install_whitelist: guard_policy::InstallWhitelist::default(),
            usb_whitelist: Vec::new(),
            dns: guard_policy::ProfileDnsConfig {
                safe_search_enforced: true,
                enabled_services,
                custom_allow: Vec::new(),
                custom_block: Vec::new(),
            },
            hardware_controls: guard_policy::HardwareControlsConfig {
                mic_curfew_disable: true,
                webcam_curfew_disable: true,
                mic_alert_after_curfew: true,
                night_audio_mute: false,
            },
            chores: Vec::new(),
            machine_overrides: std::collections::BTreeMap::new(),
        };
        policy.profiles.push(blank);
        "blank".to_string()
    };

    policy.validate()?;
    let now = now_unix_epoch();
    let new_rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&policy, &new_rev, now)?;
    let dns_cfg = state.current_dns_config().ok();
    let pushed_machines = broadcast_policy_update(&state, &new_rev, policy.clone(), dns_cfg).await;
    state.event_bus.publish(ServerEvent::PolicyUpdated {
        revision_id: new_rev.clone(),
        updated_by: actor.display_name.clone(),
    });
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "create_profile",
        pid,
        json!({
            "display_name": eff_name,
            "source": source_kind,
            "revision_id": new_rev,
            "pushed_machines": pushed_machines,
        }),
    )?;

    let created = policy.profile(pid).cloned();
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "profile": created,
            "revision_id": new_rev,
            "pushed_machines": pushed_machines,
        })),
    ))
}

async fn delete_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(profile_id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Admin)?;
    let (mut policy, _) = state.current_policy()?;
    let before = policy.profiles.len();
    policy.profiles.retain(|p| p.profile_id != profile_id);
    if policy.profiles.len() == before {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found",
            profile_id
        )));
    }
    policy.validate()?;

    let unbound_accounts = state.store.unbind_all_for_profile(&profile_id)?;
    let now = now_unix_epoch();
    let new_rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&policy, &new_rev, now)?;
    let dns_cfg = state.current_dns_config().ok();
    let pushed_machines = broadcast_policy_update(&state, &new_rev, policy, dns_cfg).await;
    state.event_bus.publish(ServerEvent::PolicyUpdated {
        revision_id: new_rev.clone(),
        updated_by: actor.display_name.clone(),
    });
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "delete_profile",
        &profile_id,
        json!({
            "unbound_accounts": unbound_accounts,
            "revision_id": new_rev,
            "pushed_machines": pushed_machines,
        }),
    )?;

    Ok(Json(json!({
        "deleted": true,
        "profile_id": profile_id,
        "unbound_accounts": unbound_accounts,
        "revision_id": new_rev,
        "pushed_machines": pushed_machines,
    })))
}

async fn get_age_presets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    Ok(Json(json!({
        "presets": guard_policy::list_age_presets(),
    })))
}

#[derive(Deserialize)]
struct ApplyPresetRequest {
    preset_id: String,
    profile_id: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    auto_match_usernames: Vec<String>,
    #[serde(default)]
    create_new: bool,
}

async fn post_apply_age_preset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApplyPresetRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Operator)?;
    let (mut policy, _) = state.current_policy()?;
    let pid = req.profile_id.trim();
    if pid.is_empty() {
        return Err(ServerError::BadRequest(
            "profile_id cannot be empty".to_string(),
        ));
    }

    let created = if let Some(existing) = policy.profile_mut(pid) {
        guard_policy::apply_preset_to_profile(existing, &req.preset_id)?;
        if let Some(ref dn) = req.display_name {
            if !dn.trim().is_empty() {
                existing.display_name = dn.trim().to_string();
            }
        }
        false
    } else if req.create_new {
        let dn = req
            .display_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(pid);
        let new_prof = guard_policy::build_profile_from_preset(
            &req.preset_id,
            pid,
            dn,
            req.auto_match_usernames.clone(),
        )?;
        policy.profiles.push(new_prof);
        true
    } else {
        return Err(ServerError::NotFound(format!(
            "Kid profile '{}' not found (pass create_new: true to create one from preset)",
            pid
        )));
    };

    policy.validate()?;
    let now = now_unix_epoch();
    let new_rev = format!("rev-{}", Uuid::new_v4().simple());
    state.store.save_policy(&policy, &new_rev, now)?;
    let dns_cfg = state.current_dns_config().ok();
    let pushed_machines = broadcast_policy_update(&state, &new_rev, policy.clone(), dns_cfg).await;
    state.event_bus.publish(ServerEvent::PolicyUpdated {
        revision_id: new_rev.clone(),
        updated_by: actor.display_name.clone(),
    });
    state.record_audit(
        &actor.id,
        &actor.display_name,
        if created {
            "create_profile_from_preset"
        } else {
            "apply_age_preset"
        },
        pid,
        json!({
            "preset_id": req.preset_id,
            "revision_id": new_rev,
            "created": created,
            "pushed_machines": pushed_machines,
        }),
    )?;

    Ok(Json(json!({
        "applied": true,
        "created": created,
        "preset_id": req.preset_id,
        "profile_id": pid,
        "revision_id": new_rev,
        "pushed_machines": pushed_machines,
        "profile": policy.profile(pid),
    })))
}

#[derive(Deserialize)]
struct DigestQuery {
    #[serde(default = "default_digest_days")]
    days: u32,
}

fn default_digest_days() -> u32 {
    7
}

async fn get_weekly_digest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DigestQuery>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let _actor = require_auth(&state, &headers, false, ParentRole::Viewer)?;
    let (policy, _) = state.current_policy()?;
    let now = now_unix_epoch();
    let report = crate::digest::generate_weekly_digest(&state.store, &policy, now, q.days)?;
    let last_dispatched_epoch = state.store.get_last_weekly_digest_epoch()?;
    Ok(Json(json!({
        "digest": report,
        "last_dispatched_epoch": last_dispatched_epoch,
    })))
}

#[derive(Deserialize, Default)]
struct DispatchDigestRequest {
    #[serde(default = "default_digest_days")]
    days: u32,
}

async fn post_dispatch_weekly_digest(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<DispatchDigestRequest>>,
) -> Result<Json<serde_json::Value>, ServerError> {
    let actor = require_auth(&state, &headers, true, ParentRole::Operator)?;
    let days = body.map(|b| b.days).unwrap_or(7);
    let now = now_unix_epoch();
    let report = crate::digest::dispatch_weekly_digest(&state, now, days)?;
    state.record_audit(
        &actor.id,
        &actor.display_name,
        "dispatch_weekly_digest",
        &format!("{}..{}", report.start_date, report.end_date),
        json!({
            "window_days": report.window_days,
            "household_total_screen_minutes": report.household_total_screen_minutes,
            "kids_count": report.kids.len(),
        }),
    )?;
    Ok(Json(json!({
        "dispatched": true,
        "digest": report,
    })))
}
