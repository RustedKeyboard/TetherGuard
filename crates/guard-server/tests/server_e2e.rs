use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use guard_agent::{
    load_tunnel_client_config, run_tunnel_loop, verify_and_apply_signed_update, ActiveSession,
    AgentConfig, AgentStore, DnsRuntimeState, EnforcementEngine, MockHostPlatform, RunningProcess,
};
use guard_policy::{
    DiscoveredAccount, OfflineTotpConfig, OfflineTotpVerifier, PolicyDocument, RulesDocument,
    Severity, SignedAgentUpdate, ADMIN_GROUP_SID,
};
use guard_server::adapters::adguard_home::sync_adguard_blocked_services;
use guard_server::adapters::discord::send_discord_webhook;
use guard_server::adapters::home_assistant::{build_ha_status_messages, publish_mqtt_batch};
use guard_server::adapters::push::send_push_notification;
use guard_server::adapters::{run_sink_loop, NotificationSink};
use guard_server::auth::now_unix_epoch;
use guard_server::config::{
    HomeAssistantAdapterConfig, PushAdapterConfig, RetentionConfig, ServerConfig,
};
use guard_server::error::ServerError;
use guard_server::event_bus::{DomainEventKind, ServerEvent};
use guard_server::persistence::{
    ServerPersistenceBackend, ServerPersistenceStatus, ServerRuntimeSpec,
};
use guard_server::{start_server, start_server_with_options};
use guard_server::storage::{MachineRecord, ServerStore};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tether_core::MasterKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tetherguard-{}-{}", prefix, Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn test_server_config(dir: &std::path::Path) -> ServerConfig {
    let mut cfg = ServerConfig::default();
    cfg.server.http_bind = "127.0.0.1:0".to_string();
    cfg.server.public_url = "http://127.0.0.1:8443".to_string();
    cfg.server.tls.enabled = false;
    cfg.tunnel.bind_addr = "127.0.0.1:0".to_string();
    cfg.storage.sqlite_path = dir.join("tetherguard.db");
    cfg.storage.snapshots_dir = dir.join("snapshots");
    cfg.storage.encryption_key_env = format!("TG_TEST_KEY_{}", Uuid::new_v4().simple());
    cfg.auth.offline_totp.secret_env = format!("TG_TEST_TOTP_{}", Uuid::new_v4().simple());
    cfg
}

#[test]
fn config_fixture_encrypted_storage_retention_and_audit_chain() {
    // 1. Parse config/config.example.toml directly and verify zero external adapters enabled.
    let example_toml = include_str!("../../../config/config.example.toml");
    let parsed = ServerConfig::from_toml_str(example_toml)
        .expect("config/config.example.toml must parse cleanly");
    assert!(!parsed.adapters.discord.enabled);
    assert!(!parsed.adapters.home_assistant.enabled);
    assert!(!parsed.adapters.adguard_home.enabled);
    assert!(parsed.adapters.adguard_home.sync_live_schedules);
    assert!(!parsed.adapters.push.enabled);
    assert!(!parsed.adapters.router.enabled);
    assert!(!parsed.adapters.ai_triage.enabled);

    // 2. Open encrypted ServerStore and store sensitive alert + encrypted JPEG snapshot.
    let dir = temp_test_dir("storage");
    let db_path = dir.join("tetherguard.db");
    let snaps_dir = dir.join("snapshots");
    let master_key = MasterKey::load_or_create_with_env(&dir, "TG_NONEXISTENT_TEST_KEY")
        .expect("create master key");
    let store = ServerStore::open(&db_path, &snaps_dir, master_key).expect("open store");

    let secret_phrase = "SUPER_SECRET_ALERT_PAYLOAD_987654";
    let now = 1_770_000_000u64;
    let old_ts = now - 40 * 86_400; // 40 days old

    store
        .insert_alert_event(
            "PC-1",
            Some("kid_younger"),
            "Alert",
            Severity::Low,
            Some("rule_old"),
            None,
            old_ts,
            &json!({ "summary": secret_phrase }),
        )
        .expect("insert old low alert");
    store
        .insert_alert_event(
            "PC-1",
            Some("kid_younger"),
            "Alert",
            Severity::Critical,
            Some("rule_crit"),
            None,
            old_ts,
            &json!({ "summary": "Critical preserved alert" }),
        )
        .expect("insert old critical alert");

    // Store two old snapshots (one unpinned, one pinned) with recognizable raw bytes.
    let fake_jpeg_unpinned = b"\xFF\xD8\xFF\xE0UNPINNED_PLAINTEXT_JPEG_MARKER_XYZ\xFF\xD9";
    let fake_jpeg_pinned = b"\xFF\xD8\xFF\xE0PINNED_PLAINTEXT_JPEG_MARKER_ABC\xFF\xD9";

    store
        .store_snapshot_jpeg(
            "snap-unpinned",
            "PC-1",
            Some("kid_younger"),
            "rule_a",
            640,
            480,
            old_ts,
            fake_jpeg_unpinned,
        )
        .expect("store unpinned snap");
    store
        .store_snapshot_jpeg(
            "snap-pinned",
            "PC-1",
            Some("kid_younger"),
            "rule_b",
            640,
            480,
            old_ts,
            fake_jpeg_pinned,
        )
        .expect("store pinned snap");
    assert!(store.set_snapshot_pinned("snap-pinned", true).expect("pin snap"));

    // Verify ZERO plaintext leakage in SQLite file or encrypted snapshot files on disk!
    let db_bytes = std::fs::read(&db_path).expect("read raw db bytes");
    assert!(
        !db_bytes.windows(secret_phrase.len()).any(|w| w == secret_phrase.as_bytes()),
        "Plaintext alert payload leaked into SQLite database file"
    );
    let pinned_enc_bytes =
        std::fs::read(snaps_dir.join("snap-pinned.enc")).expect("read pinned .enc");
    assert!(
        !pinned_enc_bytes
            .windows(b"PINNED_PLAINTEXT_JPEG_MARKER_ABC".len())
            .any(|w| w == b"PINNED_PLAINTEXT_JPEG_MARKER_ABC"),
        "Plaintext JPEG bytes leaked into .enc snapshot file"
    );
    assert_eq!(
        store.load_snapshot_jpeg("snap-pinned").expect("decrypt snap").as_deref(),
        Some(fake_jpeg_pinned.as_slice())
    );

    // 3. Verify retention pruner removes expired Low/Medium alerts + unpinned snapshots,
    //    while preserving Critical alerts and pinned snapshots (both DB row & .enc file).
    let retention = RetentionConfig {
        prune_interval_hours: 6,
        routine_telemetry_days: 30,
        unpinned_snapshots_days: 7,
        audit_log_days: 365,
    };
    let report = store.prune_expired(now, &retention).expect("prune expired");
    assert_eq!(report.events_deleted, 1);
    assert_eq!(report.snapshots_deleted, 1);
    assert!(!snaps_dir.join("snap-unpinned.enc").exists());
    assert!(snaps_dir.join("snap-pinned.enc").exists());
    assert_eq!(store.list_snapshots(10).expect("list snaps").len(), 1);
    assert_eq!(store.list_alert_events(10).expect("list alerts").len(), 1);

    // 4. Verify hash-chained audit log integrity and tamper detection.
    store
        .append_audit(now, "parent_a", "Mom", "update_policy", "rev-1", &json!({"k": 1}))
        .expect("audit 1");
    store
        .append_audit(now + 1, "parent_b", "Dad", "grant_bonus", "kid_1", &json!({"m": 15}))
        .expect("audit 2");
    assert!(store.verify_audit_chain().expect("verify intact chain"));

    // Tamper directly with the raw SQLite audit_log row and confirm chain verification detects it!
    let raw_conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
    raw_conn
        .execute("UPDATE audit_log SET action = 'tampered_action' WHERE seq = 1", [])
        .expect("tamper audit row");
    drop(raw_conn);
    assert!(
        !store.verify_audit_chain().expect("verify tampered chain"),
        "Tampered audit_log row must fail hash-chain verification"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_api_auth_mfa_qr_pairing_ui_and_policy() {
    let dir = temp_test_dir("http-api");
    let cfg = test_server_config(&dir);
    let server = start_server(cfg, dir.clone()).await.expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder().no_proxy().build().expect("http client");

    // 1. Embedded zero-CDN UI assets served with nosniff header.
    let index_resp = client.get(format!("{}/", base)).send().await.expect("GET /");
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert_eq!(
        index_resp.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let html = index_resp.text().await.expect("index text");
    assert!(html.contains("TetherGuard"));
    assert!(!html.contains("https://cdn."), "Embedded UI must not use external CDNs");

    let js_resp = client
        .get(format!("{}/assets/app.js", base))
        .send()
        .await
        .expect("GET /assets/app.js");
    assert_eq!(js_resp.status(), StatusCode::OK);

    // 2. Unauthenticated API calls rejected with 401.
    let unauth = client
        .get(format!("{}/api/v1/overview", base))
        .send()
        .await
        .expect("GET overview unauth");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. First-run setup with TOTP MFA enabled.
    let setup_resp: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_mom",
            "display_name": "Mom",
            "password": "CorrectHorseBatteryStaple99!",
            "enable_mfa": true
        }))
        .send()
        .await
        .expect("POST setup")
        .json()
        .await
        .expect("setup json");
    let totp_secret = setup_resp["totp_secret_base32"]
        .as_str()
        .expect("totp secret returned")
        .to_string();
    assert!(setup_resp["qr_svg"].as_str().unwrap_or_default().contains("<svg"));

    // 4. Login without TOTP fails; login with valid TOTP succeeds; replaying same TOTP fails.
    let bad_login = client
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({
            "id": "parent_mom",
            "password": "CorrectHorseBatteryStaple99!"
        }))
        .send()
        .await
        .expect("login missing totp");
    assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

    let verifier = OfflineTotpVerifier::from_base32_secret(&totp_secret, OfflineTotpConfig::default())
        .expect("totp verifier");
    let valid_code = verifier
        .generate_at(now_unix_epoch())
        .expect("generate current TOTP");

    let login_ok = client
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({
            "id": "parent_mom",
            "password": "CorrectHorseBatteryStaple99!",
            "totp_code": valid_code,
            "device_label": "Test Suite"
        }))
        .send()
        .await
        .expect("login with totp");
    assert_eq!(login_ok.status(), StatusCode::OK);
    let login_json: Value = login_ok.json().await.expect("login json");
    let bearer = login_json["token"].as_str().expect("session token").to_string();

    // Anti-replay: reusing the exact same TOTP code in the same 30s window must fail!
    let replay_login = client
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({
            "id": "parent_mom",
            "password": "CorrectHorseBatteryStaple99!",
            "totp_code": valid_code
        }))
        .send()
        .await
        .expect("replay login");
    assert_eq!(replay_login.status(), StatusCode::UNAUTHORIZED);

    // 5. QR Mobile Pairing start -> redeem -> replay rejection.
    let pair_start: Value = client
        .post(format!("{}/api/v1/auth/pairing/start", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("pairing start")
        .json()
        .await
        .expect("pairing json");
    let pair_token = pair_start["token"].as_str().expect("pairing token").to_string();
    assert!(pair_start["pairing_uri"].as_str().unwrap().starts_with("tetherguard://pair?"));
    assert!(pair_start["qr_svg"].as_str().unwrap().contains("<svg"));

    let redeem_resp = client
        .post(format!("{}/api/v1/auth/pairing/redeem", base))
        .json(&json!({ "token": pair_token, "device_label": "Pixel Parent Phone" }))
        .send()
        .await
        .expect("redeem pairing");
    assert_eq!(redeem_resp.status(), StatusCode::OK);
    let redeem_json: Value = redeem_resp.json().await.expect("redeem json");
    let mobile_bearer = redeem_json["token"].as_str().expect("mobile bearer").to_string();

    // Replay of single-use pairing token must fail.
    let replay_pair = client
        .post(format!("{}/api/v1/auth/pairing/redeem", base))
        .json(&json!({ "token": pair_token }))
        .send()
        .await
        .expect("replay pairing");
    assert_eq!(replay_pair.status(), StatusCode::UNAUTHORIZED);

    // 6. Policy update validation (safety invariant enforced) + Rules update + Audit chain valid.
    let policy_get: Value = client
        .get(format!("{}/api/v1/policy", base))
        .bearer_auth(&mobile_bearer)
        .send()
        .await
        .expect("get policy")
        .json()
        .await
        .expect("policy json");
    let mut policy: PolicyDocument =
        serde_json::from_value(policy_get["policy"].clone()).expect("parse policy");

    // Attempt to violate Windows Safety Invariant (`exempt_admin_accounts = false`) -> rejected 400!
    let mut unsafe_policy = policy.clone();
    unsafe_policy.defaults.exempt_admin_accounts = false;
    let unsafe_resp = client
        .put(format!("{}/api/v1/policy", base))
        .bearer_auth(&mobile_bearer)
        .json(&json!({ "policy": unsafe_policy }))
        .send()
        .await
        .expect("put unsafe policy");
    assert_eq!(unsafe_resp.status(), StatusCode::BAD_REQUEST);

    // Valid policy update succeeds.
    policy.profiles[0].budgets.weekday_minutes = 95;
    let put_ok = client
        .put(format!("{}/api/v1/policy", base))
        .bearer_auth(&mobile_bearer)
        .json(&json!({ "policy": policy }))
        .send()
        .await
        .expect("put valid policy");
    assert_eq!(put_ok.status(), StatusCode::OK);

    // Audit chain intact and records all parent actions.
    let audit: Value = client
        .get(format!("{}/api/v1/audit", base))
        .bearer_auth(&mobile_bearer)
        .send()
        .await
        .expect("get audit")
        .json()
        .await
        .expect("audit json");
    assert_eq!(audit["chain_valid"], Value::Bool(true));
    assert!(audit["entries"].as_array().unwrap().len() >= 4);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn real_agent_server_mtls_tunnel_e2e() {
    let srv_dir = temp_test_dir("e2e-srv");
    let agt_dir = temp_test_dir("e2e-agt");
    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder().no_proxy().build().expect("http client");

    // 1. Bootstrap parent account and enroll a real Windows machine profile (.tethercfg).
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Parent",
            "password": "StrongPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().expect("bearer").to_string();

    let enroll: Value = client
        .post(format!("{}/api/v1/machines/enroll", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "device_name": "KIDS-PC-E2E",
            "label": "Bedroom Desktop",
            "server_addr": server.tunnel_addr.to_string()
        }))
        .send()
        .await
        .expect("enroll")
        .json()
        .await
        .expect("enroll json");

    let key_id = enroll["key_record"]["id"].as_str().expect("key_id").to_string();
    let profile_uri = enroll["profile_uri"].as_str().expect("profile_uri");
    let signing_pubkey_hex = enroll["signing_pubkey_hex"]
        .as_str()
        .expect("signing pubkey hex")
        .to_string();

    let profile_path = agt_dir.join("agent.tethercfg");
    std::fs::write(&profile_path, profile_uri).expect("write .tethercfg");

    // 2. Construct a real `guard-agent` EnforcementEngine and connect over mTLS 1.3!
    let mut agt_cfg = AgentConfig::default();
    agt_cfg.machine_id = "KIDS-PC-E2E".to_string();
    agt_cfg.data_dir = agt_dir.clone();
    agt_cfg.tunnel.profile_path = Some(profile_path);
    agt_cfg.tunnel.parent_signing_pubkey_hex = Some(signing_pubkey_hex);

    let agt_key = MasterKey::load_or_create_with_env(&agt_dir, "TG_AGT_TEST_NONEXISTENT")
        .expect("agent master key");
    let agt_store =
        AgentStore::open(&agt_dir.join("agent.db"), agt_key).expect("open agent store");
    let init_policy =
        PolicyDocument::from_json_str(include_str!("../../../config/policy.example.json"))
            .expect("parse example policy");
    let init_rules =
        RulesDocument::from_toml_str(include_str!("../../../config/rules.example.toml"))
            .expect("parse example rules");
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            init_policy.clone(),
            Some(&init_rules),
            agt_cfg.self_protection_scope(),
            agt_cfg.dns_proxy.sinkhole_mode,
        )
        .expect("create dns state"),
    ));
    let engine = EnforcementEngine::new(
        agt_cfg.clone(),
        agt_store,
        Arc::new(MockHostPlatform::new()),
        init_policy,
        Some(init_rules),
        dns_state,
    )
    .expect("create enforcement engine");

    // Queue an Alert + an AlertSnapshot in the agent's offline outbox BEFORE connecting!
    let sample_jpeg = b"\xFF\xD8\xFF\xE0REAL_E2E_SNAPSHOT_JPEG_BYTES\xFF\xD9";
    engine
        .store()
        .enqueue_outbox(
            now_unix_epoch(),
            "Alert",
            &json!({
                "profile_id": "kid_younger",
                "rule_id": "safety_self_harm",
                "severity": "Critical",
                "summary": "Critical keyword detected in browser"
            }),
        )
        .expect("enqueue alert");
    engine
        .store()
        .enqueue_outbox(
            now_unix_epoch(),
            "AlertSnapshot",
            &json!({
                "alert_id": "e2e-snap-001",
                "profile_id": "kid_younger",
                "rule_id": "safety_self_harm",
                "width": 800,
                "height": 600,
                "jpeg_base64": BASE64.encode(sample_jpeg)
            }),
        )
        .expect("enqueue snapshot");

    let tunnel_cfg = load_tunnel_client_config(&agt_cfg)
        .expect("load tunnel config")
        .expect("tunnel config present");
    let engine_arc = Arc::new(tokio::sync::Mutex::new(engine));
    let agt_shutdown = CancellationToken::new();
    let agt_task = tokio::spawn(run_tunnel_loop(
        tunnel_cfg.clone(),
        Arc::clone(&engine_arc),
        Duration::from_millis(120),
        agt_shutdown.clone(),
    ));

    // Wait up to 4 seconds for mTLS Hello + PolicyPush + Dead-Man's Switch Ack + Outbox drain.
    let mut synced = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let outbox_empty = {
            let guard = engine_arc.lock().await;
            guard.store().peek_outbox(10).unwrap_or_default().is_empty()
                && guard.store().load_rollback_snapshot().ok().flatten().is_none()
                && guard.store().load_active_revision_id().ok().flatten().as_deref()
                    == Some("rev-initial")
        };
        let snaps: Value = client
            .get(format!("{}/api/v1/snapshots", base))
            .bearer_auth(&bearer)
            .send()
            .await
            .expect("get snaps")
            .json()
            .await
            .expect("snaps json");
        if outbox_empty && snaps["snapshots"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
            synced = true;
            break;
        }
    }
    assert!(synced, "Agent failed to complete mTLS handshake, revision ack, and outbox drain");

    // 3. Verify server stored encrypted snapshot and decrypts exact JPEG bytes on authorized GET.
    let img_resp = client
        .get(format!("{}/api/v1/snapshots/e2e-snap-001/image", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get snapshot image");
    assert_eq!(img_resp.status(), StatusCode::OK);
    assert_eq!(
        img_resp.bytes().await.expect("jpeg bytes").as_ref(),
        sample_jpeg.as_slice()
    );

    // 4. Issue signed Ed25519 AllowInstalls token -> pushed live -> cached in agent's encrypted store.
    let allow_resp: Value = client
        .post(format!("{}/api/v1/kids/kid_younger/allow-installs", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "KIDS-PC-E2E",
            "duration_minutes": 30,
            "reason": "Install Scratch Desktop"
        }))
        .send()
        .await
        .expect("issue allow token")
        .json()
        .await
        .expect("allow json");
    assert_eq!(allow_resp["delivered"], Value::Bool(true));

    let mut token_cached = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let guard = engine_arc.lock().await;
        if !guard
            .store()
            .load_active_install_tokens("kid_younger", now_unix_epoch())
            .unwrap_or_default()
            .is_empty()
        {
            token_cached = true;
            break;
        }
    }
    assert!(token_cached, "Signed AllowInstalls token was not cached by connected agent");

    // 5. Revoke client key -> drops live session AND rejects any reconnect with revoked cert!
    let rev_resp: Value = client
        .post(format!("{}/api/v1/machines/{}/revoke", base, key_id))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("revoke key")
        .json()
        .await
        .expect("revoke json");
    assert_eq!(rev_resp["key_record"]["revoked"], Value::Bool(true));

    agt_shutdown.cancel();
    let _ = agt_task.await;

    // Directly attempt a fresh mTLS connection using the revoked client cert; server must close it immediately.
    let mut revoked_tunnel = tether_core::connect_mtls(
        &server.tunnel_addr.to_string(),
        &tunnel_cfg.server_sni,
        Arc::clone(&tunnel_cfg.tls_config),
        Duration::from_secs(3),
        Duration::from_secs(3),
    )
    .await
    .expect("TLS transport handshake completes before app-level revocation check closes stream");
    let frame = tokio::time::timeout(Duration::from_secs(2), revoked_tunnel.recv_frame())
        .await
        .expect("server must close revoked stream promptly");
    assert!(
        matches!(frame, Ok(None) | Err(_)),
        "Revoked client certificate must be disconnected immediately"
    );

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_dir);
}

#[tokio::test]
async fn optional_adapters_loopback_verification() {
    // 1. Mock HTTP receiver capturing Discord, Push (ntfy), and AdGuard Home requests.
    let captured: Arc<Mutex<Vec<(String, Option<String>, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    let mock_router = Router::new()
        .route(
            "/discord",
            post(|AxumState(log): AxumState<Arc<Mutex<Vec<(String, Option<String>, String)>>>>, body: String| async move {
                log.lock().unwrap().push(("discord".to_string(), None, body));
                StatusCode::NO_CONTENT
            }),
        )
        .route(
            "/ntfy",
            post(|AxumState(log): AxumState<Arc<Mutex<Vec<(String, Option<String>, String)>>>>, headers: HeaderMap, body: String| async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_string);
                log.lock().unwrap().push(("ntfy".to_string(), auth, body));
                StatusCode::OK
            }),
        )
        .route(
            "/control/blocked_services/set",
            post(|AxumState(log): AxumState<Arc<Mutex<Vec<(String, Option<String>, String)>>>>, headers: HeaderMap, body: String| async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_string);
                log.lock().unwrap().push(("adguard".to_string(), auth, body));
                StatusCode::OK
            }),
        )
        .with_state(cap_clone);

    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock http");
    let http_addr = http_listener.local_addr().expect("local addr");
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(http_listener, mock_router).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().expect("http client");
    let sample_event = ServerEvent::AlertRaised {
        id: 7,
        machine_id: "KIDS-PC".to_string(),
        profile_id: Some("kid_younger".to_string()),
        event_kind: "Alert".to_string(),
        severity: Severity::Critical,
        rule_id: Some("safety_self_harm".to_string()),
        alert_id: Some("a-7".to_string()),
        summary: "Critical safety trigger".to_string(),
        created_at: now_unix_epoch(),
    };

    // Test Discord adapter delivery.
    send_discord_webhook(&client, &format!("http://{}/discord", http_addr), &sample_event)
        .await
        .expect("discord webhook");

    // Test Push (ntfy) adapter delivery with Bearer token.
    let push_cfg = PushAdapterConfig {
        enabled: true,
        provider: "ntfy".to_string(),
        endpoint: format!("http://{}/ntfy", http_addr),
        auth_token_env: "UNUSED".to_string(),
        min_severity: Severity::High,
        allowed_push_hosts: Vec::new(),
    };
    send_push_notification(&client, &push_cfg, Some("my-ntfy-secret"), &sample_event)
        .await
        .expect("push notification");

    // Test AdGuard Home blocked_services sync with Basic Auth.
    let policy = PolicyDocument::from_json_str(include_str!("../../../config/policy.example.json"))
        .expect("parse example policy");
    let synced_services = sync_adguard_blocked_services(
        &client,
        &format!("http://{}", http_addr),
        Some("agh_admin"),
        Some("agh_pass"),
        &policy,
    )
    .await
    .expect("sync adguard home");
    assert!(!synced_services.is_empty(), "Example policy has disabled service bundles");

    {
        let log = captured.lock().unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].0, "discord");
        assert!(log[0].2.contains("Critical safety trigger"));
        assert_eq!(log[1].0, "ntfy");
        assert_eq!(log[1].1.as_deref(), Some("Bearer my-ntfy-secret"));
        assert!(log[1].2.contains("KIDS-PC"));
        assert_eq!(log[2].0, "adguard");
        assert!(log[2].1.as_deref().unwrap_or("").starts_with("Basic "));
    }

    // 2. Test Home Assistant native MQTT 3.1.1 adapter against a loopback TCP mock broker.
    let mqtt_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock mqtt");
    let mqtt_addr = mqtt_listener.local_addr().expect("mqtt addr");
    let mqtt_bytes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let mqtt_bytes_srv = Arc::clone(&mqtt_bytes);

    let mqtt_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = mqtt_listener.accept().await {
            let mut buf = [0u8; 256];
            if let Ok(n) = sock.read(&mut buf).await {
                mqtt_bytes_srv.lock().unwrap().extend_from_slice(&buf[..n]);
                // Send MQTT 3.1.1 CONNACK (Accepted)
                let _ = sock.write_all(&[0x20, 0x02, 0x00, 0x00]).await;
                let _ = sock.flush().await;
                let mut rest = Vec::new();
                let _ = sock.read_to_end(&mut rest).await;
                mqtt_bytes_srv.lock().unwrap().extend_from_slice(&rest);
            }
        }
    });

    let tmp = temp_test_dir("ha-mqtt");
    let st = guard_server::state::AppState::bootstrap(test_server_config(&tmp), tmp.clone())
        .expect("bootstrap state");
    st.store
        .upsert_machine(&MachineRecord {
            machine_id: "KIDS-PC".to_string(),
            group_id: "grp_1".to_string(),
            cert_sha256: "abc".to_string(),
            agent_version: "0.1.0".to_string(),
            active_revision_id: Some("rev-initial".to_string()),
            last_seen_epoch: now_unix_epoch(),
            online: true,
            offline_alerted: false,
            os_family: Some(guard_policy::OsFamily::Windows),
            arch: Some("x86_64".to_string()),
        })
        .expect("upsert machine");

    let ha_cfg = HomeAssistantAdapterConfig {
        enabled: true,
        mqtt_host: "127.0.0.1".to_string(),
        mqtt_port: mqtt_addr.port(),
        mqtt_tls: false,
        ..HomeAssistantAdapterConfig::default()
    };
    let msgs = build_ha_status_messages(&ha_cfg, &st);
    assert_eq!(msgs.len(), 2, "Expected HA auto-discovery config + machine state messages");

    publish_mqtt_batch(&ha_cfg, Some("ha_user"), Some("ha_pass"), &msgs)
        .await
        .expect("publish mqtt batch");
    let _ = tokio::time::timeout(Duration::from_secs(2), mqtt_task).await;

    let wire = mqtt_bytes.lock().unwrap();
    assert_eq!(wire.first().copied(), Some(0x10), "First byte must be MQTT CONNECT");
    let wire_str = String::from_utf8_lossy(&wire);
    assert!(wire_str.contains("homeassistant/sensor/tetherguard_kids_pc/config"));
    assert!(wire_str.contains("tetherguard/machines/kids_pc/state"));
    assert!(wire_str.contains("\"status\":\"online\""));

    http_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase7_pairing_auto_sid_binding_unified_actions_audit_and_backup_e2e() {
    let srv_dir = temp_test_dir("p7-srv");
    let agt_dir = temp_test_dir("p7-agt");
    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Setup parent 1 ("mom") and test /api/v1/auth/pair + revocable session revocation.
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "mom",
            "display_name": "Mom",
            "password": "MomStrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let mom_bearer = setup["token"].as_str().expect("mom token").to_string();

    let pair_challenge: Value = client
        .post(format!("{}/api/v1/auth/pair", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({}))
        .send()
        .await
        .expect("pair start")
        .json()
        .await
        .expect("pair json");
    assert_eq!(pair_challenge["mode"], "challenge");
    assert!(pair_challenge["pairing_uri"]
        .as_str()
        .unwrap()
        .starts_with("tetherguard://pair?"));
    let pair_token = pair_challenge["token"].as_str().expect("pair token");

    let paired: Value = client
        .post(format!("{}/api/v1/auth/pair", base))
        .json(&json!({
            "token": pair_token,
            "device_label": "Mom Pixel Phone"
        }))
        .send()
        .await
        .expect("pair redeem")
        .json()
        .await
        .expect("paired json");
    assert_eq!(paired["mode"], "redeemed");
    let mobile_bearer = paired["token"].as_str().expect("mobile bearer").to_string();
    let mobile_hash = paired["token_sha256"].as_str().expect("mobile hash").to_string();

    // Paired Bearer token accesses API cleanly.
    let ov_ok = client
        .get(format!("{}/api/v1/overview", base))
        .bearer_auth(&mobile_bearer)
        .send()
        .await
        .expect("mobile overview");
    assert_eq!(ov_ok.status(), StatusCode::OK);

    // List sessions and revoke the paired mobile token -> must immediately return 401.
    let sessions: Value = client
        .get(format!("{}/api/v1/auth/sessions", base))
        .bearer_auth(&mom_bearer)
        .send()
        .await
        .expect("list sessions")
        .json()
        .await
        .expect("sessions json");
    assert!(sessions["sessions"].as_array().unwrap().len() >= 2);

    let rev_sess = client
        .post(format!("{}/api/v1/auth/sessions/{}/revoke", base, mobile_hash))
        .bearer_auth(&mom_bearer)
        .send()
        .await
        .expect("revoke session");
    assert_eq!(rev_sess.status(), StatusCode::OK);

    let ov_revoked = client
        .get(format!("{}/api/v1/overview", base))
        .bearer_auth(&mobile_bearer)
        .send()
        .await
        .expect("revoked overview");
    assert_eq!(ov_revoked.status(), StatusCode::UNAUTHORIZED);

    // 2. Enroll and connect a live guard-agent with Admin + auto-match kid ("Maya") + unassigned user.
    let enroll: Value = client
        .post(format!("{}/api/v1/machines/enroll", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({
            "device_name": "FAMILY-PC-P7",
            "server_addr": server.tunnel_addr.to_string()
        }))
        .send()
        .await
        .expect("enroll")
        .json()
        .await
        .expect("enroll json");
    let profile_path = agt_dir.join("agent.tethercfg");
    std::fs::write(&profile_path, enroll["profile_json"].as_str().unwrap())
        .expect("write profile");

    let mut agt_cfg = AgentConfig::default();
    agt_cfg.machine_id = "FAMILY-PC-P7".to_string();
    agt_cfg.data_dir = agt_dir.clone();
    agt_cfg.tunnel.profile_path = Some(profile_path);
    // Notice we do NOT pre-set parent_signing_pubkey_hex so TOFU over mTLS is also verified!

    let agt_master = MasterKey::load_or_create_with_env(&agt_dir, "TG_P7_AGT_KEY").unwrap();
    let agt_store = AgentStore::open(&agt_dir.join("guard-agent.db"), agt_master).unwrap();
    let init_policy =
        PolicyDocument::from_json_str(guard_server::state::DEFAULT_POLICY_JSON).unwrap();
    let init_rules =
        RulesDocument::from_toml_str(guard_server::state::DEFAULT_RULES_TOML).unwrap();
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            init_policy.clone(),
            Some(&init_rules),
            agt_cfg.self_protection_scope(),
            agt_cfg.dns_proxy.sinkhole_mode,
        )
        .unwrap(),
    ));

    let mock_platform = Arc::new(MockHostPlatform::new());
    {
        let mut st = mock_platform.state.lock().unwrap();
        st.local_accounts = vec![
            DiscoveredAccount {
                sid: "S-1-5-21-100-200-300-1001".to_string(),
                username: "DadAdmin".to_string(),
                machine_id: "FAMILY-PC-P7".to_string(),
                is_admin: true,
                group_sids: vec![ADMIN_GROUP_SID.to_string()],
            },
            DiscoveredAccount {
                sid: "S-1-5-21-100-200-300-1005".to_string(),
                username: "Kid1".to_string(),
                machine_id: "FAMILY-PC-P7".to_string(),
                is_admin: false,
                group_sids: vec!["S-1-5-32-545".to_string()],
            },
            DiscoveredAccount {
                sid: "S-1-5-21-100-200-300-1009".to_string(),
                username: "guest_friend".to_string(),
                machine_id: "FAMILY-PC-P7".to_string(),
                is_admin: false,
                group_sids: vec!["S-1-5-32-545".to_string()],
            },
        ];
    }

    let engine = EnforcementEngine::new(
        agt_cfg.clone(),
        agt_store,
        mock_platform,
        init_policy,
        Some(init_rules),
        dns_state,
    )
    .unwrap();
    let tunnel_cfg = load_tunnel_client_config(&agt_cfg).unwrap().unwrap();
    let engine_arc = Arc::new(tokio::sync::Mutex::new(engine));
    let agt_shutdown = CancellationToken::new();
    let agt_task = tokio::spawn(run_tunnel_loop(
        tunnel_cfg,
        Arc::clone(&engine_arc),
        Duration::from_millis(120),
        agt_shutdown.clone(),
    ));

    // Wait for server to auto-bind Maya from AccountInventory and push updated policy back to agent!
    let mut auto_bound_pushed = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let agent_has_maya_sid = {
            let guard = engine_arc.lock().await;
            guard
                .policy()
                .profile("kid_younger")
                .map(|p| {
                    p.bound_accounts
                        .iter()
                        .any(|b| b.sid == "S-1-5-21-100-200-300-1005")
                })
                .unwrap_or(false)
        };
        if agent_has_maya_sid {
            auto_bound_pushed = true;
            break;
        }
    }
    assert!(
        auto_bound_pushed,
        "Server failed to auto-bind Maya from AccountInventory and push updated policy back to agent"
    );

    // Verify GET /api/v1/accounts reflects exempt_admin, bound, and unassigned accounts accurately.
    let all_accts: Value = client
        .get(format!("{}/api/v1/accounts?machine_id=FAMILY-PC-P7", base))
        .bearer_auth(&mom_bearer)
        .send()
        .await
        .expect("get accounts")
        .json()
        .await
        .expect("accounts json");
    let accts_arr = all_accts["accounts"].as_array().unwrap();
    assert_eq!(accts_arr.len(), 3);
    let admin_entry = accts_arr
        .iter()
        .find(|a| a["os_user_id"] == "S-1-5-21-100-200-300-1001")
        .expect("admin present");
    assert_eq!(admin_entry["status"], "exempt_admin");
    assert!(admin_entry["bound_profile_id"].is_null());

    // Windows Safety Invariant: manual bind of admin SID MUST be rejected with 400 Bad Request!
    let bind_admin_resp = client
        .post(format!("{}/api/v1/accounts/bind", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({
            "machine_id": "FAMILY-PC-P7",
            "os_user_id": "S-1-5-21-100-200-300-1001",
            "profile_id": "kid_younger"
        }))
        .send()
        .await
        .expect("bind admin");
    assert_eq!(bind_admin_resp.status(), StatusCode::BAD_REQUEST);

    // Unassigned query returns ONLY guest_friend, and UnassignedAccountDetected was persisted.
    let unassigned: Value = client
        .get(format!("{}/api/v1/accounts?unassigned=true", base))
        .bearer_auth(&mom_bearer)
        .send()
        .await
        .expect("get unassigned")
        .json()
        .await
        .expect("unassigned json");
    let un_arr = unassigned["accounts"].as_array().unwrap();
    assert_eq!(un_arr.len(), 1);
    assert_eq!(un_arr[0]["username"], "guest_friend");

    let alerts: Value = client
        .get(format!("{}/api/v1/alerts", base))
        .bearer_auth(&mom_bearer)
        .send()
        .await
        .expect("get alerts")
        .json()
        .await
        .expect("alerts json");
    assert!(alerts["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["event_kind"] == "UnassignedAccountDetected"));

    // Manually bind guest_friend -> kid_older, then unbind cleanly.
    let bind_guest = client
        .post(format!("{}/api/v1/accounts/bind", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({
            "machine_id": "FAMILY-PC-P7",
            "os_user_id": "S-1-5-21-100-200-300-1009",
            "profile_id": "kid_older"
        }))
        .send()
        .await
        .expect("bind guest");
    assert_eq!(bind_guest.status(), StatusCode::OK);

    let unbind_guest = client
        .post(format!("{}/api/v1/accounts/unbind", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({
            "machine_id": "FAMILY-PC-P7",
            "os_user_id": "S-1-5-21-100-200-300-1009"
        }))
        .send()
        .await
        .expect("unbind guest");
    assert_eq!(unbind_guest.status(), StatusCode::OK);

    // 3. Create second parent ("dad") and test unified POST /api/v1/kids/{id}/actions + multi-parent audit log.
    let create_dad = client
        .post(format!("{}/api/v1/auth/parents", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({
            "id": "dad",
            "display_name": "Dad",
            "password": "DadStrongPassword!2",
            "role": "admin",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("create dad");
    assert_eq!(create_dad.status(), StatusCode::OK);

    let dad_login: Value = client
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({
            "id": "dad",
            "password": "DadStrongPassword!2"
        }))
        .send()
        .await
        .expect("dad login")
        .json()
        .await
        .expect("dad login json");
    let dad_bearer = dad_login["token"].as_str().expect("dad token").to_string();

    let actions = vec![
        (&mom_bearer, json!({ "action": "lock", "machine_id": "FAMILY-PC-P7", "reason": "Dinner time" })),
        (&dad_bearer, json!({ "action": "grant_bonus", "minutes": 15, "machine_id": "FAMILY-PC-P7" })),
        (&mom_bearer, json!({ "action": "allow_installs", "machine_id": "FAMILY-PC-P7", "duration_minutes": 20, "reason": "IDE setup" })),
        (&dad_bearer, json!({ "action": "toggle_homework", "enabled": true, "machine_id": "FAMILY-PC-P7" })),
        (&mom_bearer, json!({ "action": "toggle_trust_mode", "enabled": true, "machine_id": "FAMILY-PC-P7" })),
        (&dad_bearer, json!({ "action": "toggle_holiday", "enabled": true, "machine_id": "FAMILY-PC-P7" })),
        (&mom_bearer, json!({ "action": "request_snapshot", "machine_id": "FAMILY-PC-P7", "reason": "Spot check" })),
        (&dad_bearer, json!({
            "action": "update_hardware_controls",
            "machine_id": "FAMILY-PC-P7",
            "controls": {
                "mic_curfew_disable": true,
                "webcam_curfew_disable": true,
                "mic_alert_after_curfew": true,
                "night_audio_mute": true
            }
        })),
    ];
    for (tok, body) in actions {
        let resp = client
            .post(format!("{}/api/v1/kids/kid_younger/actions", base))
            .bearer_auth(tok)
            .json(&body)
            .send()
            .await
            .expect("post unified action");
        assert_eq!(resp.status(), StatusCode::OK, "Unified action failed: {}", body);
    }

    let audit: Value = client
        .get(format!("{}/api/v1/audit?limit=100", base))
        .bearer_auth(&mom_bearer)
        .send()
        .await
        .expect("get audit")
        .json()
        .await
        .expect("audit json");
    assert_eq!(audit["chain_valid"], Value::Bool(true));
    let entries = audit["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["actor_parent_id"] == "mom" && e["action"] == "kid_action_lock"));
    assert!(entries.iter().any(|e| e["actor_parent_id"] == "dad" && e["action"] == "kid_action_toggle_holiday"));

    // 4. Encrypted backup export -> mutate policy -> reject bad passphrase/tamper -> import & verify restoration.
    let exported: Value = client
        .post(format!("{}/api/v1/backup/export", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({ "passphrase": "FamilyBackupSecret!99" }))
        .send()
        .await
        .expect("export backup")
        .json()
        .await
        .expect("export json");
    let backup_bundle = exported["backup"].clone();
    assert_eq!(backup_bundle["format"], "tetherguard-backup-v1");
    assert_eq!(backup_bundle["kdf"], "argon2id");

    // Mutate holiday_override_active -> false so we can prove restore brings it back to true.
    let _ = client
        .post(format!("{}/api/v1/kids/kid_younger/actions", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({ "action": "toggle_holiday", "enabled": false }))
        .send()
        .await
        .expect("flip holiday");

    // Wrong passphrase must fail with 401.
    let bad_pass = client
        .post(format!("{}/api/v1/backup/import", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({
            "backup": backup_bundle,
            "passphrase": "WrongPassphrase!00"
        }))
        .send()
        .await
        .expect("bad pass import");
    assert_eq!(bad_pass.status(), StatusCode::UNAUTHORIZED);

    // Valid passphrase restores original policy state (`holiday_override_active == true`).
    let restored = client
        .post(format!("{}/api/v1/backup/import", base))
        .bearer_auth(&mom_bearer)
        .json(&json!({
            "backup": backup_bundle,
            "passphrase": "FamilyBackupSecret!99"
        }))
        .send()
        .await
        .expect("valid import");
    assert_eq!(restored.status(), StatusCode::OK);

    let pol_after: Value = client
        .get(format!("{}/api/v1/policy", base))
        .bearer_auth(&mom_bearer)
        .send()
        .await
        .expect("get policy after restore")
        .json()
        .await
        .expect("policy json");
    let maya_profile = pol_after["policy"]["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["profile_id"] == "kid_younger")
        .unwrap();
    assert_eq!(maya_profile["holiday_override_active"], Value::Bool(true));

    agt_shutdown.cancel();
    let _ = agt_task.await;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_dir);
}

struct MockNotificationSink {
    min: Severity,
    received: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl NotificationSink for MockNotificationSink {
    fn name(&self) -> &'static str {
        "mock-test-sink"
    }

    fn min_severity(&self) -> Severity {
        self.min
    }

    async fn notify(&self, event: &ServerEvent) -> Result<(), ServerError> {
        if let ServerEvent::AlertRaised { event_kind, .. } = event {
            self.received.lock().unwrap().push(event_kind.clone());
        }
        Ok(())
    }
}

#[tokio::test]
async fn phase7_persisted_event_bus_notification_sink_and_ed25519_updates_e2e() {
    let srv_dir = temp_test_dir("p7-upd-srv");
    let agt_dir = temp_test_dir("p7-upd-agt");
    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Attach a custom NotificationSink to the server EventBus and emit all 10 canonical DomainEventKinds.
    let sink_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::new(MockNotificationSink {
        min: Severity::Low,
        received: Arc::clone(&sink_log),
    });
    let sink_cancel = CancellationToken::new();
    let sink_task = tokio::spawn(run_sink_loop(
        sink,
        server.state.event_bus.clone(),
        sink_cancel.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let now = now_unix_epoch();
    for kind in DomainEventKind::ALL {
        let id = server
            .state
            .emit_persisted_event(
                kind,
                "PC-EVENTS",
                Some("kid_younger"),
                None,
                None,
                None,
                now,
                format!("Test event {}", kind.as_str()),
                &json!({ "kind": kind.as_str() }),
            )
            .expect("emit persisted event");
        assert!(id > 0);
    }

    // Verify all 10 events were persisted in SQLite AND delivered through NotificationSink.
    let stored_events = server.state.store.list_alert_events(50).unwrap();
    assert_eq!(stored_events.len(), 10);
    for _ in 0..30 {
        if sink_log.lock().unwrap().len() == 10 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(sink_log.lock().unwrap().len(), 10);
    sink_cancel.cancel();
    let _ = sink_task.await;

    // 2. Setup parent, enroll & connect guard-agent, then publish & push Ed25519-signed agent update!
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "mom",
            "display_name": "Mom",
            "password": "MomStrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().unwrap().to_string();

    let enroll: Value = client
        .post(format!("{}/api/v1/machines/enroll", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "device_name": "UPD-PC",
            "server_addr": server.tunnel_addr.to_string()
        }))
        .send()
        .await
        .expect("enroll")
        .json()
        .await
        .expect("enroll json");
    let profile_path = agt_dir.join("agent.tethercfg");
    std::fs::write(&profile_path, enroll["profile_json"].as_str().unwrap()).unwrap();

    let target_exe_path = agt_dir.join("guard-agent.exe");
    std::fs::write(&target_exe_path, b"OLD-GUARD-AGENT-v0.1.0").unwrap();
    let mut agt_cfg = AgentConfig::default();
    agt_cfg.machine_id = "UPD-PC".to_string();
    agt_cfg.data_dir = agt_dir.clone();
    agt_cfg.tunnel.profile_path = Some(profile_path);
    agt_cfg.update_target_exe = Some(target_exe_path.clone());
    let agt_master = MasterKey::load_or_create_with_env(&agt_dir, "TG_P7_UPD_KEY").unwrap();
    let agt_store = AgentStore::open(&agt_dir.join("guard-agent.db"), agt_master).unwrap();
    let init_policy =
        PolicyDocument::from_json_str(guard_server::state::DEFAULT_POLICY_JSON).unwrap();
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            init_policy.clone(),
            None,
            agt_cfg.self_protection_scope(),
            agt_cfg.dns_proxy.sinkhole_mode,
        )
        .unwrap(),
    ));
    let engine = EnforcementEngine::new(
        agt_cfg.clone(),
        agt_store,
        Arc::new(MockHostPlatform::new()),
        init_policy,
        None,
        dns_state,
    )
    .unwrap();
    let tunnel_cfg = load_tunnel_client_config(&agt_cfg).unwrap().unwrap();
    let engine_arc = Arc::new(tokio::sync::Mutex::new(engine));
    let agt_shutdown = CancellationToken::new();
    let agt_task = tokio::spawn(run_tunnel_loop(
        tunnel_cfg,
        Arc::clone(&engine_arc),
        Duration::from_millis(100),
        agt_shutdown.clone(),
    ));

    // Wait for agent to connect and pin server's Ed25519 signing pubkey via TOFU over mTLS.
    let mut connected = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !server.state.agents.online_machine_ids().await.is_empty()
            && engine_arc
                .lock()
                .await
                .store()
                .load_parent_signing_pubkey_hex()
                .ok()
                .flatten()
                .is_some()
        {
            connected = true;
            break;
        }
    }
    assert!(connected, "Agent did not connect and pin TOFU signing key");

    // Publish signed update matching the running host agent's OS/arch via API.
    let host_target = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "aarch64") => "windows-arm64",
        ("windows", _) => "windows-x64",
        ("linux", "aarch64") => "linux-arm64",
        ("linux", _) => "linux-x64",
        ("macos", "x86_64") => "macos-x64",
        ("macos", _) => "macos-arm64",
        _ => "windows-x64",
    };
    let update_payload = b"MZ-SIGNED-GUARD-AGENT-v2.0.0-RELEASE-BYTES";
    let pub_resp: Value = client
        .post(format!("{}/api/v1/updates/publish", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "version": "2.0.0",
            "target": host_target,
            "release_notes": "Phase 7 signed release",
            "binary_base64": BASE64.encode(update_payload)
        }))
        .send()
        .await
        .expect("publish update")
        .json()
        .await
        .expect("publish json");
    let pubkey_hex = pub_resp["signing_pubkey_hex"].as_str().unwrap().to_string();
    let signed_update: SignedAgentUpdate =
        serde_json::from_value(pub_resp["update"]["signed"].clone()).unwrap();

    // Download binary via GET /api/v1/updates/2.0.0/binary and check headers.
    let dl = client
        .get(format!("{}/api/v1/updates/2.0.0/binary", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("download update");
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(
        dl.headers()
            .get("x-tetherguard-signature")
            .and_then(|v| v.to_str().ok()),
        Some(signed_update.signature_hex.as_str())
    );
    assert_eq!(dl.bytes().await.unwrap().as_ref(), update_payload.as_slice());

    // Push signed update inline over mTLS -> agent verifies Ed25519 + SHA-256, swaps target binary,
    // writes randomized .bak.<uuid>, and arms clean restart!
    let push_resp: Value = client
        .post(format!("{}/api/v1/updates/2.0.0/push", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "UPD-PC",
            "inline_payload": true
        }))
        .send()
        .await
        .expect("push update")
        .json()
        .await
        .expect("push json");
    assert_eq!(push_resp["delivered_machines"], json!(["UPD-PC"]));

    let mut swapped_ok = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let has_bak = std::fs::read_dir(&agt_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.starts_with("guard-agent.exe.bak.")
                    && std::fs::read(e.path()).unwrap_or_default() == b"OLD-GUARD-AGENT-v0.1.0"
            });
        if target_exe_path.exists()
            && std::fs::read(&target_exe_path).unwrap_or_default() == update_payload
            && has_bak
        {
            swapped_ok = true;
            break;
        }
    }
    assert!(
        swapped_ok,
        "Connected agent failed to verify, atomically swap binary, and create .bak"
    );
    assert!(
        engine_arc.lock().await.pending_update_restart().is_some(),
        "Agent must arm restart after verified binary swap"
    );
    assert!(
        agt_shutdown.is_cancelled(),
        "Agent tunnel loop must trigger shutdown to restart into updated binary"
    );

    // Verify direct tamper rejection against server's Ed25519 pubkey.
    let pk_arr: [u8; 32] = hex::decode(&pubkey_hex).unwrap().try_into().unwrap();
    let tampered_bytes = b"TAMPERED-GUARD-AGENT-v0.2.0-RELEASE-BYTES!";
    assert!(verify_and_apply_signed_update(
        &signed_update,
        tampered_bytes,
        &pk_arr,
        &target_exe_path,
    )
    .is_err());
    assert_eq!(std::fs::read(&target_exe_path).unwrap(), update_payload);

    agt_shutdown.cancel();
    let _ = agt_task.await;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_dir);
}

#[tokio::test]
async fn phase8_embedded_ui_websocket_approvals_live_telemetry_and_snapshot_dismiss_e2e() {
    let srv_dir = temp_test_dir("p8-srv");
    let agt_dir = temp_test_dir("p8-agt");
    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder().no_proxy().build().expect("http client");

    // 1. Verify rust-embed UI assets, strict CSP (with WebSocket connect-src), zero CDNs, and all 5 views.
    let index_resp = client.get(format!("{}/", base)).send().await.expect("GET /");
    assert_eq!(index_resp.status(), StatusCode::OK);
    let csp = index_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(csp.contains("connect-src 'self' ws: wss:"));
    assert!(csp.contains("script-src 'self'"));
    let html = index_resp.text().await.expect("index html");
    for required_id in [
        "tab-overview",
        "tab-approvals",
        "tab-alerts",
        "tab-policy",
        "tab-agents",
        "accounts-binding-tbody",
        "vp-dns-services",
        "btn-backup-export",
        "publish-update-form",
    ] {
        assert!(html.contains(required_id), "Embedded index.html missing '{}'", required_id);
    }
    assert!(!html.contains("https://cdn."), "Embedded UI must have zero external CDNs");

    let css_resp = client
        .get(format!("{}/assets/styles.css", base))
        .send()
        .await
        .expect("GET styles.css");
    assert_eq!(css_resp.status(), StatusCode::OK);
    let js_resp = client
        .get(format!("{}/assets/app.js", base))
        .send()
        .await
        .expect("GET app.js");
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js_text = js_resp.text().await.expect("js text");
    assert!(js_text.contains("/api/v1/ws"));
    assert!(js_text.contains("/api/v1/approvals"));
    assert!(js_text.contains("/api/v1/kids/"));

    // 2. Setup parent account and enroll a real mTLS agent with an active kid session & process.
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_ui",
            "display_name": "Parent UI",
            "password": "StrongPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().expect("bearer").to_string();

    let enroll: Value = client
        .post(format!("{}/api/v1/machines/enroll", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "device_name": "UI-PC-01",
            "label": "Family Room PC",
            "server_addr": server.tunnel_addr.to_string()
        }))
        .send()
        .await
        .expect("enroll")
        .json()
        .await
        .expect("enroll json");
    let profile_path = agt_dir.join("agent.tethercfg");
    std::fs::write(&profile_path, enroll["profile_uri"].as_str().unwrap()).expect("write profile");

    let mut agt_cfg = AgentConfig::default();
    agt_cfg.machine_id = "UI-PC-01".to_string();
    agt_cfg.data_dir = agt_dir.clone();
    agt_cfg.tunnel.profile_path = Some(profile_path);
    let tunnel_cfg = load_tunnel_client_config(&agt_cfg)
        .expect("load tunnel cfg")
        .expect("tunnel cfg");

    let agt_key = MasterKey::load_or_create_with_env(&agt_dir, "TG_P8_AGT_KEY").unwrap();
    let agt_store = AgentStore::open(&agt_dir.join("agent.db"), agt_key).unwrap();
    let policy = PolicyDocument::from_json_str(include_str!("../../../config/policy.example.json")).unwrap();
    let rules = RulesDocument::from_toml_str(include_str!("../../../config/rules.example.toml")).unwrap();
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            Some(&rules),
            agt_cfg.self_protection_scope(),
            agt_cfg.dns_proxy.sinkhole_mode,
        )
        .expect("dns runtime state"),
    ));
    let kid_acct = DiscoveredAccount {
        sid: "S-1-5-21-900-100-10-1005".to_string(),
        username: "kid1".to_string(),
        machine_id: "UI-PC-01".to_string(),
        is_admin: false,
        group_sids: vec!["S-1-5-32-545".to_string()],
    };
    let platform = Arc::new(MockHostPlatform::new());
    {
        let mut st = platform.state.lock().unwrap();
        st.local_accounts.push(kid_acct.clone());
        st.active_sessions.push(ActiveSession {
            session_id: 2,
            account: kid_acct.clone(),
            is_console_active: true,
            is_locked: false,
        });
        st.processes.push(RunningProcess {
            pid: 4242,
            session_id: 2,
            owner_sid: Some(kid_acct.sid.clone()),
            exe_path: "C:\\Games\\Minecraft.exe".to_string(),
            is_removable_drive: false,
            ..Default::default()
        });
    }
    let engine = Arc::new(tokio::sync::Mutex::new(
        EnforcementEngine::new(agt_cfg, agt_store, platform, policy, Some(rules), dns_state)
            .expect("engine"),
    ));
    let agt_shutdown = CancellationToken::new();
    let agt_task = tokio::spawn(run_tunnel_loop(
        tunnel_cfg,
        Arc::clone(&engine),
        Duration::from_millis(80),
        agt_shutdown.clone(),
    ));

    // Wait for live telemetry Heartbeat to populate GET /api/v1/overview.
    let mut live_seen = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let ov: Value = client
            .get(format!("{}/api/v1/overview", base))
            .bearer_auth(&bearer)
            .send()
            .await
            .expect("overview")
            .json()
            .await
            .expect("overview json");
        let kid = &ov["kid_live_status"]["kid_younger"];
        if kid["online"] == Value::Bool(true)
            && kid["active_app"].as_str() == Some("Minecraft.exe")
        {
            assert_eq!(kid["active_pcs"], json!(["UI-PC-01"]));
            assert!(kid["remaining_minutes"].as_u64().is_some());
            assert!(kid["time_bank_minutes"].as_u64().is_some());
            live_seen = true;
            break;
        }
    }
    assert!(live_seen, "GET /api/v1/overview never received live kid telemetry from Heartbeat");

    // 3. Seed all 5 Approval Queue event types + 1 extra BonusRequested to test Deny.
    let now = now_unix_epoch();
    let id_bonus = server
        .state
        .emit_persisted_event(
            DomainEventKind::BonusRequested,
            "UI-PC-01",
            Some("kid_younger"),
            None,
            None,
            None,
            now,
            "Kid requested +25m".to_string(),
            &json!({ "requested_minutes": 25, "reason": "Finish science project" }),
        )
        .expect("emit bonus");
    let id_chore = server
        .state
        .emit_persisted_event(
            DomainEventKind::ChoreSubmitted,
            "UI-PC-01",
            Some("kid_younger"),
            None,
            None,
            None,
            now,
            "Chore clean_room submitted".to_string(),
            &json!({ "chore_id": "clean_room", "reward_minutes": 20 }),
        )
        .expect("emit chore");
    let fake_sha = "b".repeat(64);
    let id_install = server
        .state
        .emit_persisted_event(
            DomainEventKind::InstallBlocked,
            "UI-PC-01",
            Some("kid_younger"),
            None,
            None,
            None,
            now,
            "Blocked Downloads\\modsetup.exe".to_string(),
            &json!({
                "exe_path": "C:\\Users\\kid1\\Downloads\\modsetup.exe",
                "sha256": fake_sha,
                "reason": "Blocked by downloads glob"
            }),
        )
        .expect("emit install");
    let id_usb = server
        .state
        .emit_persisted_event(
            DomainEventKind::UsbBlocked,
            "UI-PC-01",
            Some("kid_younger"),
            None,
            None,
            None,
            now,
            "Blocked USB drive".to_string(),
            &json!({
                "label": "Science Fair Drive",
                "hardware_id": "USBSTOR\\DISK&VEN_KINGSTON&PROD_DT",
                "serial_number": "SN-KINGSTON-9988"
            }),
        )
        .expect("emit usb");
    let id_dns = server
        .state
        .store
        .insert_alert_event(
            "UI-PC-01",
            Some("kid_younger"),
            "DnsBlocked",
            Severity::Medium,
            Some("custom_block"),
            None,
            now,
            &json!({
                "domain": "tiktok.com",
                "reason": "Matched custom_block"
            }),
        )
        .expect("insert dns blocked");
    let id_deny = server
        .state
        .emit_persisted_event(
            DomainEventKind::BonusRequested,
            "UI-PC-01",
            Some("kid_younger"),
            None,
            None,
            None,
            now,
            "Kid requested +60m".to_string(),
            &json!({ "requested_minutes": 60, "reason": "Late night gaming" }),
        )
        .expect("emit deny bonus");

    let queue: Value = client
        .get(format!("{}/api/v1/approvals", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get approvals")
        .json()
        .await
        .expect("approvals json");
    assert_eq!(queue["approvals"].as_array().unwrap().len(), 6);

    // Subscribe to EventBus to verify ApprovalResolved broadcasts.
    let mut bus_rx = server.state.event_bus.subscribe();

    // Approve all 5 kinds!
    for (id, body) in [
        (id_bonus, json!({ "decision": "approve", "minutes": 25 })),
        (id_chore, json!({ "decision": "approve" })),
        (id_install, json!({ "decision": "approve", "permanent_whitelist": true, "duration_minutes": 30 })),
        (id_usb, json!({ "decision": "approve" })),
        (id_dns, json!({ "decision": "approve" })),
        (id_deny, json!({ "decision": "deny" })),
    ] {
        let resp = client
            .post(format!("{}/api/v1/approvals/{}/resolve", base, id))
            .bearer_auth(&bearer)
            .json(&body)
            .send()
            .await
            .expect("resolve approval");
        assert_eq!(resp.status(), StatusCode::OK, "resolve failed for id {}", id);
    }

    // Queue should now be empty!
    let queue_after: Value = client
        .get(format!("{}/api/v1/approvals", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get approvals after")
        .json()
        .await
        .expect("approvals after json");
    assert_eq!(queue_after["approvals"].as_array().unwrap().len(), 0);

    // Verify policy actually updated with SHA-256 install whitelist, USB serial, and DNS allow!
    let (updated_policy, _) = server.state.current_policy().expect("current policy");
    let kid_prof = updated_policy.profile("kid_younger").expect("kid profile");
    assert!(
        kid_prof
            .install_whitelist
            .sha256_hashes
            .iter()
            .any(|h| h == &fake_sha),
        "Permanent executable whitelist did not persist SHA-256"
    );
    assert!(
        kid_prof
            .usb_whitelist
            .iter()
            .any(|u| u.serial_number.as_deref() == Some("SN-KINGSTON-9988")),
        "USB whitelist did not persist approved serial"
    );
    assert!(
        kid_prof.dns.custom_allow.iter().any(|d| d == "tiktok.com"),
        "DNS custom_allow did not add approved domain"
    );
    assert!(
        !kid_prof.dns.custom_block.iter().any(|d| d == "tiktok.com"),
        "DNS custom_block did not remove approved domain"
    );

    // Verify ApprovalResolved event fired on EventBus.
    let mut saw_resolved = false;
    while let Ok(ev) = bus_rx.try_recv() {
        if matches!(ev, ServerEvent::ApprovalResolved { id, .. } if id == id_deny) {
            saw_resolved = true;
        }
    }
    assert!(saw_resolved, "Expected ServerEvent::ApprovalResolved on EventBus");

    // 4. Verify snapshot pin protection & unpinned dismissal (DELETE /api/v1/snapshots/{id}).
    let snap_rec = server
        .state
        .store
        .store_snapshot_jpeg(
            "p8-snap-1",
            "UI-PC-01",
            Some("kid_younger"),
            "safety_slang_rule",
            640,
            480,
            now,
            b"\xFF\xD8\xFF\xE0FAKEJPEG\xFF\xD9",
        )
        .expect("store snapshot");
    let enc_file = server.state.store.snapshots_dir().join(&snap_rec.file_name);
    assert!(enc_file.exists());

    // Pin -> DELETE must return 409 Conflict!
    let pin_resp = client
        .post(format!("{}/api/v1/snapshots/p8-snap-1/pin", base))
        .bearer_auth(&bearer)
        .json(&json!({ "pinned": true }))
        .send()
        .await
        .expect("pin snapshot");
    assert_eq!(pin_resp.status(), StatusCode::OK);

    let del_pinned = client
        .delete(format!("{}/api/v1/snapshots/p8-snap-1", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("delete pinned");
    assert_eq!(del_pinned.status(), StatusCode::CONFLICT);
    assert!(enc_file.exists());

    // Unpin -> DELETE returns 200 OK and removes file on disk.
    let unpin_resp = client
        .post(format!("{}/api/v1/snapshots/p8-snap-1/pin", base))
        .bearer_auth(&bearer)
        .json(&json!({ "pinned": false }))
        .send()
        .await
        .expect("unpin snapshot");
    assert_eq!(unpin_resp.status(), StatusCode::OK);

    let del_ok = client
        .delete(format!("{}/api/v1/snapshots/p8-snap-1", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("delete unpinned");
    assert_eq!(del_ok.status(), StatusCode::OK);
    assert!(!enc_file.exists(), "Dismissed snapshot encrypted file must be deleted");

    agt_shutdown.cancel();
    let _ = agt_task.await;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_dir);
}

#[tokio::test]
async fn phase9_optional_adapters_end_to_end() {
    use guard_server::adapters::adguard_home::{
        sync_adguard_home, MANAGED_RULES_BEGIN, MANAGED_RULES_END,
    };
    use guard_server::adapters::home_assistant::{
        encode_mqtt_publish, read_mqtt_packet, run_home_assistant_adapter, IncomingMqttPacket,
    };
    use guard_server::config::{
        AdGuardClientMapping, AdGuardHomeAdapterConfig, DiscordAdapterConfig,
    };
    use guard_server::event_bus::DomainEventKind;
    use tether_core::Ed25519SigningKey;

    // -----------------------------------------------------------------------
    // 1. Discord Adapter: enriched embeds (snippet + slang gloss + Approve/Deny)
    //    + Ed25519-verified interactive callback wired to unified action handler
    // -----------------------------------------------------------------------
    let discord_webhooks: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let discord_webhooks_srv = Arc::clone(&discord_webhooks);
    let discord_mock_router = axum::Router::new().route(
        "/webhook",
        axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
            let log = Arc::clone(&discord_webhooks_srv);
            async move {
                log.lock().unwrap().push(body);
                axum::http::StatusCode::NO_CONTENT
            }
        }),
    );
    let discord_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind discord mock");
    let discord_mock_addr = discord_listener.local_addr().expect("discord mock addr");
    let discord_mock_task = tokio::spawn(async move {
        let _ = axum::serve(discord_listener, discord_mock_router).await;
    });

    let discord_key = Ed25519SigningKey::generate().expect("ed25519 key");
    let webhook_env = "TETHERGUARD_P9_TEST_DISCORD_WEBHOOK";
    let pubkey_env = "TETHERGUARD_P9_TEST_DISCORD_PUBKEY";
    std::env::set_var(webhook_env, format!("http://{}/webhook", discord_mock_addr));
    std::env::set_var(pubkey_env, discord_key.public_key_hex());

    let srv_dir = temp_test_dir("p9-srv");
    let mut cfg = test_server_config(&srv_dir);
    cfg.adapters.discord = DiscordAdapterConfig {
        enabled: true,
        webhook_url_env: webhook_env.to_string(),
        min_severity: Severity::Medium,
        send_approval_requests: true,
        interactive_bot_token_env: "UNUSED".to_string(),
        interaction_public_key_env: pubkey_env.to_string(),
        allowed_user_ids: vec!["998877".to_string()],
    };

    let server = start_server(cfg, srv_dir.clone())
        .await
        .expect("start server with discord enabled");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // Yield briefly so the Discord sink subscriber attaches to EventBus.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let now = now_unix_epoch();
    let _alert_id = server
        .state
        .emit_persisted_event(
            DomainEventKind::AlertTriggered,
            "KIDS-PC",
            Some("kid_younger"),
            Some(Severity::Critical),
            Some("self_harm_slang"),
            Some("p9-alert-1"),
            now,
            "Critical safety match with slang".to_string(),
            &json!({
                "source_app": "discord.exe",
                "snippet": "quoted context snippet here",
                "slang_explanations": [
                    { "term": "unalive", "gloss": "euphemism for self-harm" }
                ],
                "escalation_reason": "Late-night Critical severity rule"
            }),
        )
        .expect("emit slang alert");

    let bonus_id = server
        .state
        .emit_persisted_event(
            DomainEventKind::BonusRequested,
            "KIDS-PC",
            Some("kid_younger"),
            Some(Severity::Low),
            None,
            None,
            now + 1,
            "Younger Kid requested 30 extra minutes".to_string(),
            &json!({
                "profile_id": "kid_younger",
                "requested_minutes": 30,
                "reason": "Finished homework"
            }),
        )
        .expect("emit bonus request");

    // Wait for both webhook deliveries.
    for _ in 0..40 {
        if discord_webhooks.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    {
        let hooks = discord_webhooks.lock().unwrap();
        assert_eq!(hooks.len(), 2, "Expected 2 Discord webhook deliveries");
        let alert_hook = hooks
            .iter()
            .find(|h| h["embeds"][0]["title"] == "TetherGuard Alert: AlertTriggered")
            .expect("alert webhook");
        let fields = alert_hook["embeds"][0]["fields"].as_array().unwrap();
        assert!(fields
            .iter()
            .any(|f| f["name"] == "Snippet" && f["value"].as_str().unwrap().contains("quoted context snippet")));
        assert!(fields
            .iter()
            .any(|f| f["name"] == "Slang / Emoji Gloss" && f["value"].as_str().unwrap().contains("euphemism for self-harm")));
        assert!(fields
            .iter()
            .any(|f| f["name"] == "Escalation" && f["value"].as_str().unwrap().contains("Late-night Critical")));

        let bonus_hook = hooks
            .iter()
            .find(|h| h["embeds"][0]["title"] == "TetherGuard Alert: BonusRequested")
            .expect("bonus webhook");
        let btns = bonus_hook["components"][0]["components"].as_array().unwrap();
        assert_eq!(btns[0]["custom_id"], format!("tg:approve:{}", bonus_id));
        assert_eq!(btns[1]["custom_id"], format!("tg:deny:{}", bonus_id));
    }

    // 1a. Unsigned/tampered Discord interaction must fail with 401 Unauthorized.
    let bad_resp = client
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .header("X-Signature-Ed25519", "00".repeat(64))
        .header("X-Signature-Timestamp", "1700000001")
        .body(r#"{"type":1}"#)
        .send()
        .await
        .expect("bad discord sig");
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    // 1b. Signed Discord PING interaction returns `{ "type": 1 }`.
    let fresh_now = now_unix_epoch();
    let ping_body = br#"{"type":1}"#;
    let ping_ts = fresh_now.to_string();
    let mut ping_msg = ping_ts.as_bytes().to_vec();
    ping_msg.extend_from_slice(ping_body);
    let ping_sig = discord_key.sign_hex(&ping_msg);
    let ping_resp = client
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .header("X-Signature-Ed25519", ping_sig)
        .header("X-Signature-Timestamp", &ping_ts)
        .body(ping_body.to_vec())
        .send()
        .await
        .expect("discord ping");
    assert_eq!(ping_resp.status(), StatusCode::OK);
    let ping_json: Value = ping_resp.json().await.expect("ping json");
    assert_eq!(ping_json["type"], 1);

    // 1c. Signed Approve button click resolves the bonus request & writes multi-parent audit entry.
    let approve_body = serde_json::to_vec(&json!({
        "id": "interaction-approve-1",
        "type": 3,
        "member": { "user": { "id": "998877", "username": "DadDiscord" } },
        "data": { "custom_id": format!("tg:approve:{}", bonus_id) }
    }))
    .unwrap();
    let app_ts = (fresh_now + 1).to_string();
    let mut app_msg = app_ts.as_bytes().to_vec();
    app_msg.extend_from_slice(&approve_body);
    let app_sig = discord_key.sign_hex(&app_msg);
    let approve_resp = client
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .header("X-Signature-Ed25519", app_sig)
        .header("X-Signature-Timestamp", &app_ts)
        .body(approve_body)
        .send()
        .await
        .expect("discord approve");
    assert_eq!(approve_resp.status(), StatusCode::OK);
    let approve_json: Value = approve_resp.json().await.expect("approve json");
    assert_eq!(approve_json["type"], 4);
    assert!(approve_json["data"]["content"]
        .as_str()
        .unwrap()
        .contains("Approved item"));

    let resolved_ev = server
        .state
        .store
        .get_alert_event(bonus_id)
        .expect("load alert")
        .expect("exists");
    assert!(resolved_ev.acknowledged, "Discord Approve callback must acknowledge item");
    assert_eq!(
        resolved_ev.acked_by.as_deref(),
        Some("approved by Discord (DadDiscord)")
    );

    // -----------------------------------------------------------------------
    // 2. Home Assistant MQTT Adapter: per-kid discovery (9 entities), live state,
    //    SUBSCRIBE to command topics, and two-way command execution
    // -----------------------------------------------------------------------
    let mqtt_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind p9 mock mqtt");
    let mqtt_addr = mqtt_listener.local_addr().expect("p9 mqtt addr");
    let published_msgs: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let published_msgs_srv = Arc::clone(&published_msgs);
    let saw_subscribe: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    let saw_subscribe_srv = Arc::clone(&saw_subscribe);

    let mqtt_broker_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = mqtt_listener.accept().await {
            // Read CONNECT packet (first packet)
            let _ = read_mqtt_packet(&mut sock).await;
            // Reply CONNACK
            let _ = sock.write_all(&[0x20, 0x02, 0x00, 0x00]).await;
            let _ = sock.flush().await;

            // Read SUBSCRIBE + initial discovery/state publishes, then inject commands.
            let mut commands_sent = false;
            loop {
                match tokio::time::timeout(Duration::from_millis(800), read_mqtt_packet(&mut sock))
                    .await
                {
                    Ok(Ok(IncomingMqttPacket::Other(14))) => break, // DISCONNECT
                    Ok(Ok(IncomingMqttPacket::Other(8))) => {
                        // SUBSCRIBE (type 8) -> reply SUBACK for packet_id 1
                        *saw_subscribe_srv.lock().unwrap() = true;
                        let _ = sock.write_all(&[0x90, 0x03, 0x00, 0x01, 0x00]).await;
                        let _ = sock.flush().await;
                    }
                    Ok(Ok(IncomingMqttPacket::Publish { topic, payload, .. })) => {
                        let txt = String::from_utf8_lossy(&payload).to_string();
                        let count = {
                            let mut guard = published_msgs_srv.lock().unwrap();
                            guard.push((topic, txt));
                            guard.len()
                        };
                        if !commands_sent && count >= 10 {
                            commands_sent = true;
                            let cmds = [
                                ("tetherguard/kids/kid_younger/cmd/homework_mode_switch", "ON"),
                                ("tetherguard/kids/kid_younger/cmd/holiday_mode_switch", "ON"),
                                ("tetherguard/kids/kid_younger/cmd/bonus_30m_button", "PRESS"),
                                ("tetherguard/kids/kid_younger/cmd/install_mode_switch", "ON"),
                                ("tetherguard/kids/kid_younger/cmd/lock_switch", "ON"),
                            ];
                            for (t, p) in cmds {
                                let pkt = encode_mqtt_publish(t, p.as_bytes(), false);
                                let _ = sock.write_all(&pkt).await;
                            }
                            let _ = sock.flush().await;
                        }
                    }
                    Ok(Ok(_)) => {}
                    _ => break,
                }
            }
        }
    });

    let ha_cfg = HomeAssistantAdapterConfig {
        enabled: true,
        mqtt_host: "127.0.0.1".to_string(),
        mqtt_port: mqtt_addr.port(),
        mqtt_tls: false,
        publish_interval_secs: 60,
        ..HomeAssistantAdapterConfig::default()
    };
    let ha_shutdown = CancellationToken::new();
    let ha_task = tokio::spawn(run_home_assistant_adapter(
        ha_cfg,
        server.state.clone(),
        ha_shutdown.clone(),
    ));

    // Wait for all 5 HA commands to execute and update policy/state.
    for _ in 0..50 {
        let done = server
            .state
            .current_policy()
            .ok()
            .and_then(|(p, _)| {
                p.profile("kid_younger").map(|k| {
                    k.homework_mode.enabled_manual
                        && k.holiday_override_active
                        && server.state.is_remote_lock_active("kid_younger")
                        && server.state.is_install_mode_active("kid_younger", now_unix_epoch())
                })
            })
            .unwrap_or(false);
        if done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Give MQTT adapter a moment to publish the post-command state JSON.
    tokio::time::sleep(Duration::from_millis(120)).await;
    ha_shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), ha_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), mqtt_broker_task).await;

    assert!(
        *saw_subscribe.lock().unwrap(),
        "Home Assistant adapter must SUBSCRIBE to command topics"
    );
    {
        let (policy_after, _) = server.state.current_policy().expect("policy after HA");
        let kid = policy_after.profile("kid_younger").expect("kid_younger");
        assert!(kid.homework_mode.enabled_manual, "HA homework_mode_switch=ON");
        assert!(kid.holiday_override_active, "HA holiday_mode_switch=ON");
        assert!(server.state.is_remote_lock_active("kid_younger"), "HA lock_switch=ON");
        assert!(
            server.state.is_install_mode_active("kid_younger", now_unix_epoch()),
            "HA install_mode_switch=ON"
        );

        let msgs = published_msgs.lock().unwrap();
        for entity in [
            "sensor/tetherguard_kid_younger_remaining_minutes",
            "sensor/tetherguard_kid_younger_time_bank_minutes",
            "sensor/tetherguard_kid_younger_status",
            "sensor/tetherguard_kid_younger_active_app",
            "switch/tetherguard_kid_younger_lock_switch",
            "button/tetherguard_kid_younger_bonus_30m_button",
            "switch/tetherguard_kid_younger_install_mode_switch",
            "switch/tetherguard_kid_younger_homework_mode_switch",
            "switch/tetherguard_kid_younger_holiday_mode_switch",
        ] {
            let expected = format!("homeassistant/{}/config", entity);
            assert!(
                msgs.iter().any(|(t, _)| t == &expected),
                "Missing HA discovery topic '{}'",
                expected
            );
        }

        let last_state = msgs
            .iter()
            .rev()
            .find(|(t, _)| t == "tetherguard/kids/kid_younger/state")
            .expect("kid_younger state publish");
        let st_json: Value = serde_json::from_str(&last_state.1).expect("state json");
        assert_eq!(st_json["homework_mode_switch"], "ON");
        assert_eq!(st_json["holiday_mode_switch"], "ON");
        assert_eq!(st_json["install_mode_switch"], "ON");
        assert_eq!(st_json["lock_switch"], "ON");
        assert_eq!(st_json["status"], "locked");
    }

    // Verify audit log recorded both Discord and Home Assistant adapter actions.
    let audit = server.state.store.list_audit(50).expect("list audit");
    assert!(
        audit.iter().any(|a| a.actor_parent_id == "adapter:discord:998877"),
        "Expected Discord adapter audit entry"
    );
    assert!(
        audit.iter().any(|a| a.actor_parent_id == "adapter:home_assistant" && a.action == "kid_action_toggle_homework"),
        "Expected Home Assistant homework audit entry"
    );
    assert!(
        audit.iter().any(|a| a.actor_parent_id == "adapter:home_assistant" && a.action == "kid_action_grant_bonus"),
        "Expected Home Assistant bonus_30m audit entry"
    );

    // -----------------------------------------------------------------------
    // 3. AdGuard Home LAN Sync Adapter: per-kid clients (add + update) and
    //    custom domain rules preserving unrelated user-authored rules
    // -----------------------------------------------------------------------
    let agh_added: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let agh_updated: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let agh_rules: Arc<Mutex<Vec<String>>> =
        Arc::new(Mutex::new(vec!["||user-keep.example^".to_string()]));

    let agh_added_srv = Arc::clone(&agh_added);
    let agh_updated_srv = Arc::clone(&agh_updated);
    let agh_rules_get = Arc::clone(&agh_rules);
    let agh_rules_set = Arc::clone(&agh_rules);

    let agh_router = axum::Router::new()
        .route(
            "/control/clients",
            axum::routing::get(|| async {
                axum::Json(json!({
                    "clients": [{ "name": "Maya-Switch", "ids": ["192.168.1.50"] }]
                }))
            }),
        )
        .route(
            "/control/clients/add",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let added = Arc::clone(&agh_added_srv);
                async move {
                    added.lock().unwrap().push(body);
                    axum::http::StatusCode::OK
                }
            }),
        )
        .route(
            "/control/clients/update",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let updated = Arc::clone(&agh_updated_srv);
                async move {
                    updated.lock().unwrap().push(body);
                    axum::http::StatusCode::OK
                }
            }),
        )
        .route(
            "/control/filtering/status",
            axum::routing::get(move || {
                let rules = Arc::clone(&agh_rules_get);
                async move {
                    let current = rules.lock().unwrap().clone();
                    axum::Json(json!({ "user_rules": current }))
                }
            }),
        )
        .route(
            "/control/filtering/set_rules",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let rules = Arc::clone(&agh_rules_set);
                async move {
                    let new_rules: Vec<String> = body["rules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                    *rules.lock().unwrap() = new_rules;
                    axum::http::StatusCode::OK
                }
            }),
        );

    let agh_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock adguard");
    let agh_addr = agh_listener.local_addr().expect("agh addr");
    let agh_task = tokio::spawn(async move {
        let _ = axum::serve(agh_listener, agh_router).await;
    });

    let mut policy =
        PolicyDocument::from_json_str(include_str!("../../../config/policy.example.json"))
            .expect("policy");
    policy
        .profile_mut("kid_younger")
        .unwrap()
        .dns
        .custom_block
        .push("badsite.example".to_string());
    policy
        .profile_mut("kid_younger")
        .unwrap()
        .dns
        .custom_allow
        .push("school.example".to_string());

    let agh_cfg = AdGuardHomeAdapterConfig {
        enabled: true,
        base_url: format!("http://{}", agh_addr),
        client_mappings: vec![
            AdGuardClientMapping {
                profile_id: "kid_younger".to_string(),
                client_name: "Leo-iPad".to_string(),
                ids: vec!["192.168.1.45".to_string()],
            },
            AdGuardClientMapping {
                profile_id: "kid_older".to_string(),
                client_name: "Maya-Switch".to_string(),
                ids: vec!["192.168.1.50".to_string()],
            },
        ],
        ..AdGuardHomeAdapterConfig::default()
    };

    let report1 = sync_adguard_home(&client, &agh_cfg, Some("admin"), Some("pass"), &policy)
        .await
        .expect("adguard sync 1");
    assert_eq!(report1.clients_synced, 2);
    assert!(report1.rules_updated);

    {
        let added = agh_added.lock().unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0]["name"], "Leo-iPad");
        assert_eq!(added[0]["use_global_blocked_services"], false);

        let updated = agh_updated.lock().unwrap();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0]["name"], "Maya-Switch");

        let rules = agh_rules.lock().unwrap();
        assert!(rules.contains(&"||user-keep.example^".to_string()));
        assert!(rules.contains(&MANAGED_RULES_BEGIN.to_string()));
        assert!(rules.contains(&MANAGED_RULES_END.to_string()));
        assert!(rules.contains(&"||badsite.example^$client='Leo-iPad'".to_string()));
        assert!(rules.contains(&"@@||school.example^$client='Leo-iPad'".to_string()));
    }

    // Second sync with unchanged policy should report rules_updated == false (idempotent).
    let report2 = sync_adguard_home(&client, &agh_cfg, Some("admin"), Some("pass"), &policy)
        .await
        .expect("adguard sync 2");
    assert!(!report2.rules_updated);

    agh_task.abort();
    discord_mock_task.abort();
    std::env::remove_var(webhook_env);
    std::env::remove_var(pubkey_env);
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}

#[tokio::test]
async fn phase9_server_runs_cleanly_with_all_adapters_disabled() {
    use guard_server::adapters::AdapterManager;

    let srv_dir = temp_test_dir("p9-disabled");
    let cfg = test_server_config(&srv_dir);
    assert!(!cfg.adapters.discord.enabled);
    assert!(!cfg.adapters.home_assistant.enabled);
    assert!(!cfg.adapters.adguard_home.enabled);
    assert!(!cfg.adapters.push.enabled);

    let server = start_server(cfg, srv_dir.clone())
        .await
        .expect("start standalone server");

    // Verify zero adapter tasks are spawned when all optional adapters are disabled.
    let spawned = AdapterManager::spawn_enabled(server.state.clone(), CancellationToken::new());
    assert!(
        spawned.is_empty(),
        "No external adapter tasks should spawn when all adapters are disabled"
    );

    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    let health = client
        .get(format!("{}/api/v1/health", base))
        .send()
        .await
        .expect("health");
    assert_eq!(health.status(), StatusCode::OK);

    // Discord interactions callback route must NOT be registered when Discord adapter is disabled.
    let discord_cb = client
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .body(r#"{"type":1}"#)
        .send()
        .await
        .expect("discord route disabled");
    assert_eq!(discord_cb.status(), StatusCode::NOT_FOUND);

    // Setup parent & verify overview reports all optional adapters disabled.
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "dad",
            "display_name": "Dad",
            "password": "StandalonePassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().expect("token");

    let ov: Value = client
        .get(format!("{}/api/v1/overview", base))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("overview")
        .json()
        .await
        .expect("overview json");
    assert_eq!(ov["adapters"]["discord_enabled"], false);
    assert_eq!(ov["adapters"]["home_assistant_enabled"], false);
    assert_eq!(ov["adapters"]["adguard_home_enabled"], false);
    assert_eq!(ov["adapters"]["push_enabled"], false);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}

#[tokio::test]
async fn single_binary_server_stamps_ed25519_client_and_strips_on_install_e2e() {
    use guard_agent::{load_tunnel_client_config, persist_stamped_trailer_to_data_dir, AgentConfig};
    use tether_core::{extract_and_verify_config, sha256_hex, strip_existing_trailer};

    let srv_dir = temp_test_dir("stamp-srv");
    let agt_dir = temp_test_dir("stamp-agt");
    let template_path = srv_dir.join("synthetic-guard-agent-template.exe");
    let synthetic_pe = b"MZ\x90\x00SYNTHETIC_GUARD_AGENT_UNIFIED_TEMPLATE_BYTES_V1_1_0".to_vec();
    std::fs::write(&template_path, &synthetic_pe).expect("write template");

    // Set runtime override so this test succeeds regardless of whether build.rs pre-embedded a binary.
    let prev_env = std::env::var_os("GUARD_AGENT_TEMPLATE_WINDOWS_X64");
    std::env::set_var("GUARD_AGENT_TEMPLATE_WINDOWS_X64", &template_path);

    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "mom",
            "display_name": "Mom",
            "password": "StrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().expect("token").to_string();

    // 1. Targets endpoint lists windows-x64 as available.
    let targets_json: Value = client
        .get(format!("{}/api/v1/machines/targets", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("targets")
        .json()
        .await
        .expect("targets json");
    let targets = targets_json["targets"].as_array().expect("targets array");
    assert!(
        targets
            .iter()
            .any(|t| t["id"] == "windows-x64" && t["available"] == true),
        "windows-x64 target must be available"
    );

    // 2. Generate & download Ed25519-signed single-exe client.
    let tunnel_addr = format!("127.0.0.1:{}", server.tunnel_addr.port());
    let gen_resp = client
        .post(format!("{}/api/v1/machines/generate-client", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "device_name": "KIDS-SINGLE-EXE",
            "label": "Bedroom PC",
            "server_addr": tunnel_addr,
            "target": "windows-x64"
        }))
        .send()
        .await
        .expect("generate client");
    assert_eq!(gen_resp.status(), StatusCode::OK);
    let key_id = gen_resp
        .headers()
        .get("x-tetherguard-key-id")
        .and_then(|v| v.to_str().ok())
        .expect("key-id header")
        .to_string();
    let header_sha = gen_resp
        .headers()
        .get("x-tetherguard-sha256")
        .and_then(|v| v.to_str().ok())
        .expect("sha256 header")
        .to_string();
    let cd = gen_resp
        .headers()
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .expect("content-disposition header")
        .to_string();
    assert!(cd.contains("guard-agent-KIDS-SINGLE-EXE-windows-x64.exe"));

    let stamped_bytes = gen_resp.bytes().await.expect("stamped bytes").to_vec();
    assert_eq!(sha256_hex(&stamped_bytes), header_sha);
    assert!(stamped_bytes.len() > synthetic_pe.len());

    // 3. Verify Ed25519 signature & trailer payload directly via tether-core.
    let verified = extract_and_verify_config(&stamped_bytes)
        .expect("server-stamped client must pass Ed25519 CA verification");
    assert_eq!(verified.device_name, "KIDS-SINGLE-EXE");
    assert_eq!(verified.client_key_id, key_id);
    assert_eq!(verified.server_addr, tunnel_addr);

    // 4. Simulate `--install`: seal verified trailer into ACL-protected data_dir and strip exe.
    let downloaded_exe = agt_dir.join("downloaded-guard-agent.exe");
    std::fs::write(&downloaded_exe, &stamped_bytes).expect("write downloaded exe");
    let mut agt_cfg = AgentConfig::default();
    agt_cfg.data_dir = agt_dir.join("ProgramData");
    let sealed = persist_stamped_trailer_to_data_dir(&downloaded_exe, &agt_cfg)
        .expect("persist trailer")
        .expect("should return stamped config");
    assert_eq!(sealed.client_key_id, key_id);
    assert!(agt_cfg.enrolled_profile_path().exists());

    // Stripped executable matches original clean template byte-for-byte (zero secrets!).
    let stripped = strip_existing_trailer(&stamped_bytes);
    assert_eq!(stripped, synthetic_pe.as_slice());
    assert!(
        extract_and_verify_config(stripped).is_err(),
        "Stripped Program Files binary must contain no embedded TTHCFG01 trailer or mTLS keys"
    );

    // Agent service loads valid mTLS TunnelClientConfig from ProgramData/enrolled.tethercfg.
    let loaded_tunnel = load_tunnel_client_config(&agt_cfg)
        .expect("load_tunnel_client_config")
        .expect("must resolve tunnel config from enrolled.tethercfg");
    assert_eq!(loaded_tunnel.endpoints[0], tunnel_addr);

    // 5. Verify multi-parent audit log recorded generate_signed_client.
    let audit: Value = client
        .get(format!("{}/api/v1/audit", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("audit")
        .json()
        .await
        .expect("audit json");
    assert!(
        audit["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "generate_signed_client" && e["target"] == key_id),
        "Audit log must record generate_signed_client"
    );

    match prev_env {
        Some(v) => std::env::set_var("GUARD_AGENT_TEMPLATE_WINDOWS_X64", v),
        None => std::env::remove_var("GUARD_AGENT_TEMPLATE_WINDOWS_X64"),
    }
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_dir);
}

#[tokio::test]
async fn phase_11d_multi_os_badges_same_uid_binding_and_os_arch_updates_e2e() {
    use guard_policy::{GuardAgentEvent, GuardServerCommand, OsFamily, ReportedAccount};
    use tether_core::tunnel::connect_mtls;
    use tether_core::WireFrame;

    let srv_dir = temp_test_dir("p11d-multi-os-srv");
    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Setup parent account.
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_multi",
            "display_name": "Parent",
            "password": "StrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().expect("token").to_string();

    // Helper: enroll a mocked OS agent, connect over real mTLS 1.3 tunnel, send Hello + AccountInventory + Heartbeat,
    // and return a channel of received GuardServerCommands so we can assert OS-filtered update pushes!
    async fn spawn_mock_os_agent(
        client: &reqwest::Client,
        base: &str,
        bearer: &str,
        tunnel_addr: &str,
        dir: &std::path::Path,
        machine_id: &str,
        os_family: OsFamily,
        arch: &str,
        accounts: Vec<ReportedAccount>,
    ) -> (
        tokio::sync::mpsc::Receiver<GuardServerCommand>,
        CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        let enroll: Value = client
            .post(format!("{}/api/v1/machines/enroll", base))
            .bearer_auth(bearer)
            .json(&json!({
                "device_name": machine_id,
                "server_addr": tunnel_addr,
            }))
            .send()
            .await
            .expect("enroll")
            .json()
            .await
            .expect("enroll json");

        let prof_path = dir.join(format!("{}.tethercfg", machine_id));
        std::fs::write(&prof_path, enroll["profile_json"].as_str().unwrap())
            .expect("write profile");

        let mut agt_cfg = AgentConfig::default();
        agt_cfg.machine_id = machine_id.to_string();
        agt_cfg.data_dir = dir.join(machine_id);
        agt_cfg.tunnel.profile_path = Some(prof_path);
        let tunnel_cfg = load_tunnel_client_config(&agt_cfg)
            .expect("load tunnel cfg")
            .expect("some tunnel cfg");

        let mut framed = connect_mtls(
            &tunnel_cfg.endpoints[0],
            &tunnel_cfg.server_sni,
            Arc::clone(&tunnel_cfg.tls_config),
            tunnel_cfg.connect_timeout,
            tunnel_cfg.handshake_timeout,
        )
        .await
        .expect("connect_mtls");

        framed
            .send_frame(
                &WireFrame::control(&GuardAgentEvent::Hello {
                    machine_id: machine_id.to_string(),
                    agent_version: "0.2.0".to_string(),
                    active_revision_id: Some("rev-initial".to_string()),
                    hostname: None,
                    hardware_machine_id: None,
                })
                .unwrap(),
            )
            .await
            .expect("send Hello");

        framed
            .send_frame(
                &WireFrame::control(&GuardAgentEvent::AccountInventory {
                    machine_id: machine_id.to_string(),
                    os_family,
                    arch: arch.to_string(),
                    accounts,
                })
                .unwrap(),
            )
            .await
            .expect("send AccountInventory");

        framed
            .send_frame(
                &WireFrame::control(&GuardAgentEvent::Heartbeat {
                    machine_id: machine_id.to_string(),
                    local_utc_epoch: now_unix_epoch(),
                    os_family,
                    arch: arch.to_string(),
                    active_revision_id: Some("rev-initial".to_string()),
                    kid_statuses: Vec::new(),
                })
                .unwrap(),
            )
            .await
            .expect("send Heartbeat");

        let (tx, rx) = tokio::sync::mpsc::channel::<GuardServerCommand>(32);
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    res = framed.recv_frame() => {
                        match res {
                            Ok(Some(frame)) => {
                                if let Ok(cmd) = frame.parse_control::<GuardServerCommand>() {
                                    let _ = tx.send(cmd).await;
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }
        });
        (rx, cancel, handle)
    }

    let tunnel_addr = server.tunnel_addr.to_string();
    let (mut win_rx, win_cancel, win_handle) = spawn_mock_os_agent(
        &client,
        &base,
        &bearer,
        &tunnel_addr,
        &srv_dir,
        "KIDS-WIN-1",
        OsFamily::Windows,
        "x86_64",
        vec![
            ReportedAccount {
                os_user_id: "S-1-5-21-500-600-700-1001".to_string(),
                username: "WinAdmin".to_string(),
                display_name: "Win Admin".to_string(),
                is_admin: true,
                group_sids: vec![ADMIN_GROUP_SID.to_string()],
            },
            ReportedAccount {
                os_user_id: "S-1-5-21-500-600-700-1010".to_string(),
                username: "win_guest".to_string(),
                display_name: "Win Guest".to_string(),
                is_admin: false,
                group_sids: vec!["S-1-5-32-545".to_string()],
            },
        ],
    )
    .await;

    let (mut lin1_rx, lin1_cancel, lin1_handle) = spawn_mock_os_agent(
        &client,
        &base,
        &bearer,
        &tunnel_addr,
        &srv_dir,
        "KIDS-LINUX-1",
        OsFamily::Linux,
        "x86_64",
        vec![
            ReportedAccount {
                os_user_id: "0".to_string(),
                username: "root".to_string(),
                display_name: "root".to_string(),
                is_admin: true,
                group_sids: vec!["0".to_string()],
            },
            ReportedAccount {
                os_user_id: "1000".to_string(),
                username: "alice_linux".to_string(),
                display_name: "Alice".to_string(),
                is_admin: false,
                group_sids: vec!["1000".to_string()],
            },
        ],
    )
    .await;

    let (mut lin2_rx, lin2_cancel, lin2_handle) = spawn_mock_os_agent(
        &client,
        &base,
        &bearer,
        &tunnel_addr,
        &srv_dir,
        "KIDS-LINUX-2",
        OsFamily::Linux,
        "x86_64",
        vec![
            ReportedAccount {
                os_user_id: "0".to_string(),
                username: "root".to_string(),
                display_name: "root".to_string(),
                is_admin: true,
                group_sids: vec!["0".to_string()],
            },
            ReportedAccount {
                os_user_id: "1000".to_string(),
                username: "bob_linux".to_string(),
                display_name: "Bob".to_string(),
                is_admin: false,
                group_sids: vec!["1000".to_string()],
            },
        ],
    )
    .await;

    let (mut mac_rx, mac_cancel, mac_handle) = spawn_mock_os_agent(
        &client,
        &base,
        &bearer,
        &tunnel_addr,
        &srv_dir,
        "KIDS-MAC-1",
        OsFamily::MacOs,
        "aarch64",
        vec![ReportedAccount {
            os_user_id: "501".to_string(),
            username: "mac_kid".to_string(),
            display_name: "Mac Kid".to_string(),
            is_admin: false,
            group_sids: vec!["20".to_string()],
        }],
    )
    .await;

    // Wait for server to ingest all 4 machines and their OS metadata.
    let mut machines_ready = false;
    let mut machines_json = Value::Null;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        machines_json = client
            .get(format!("{}/api/v1/machines", base))
            .bearer_auth(&bearer)
            .send()
            .await
            .expect("machines")
            .json()
            .await
            .expect("machines json");
        let arr = machines_json["machines"].as_array().unwrap();
        if arr.len() == 4 && arr.iter().all(|m| !m["os_family"].is_null()) {
            machines_ready = true;
            break;
        }
    }
    assert!(machines_ready, "All 4 cross-OS machines must report os_family: {}", machines_json);

    // 2. Verify GET /api/v1/machines reports all 6 OS/arch targets and accurate per-machine OS/arch.
    let avail_targets: Vec<&str> = machines_json["available_targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_str())
        .collect();
    for expected in [
        "windows-x64",
        "windows-arm64",
        "linux-x64",
        "linux-arm64",
        "macos-arm64",
        "macos-x64",
    ] {
        assert!(
            avail_targets.contains(&expected),
            "Missing target '{}' in {:?}",
            expected,
            avail_targets
        );
    }

    let find_m = |id: &str| {
        machines_json["machines"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["machine_id"] == id)
            .cloned()
            .expect("machine present")
    };
    assert_eq!(find_m("KIDS-WIN-1")["os_family"], "windows");
    assert_eq!(find_m("KIDS-WIN-1")["arch"], "x86_64");
    assert_eq!(find_m("KIDS-LINUX-1")["os_family"], "linux");
    assert_eq!(find_m("KIDS-LINUX-2")["os_family"], "linux");
    assert_eq!(find_m("KIDS-MAC-1")["os_family"], "mac_os");
    assert_eq!(find_m("KIDS-MAC-1")["arch"], "aarch64");

    // 3. Verify GET /api/v1/accounts returns os_family/arch, exempts root (UID 0), and allows
    //    binding identical UID "1000" independently on KIDS-LINUX-1 and KIDS-LINUX-2!
    let accts_before: Value = client
        .get(format!("{}/api/v1/accounts", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("accounts")
        .json()
        .await
        .expect("accounts json");
    let accts_arr = accts_before["accounts"].as_array().unwrap();
    let lin1_root = accts_arr
        .iter()
        .find(|a| a["machine_id"] == "KIDS-LINUX-1" && a["os_user_id"] == "0")
        .expect("linux root account");
    assert_eq!(lin1_root["status"], "exempt_admin");
    assert_eq!(lin1_root["os_family"], "linux");

    // Binding Linux root (UID 0) MUST be refused with 400 Bad Request!
    let bind_root = client
        .post(format!("{}/api/v1/accounts/bind", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "KIDS-LINUX-1",
            "os_user_id": "0",
            "profile_id": "kid_younger",
            "username": "root"
        }))
        .send()
        .await
        .expect("bind root");
    assert_eq!(bind_root.status(), StatusCode::BAD_REQUEST);

    // Bind UID 1000 on KIDS-LINUX-1 -> kid_younger AND UID 1000 on KIDS-LINUX-2 -> kid_older.
    let bind_l1 = client
        .post(format!("{}/api/v1/accounts/bind", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "KIDS-LINUX-1",
            "os_user_id": "1000",
            "profile_id": "kid_younger",
            "username": "alice_linux"
        }))
        .send()
        .await
        .expect("bind lin1");
    assert_eq!(bind_l1.status(), StatusCode::OK);

    let bind_l2 = client
        .post(format!("{}/api/v1/accounts/bind", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "KIDS-LINUX-2",
            "os_user_id": "1000",
            "profile_id": "kid_older",
            "username": "bob_linux"
        }))
        .send()
        .await
        .expect("bind lin2");
    assert_eq!(bind_l2.status(), StatusCode::OK);

    let bind_mac = client
        .post(format!("{}/api/v1/accounts/bind", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "KIDS-MAC-1",
            "os_user_id": "501",
            "profile_id": "kid_older",
            "username": "mac_kid"
        }))
        .send()
        .await
        .expect("bind mac");
    assert_eq!(bind_mac.status(), StatusCode::OK);

    // Verify policy holds BOTH UID 1000 bindings simultaneously without overwriting each other!
    let pol_after_bind: Value = client
        .get(format!("{}/api/v1/policy", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get policy")
        .json()
        .await
        .expect("policy json");
    let profiles = pol_after_bind["policy"]["profiles"].as_array().unwrap();
    let younger_bounds = profiles
        .iter()
        .find(|p| p["profile_id"] == "kid_younger")
        .unwrap()["bound_accounts"]
        .as_array()
        .unwrap();
    let older_bounds = profiles
        .iter()
        .find(|p| p["profile_id"] == "kid_older")
        .unwrap()["bound_accounts"]
        .as_array()
        .unwrap();
    assert!(younger_bounds
        .iter()
        .any(|b| b["sid"] == "1000" && b["machine_id"] == "KIDS-LINUX-1"));
    assert!(older_bounds
        .iter()
        .any(|b| b["sid"] == "1000" && b["machine_id"] == "KIDS-LINUX-2"));
    assert!(older_bounds
        .iter()
        .any(|b| b["sid"] == "501" && b["machine_id"] == "KIDS-MAC-1"));

    // Unbind UID 1000 on KIDS-LINUX-2 and confirm KIDS-LINUX-1 UID 1000 stays bound!
    let unbind_l2 = client
        .post(format!("{}/api/v1/accounts/unbind", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "KIDS-LINUX-2",
            "os_user_id": "1000"
        }))
        .send()
        .await
        .expect("unbind lin2");
    assert_eq!(unbind_l2.status(), StatusCode::OK);

    let pol_after_unbind: Value = client
        .get(format!("{}/api/v1/policy", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get policy 2")
        .json()
        .await
        .expect("policy json 2");
    let profiles2 = pol_after_unbind["policy"]["profiles"].as_array().unwrap();
    let younger_bounds2 = profiles2
        .iter()
        .find(|p| p["profile_id"] == "kid_younger")
        .unwrap()["bound_accounts"]
        .as_array()
        .unwrap();
    let older_bounds2 = profiles2
        .iter()
        .find(|p| p["profile_id"] == "kid_older")
        .unwrap()["bound_accounts"]
        .as_array()
        .unwrap();
    assert!(younger_bounds2
        .iter()
        .any(|b| b["sid"] == "1000" && b["machine_id"] == "KIDS-LINUX-1"));
    assert!(!older_bounds2
        .iter()
        .any(|b| b["sid"] == "1000" && b["machine_id"] == "KIDS-LINUX-2"));

    // 4. Multi-OS Signed Agent Updates: publish v0.9.0 for windows-x64, linux-x64, and macos-arm64!
    let win_bin = b"WIN_X64_AGENT_BINARY_V0_9_0".to_vec();
    let lin_bin = b"\x7fELFLINUX_X64_AGENT_BINARY_V0_9_0".to_vec();
    let mac_bin = b"\xcf\xfa\xed\xfeMACOS_ARM64_AGENT_BINARY_V0_9_0".to_vec();

    for (tgt, notes, bin) in [
        ("windows-x64", "Windows x64 release", &win_bin),
        ("linux-x64", "Linux x64 release", &lin_bin),
        ("macos-arm64", "macOS ARM64 release", &mac_bin),
    ] {
        let pub_resp = client
            .post(format!("{}/api/v1/updates/publish", base))
            .bearer_auth(&bearer)
            .json(&json!({
                "version": "2.1.0",
                "target": tgt,
                "release_notes": notes,
                "binary_base64": BASE64.encode(bin),
            }))
            .send()
            .await
            .expect("publish update");
        assert_eq!(pub_resp.status(), StatusCode::OK, "publish {} failed", tgt);
    }

    let upd_list: Value = client
        .get(format!("{}/api/v1/updates", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("list updates")
        .json()
        .await
        .expect("updates json");
    let updates_arr = upd_list["updates"].as_array().unwrap();
    assert_eq!(updates_arr.len(), 3, "All 3 OS/arch variants of v2.1.0 must coexist");

    // Target-specific binary download returns exact bytes and x-tetherguard-target header.
    let dl_lin = client
        .get(format!("{}/api/v1/updates/2.1.0/binary?target=linux-x64", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("dl linux");
    assert_eq!(dl_lin.status(), StatusCode::OK);
    assert_eq!(
        dl_lin.headers().get("x-tetherguard-target").unwrap().to_str().unwrap(),
        "linux-x64"
    );
    assert_eq!(dl_lin.bytes().await.unwrap().as_ref(), lin_bin.as_slice());

    let dl_mac = client
        .get(format!("{}/api/v1/updates/2.1.0/binary?target=macos-arm64", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("dl mac");
    assert_eq!(dl_mac.status(), StatusCode::OK);
    assert_eq!(dl_mac.bytes().await.unwrap().as_ref(), mac_bin.as_slice());

    // Explicit OS mismatch push (linux-x64 -> KIDS-WIN-1) MUST be rejected with 400 Bad Request.
    let bad_push = client
        .post(format!("{}/api/v1/updates/2.1.0/push", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "KIDS-WIN-1",
            "target": "linux-x64",
            "inline_payload": true
        }))
        .send()
        .await
        .expect("bad push");
    assert_eq!(bad_push.status(), StatusCode::BAD_REQUEST);

    // Broadcast push of linux-x64 delivers ONLY to KIDS-LINUX-1 and KIDS-LINUX-2!
    let lin_push: Value = client
        .post(format!("{}/api/v1/updates/2.1.0/push", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": null,
            "target": "linux-x64",
            "inline_payload": true
        }))
        .send()
        .await
        .expect("linux broadcast push")
        .json()
        .await
        .expect("linux push json");
    let delivered: Vec<&str> = lin_push["delivered_machines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(delivered.len(), 2, "Expected exactly 2 Linux agents, got {:?}", delivered);
    assert!(delivered.contains(&"KIDS-LINUX-1"));
    assert!(delivered.contains(&"KIDS-LINUX-2"));
    assert!(!delivered.contains(&"KIDS-WIN-1"));
    assert!(!delivered.contains(&"KIDS-MAC-1"));

    // Confirm KIDS-LINUX-1 actually receives the signed AgentUpdateAvailable over mTLS,
    // while KIDS-WIN-1 and KIDS-MAC-1 do NOT receive any AgentUpdateAvailable command.
    let mut lin1_got_update = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(cmd)) = tokio::time::timeout(Duration::from_millis(200), lin1_rx.recv()).await {
            if let GuardServerCommand::AgentUpdateAvailable { update, payload_base64 } = cmd {
                let pubkey_hex = upd_list["signing_pubkey_hex"].as_str().unwrap();
                let pubkey_bytes = hex::decode(pubkey_hex).expect("hex pubkey");
                let manifest = update.verify(&pubkey_bytes).expect("valid signature");
                assert_eq!(manifest.target, "linux-x64");
                assert_eq!(manifest.os_family, OsFamily::Linux);
                assert_eq!(BASE64.decode(payload_base64.unwrap()).unwrap(), lin_bin);
                lin1_got_update = true;
                break;
            }
        }
    }
    assert!(lin1_got_update, "KIDS-LINUX-1 must receive signed linux-x64 AgentUpdateAvailable");

    // Drain any buffered commands on Windows/macOS agents and assert none are AgentUpdateAvailable.
    while let Ok(cmd) = win_rx.try_recv() {
        assert!(!matches!(cmd, GuardServerCommand::AgentUpdateAvailable { .. }));
    }
    while let Ok(cmd) = mac_rx.try_recv() {
        assert!(!matches!(cmd, GuardServerCommand::AgentUpdateAvailable { .. }));
    }
    let _ = lin2_rx.try_recv();

    // 5. Verify embedded Web UI serves multi-OS selectors, badges, and CSS cleanly.
    let idx_html = client
        .get(format!("{}/", base))
        .send()
        .await
        .expect("index.html")
        .text()
        .await
        .expect("index text");
    assert!(idx_html.contains("macos-arm64"));
    assert!(idx_html.contains("linux-arm64"));
    assert!(idx_html.contains("select id=\"upd-target\""));

    let app_js = client
        .get(format!("{}/assets/app.js", base))
        .send()
        .await
        .expect("app.js")
        .text()
        .await
        .expect("app.js text");
    assert!(app_js.contains("createOsBadge"));
    assert!(app_js.contains("target: u.target"));

    let styles_css = client
        .get(format!("{}/assets/styles.css", base))
        .send()
        .await
        .expect("styles.css")
        .text()
        .await
        .expect("styles.css text");
    assert!(styles_css.contains(".badge.os-windows"));
    assert!(styles_css.contains(".badge.os-linux"));
    assert!(styles_css.contains(".badge.os-macos"));

    win_cancel.cancel();
    lin1_cancel.cancel();
    lin2_cancel.cancel();
    mac_cancel.cancel();
    let _ = win_handle.await;
    let _ = lin1_handle.await;
    let _ = lin2_handle.await;
    let _ = mac_handle.await;

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}

#[tokio::test]
async fn rbac_roles_are_strictly_enforced_across_endpoints() {
    let dir = temp_test_dir("rbac-roles");
    let server = start_server(test_server_config(&dir), dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder().no_proxy().build().expect("http client");

    // 1. Setup admin account.
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "admin_mom",
            "display_name": "Mom Admin",
            "password": "AdminPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let admin_tok = setup["token"].as_str().unwrap().to_string();
    let admin_tok_sha = tether_core::sha256_hex(admin_tok.as_bytes());

    // 2. Reject invalid role strings on creation.
    let bad_role = client
        .post(format!("{}/api/v1/auth/parents", base))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "id": "bad_user",
            "display_name": "Bad Role",
            "password": "ValidPassword123!",
            "role": "superadmin"
        }))
        .send()
        .await
        .expect("bad role");
    assert_eq!(bad_role.status(), StatusCode::BAD_REQUEST);

    // 3. Create viewer and operator accounts.
    let mk_viewer = client
        .post(format!("{}/api/v1/auth/parents", base))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "id": "viewer_gp",
            "display_name": "Grandparent",
            "password": "ViewerPassword123!",
            "role": "viewer"
        }))
        .send()
        .await
        .expect("create viewer");
    assert_eq!(mk_viewer.status(), StatusCode::OK);

    let mk_op = client
        .post(format!("{}/api/v1/auth/parents", base))
        .bearer_auth(&admin_tok)
        .json(&json!({
            "id": "operator_dad",
            "display_name": "Dad Operator",
            "password": "OperatorPassword123!",
            "role": "operator"
        }))
        .send()
        .await
        .expect("create operator");
    assert_eq!(mk_op.status(), StatusCode::OK);

    let viewer_tok: String = client
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({ "id": "viewer_gp", "password": "ViewerPassword123!" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let op_tok: String = client
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({ "id": "operator_dad", "password": "OperatorPassword123!" }))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed an alert and approval items for RBAC checks.
    let now = now_unix_epoch();
    let alert_id = server
        .state
        .store
        .insert_alert_event(
            "PC-RBAC",
            Some("kid_younger"),
            "Alert",
            Severity::Medium,
            Some("test_rule"),
            None,
            now,
            &json!({ "summary": "RBAC test alert" }),
        )
        .unwrap();
    let bonus_approval_id = server
        .state
        .store
        .insert_alert_event(
            "PC-RBAC",
            Some("kid_younger"),
            "BonusRequested",
            Severity::Low,
            None,
            None,
            now,
            &json!({ "requested_minutes": 15 }),
        )
        .unwrap();
    let install_approval_id = server
        .state
        .store
        .insert_alert_event(
            "PC-RBAC",
            Some("kid_younger"),
            "InstallBlocked",
            Severity::High,
            None,
            None,
            now,
            &json!({ "exe_path": "C:\\Temp\\setup.exe", "sha256": "a".repeat(64) }),
        )
        .unwrap();

    // 4. Viewer permissions: can read overview/policy/alerts, sees ONLY own sessions, denied all mutations & secrets.
    assert_eq!(
        client.get(format!("{}/api/v1/overview", base)).bearer_auth(&viewer_tok).send().await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        client.get(format!("{}/api/v1/policy", base)).bearer_auth(&viewer_tok).send().await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        client.get(format!("{}/api/v1/offline-totp", base)).bearer_auth(&viewer_tok).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let viewer_sessions: Value = client
        .get(format!("{}/api/v1/auth/sessions", base))
        .bearer_auth(&viewer_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vs = viewer_sessions["sessions"].as_array().unwrap();
    assert!(!vs.is_empty());
    assert!(vs.iter().all(|s| s["parent_id"].as_str() == Some("viewer_gp")));

    // Viewer cannot revoke admin's session.
    assert_eq!(
        client
            .post(format!("{}/api/v1/auth/sessions/{}/revoke", base, admin_tok_sha))
            .bearer_auth(&viewer_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // Viewer denied admin and operator endpoints.
    for (method, path, body) in [
        ("POST", "/api/v1/auth/parents".to_string(), json!({"id": "x", "display_name": "X", "password": "Password123!", "role": "admin"})),
        ("POST", "/api/v1/backup/export".to_string(), json!({})),
        ("POST", "/api/v1/updates/publish".to_string(), json!({"version": "1.0.0", "target": "windows-x64", "binary_base64": BASE64.encode(b"x")})),
        ("POST", "/api/v1/machines/enroll".to_string(), json!({"device_name": "NEW"})),
        ("POST", "/api/v1/kids/kid_younger/bonus".to_string(), json!({"minutes": 10})),
        ("POST", format!("/api/v1/alerts/{}/ack", alert_id), json!({})),
    ] {
        let req = if method == "POST" {
            client.post(format!("{}{}", base, path))
        } else {
            client.put(format!("{}{}", base, path))
        };
        assert_eq!(
            req.bearer_auth(&viewer_tok).json(&body).send().await.unwrap().status(),
            StatusCode::FORBIDDEN,
            "viewer should be forbidden on {} {}",
            method,
            path
        );
    }

    // 5. Operator permissions: allowed day-to-day actions, denied admin actions & security approvals.
    assert_eq!(
        client
            .post(format!("{}/api/v1/kids/kid_younger/bonus", base))
            .bearer_auth(&op_tok)
            .json(&json!({"minutes": 10}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{}/api/v1/alerts/{}/ack", base, alert_id))
            .bearer_auth(&op_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{}/api/v1/approvals/{}/resolve", base, bonus_approval_id))
            .bearer_auth(&op_tok)
            .json(&json!({"decision": "approve", "minutes": 15}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    // Operator CANNOT approve InstallBlocked (admin-only security exception).
    assert_eq!(
        client
            .post(format!("{}/api/v1/approvals/{}/resolve", base, install_approval_id))
            .bearer_auth(&op_tok)
            .json(&json!({"decision": "approve", "duration_minutes": 30}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // Operator CANNOT use admin-only kid actions or admin routes.
    assert_eq!(
        client
            .post(format!("{}/api/v1/kids/kid_younger/actions", base))
            .bearer_auth(&op_tok)
            .json(&json!({"action": "toggle_trust_mode", "enabled": true}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{}/api/v1/kids/kid_younger/actions", base))
            .bearer_auth(&op_tok)
            .json(&json!({"action": "allow_installs", "machine_id": "PC-RBAC"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{}/api/v1/auth/parents", base))
            .bearer_auth(&op_tok)
            .json(&json!({"id": "sneaky", "display_name": "Sneaky", "password": "Password123!", "role": "admin"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{}/api/v1/backup/export", base))
            .bearer_auth(&op_tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{}/api/v1/updates/publish", base))
            .bearer_auth(&op_tok)
            .json(&json!({"version": "9.9.9", "target": "windows-x64", "binary_base64": BASE64.encode(b"x")}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .get(format!("{}/api/v1/offline-totp", base))
            .bearer_auth(&op_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{}/api/v1/offline-totp/rotate", base))
            .bearer_auth(&op_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 6. Viewer CAN revoke their own session, after which their token is rejected with 401.
    let viewer_tok_sha = tether_core::sha256_hex(viewer_tok.as_bytes());
    assert_eq!(
        client
            .post(format!("{}/api/v1/auth/sessions/{}/revoke", base, viewer_tok_sha))
            .bearer_auth(&viewer_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{}/api/v1/overview", base))
            .bearer_auth(&viewer_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn login_and_pairing_endpoints_enforce_rate_limiting() {
    let dir = temp_test_dir("login-ratelimit");
    let mut cfg = test_server_config(&dir);
    cfg.auth.login_max_failures = 3;
    cfg.auth.login_window_secs = 60;
    cfg.server.trust_proxy_headers = false;
    let server = start_server(cfg, dir.clone()).await.expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder().no_proxy().build().expect("http client");

    // Setup admin account without MFA so password verification is directly exercised.
    let setup = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Admin",
            "password": "CorrectPassword99!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup");
    assert_eq!(setup.status(), StatusCode::OK);

    // 3 wrong passwords -> 401; spoofing X-Forwarded-For must NOT bypass limiter!
    for i in 0..3 {
        let resp = client
            .post(format!("{}/api/v1/auth/login", base))
            .header("x-forwarded-for", format!("203.0.113.{}", i + 1))
            .json(&json!({
                "id": "parent_admin",
                "password": "WrongPassword!"
            }))
            .send()
            .await
            .expect("bad login");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 4th attempt MUST be rejected with 429 + Retry-After even with the CORRECT password and spoofed XFF.
    let limited = client
        .post(format!("{}/api/v1/auth/login", base))
        .header("x-forwarded-for", "198.51.100.77")
        .json(&json!({
            "id": "parent_admin",
            "password": "CorrectPassword99!"
        }))
        .send()
        .await
        .expect("rate limited login");
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after = limited
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    assert!(retry_after >= 1, "expected positive Retry-After header");

    // Pairing redeem endpoint also rate-limits repeated invalid tokens.
    for _ in 0..3 {
        let resp = client
            .post(format!("{}/api/v1/auth/pairing/redeem", base))
            .json(&json!({ "token": "invalid-pairing-token" }))
            .send()
            .await
            .expect("bad pair");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let pair_limited = client
        .post(format!("{}/api/v1/auth/pairing/redeem", base))
        .json(&json!({ "token": "invalid-pairing-token" }))
        .send()
        .await
        .expect("rate limited pair");
    assert_eq!(pair_limited.status(), StatusCode::TOO_MANY_REQUESTS);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn chunked_signed_agent_update_over_1mib_swaps_and_arms_restart() {
    let srv_dir = temp_test_dir("chunked-srv");
    let agt_dir = temp_test_dir("chunked-agt");
    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder().no_proxy().build().expect("http client");

    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Admin",
            "password": "AdminPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bearer = setup["token"].as_str().unwrap().to_string();

    let enroll: Value = client
        .post(format!("{}/api/v1/machines/enroll", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "device_name": "CHUNK-PC",
            "server_addr": server.tunnel_addr.to_string()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let profile_path = agt_dir.join("agent.tethercfg");
    std::fs::write(&profile_path, enroll["profile_json"].as_str().unwrap()).unwrap();

    let target_exe = agt_dir.join("guard-agent.exe");
    std::fs::write(&target_exe, b"OLD-BINARY-V1").unwrap();

    let mut agt_cfg = AgentConfig::default();
    agt_cfg.machine_id = "CHUNK-PC".to_string();
    agt_cfg.data_dir = agt_dir.clone();
    agt_cfg.tunnel.profile_path = Some(profile_path);
    agt_cfg.update_target_exe = Some(target_exe.clone());
    let agt_master = MasterKey::load_or_create_with_env(&agt_dir, "TG_CHUNK_UPD_KEY").unwrap();
    let agt_store = AgentStore::open(&agt_dir.join("guard-agent.db"), agt_master).unwrap();
    let init_policy =
        PolicyDocument::from_json_str(guard_server::state::DEFAULT_POLICY_JSON).unwrap();
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            init_policy.clone(),
            None,
            agt_cfg.self_protection_scope(),
            agt_cfg.dns_proxy.sinkhole_mode,
        )
        .unwrap(),
    ));
    let engine = EnforcementEngine::new(
        agt_cfg.clone(),
        agt_store,
        Arc::new(MockHostPlatform::new()),
        init_policy,
        None,
        dns_state,
    )
    .unwrap();
    let tunnel_cfg = load_tunnel_client_config(&agt_cfg).unwrap().unwrap();
    let engine_arc = Arc::new(tokio::sync::Mutex::new(engine));
    let agt_shutdown = CancellationToken::new();
    let agt_task = tokio::spawn(run_tunnel_loop(
        tunnel_cfg,
        Arc::clone(&engine_arc),
        Duration::from_millis(100),
        agt_shutdown.clone(),
    ));

    // Wait for TOFU key pinning over mTLS.
    let mut connected = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !server.state.agents.online_machine_ids().await.is_empty()
            && engine_arc
                .lock()
                .await
                .store()
                .load_parent_signing_pubkey_hex()
                .ok()
                .flatten()
                .is_some()
        {
            connected = true;
            break;
        }
    }
    assert!(connected, "Agent did not connect and pin TOFU signing key");

    // Build a > 1 MiB deterministic payload so guard-server uses multi-chunk streaming.
    let payload: Vec<u8> = (0..(1_200_000usize))
        .map(|i| (i.wrapping_mul(31).wrapping_add(17) & 0xFF) as u8)
        .collect();
    let host_target = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "aarch64") => "windows-arm64",
        ("windows", _) => "windows-x64",
        ("linux", "aarch64") => "linux-arm64",
        ("linux", _) => "linux-x64",
        ("macos", "x86_64") => "macos-x64",
        ("macos", _) => "macos-arm64",
        _ => "windows-x64",
    };

    let pub_resp = client
        .post(format!("{}/api/v1/updates/publish", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "version": "99.0.0",
            "target": host_target,
            "release_notes": "Chunked >1MiB update",
            "binary_base64": BASE64.encode(&payload)
        }))
        .send()
        .await
        .expect("publish chunked update");
    assert_eq!(pub_resp.status(), StatusCode::OK);

    let push_resp: Value = client
        .post(format!("{}/api/v1/updates/99.0.0/push", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "machine_id": "CHUNK-PC",
            "target": host_target,
            "inline_payload": true
        }))
        .send()
        .await
        .expect("push chunked update")
        .json()
        .await
        .expect("push json");
    assert_eq!(push_resp["delivered_machines"], json!(["CHUNK-PC"]));

    let mut applied = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if std::fs::read(&target_exe).unwrap_or_default() == payload {
            applied = true;
            break;
        }
    }
    assert!(applied, "Agent did not verify and swap chunked >1MiB update");
    let has_bak = std::fs::read_dir(&agt_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("guard-agent.exe.bak.")
                && std::fs::read(e.path()).unwrap_or_default() == b"OLD-BINARY-V1"
        });
    assert!(has_bak, "Expected randomized guard-agent.exe.bak.<uuid> backup file");
    assert!(engine_arc.lock().await.pending_update_restart().is_some());
    assert!(agt_shutdown.is_cancelled());

    let _ = agt_task.await;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_dir);
}

#[tokio::test]
async fn server_persistence_settings_api_and_ui_end_to_end() {
    #[derive(Default)]
    struct MockPersistence {
        installed: Mutex<bool>,
        last_start_now: Mutex<Option<bool>>,
    }

    impl ServerPersistenceBackend for MockPersistence {
        fn status(&self, spec: &ServerRuntimeSpec) -> ServerPersistenceStatus {
            let installed = *self.installed.lock().unwrap();
            ServerPersistenceStatus {
                installed,
                running_as_service: spec.running_as_service,
                mechanism: "Mock OS Service".to_string(),
                service_or_task_name: "TetherGuardServerMock".to_string(),
                executable_path: "/mock/guard-server".to_string(),
                data_dir: spec.data_dir.to_string_lossy().into_owned(),
                can_install_system_service: true,
                note: Some("Mock persistence backend for E2E verification".to_string()),
            }
        }

        fn install(&self, _spec: &ServerRuntimeSpec, start_now: bool) -> Result<String, String> {
            *self.installed.lock().unwrap() = true;
            *self.last_start_now.lock().unwrap() = Some(start_now);
            Ok("Mock server persistence enabled".to_string())
        }

        fn uninstall(&self, _spec: &ServerRuntimeSpec) -> Result<String, String> {
            *self.installed.lock().unwrap() = false;
            Ok("Mock server persistence disabled".to_string())
        }
    }

    let srv_dir = temp_test_dir("srv-persist-e2e");
    let cfg = test_server_config(&srv_dir);
    let runtime_spec = ServerRuntimeSpec::from_defaults(
        srv_dir.clone(),
        cfg.server.http_bind.clone(),
        cfg.tunnel.bind_addr.clone(),
    );
    let mock_backend = Arc::new(MockPersistence::default());
    let server = start_server_with_options(
        cfg,
        srv_dir.clone(),
        runtime_spec,
        mock_backend.clone(),
    )
    .await
    .expect("start server with mock persistence");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Embedded Web UI serves the new Settings tab and Server Persistence controls.
    let index_resp = client
        .get(format!("{}/", base))
        .send()
        .await
        .expect("get index html");
    assert_eq!(index_resp.status(), StatusCode::OK, "GET / must return 200 OK");
    let index_html = index_resp.text().await.expect("index html text");
    assert!(
        index_html.contains("data-tab=\"settings\""),
        "index.html (len={}) missing data-tab=\"settings\"; tail={:?}",
        index_html.len(),
        &index_html[index_html.len().saturating_sub(400)..]
    );
    assert!(index_html.contains("id=\"tab-settings\""));
    assert!(index_html.contains("id=\"btn-toggle-server-persistence\""));

    // 2. Unauthenticated GET /api/v1/server/persistence is rejected with 401.
    let unauth_resp = client
        .get(format!("{}/api/v1/server/persistence", base))
        .send()
        .await
        .expect("unauth persistence get");
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Complete first-run admin setup.
    let setup_resp: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Parent Admin",
            "password": "AdminPassword!123",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup parent")
        .json()
        .await
        .expect("setup json");
    let bearer = setup_resp["token"].as_str().expect("bearer token").to_string();

    // 4. Initial status reports installed = false.
    let init_status: Value = client
        .get(format!("{}/api/v1/server/persistence", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get persistence")
        .json()
        .await
        .expect("persistence json");
    assert_eq!(init_status["status"]["installed"], Value::Bool(false));
    assert_eq!(
        init_status["status"]["service_or_task_name"],
        json!("TetherGuardServerMock")
    );
    assert!(init_status["runtime"]["signing_pubkey_hex"].is_string());

    // 5. Enable persistence via POST -> installed = true, start_now = false (never restarts over live sockets).
    let enable_resp: Value = client
        .post(format!("{}/api/v1/server/persistence", base))
        .bearer_auth(&bearer)
        .header("X-Requested-With", "TetherGuard")
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .expect("enable persistence")
        .json()
        .await
        .expect("enable json");
    assert_eq!(enable_resp["ok"], Value::Bool(true));
    assert_eq!(enable_resp["status"]["installed"], Value::Bool(true));
    assert_eq!(*mock_backend.last_start_now.lock().unwrap(), Some(false));

    // 6. Disable persistence via POST -> installed = false.
    let disable_resp: Value = client
        .post(format!("{}/api/v1/server/persistence", base))
        .bearer_auth(&bearer)
        .header("X-Requested-With", "TetherGuard")
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .expect("disable persistence")
        .json()
        .await
        .expect("disable json");
    assert_eq!(disable_resp["ok"], Value::Bool(true));
    assert_eq!(disable_resp["status"]["installed"], Value::Bool(false));

    // 7. Verify both actions were recorded in the tamper-evident audit log.
    let audit: Value = client
        .get(format!("{}/api/v1/audit?limit=50", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get audit")
        .json()
        .await
        .expect("audit json");
    assert_eq!(audit["chain_valid"], Value::Bool(true));
    let entries = audit["entries"].as_array().expect("audit entries");
    assert!(entries
        .iter()
        .any(|e| e["action"] == "server_persistence_enabled"
            && e["target"] == "TetherGuardServerMock"));
    assert!(entries
        .iter()
        .any(|e| e["action"] == "server_persistence_disabled"
            && e["target"] == "TetherGuardServerMock"));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}

#[tokio::test]
async fn phase12_cross_device_pooled_budgets_idempotent_sync_and_single_bonus_credit_e2e() {
    let srv_dir = temp_test_dir("p12-pool-srv");
    let agt_a_dir = temp_test_dir("p12-pool-agt-a");
    let agt_b_dir = temp_test_dir("p12-pool-agt-b");

    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Setup parent account.
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Parent",
            "password": "StrongPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().expect("bearer").to_string();

    // 2. Enroll TWO separate kid PCs (`KIDS-PC-A` and `KIDS-PC-B`) for the same child (`kid_younger`).
    let mut engines = Vec::new();
    let mut tasks = Vec::new();
    let shutdown = CancellationToken::new();
    let today_str = guard_server::tunnel_server::current_local_date_str();
    let today_date = guard_policy::LocalDate::parse(&today_str).expect("valid local date");
    let tick_dt = guard_policy::LocalDateTime::new(
        today_date,
        guard_policy::LocalTime::new(14, 0).unwrap(),
    );
    let kid_sid_a = "S-1-5-21-500-600-700-1005";
    let kid_sid_b = "S-1-5-21-800-900-100-1005";

    for (machine_name, agt_dir, kid_sid, active_secs) in [
        ("KIDS-PC-A", &agt_a_dir, kid_sid_a, 180u64),
        ("KIDS-PC-B", &agt_b_dir, kid_sid_b, 240u64),
    ] {
        let enroll: Value = client
            .post(format!("{}/api/v1/machines/enroll", base))
            .bearer_auth(&bearer)
            .json(&json!({
                "device_name": machine_name,
                "label": machine_name,
                "server_addr": server.tunnel_addr.to_string()
            }))
            .send()
            .await
            .expect("enroll")
            .json()
            .await
            .expect("enroll json");

        let profile_uri = enroll["profile_uri"].as_str().expect("profile_uri");
        let signing_pubkey_hex = enroll["signing_pubkey_hex"]
            .as_str()
            .expect("signing pubkey")
            .to_string();
        let profile_path = agt_dir.join("agent.tethercfg");
        std::fs::write(&profile_path, profile_uri).expect("write .tethercfg");

        let mut agt_cfg = AgentConfig::default();
        agt_cfg.machine_id = machine_name.to_string();
        agt_cfg.data_dir = agt_dir.clone();
        agt_cfg.tunnel.profile_path = Some(profile_path);
        agt_cfg.tunnel.parent_signing_pubkey_hex = Some(signing_pubkey_hex);

        let agt_key = MasterKey::load_or_create_with_env(agt_dir, "TG_P12_TEST_NO_ENV")
            .expect("agent master key");
        let agt_store =
            AgentStore::open(&agt_dir.join("agent.db"), agt_key).expect("open agent store");
        let init_policy =
            PolicyDocument::from_json_str(include_str!("../../../config/policy.example.json"))
                .expect("example policy");
        let init_rules =
            RulesDocument::from_toml_str(include_str!("../../../config/rules.example.toml"))
                .expect("example rules");
        let dns_state = Arc::new(RwLock::new(
            DnsRuntimeState::new(
                init_policy.clone(),
                Some(&init_rules),
                agt_cfg.self_protection_scope(),
                agt_cfg.dns_proxy.sinkhole_mode,
            )
            .expect("dns state"),
        ));

        let platform = Arc::new(MockHostPlatform::new());
        let kid_acct = DiscoveredAccount {
            sid: kid_sid.to_string(),
            username: "kid1".to_string(),
            machine_id: machine_name.to_string(),
            is_admin: false,
            group_sids: vec!["S-1-5-32-545".to_string()],
        };
        {
            let mut st = platform.state.lock().unwrap();
            st.local_accounts.push(kid_acct.clone());
            st.active_sessions.push(ActiveSession {
                session_id: 2,
                account: kid_acct.clone(),
                is_console_active: true,
                is_locked: false,
            });
        }

        let mut engine = EnforcementEngine::new(
            agt_cfg.clone(),
            agt_store,
            platform,
            init_policy,
            Some(init_rules),
            dns_state,
        )
        .expect("create engine");

        // Run a local enforcement tick to bind `kid1` -> `kid_younger` and accrue `active_secs`!
        engine
            .run_enforcement_tick(tick_dt, now_unix_epoch(), active_secs)
            .expect("accrue active usage");

        let tunnel_cfg = load_tunnel_client_config(&agt_cfg)
            .expect("load tunnel cfg")
            .expect("tunnel cfg present");
        let eng_arc = Arc::new(tokio::sync::Mutex::new(engine));
        let task = tokio::spawn(run_tunnel_loop(
            tunnel_cfg,
            Arc::clone(&eng_arc),
            Duration::from_millis(80),
            shutdown.clone(),
        ));
        engines.push(eng_arc);
        tasks.push(task);
    }

    // 3. Wait for both PCs to upload UsageDeltaReport (180s + 240s = 420s = 7m) and receive pooled BudgetPoolSync.
    let mut pooled_ok = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(75)).await;
        let pool = server
            .state
            .store
            .get_profile_daily_pool("kid_younger", &today_str)
            .unwrap();
        let a_secs = engines[0]
            .lock()
            .await
            .store()
            .load_budget_state(kid_sid_a, &today_str)
            .unwrap()
            .1;
        let b_secs = engines[1]
            .lock()
            .await
            .store()
            .load_budget_state(kid_sid_b, &today_str)
            .unwrap()
            .1;
        if pool.as_ref().is_some_and(|p| p.used_seconds == 420) && a_secs == 420 && b_secs == 420 {
            pooled_ok = true;
            break;
        }
    }
    assert!(
        pooled_ok,
        "Expected server pool and both agents to converge on 420s (180s + 240s)"
    );

    // 4. Verify idempotent dedup: replaying a UsageDeltaReport with the same report_id does NOT double-count.
    let (policy_now, _) = server.state.current_policy().unwrap();
    let prof_now = policy_now.profile("kid_younger").unwrap();
    let (_, applied_first) = server
        .state
        .store
        .apply_usage_delta(
            prof_now,
            &today_str,
            "dedup-test-report-001",
            60,
            &std::collections::BTreeMap::new(),
            now_unix_epoch(),
        )
        .unwrap();
    assert!(applied_first);
    let (after_replay, applied_second) = server
        .state
        .store
        .apply_usage_delta(
            prof_now,
            &today_str,
            "dedup-test-report-001",
            60,
            &std::collections::BTreeMap::new(),
            now_unix_epoch(),
        )
        .unwrap();
    assert!(!applied_second, "Replayed report_id must be ignored");
    assert_eq!(after_replay.used_seconds, 480);

    // 5. Verify GET /api/v1/overview reports pooled used_minutes (480s = 8m).
    let ov: Value = client
        .get(format!("{}/api/v1/overview", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("overview")
        .json()
        .await
        .expect("overview json");
    assert_eq!(
        ov["kid_live_status"]["kid_younger"]["used_minutes"],
        json!(8)
    );

    // 6. Parent grants +30m bonus -> credited ONCE to shared pool (NOT +60m!) and synced to both PCs.
    let bonus_resp = client
        .post(format!("{}/api/v1/kids/kid_younger/bonus", base))
        .bearer_auth(&bearer)
        .header("X-Requested-With", "TetherGuard")
        .json(&json!({ "minutes": 30 }))
        .send()
        .await
        .expect("post bonus");
    assert_eq!(bonus_resp.status(), StatusCode::OK);

    let mut bonus_synced = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let a_b = engines[0]
            .lock()
            .await
            .store()
            .load_budget_state(kid_sid_a, &today_str)
            .unwrap()
            .0
            .parent_bonus_minutes;
        let b_b = engines[1]
            .lock()
            .await
            .store()
            .load_budget_state(kid_sid_b, &today_str)
            .unwrap()
            .0
            .parent_bonus_minutes;
        if a_b == 30 && b_b == 30 {
            bonus_synced = true;
            break;
        }
    }
    assert!(
        bonus_synced,
        "Both PCs must sync to parent_bonus_minutes == 30 (single credit, no multi-PC double-credit)"
    );
    let final_pool = server
        .state
        .store
        .get_profile_daily_pool("kid_younger", &today_str)
        .unwrap()
        .expect("pool exists");
    assert_eq!(final_pool.parent_bonus_minutes, 30);

    shutdown.cancel();
    for t in tasks {
        let _ = t.await;
    }
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_a_dir);
    let _ = std::fs::remove_dir_all(&agt_b_dir);
}

#[tokio::test]
async fn phase13_single_sha256_quarantine_approval_and_tamper_event_routing_e2e() {
    let srv_dir = temp_test_dir("p13-srv");
    let agt_dir = temp_test_dir("p13-agt");
    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Setup parent account & enroll kid PC.
    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Parent",
            "password": "StrongPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().expect("bearer").to_string();

    let enroll: Value = client
        .post(format!("{}/api/v1/machines/enroll", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "device_name": "KIDS-PC-P13",
            "label": "Study PC",
            "server_addr": server.tunnel_addr.to_string()
        }))
        .send()
        .await
        .expect("enroll")
        .json()
        .await
        .expect("enroll json");

    let profile_uri = enroll["profile_uri"].as_str().expect("profile_uri");
    let signing_pubkey_hex = enroll["signing_pubkey_hex"]
        .as_str()
        .expect("signing pubkey")
        .to_string();
    let profile_path = agt_dir.join("agent.tethercfg");
    std::fs::write(&profile_path, profile_uri).expect("write .tethercfg");

    let mut agt_cfg = AgentConfig::default();
    agt_cfg.machine_id = "KIDS-PC-P13".to_string();
    agt_cfg.data_dir = agt_dir.clone();
    agt_cfg.tunnel.profile_path = Some(profile_path);
    agt_cfg.tunnel.parent_signing_pubkey_hex = Some(signing_pubkey_hex);

    let agt_key = MasterKey::load_or_create_with_env(&agt_dir, "TG_P13_TEST_NO_ENV")
        .expect("agent master key");
    let agt_store =
        AgentStore::open(&agt_dir.join("agent.db"), agt_key).expect("open agent store");
    let init_policy =
        PolicyDocument::from_json_str(include_str!("../../../config/policy.example.json"))
            .expect("example policy");
    let init_rules =
        RulesDocument::from_toml_str(include_str!("../../../config/rules.example.toml"))
            .expect("example rules");
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            init_policy.clone(),
            Some(&init_rules),
            agt_cfg.self_protection_scope(),
            agt_cfg.dns_proxy.sinkhole_mode,
        )
        .expect("dns state"),
    ));

    let kid_sid = "S-1-5-21-999-888-777-1005";
    let kid_acct = DiscoveredAccount {
        sid: kid_sid.to_string(),
        username: "kid1".to_string(),
        machine_id: "KIDS-PC-P13".to_string(),
        is_admin: false,
        group_sids: vec!["S-1-5-32-545".to_string()],
    };
    let approved_path = r"C:\Users\kid1\Downloads\scratch_installer.exe".to_string();
    let approved_hash = "2222222222222222222222222222222222222222222222222222222222222222".to_string();
    let other_path = r"C:\Users\kid1\Downloads\malware_fake.exe".to_string();
    let other_hash = "3333333333333333333333333333333333333333333333333333333333333333".to_string();

    let platform = Arc::new(MockHostPlatform::new());
    {
        let mut st = platform.state.lock().unwrap();
        st.local_accounts.push(kid_acct.clone());
        st.active_sessions.push(ActiveSession {
            session_id: 2,
            account: kid_acct.clone(),
            is_console_active: true,
            is_locked: false,
        });
        st.file_hashes
            .insert(approved_path.clone(), approved_hash.clone());
        st.file_hashes
            .insert(other_path.clone(), other_hash.clone());
        st.file_sizes.insert(approved_path.clone(), 4_194_304);
    }

    let engine = EnforcementEngine::new(
        agt_cfg.clone(),
        agt_store,
        Arc::clone(&platform) as Arc<dyn guard_agent::HostPlatform>,
        init_policy,
        Some(init_rules),
        dns_state,
    )
    .expect("create engine");

    // Queue quarantined download + Phase 13 tamper events in the agent's offline outbox.
    let now = now_unix_epoch();
    engine
        .store()
        .enqueue_outbox(
            now,
            "InstallBlocked",
            &json!({
                "profile_id": "kid_younger",
                "sid": kid_sid,
                "exe_path": approved_path,
                "file_name": "scratch_installer.exe",
                "sha256": approved_hash,
                "verified_publisher": "Scratch Foundation",
                "file_size_bytes": 4_194_304u64,
                "quarantine_scope": "single_sha256",
                "source": "downloads_quarantine",
                "reason": "Blocked unapproved download in Downloads",
            }),
        )
        .unwrap();
    engine
        .store()
        .enqueue_outbox(
            now,
            "VpnInterfaceDetected",
            &json!({
                "severity": "High",
                "profile_id": "kid_younger",
                "interface_name": "wg0",
                "summary": "Unauthorized VPN interface wg0 active"
            }),
        )
        .unwrap();
    engine
        .store()
        .enqueue_outbox(
            now,
            "SafeModeBoot",
            &json!({
                "severity": "Critical",
                "detail": "Windows Safe Mode",
                "summary": "Safe Mode boot detected"
            }),
        )
        .unwrap();

    let tunnel_cfg = load_tunnel_client_config(&agt_cfg)
        .expect("load tunnel cfg")
        .expect("tunnel cfg present");
    let eng_arc = Arc::new(tokio::sync::Mutex::new(engine));
    let agt_shutdown = CancellationToken::new();
    let agt_task = tokio::spawn(run_tunnel_loop(
        tunnel_cfg,
        Arc::clone(&eng_arc),
        Duration::from_millis(80),
        agt_shutdown.clone(),
    ));

    // 2. Wait for outbox events to arrive and appear in GET /api/v1/approvals & GET /api/v1/alerts.
    let mut approval_id: Option<i64> = None;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let appr: Value = client
            .get(format!("{}/api/v1/approvals", base))
            .bearer_auth(&bearer)
            .send()
            .await
            .expect("get approvals")
            .json()
            .await
            .expect("approvals json");
        if let Some(item) = appr["approvals"]
            .as_array()
            .and_then(|arr| arr.iter().find(|i| i["event_kind"] == "InstallBlocked"))
        {
            assert_eq!(item["file_name"], json!("scratch_installer.exe"));
            assert_eq!(item["verified_publisher"], json!("Scratch Foundation"));
            assert_eq!(item["file_size_bytes"], json!(4_194_304u64));
            assert_eq!(item["sha256"], json!(approved_hash));
            approval_id = item["id"].as_i64();
            break;
        }
    }
    let approval_id = approval_id.expect("InstallBlocked approval item appeared");

    // Verify VPN & SafeMode events routed to canonical TamperDetected alerts.
    let alerts: Value = client
        .get(format!("{}/api/v1/alerts?limit=50", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get alerts")
        .json()
        .await
        .expect("alerts json");
    let tamper_count = alerts["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["event_kind"] == "TamperDetected")
        .count();
    assert!(
        tamper_count >= 2,
        "Expected VpnInterfaceDetected and SafeModeBoot to route to TamperDetected, got {}",
        tamper_count
    );

    // 3. One-tap Approve This File (SHA-256) -> scoped strictly to `approved_hash`, NO global install_mode!
    let resolve: Value = client
        .post(format!("{}/api/v1/approvals/{}/resolve", base, approval_id))
        .bearer_auth(&bearer)
        .header("X-Requested-With", "TetherGuard")
        .json(&json!({
            "decision": "approve",
            "permanent_whitelist": false
        }))
        .send()
        .await
        .expect("resolve approval")
        .json()
        .await
        .expect("resolve json");
    assert_eq!(resolve["resolved"], Value::Bool(true));
    assert_eq!(resolve["detail"]["approval_scope"], json!("single_sha256"));
    assert!(
        !server
            .state
            .is_install_mode_active("kid_younger", now_unix_epoch()),
        "Single-file SHA-256 approval must NOT open a broad global install_mode window"
    );

    // Wait for agent to cache the signed single-SHA-256 token.
    let mut cached = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let g = eng_arc.lock().await;
        if !g
            .store()
            .load_active_install_tokens("kid_younger", now_unix_epoch())
            .unwrap_or_default()
            .is_empty()
        {
            cached = true;
            break;
        }
    }
    assert!(cached, "Agent failed to cache single-SHA-256 AllowInstallsToken");

    // 4. Verify enforcement: `scratch_installer.exe` (matching SHA-256) is ALLOWED, while `malware_fake.exe` (different SHA-256) is BLOCKED!
    {
        let mut st = platform.state.lock().unwrap();
        st.processes = vec![
            RunningProcess {
                pid: 8001,
                session_id: 2,
                owner_sid: Some(kid_sid.to_string()),
                exe_path: approved_path.clone(),
                ..Default::default()
            },
            RunningProcess {
                pid: 8002,
                session_id: 2,
                owner_sid: Some(kid_sid.to_string()),
                exe_path: other_path.clone(),
                ..Default::default()
            },
        ];
    }
    let dt = guard_policy::LocalDateTime::new(
        guard_policy::LocalDate::new(2026, 12, 7).unwrap(),
        guard_policy::LocalTime::new(14, 0).unwrap(),
    );
    let tick_report = eng_arc
        .lock()
        .await
        .run_enforcement_tick(dt, now_unix_epoch(), 5)
        .expect("enforcement tick after SHA-256 approval");
    assert!(
        !tick_report.terminated_pids.contains(&8001),
        "Approved single-SHA-256 file MUST be allowed to run"
    );
    assert!(
        tick_report.terminated_pids.contains(&8002),
        "Unapproved file with different SHA-256 MUST still be blocked"
    );

    agt_shutdown.cancel();
    let _ = agt_task.await;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_dir);
}

#[tokio::test]
async fn phase14_weekly_family_digest_and_age_tiered_presets_e2e() {
    let srv_dir = temp_test_dir("p14-srv");
    let server = start_server(test_server_config(&srv_dir), srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Setup parent account & verify embedded UI includes Weekly Digest and Age Preset controls.
    let index_html = client
        .get(format!("{}/", base))
        .send()
        .await
        .expect("GET /")
        .text()
        .await
        .expect("index text");
    assert!(index_html.contains("id=\"weekly-digest-grid\""));
    assert!(index_html.contains("id=\"btn-dispatch-digest\""));
    assert!(index_html.contains("id=\"policy-preset-select\""));
    assert!(index_html.contains("id=\"btn-apply-preset\""));

    let setup: Value = client
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Parent",
            "password": "StrongPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup["token"].as_str().expect("bearer").to_string();

    // 2. GET /api/v1/presets returns all 4 age-tiered starter presets.
    let presets_resp: Value = client
        .get(format!("{}/api/v1/presets", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("GET presets")
        .json()
        .await
        .expect("presets json");
    let presets = presets_resp["presets"].as_array().expect("presets array");
    assert_eq!(presets.len(), 4);
    assert_eq!(presets[0]["id"], json!("ages_6_9"));
    assert_eq!(presets[3]["id"], json!("ages_16_plus_trust"));

    // 3. Apply `ages_16_plus_trust` to existing `kid_younger` -> preserves bound_accounts & enables trust_mode.
    let before_policy: Value = client
        .get(format!("{}/api/v1/policy", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let orig_bounds = before_policy["policy"]["profiles"][0]["bound_accounts"].clone();

    let apply_existing: Value = client
        .post(format!("{}/api/v1/presets/apply", base))
        .bearer_auth(&bearer)
        .header("X-Requested-With", "TetherGuard")
        .json(&json!({
            "preset_id": "ages_16_plus_trust",
            "profile_id": "kid_younger"
        }))
        .send()
        .await
        .expect("apply preset to existing")
        .json()
        .await
        .expect("apply json");
    assert_eq!(apply_existing["applied"], Value::Bool(true));
    assert_eq!(apply_existing["created"], Value::Bool(false));
    assert_eq!(apply_existing["profile"]["trust_mode"], Value::Bool(true));
    assert_eq!(apply_existing["profile"]["bound_accounts"], orig_bounds);

    // 4. Create a brand-new profile `kid_little` using `ages_6_9`.
    let apply_new: Value = client
        .post(format!("{}/api/v1/presets/apply", base))
        .bearer_auth(&bearer)
        .header("X-Requested-With", "TetherGuard")
        .json(&json!({
            "preset_id": "ages_6_9",
            "profile_id": "kid_little",
            "display_name": "Little Kid",
            "auto_match_usernames": ["sam"],
            "create_new": true
        }))
        .send()
        .await
        .expect("create profile from preset")
        .json()
        .await
        .expect("create preset json");
    assert_eq!(apply_new["applied"], Value::Bool(true));
    assert_eq!(apply_new["created"], Value::Bool(true));
    assert_eq!(apply_new["profile"]["budgets"]["weekday_minutes"], json!(60));
    assert_eq!(apply_new["profile"]["trust_mode"], Value::Bool(false));

    // 5. Seed multi-day pooled usage + app usage + blocked domains & alerts for `kid_little`!
    let now = now_unix_epoch();
    let day_minus_2 = guard_server::tunnel_server::format_utc_date(now - 2 * 86_400);
    let day_today = guard_server::tunnel_server::format_utc_date(now);
    let (policy_now, _) = server.state.current_policy().unwrap();
    let prof_little = policy_now.profile("kid_little").unwrap();

    let mut apps_day1 = std::collections::BTreeMap::new();
    apps_day1.insert("Roblox".to_string(), 1800u64); // 30m
    apps_day1.insert("Minecraft".to_string(), 900u64); // 15m
    server
        .state
        .store
        .apply_usage_delta(
            prof_little,
            &day_minus_2,
            "p14-rep-day1",
            2700, // 45m -> 15m unused rolls over at 50% = 7m bank for next day
            &apps_day1,
            now - 2 * 86_400,
        )
        .unwrap();

    let mut apps_today = std::collections::BTreeMap::new();
    apps_today.insert("Roblox".to_string(), 1200u64); // 20m (total 50m)
    server
        .state
        .store
        .apply_usage_delta(
            prof_little,
            &day_today,
            "p14-rep-today",
            1800, // 30m (total 75m across window)
            &apps_today,
            now,
        )
        .unwrap();

    for i in 0..3 {
        server
            .state
            .store
            .insert_alert_event(
                "KIDS-PC-14",
                Some("kid_little"),
                "DnsBlocked",
                Severity::Low,
                None,
                None,
                now - i * 60,
                &json!({ "domain": "tiktok.com" }),
            )
            .unwrap();
    }
    server
        .state
        .store
        .insert_alert_event(
            "KIDS-PC-14",
            Some("kid_little"),
            "DnsBlocked",
            Severity::Low,
            None,
            None,
            now - 30,
            &json!({ "domain": "discord.com" }),
        )
        .unwrap();
    server
        .state
        .store
        .insert_alert_event(
            "KIDS-PC-14",
            Some("kid_little"),
            "InstallBlocked",
            Severity::Medium,
            None,
            None,
            now - 20,
            &json!({ "file_name": "mod.exe" }),
        )
        .unwrap();
    server
        .state
        .store
        .insert_alert_event(
            "KIDS-PC-14",
            Some("kid_little"),
            "TamperDetected",
            Severity::High,
            Some("vpn_interface_detected"),
            None,
            now - 10,
            &json!({ "summary": "VPN active" }),
        )
        .unwrap();

    // 6. Fetch GET /api/v1/digest/weekly?days=7 and verify exact calculations!
    let digest_resp: Value = client
        .get(format!("{}/api/v1/digest/weekly?days=7", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("GET weekly digest")
        .json()
        .await
        .expect("digest json");
    let digest = &digest_resp["digest"];
    assert_eq!(digest["window_days"], json!(7));
    assert_eq!(digest["household_total_screen_minutes"], json!(75));

    let kid_little_digest = digest["kids"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["profile_id"] == "kid_little")
        .expect("kid_little in digest");
    assert_eq!(kid_little_digest["total_screen_minutes"], json!(75));
    assert_eq!(kid_little_digest["active_days"], json!(2));
    assert_eq!(kid_little_digest["top_apps"][0]["app_name"], json!("Roblox"));
    assert_eq!(kid_little_digest["top_apps"][0]["minutes"], json!(50));
    assert_eq!(kid_little_digest["top_apps"][1]["app_name"], json!("Minecraft"));
    assert_eq!(kid_little_digest["top_apps"][1]["minutes"], json!(15));
    assert_eq!(
        kid_little_digest["top_blocked_domains"][0]["domain"],
        json!("tiktok.com")
    );
    assert_eq!(kid_little_digest["top_blocked_domains"][0]["count"], json!(3));
    assert_eq!(kid_little_digest["blocked_installs"], json!(1));
    assert_eq!(kid_little_digest["tamper_events"], json!(1));
    assert_eq!(kid_little_digest["alerts_by_severity"]["high"], json!(1));
    assert_eq!(kid_little_digest["alerts_by_severity"]["medium"], json!(1));
    assert_eq!(kid_little_digest["alerts_by_severity"]["low"], json!(4));

    // 7. Dispatch weekly digest manually -> persists last_dispatched_epoch + audit entry.
    let disp_resp: Value = client
        .post(format!("{}/api/v1/digest/weekly/dispatch", base))
        .bearer_auth(&bearer)
        .header("X-Requested-With", "TetherGuard")
        .json(&json!({ "days": 7 }))
        .send()
        .await
        .expect("dispatch digest")
        .json()
        .await
        .expect("dispatch json");
    assert_eq!(disp_resp["dispatched"], Value::Bool(true));
    assert!(server
        .state
        .store
        .get_last_weekly_digest_epoch()
        .unwrap()
        .is_some());

    // Audit hash chain remains intact and records preset + digest actions.
    let audit: Value = client
        .get(format!("{}/api/v1/audit?limit=50", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit["chain_valid"], Value::Bool(true));
    let entries = audit["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["action"] == "apply_age_preset"));
    assert!(entries
        .iter()
        .any(|e| e["action"] == "create_profile_from_preset"));
    assert!(entries
        .iter()
        .any(|e| e["action"] == "dispatch_weekly_digest"));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}

#[tokio::test]
async fn phase15_optional_adapters_adguard_schedules_router_and_ollama_triage_e2e() {
    use axum::extract::Path as AxumPath;
    use axum::routing::get;
    use guard_server::adapters::adguard_home::sync_adguard_home_with_states;
    use guard_server::adapters::router::{compute_router_pause_states, sync_router_device_action};
    use guard_server::adapters::ProfileEnforcementSnapshot;
    use guard_server::config::{
        AdGuardClientMapping, AdGuardHomeAdapterConfig, RouterAdapterConfig, RouterDeviceMapping,
    };
    use std::collections::BTreeMap;

    // Shared mock HTTP recording state for AdGuard Home, UniFi, OPNsense, OpenWrt, and Ollama.
    #[derive(Clone, Default)]
    struct MockAdaptersState {
        adguard_clients_added: Arc<Mutex<Vec<Value>>>,
        adguard_rules_set: Arc<Mutex<Vec<String>>>,
        unifi_calls: Arc<Mutex<Vec<(Option<String>, Value)>>>,
        opnsense_calls: Arc<Mutex<Vec<(String, Option<String>)>>>,
        openwrt_calls: Arc<Mutex<Vec<Value>>>,
        ollama_calls: Arc<Mutex<Vec<Value>>>,
    }

    let mock_state = MockAdaptersState::default();
    let mock_app = Router::new()
        // AdGuard Home mock endpoints
        .route(
            "/control/clients",
            get(|| async { axum::Json(json!({ "clients": [] })) }),
        )
        .route(
            "/control/clients/add",
            post(
                |AxumState(st): AxumState<MockAdaptersState>, axum::Json(body): axum::Json<Value>| async move {
                    st.adguard_clients_added.lock().unwrap().push(body);
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/control/filtering/status",
            get(|| async { axum::Json(json!({ "user_rules": ["@@||parent-manual.example^"] })) }),
        )
        .route(
            "/control/filtering/set_rules",
            post(
                |AxumState(st): AxumState<MockAdaptersState>, axum::Json(body): axum::Json<Value>| async move {
                    let rules: Vec<String> = body["rules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                    *st.adguard_rules_set.lock().unwrap() = rules;
                    StatusCode::OK
                },
            ),
        )
        // UniFi mock endpoint
        .route(
            "/api/s/{site}/cmd/stamgr",
            post(
                |AxumState(st): AxumState<MockAdaptersState>,
                 headers: HeaderMap,
                 axum::Json(body): axum::Json<Value>| async move {
                    let key = headers
                        .get("X-API-KEY")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    st.unifi_calls.lock().unwrap().push((key, body));
                    (StatusCode::OK, axum::Json(json!({ "meta": { "rc": "ok" } })))
                },
            ),
        )
        // OPNsense mock endpoints
        .route(
            "/api/firewall/filter/toggleRule/{uuid}/{enabled}",
            post(
                |AxumState(st): AxumState<MockAdaptersState>,
                 AxumPath((uuid, enabled)): AxumPath<(String, String)>,
                 headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    st.opnsense_calls
                        .lock()
                        .unwrap()
                        .push((format!("toggle:{}:{}", uuid, enabled), auth));
                    (StatusCode::OK, axum::Json(json!({ "result": "ok" })))
                },
            ),
        )
        .route(
            "/api/firewall/filter/apply",
            post(
                |AxumState(st): AxumState<MockAdaptersState>, headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    st.opnsense_calls
                        .lock()
                        .unwrap()
                        .push(("apply".to_string(), auth));
                    (StatusCode::OK, axum::Json(json!({ "status": "ok" })))
                },
            ),
        )
        // OpenWrt ubus mock endpoint
        .route(
            "/ubus",
            post(
                |AxumState(st): AxumState<MockAdaptersState>, axum::Json(body): axum::Json<Value>| async move {
                    st.openwrt_calls.lock().unwrap().push(body);
                    (StatusCode::OK, axum::Json(json!({ "jsonrpc": "2.0", "id": 1, "result": [0] })))
                },
            ),
        )
        // Ollama local AI triage mock endpoint
        .route(
            "/api/generate",
            post(
                |AxumState(st): AxumState<MockAdaptersState>, axum::Json(body): axum::Json<Value>| async move {
                    st.ollama_calls.lock().unwrap().push(body);
                    let response_json = json!({
                        "likely_false_positive": false,
                        "topic_category": "wellbeing_check",
                        "confidence": "high",
                        "parent_summary": "Parent check-in recommended regarding safety alert category."
                    })
                    .to_string();
                    (
                        StatusCode::OK,
                        axum::Json(json!({
                            "model": "llama3.2:3b",
                            "response": response_json,
                            "done": true
                        })),
                    )
                },
            ),
        )
        .with_state(mock_state.clone());

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_base = format!("http://{}", mock_addr);
    let mock_shutdown = CancellationToken::new();
    let mock_token = mock_shutdown.clone();
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app)
            .with_graceful_shutdown(async move { mock_token.cancelled().await })
            .await;
    });

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let policy =
        PolicyDocument::from_json_str(include_str!("../../../config/policy.example.json"))
            .expect("load policy example");

    // 1. AdGuard Home live curfew sync via HTTP mock (preserving user-authored rules).
    let ag_cfg = AdGuardHomeAdapterConfig {
        enabled: true,
        base_url: mock_base.clone(),
        sync_live_schedules: true,
        client_mappings: vec![AdGuardClientMapping {
            profile_id: "kid_younger".to_string(),
            client_name: "Younger-Switch".to_string(),
            ids: vec!["192.168.1.55".to_string()],
        }],
        ..AdGuardHomeAdapterConfig::default()
    };
    let mut live_states = BTreeMap::new();
    live_states.insert(
        "kid_younger".to_string(),
        ProfileEnforcementSnapshot {
            curfew_active: true,
            homework_active: false,
            budget_exhausted: false,
            remote_locked: false,
        },
    );
    let ag_report = sync_adguard_home_with_states(
        &http,
        &ag_cfg,
        Some("admin"),
        Some("secret"),
        &policy,
        &live_states,
    )
    .await
    .expect("AdGuard live schedule sync");
    assert_eq!(ag_report.clients_synced, 1);
    assert_eq!(mock_state.adguard_clients_added.lock().unwrap().len(), 1);
    let set_rules = mock_state.adguard_rules_set.lock().unwrap().clone();
    assert!(
        set_rules.iter().any(|r| r == "@@||parent-manual.example^"),
        "existing user rules must be preserved: {:?}",
        set_rules
    );
    assert!(
        set_rules.iter().any(|r| r == "||*^$client='Younger-Switch'"),
        "curfew wildcard block must be pushed for Younger-Switch: {:?}",
        set_rules
    );

    // 2. Router adapters: UniFi (pause + resume), OPNsense (toggleRule + apply), OpenWrt (ubus uci.set + commit).
    let unifi_cfg = RouterAdapterConfig {
        enabled: true,
        provider: "unifi".to_string(),
        base_url: mock_base.clone(),
        site: "default".to_string(),
        device_mappings: vec![RouterDeviceMapping {
            profile_id: "kid_younger".to_string(),
            label: "Nintendo Switch".to_string(),
            mac_addresses: vec!["AA:BB:CC:11:22:33".to_string()],
            rule_uuid: None,
            vlan_or_alias: None,
        }],
        ..RouterAdapterConfig::default()
    };
    let pause_actions = compute_router_pause_states(&policy, &live_states, &unifi_cfg);
    assert_eq!(pause_actions.len(), 1);
    assert!(pause_actions[0].should_pause);
    let sent_pause = sync_router_device_action(
        &http,
        &unifi_cfg,
        Some("unifi-secret-key"),
        None,
        &pause_actions[0],
    )
    .await
    .expect("UniFi pause");
    assert_eq!(sent_pause, 1);

    let resume_actions = compute_router_pause_states(&policy, &BTreeMap::new(), &unifi_cfg);
    assert!(!resume_actions[0].should_pause);
    let sent_resume = sync_router_device_action(
        &http,
        &unifi_cfg,
        Some("unifi-secret-key"),
        None,
        &resume_actions[0],
    )
    .await
    .expect("UniFi resume");
    assert_eq!(sent_resume, 1);

    {
        let calls = mock_state.unifi_calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0.as_deref(), Some("unifi-secret-key"));
        assert_eq!(calls[0].1["cmd"], json!("block-sta"));
        assert_eq!(calls[0].1["mac"], json!("aa:bb:cc:11:22:33"));
        assert_eq!(calls[1].1["cmd"], json!("unblock-sta"));
    }

    let opnsense_cfg = RouterAdapterConfig {
        enabled: true,
        provider: "opnsense".to_string(),
        base_url: mock_base.clone(),
        device_mappings: vec![RouterDeviceMapping {
            profile_id: "kid_younger".to_string(),
            label: "Kids Console VLAN".to_string(),
            mac_addresses: vec![],
            rule_uuid: Some("11111111-2222-3333-4444-555555555555".to_string()),
            vlan_or_alias: None,
        }],
        ..RouterAdapterConfig::default()
    };
    let opn_actions = compute_router_pause_states(&policy, &live_states, &opnsense_cfg);
    sync_router_device_action(
        &http,
        &opnsense_cfg,
        Some("opn-key"),
        Some("opn-secret"),
        &opn_actions[0],
    )
    .await
    .expect("OPNsense pause");
    {
        let calls = mock_state.opnsense_calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "toggle:11111111-2222-3333-4444-555555555555:1");
        assert!(calls[0].1.as_deref().unwrap_or("").starts_with("Basic "));
        assert_eq!(calls[1].0, "apply");
    }

    let openwrt_cfg = RouterAdapterConfig {
        enabled: true,
        provider: "openwrt".to_string(),
        base_url: mock_base.clone(),
        device_mappings: vec![RouterDeviceMapping {
            profile_id: "kid_younger".to_string(),
            label: "Kids TV".to_string(),
            mac_addresses: vec![],
            rule_uuid: Some("cfg_kids_tv_block".to_string()),
            vlan_or_alias: None,
        }],
        ..RouterAdapterConfig::default()
    };
    let owrt_actions = compute_router_pause_states(&policy, &live_states, &openwrt_cfg);
    sync_router_device_action(
        &http,
        &openwrt_cfg,
        Some("ubus-session-123"),
        None,
        &owrt_actions[0],
    )
    .await
    .expect("OpenWrt pause");
    {
        let calls = mock_state.openwrt_calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0]["params"][1], json!("uci"));
        assert_eq!(calls[0]["params"][2], json!("set"));
        assert_eq!(calls[0]["params"][3]["section"], json!("cfg_kids_tv_block"));
        assert_eq!(calls[0]["params"][3]["values"]["enabled"], json!("1"));
        assert_eq!(calls[1]["params"][2], json!("commit"));
    }

    // 3. Zero-external-dependency default guard-server overview check (all adapters disabled).
    let disabled_dir = temp_test_dir("p15-disabled");
    let disabled_cfg = test_server_config(&disabled_dir);
    let disabled_server = start_server(disabled_cfg, disabled_dir.clone())
        .await
        .expect("start disabled server");
    let disabled_base = format!("http://{}", disabled_server.http_addr);
    let reg: Value = http
        .post(format!("{}/api/v1/auth/setup", disabled_base))
        .header("X-Requested-With", "TetherGuard")
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Parent",
            "password": "Phase15!Password",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let disabled_token = reg["token"].as_str().unwrap().to_string();
    let overview_disabled: Value = http
        .get(format!("{}/api/v1/overview", disabled_base))
        .bearer_auth(&disabled_token)
        .send()
        .await
        .expect("overview")
        .json()
        .await
        .expect("overview json");
    assert_eq!(
        overview_disabled["adapters"]["router_enabled"],
        Value::Bool(false)
    );
    assert_eq!(
        overview_disabled["adapters"]["ai_triage_enabled"],
        Value::Bool(false)
    );
    disabled_server.shutdown().await;
    let _ = std::fs::remove_dir_all(&disabled_dir);

    // 4. Local AI Alert Triage via Ollama HTTP end-to-end inside a running guard-server.
    let triage_dir = temp_test_dir("p15-triage");
    let mut triage_cfg = test_server_config(&triage_dir);
    triage_cfg.adapters.ai_triage.enabled = true;
    triage_cfg.adapters.ai_triage.endpoint = mock_base.clone();
    triage_cfg.adapters.ai_triage.model = "llama3.2:3b".to_string();
    triage_cfg.adapters.ai_triage.min_severity = Severity::High;

    let triage_server = start_server(triage_cfg, triage_dir.clone())
        .await
        .expect("start triage server");
    let now = now_unix_epoch();

    // Low-severity alert must NOT trigger Ollama triage.
    triage_server.state.event_bus.publish(ServerEvent::AlertRaised {
        id: 101,
        machine_id: "KIDS-PC-15".to_string(),
        profile_id: Some("kid_younger".to_string()),
        event_kind: "AlertTriggered".to_string(),
        severity: Severity::Low,
        rule_id: Some("mild_keyword".to_string()),
        alert_id: None,
        summary: "Low severity test".to_string(),
        created_at: now,
    });

    // High-severity escalated alert MUST trigger Ollama triage and store topic-only AiTriageSummary.
    let raw_secret_snippet = "RAW_PRIVATE_CHAT_TRANSCRIPT_NEVER_PERSIST_999";
    triage_server.state.event_bus.publish(ServerEvent::AlertRaised {
        id: 202,
        machine_id: "KIDS-PC-15".to_string(),
        profile_id: Some("kid_younger".to_string()),
        event_kind: "AlertTriggered".to_string(),
        severity: Severity::High,
        rule_id: Some("safety_wellbeing".to_string()),
        alert_id: None,
        summary: format!("Escalated safety alert: {}", raw_secret_snippet),
        created_at: now,
    });

    let mut found_triage = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let events = triage_server
            .state
            .store
            .list_alert_events(50)
            .expect("list alerts");
        if let Some(ev) = events.into_iter().find(|e| e.event_kind == "AiTriageSummary") {
            found_triage = Some(ev);
            break;
        }
    }
    let triage_ev = found_triage.expect("AiTriageSummary event must be persisted by Ollama adapter");
    assert_eq!(triage_ev.machine_id, "KIDS-PC-15");
    assert_eq!(triage_ev.profile_id.as_deref(), Some("kid_younger"));
    assert_eq!(triage_ev.payload_json["source_alert_id"], json!(202));
    assert_eq!(triage_ev.payload_json["topic_category"], json!("wellbeing_check"));
    assert_eq!(triage_ev.payload_json["confidence"], json!("high"));
    assert_eq!(triage_ev.payload_json["likely_false_positive"], json!(false));
    let payload_str = triage_ev.payload_json.to_string();
    assert!(
        !payload_str.contains(raw_secret_snippet),
        "AiTriageSummary must NEVER persist raw snippets: {}",
        payload_str
    );
    assert_eq!(
        mock_state.ollama_calls.lock().unwrap().len(),
        1,
        "Only High+ alert should invoke Ollama /api/generate"
    );

    triage_server.shutdown().await;
    mock_shutdown.cancel();
    let _ = mock_task.await;
    let _ = std::fs::remove_dir_all(&triage_dir);
}

#[derive(Debug)]
struct AcceptAnyServerCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn https_default_port_443_acme_alpn_redirect_hot_reload_and_sni_multiplexing() {
    // 1. Verify production defaults use HTTPS on port 443 with automatic Let's Encrypt enabled.
    let defaults = ServerConfig::default();
    assert_eq!(defaults.server.http_bind, "0.0.0.0:443");
    assert_eq!(defaults.server.public_url, "https://localhost");
    assert!(defaults.server.tls.enabled);
    assert!(defaults.server.tls.auto_acme);
    assert_eq!(defaults.server.tls.acme_http_port, 80);

    // 2. Start guard-server with HTTPS enabled on loopback ephemeral port and single-port SNI multiplexing ("none").
    let dir = temp_test_dir("https_acme_e2e");
    let mut cfg = test_server_config(&dir);
    cfg.server.tls.enabled = true;
    cfg.server.tls.auto_acme = true;
    cfg.tunnel.bind_addr = "none".to_string();

    let server = start_server(cfg, dir.clone())
        .await
        .expect("start HTTPS guard-server");
    assert!(server.tls_enabled);
    assert!(!server.dedicated_tunnel_listener);
    assert_eq!(server.tunnel_addr, server.http_addr);

    let https_base = format!("https://{}", server.http_addr);
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("build HTTPS reqwest client");

    // 3. Health endpoint responds over HTTPS.
    let health_resp = client
        .get(format!("{}/api/v1/health", https_base))
        .send()
        .await
        .expect("HTTPS GET /api/v1/health");
    assert_eq!(health_resp.status(), StatusCode::OK);

    // 4. First-run parent setup sets Secure session cookie over HTTPS.
    let setup_resp = client
        .post(format!("{}/api/v1/auth/setup", https_base))
        .json(&json!({
            "id": "parent_tls",
            "display_name": "TLS Admin",
            "password": "VeryStrongPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("HTTPS auth setup");
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let set_cookie = setup_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        set_cookie.contains("; Secure"),
        "HTTPS session cookie must include Secure attribute: {}",
        set_cookie
    );
    let setup_body: Value = setup_resp.json().await.expect("parse setup JSON");
    let token = setup_body["token"]
        .as_str()
        .expect("session token")
        .to_string();

    // 5. Same-port plain HTTP request to the HTTPS listener gets 301 redirect to https://...
    {
        let mut sock = tokio::net::TcpStream::connect(server.http_addr)
            .await
            .expect("plain TCP connect to HTTPS port");
        sock.write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: guard.example.com\r\nConnection: close\r\n\r\n")
            .await
            .expect("send plain HTTP request");
        let mut resp_bytes = Vec::new();
        sock.read_to_end(&mut resp_bytes).await.expect("read redirect");
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        assert!(
            resp_text.starts_with("HTTP/1.1 301 Moved Permanently"),
            "expected 301 redirect, got: {}",
            resp_text
        );
        let expected_loc = format!(
            "Location: https://guard.example.com:{}/api/v1/health\r\n",
            server.http_addr.port()
        );
        assert!(
            resp_text.contains(&expected_loc),
            "expected {}, got: {}",
            expected_loc,
            resp_text
        );
    }

    // 6. Active ACME HTTP-01 challenge token is answered with 200 OK before redirect.
    let acme_mgr = server.state.acme.clone().expect("AcmeManager initialized");
    acme_mgr
        .challenges()
        .insert("tok_e2e_123".to_string(), "tok_e2e_123.thumbprint".to_string());
    {
        let mut sock = tokio::net::TcpStream::connect(server.http_addr)
            .await
            .expect("TCP connect for HTTP-01");
        sock.write_all(
            b"GET /.well-known/acme-challenge/tok_e2e_123 HTTP/1.1\r\nHost: guard.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("send HTTP-01 probe");
        let mut resp_bytes = Vec::new();
        sock.read_to_end(&mut resp_bytes).await.expect("read HTTP-01 response");
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_text.starts_with("HTTP/1.1 200 OK"), "resp={}", resp_text);
        assert!(resp_text.contains("tok_e2e_123.thumbprint"), "resp={}", resp_text);
    }
    acme_mgr.challenges().remove("tok_e2e_123");

    // 7. ACME TLS-ALPN-01 (`acme-tls/1`) handshake on the HTTPS listener serves the ephemeral challenge cert.
    let alpn_cfg = guard_server::acme::build_tls_alpn01_server_config(
        "guard.example.com",
        "tok_alpn.thumb",
    )
    .expect("build ALPN-01 config");
    acme_mgr
        .challenges()
        .insert_tls_alpn("guard.example.com".to_string(), alpn_cfg);
    {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
        .with_no_client_auth();
        tls_client_cfg.alpn_protocols = vec![guard_server::acme::ACME_TLS_ALPN_PROTO.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_client_cfg));
        let tcp = tokio::net::TcpStream::connect(server.http_addr)
            .await
            .expect("connect for ALPN-01");
        let sni = rustls_pki_types::ServerName::try_from("guard.example.com".to_string()).unwrap();
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .expect("TLS-ALPN-01 handshake must succeed");
        let (_, conn) = tls_stream.get_ref();
        assert_eq!(
            conn.alpn_protocol(),
            Some(guard_server::acme::ACME_TLS_ALPN_PROTO)
        );
    }
    acme_mgr.challenges().remove_tls_alpn("guard.example.com");

    // 8. Admin TLS status, ACME config validation (reject private IP, persist valid domain), and live cert upload/hot-reload.
    let tls_status: Value = client
        .get(format!("{}/api/v1/server/tls", https_base))
        .bearer_auth(&token)
        .send()
        .await
        .expect("GET /api/v1/server/tls")
        .json()
        .await
        .expect("parse TLS status");
    assert_eq!(tls_status["enabled"], json!(true));
    let initial_fp = tls_status["fingerprint_sha256"]
        .as_str()
        .expect("initial cert fingerprint")
        .to_string();
    assert!(!initial_fp.is_empty());

    let bad_ip_resp = client
        .post(format!("{}/api/v1/server/tls/acme/config", https_base))
        .bearer_auth(&token)
        .json(&json!({
            "enabled": true,
            "domain": "192.168.1.50",
            "email": "parent@example.com",
            "staging": true,
            "http_port": 80
        }))
        .send()
        .await
        .expect("POST private IP to acme config");
    assert_eq!(bad_ip_resp.status(), StatusCode::BAD_REQUEST);

    let ok_acme_resp = client
        .post(format!("{}/api/v1/server/tls/acme/config", https_base))
        .bearer_auth(&token)
        .json(&json!({
            "enabled": false,
            "domain": "guard.example.com",
            "email": "parent@example.com",
            "staging": true,
            "http_port": 8080
        }))
        .send()
        .await
        .expect("POST valid acme config");
    assert_eq!(ok_acme_resp.status(), StatusCode::OK);
    let persisted_acme = guard_server::acme::AcmePersistedConfig::load_or_default(&dir);
    assert_eq!(persisted_acme.domain, "guard.example.com");
    assert_eq!(persisted_acme.http_port, 8080);
    assert!(persisted_acme.staging);

    let (new_cert_pem, new_key_pem) =
        guard_server::web_tls::generate_self_signed_web_cert(server.http_addr.ip())
            .expect("generate replacement PEM cert");
    let upload_resp = client
        .post(format!("{}/api/v1/server/tls/upload", https_base))
        .bearer_auth(&token)
        .json(&json!({
            "cert_pem": new_cert_pem,
            "key_pem": new_key_pem
        }))
        .send()
        .await
        .expect("POST /api/v1/server/tls/upload");
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let upload_body: Value = upload_resp.json().await.expect("parse upload response");
    let new_fp = upload_body["tls"]["fingerprint_sha256"]
        .as_str()
        .expect("new fingerprint")
        .to_string();
    assert_ne!(new_fp, initial_fp);

    // Fresh TLS handshake must immediately present the hot-reloaded leaf certificate!
    {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_client_cfg));
        let tcp = tokio::net::TcpStream::connect(server.http_addr)
            .await
            .expect("connect to verify hot-reloaded cert");
        let sni = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
        let tls_stream = connector.connect(sni, tcp).await.expect("TLS handshake");
        let (_, conn) = tls_stream.get_ref();
        let leaf = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .expect("server leaf cert");
        let observed_fp = tether_core::sha256_hex(leaf.as_ref());
        assert_eq!(observed_fp, new_fp);
    }

    // 9. Single-port SNI multiplexing: enroll an agent and connect it directly to `server.http_addr`.
    let enroll_resp = client
        .post(format!("{}/api/v1/machines/enroll", https_base))
        .bearer_auth(&token)
        .json(&json!({
            "device_name": "SNI-MUX-PC",
            "server_addr": server.http_addr.to_string()
        }))
        .send()
        .await
        .expect("enroll agent for SNI mux");
    assert_eq!(enroll_resp.status(), StatusCode::OK);
    let enroll_json: Value = enroll_resp.json().await.expect("parse enroll JSON");
    let profile_uri = enroll_json["profile_uri"].as_str().expect("profile_uri");
    let signing_pubkey_hex = enroll_json["signing_pubkey_hex"]
        .as_str()
        .expect("signing_pubkey_hex")
        .to_string();

    let agent_dir = temp_test_dir("sni_mux_agent");
    let profile_path = agent_dir.join("agent.tethercfg");
    std::fs::write(&profile_path, profile_uri).expect("write .tethercfg");

    let mut agent_cfg = AgentConfig::default();
    agent_cfg.machine_id = "SNI-MUX-PC".to_string();
    agent_cfg.data_dir = agent_dir.clone();
    agent_cfg.tunnel.profile_path = Some(profile_path);
    agent_cfg.tunnel.parent_signing_pubkey_hex = Some(signing_pubkey_hex);

    let agent_store = AgentStore::open(
        &agent_dir.join("agent.db"),
        MasterKey::load_or_create_with_env(&agent_dir, "TG_SNI_MUX_AGENT_KEY").unwrap(),
    )
    .expect("open agent store");
    let init_policy =
        PolicyDocument::from_json_str(include_str!("../../../config/policy.example.json"))
            .expect("parse example policy");
    let init_rules =
        RulesDocument::from_toml_str(include_str!("../../../config/rules.example.toml"))
            .expect("parse example rules");
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            init_policy.clone(),
            Some(&init_rules),
            agent_cfg.self_protection_scope(),
            agent_cfg.dns_proxy.sinkhole_mode,
        )
        .expect("create dns state"),
    ));
    let engine = EnforcementEngine::new(
        agent_cfg.clone(),
        agent_store,
        Arc::new(MockHostPlatform::new()),
        init_policy,
        Some(init_rules),
        dns_state,
    )
    .expect("init engine");
    let tunnel_cfg = load_tunnel_client_config(&agent_cfg)
        .expect("load tunnel config")
        .expect("tunnel config present");
    let engine_arc = Arc::new(tokio::sync::Mutex::new(engine));
    let agent_shutdown = CancellationToken::new();
    let agent_task = tokio::spawn(run_tunnel_loop(
        tunnel_cfg,
        Arc::clone(&engine_arc),
        Duration::from_millis(120),
        agent_shutdown.clone(),
    ));

    let mut online = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if server
            .state
            .agents
            .online_machine_ids()
            .await
            .iter()
            .any(|id| id == "SNI-MUX-PC")
        {
            online = true;
            break;
        }
    }
    assert!(
        online,
        "guard-agent must connect over mTLS 1.3 via single-port SNI multiplexing on the HTTPS port"
    );

    agent_shutdown.cancel();
    let _ = agent_task.await;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&agent_dir);
}

#[tokio::test]
async fn server_builder_key_groups_dropin_templates_and_fleet_auto_enrollment() {
    let dir = temp_test_dir("builder_parity");
    // Drop a minimal fake template binary into `<data_dir>/templates/` so the test works
    // regardless of whether `guard-agent` is pre-embedded in the test server build.
    let templates_dir = dir.join("templates");
    std::fs::create_dir_all(&templates_dir).expect("create templates dir");
    let fake_template = b"MZ\x90\x00FAKE_GUARD_AGENT_DROPIN_TEMPLATE_0123456789";
    std::fs::write(templates_dir.join("guard-agent-linux-arm64"), fake_template)
        .expect("write drop-in template");

    let cfg = test_server_config(&dir);
    let server = start_server(cfg, dir.clone()).await.expect("start server");
    let base = format!("http://{}", server.http_addr);
    let tunnel_addr = server.tunnel_addr.to_string();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Setup primary parent admin.
    let setup_resp = http
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "admin",
            "display_name": "Admin",
            "password": "StrongPassword!123",
            "enable_mfa": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let setup_json: Value = setup_resp.json().await.unwrap();
    let token = setup_json["token"].as_str().unwrap().to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 2. Verify GET /api/v1/machines exposes builder metadata and drop-in target availability.
    let machines_json: Value = http
        .get(format!("{}/api/v1/machines", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(machines_json["tls_enabled"], json!(false));
    assert_eq!(machines_json["dedicated_tunnel_port"], json!(true));
    assert!(machines_json["server_now_epoch"].as_u64().unwrap() > 0);
    let linux_arm_target = machines_json["available_targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "linux-arm64")
        .expect("linux-arm64 target listed");
    assert_eq!(linux_arm_target["available"], json!(true));

    // 3. Create a custom Key Group and verify it appears in groups list.
    let grp_resp = http
        .post(format!("{}/api/v1/machines/groups", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "name": "Upstairs Kids",
            "description": "Second floor desktops"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(grp_resp.status(), StatusCode::CREATED);
    let custom_group_id = grp_resp.json::<Value>().await.unwrap()["group"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Generate a signed client binary via drop-in template with all builder options.
    let gen_resp = http
        .post(format!("{}/api/v1/machines/generate-client", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "group_id": custom_group_id,
            "device_name": "UPSTAIRS-PC-1",
            "label": "Bedroom",
            "server_addr": tunnel_addr,
            "fallback_server_addr": "127.0.0.1:443",
            "target": "linux-arm64",
            "auto_persist": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(gen_resp.status(), StatusCode::OK);
    let gen_key_id = gen_resp
        .headers()
        .get("x-tetherguard-key-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        gen_resp
            .headers()
            .get("x-tetherguard-group-id")
            .unwrap()
            .to_str()
            .unwrap(),
        custom_group_id
    );
    let exe_bytes = gen_resp.bytes().await.unwrap();
    let stamped = tether_core::extract_and_verify_config(&exe_bytes)
        .expect("verify stamped binary trailer");
    assert_eq!(stamped.group_id, custom_group_id);
    assert_eq!(stamped.client_key_id, gen_key_id);
    assert_eq!(stamped.device_name, "UPSTAIRS-PC-1");
    assert_eq!(stamped.label, "Bedroom");
    assert_eq!(stamped.server_addr, tunnel_addr);
    assert_eq!(
        stamped.fallback_server_addr.as_deref(),
        Some("127.0.0.1:443")
    );
    assert!(!stamped.auto_persist);
    assert!(!stamped.use_hostname);

    // 5. Mint a reusable fleet enrollment profile (`use_hostname: true`, `max_enrollments: 2`).
    let fleet_resp = http
        .post(format!("{}/api/v1/machines/enroll", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "group_id": custom_group_id,
            "device_name": "",
            "use_hostname": true,
            "enrollment_ttl_hours": 24,
            "max_enrollments": 2,
            "label": "rollout",
            "server_addr": tunnel_addr,
            "fallback_server_addr": "127.0.0.1:443",
            "auto_persist": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fleet_resp.status(), StatusCode::OK);
    let fleet_json: Value = fleet_resp.json().await.unwrap();
    let fleet_key_id = fleet_json["key_record"]["id"].as_str().unwrap().to_string();
    assert_eq!(fleet_json["key_record"]["is_enrollment_key"], json!(true));
    assert_eq!(fleet_json["key_record"]["max_enrollments"], json!(2));
    assert!(fleet_json["key_record"]["enrollment_expires_at"].as_u64().is_some());
    assert!(fleet_json["qr_svg"].as_str().unwrap().contains("<svg"));
    assert!(fleet_json["filename"]
        .as_str()
        .unwrap()
        .starts_with("tetherguard-profile-fleet-"));
    let fleet_profile_str = fleet_json["profile_json"].as_str().unwrap();
    let fleet_stamped =
        tether_core::verify_profile_input(fleet_profile_str).expect("verify fleet profile");
    assert!(fleet_stamped.use_hostname);
    assert!(fleet_stamped.auto_persist);
    assert_eq!(
        fleet_stamped.fallback_server_addr.as_deref(),
        Some("127.0.0.1:443")
    );

    // Helper closure to perform one fleet Hello handshake and return the server command.
    let fleet_hello = |hostname: &str, uid: &str| {
        let fs = fleet_stamped.clone();
        let addr = tunnel_addr.clone();
        let h = hostname.to_string();
        let u = uid.to_string();
        async move {
            let tls_cfg = tether_core::build_tls_client_config_for_stamped(&fs).unwrap();
            let mut framed = tether_core::tunnel::connect_mtls(
                &addr,
                &fs.server_sni,
                tls_cfg,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
            .expect("connect fleet mTLS");
            framed
                .send_frame(
                    &tether_core::WireFrame::control(&guard_policy::GuardAgentEvent::Hello {
                        machine_id: h.clone(),
                        agent_version: "1.1.0".to_string(),
                        active_revision_id: None,
                        hostname: Some(h),
                        hardware_machine_id: Some(u),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            let frame = framed
                .recv_frame()
                .await
                .expect("recv frame")
                .expect("expected command frame");
            frame
                .parse_control::<guard_policy::GuardServerCommand>()
                .expect("parse command")
        }
    };

    // 6. Connect PC-1 and PC-2 -> both auto-enroll with unique dedicated certificates.
    let (pc1_id, pc1_cert, pc1_key) = match fleet_hello("KID-PC-ONE", "1111111111111111").await {
        guard_policy::GuardServerCommand::EnrollIdentity {
            client_key_id,
            device_name,
            client_cert_pem,
            client_key_pem,
        } => {
            assert_eq!(device_name, "KID-PC-ONE");
            (client_key_id, client_cert_pem, client_key_pem)
        }
        other => panic!("expected EnrollIdentity for PC-1, got {:?}", other),
    };
    let (pc2_id, pc2_cert, pc2_key) = match fleet_hello("KID-PC-TWO", "2222222222222222").await {
        guard_policy::GuardServerCommand::EnrollIdentity {
            client_key_id,
            device_name,
            client_cert_pem,
            client_key_pem,
        } => {
            assert_eq!(device_name, "KID-PC-TWO");
            (client_key_id, client_cert_pem, client_key_pem)
        }
        other => panic!("expected EnrollIdentity for PC-2, got {:?}", other),
    };
    assert_ne!(pc1_id, pc2_id);

    // 7. PC-3 exceeds max_enrollments=2 -> receives Revoked.
    match fleet_hello("KID-PC-THREE", "3333333333333333").await {
        guard_policy::GuardServerCommand::Revoked { reason } => {
            assert!(
                reason.to_lowercase().contains("limit") || reason.to_lowercase().contains("maximum"),
                "unexpected revocation reason: {}",
                reason
            );
        }
        other => panic!("expected Revoked for PC-3 (cap reached), got {:?}", other),
    }

    // 8. Revoke the fleet key -> PC-1 and PC-2 MUST remain authorized & connect cleanly.
    let rev_fleet = http
        .post(format!("{}/api/v1/machines/{}/revoke", base, fleet_key_id))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_fleet.status(), StatusCode::OK);

    let connect_enrolled = |mid: &str, cert: &str, key: &str| {
        let ca = fleet_stamped.ca_cert_pem.clone();
        let sni = fleet_stamped.server_sni.clone();
        let addr = tunnel_addr.clone();
        let mid = mid.to_string();
        let cert = cert.to_string();
        let key = key.to_string();
        async move {
            let tls_cfg = tether_core::build_tls_client_config(&ca, &cert, &key).unwrap();
            let mut framed = tether_core::tunnel::connect_mtls(
                &addr,
                &sni,
                tls_cfg,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
            .expect("enrolled connect");
            framed
                .send_frame(
                    &tether_core::WireFrame::control(&guard_policy::GuardAgentEvent::Hello {
                        machine_id: mid,
                        agent_version: "1.1.0".to_string(),
                        active_revision_id: None,
                        hostname: None,
                        hardware_machine_id: None,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            framed
        }
    };

    let _conn_pc1 = connect_enrolled("KID-PC-ONE", &pc1_cert, &pc1_key).await;
    let _conn_pc2 = connect_enrolled("KID-PC-TWO", &pc2_cert, &pc2_key).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let online = server.state.agents.online_machine_ids().await;
    assert!(online.iter().any(|m| m == "KID-PC-ONE"));
    assert!(online.iter().any(|m| m == "KID-PC-TWO"));

    // 9. Delete PC-1 key via DELETE /api/v1/machines/{key_id} -> disconnects PC-1 and removes key.
    let del_pc1 = http
        .delete(format!("{}/api/v1/machines/{}", base, pc1_id))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(del_pc1.status(), StatusCode::OK);
    let del_json: Value = del_pc1.json().await.unwrap();
    assert!(del_json["disconnected_machines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "KID-PC-ONE"));

    // 10. Delete the custom Key Group -> disconnects remaining PC-2 session cleanly.
    let del_grp = http
        .delete(format!("{}/api/v1/machines/groups/{}", base, custom_group_id))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(del_grp.status(), StatusCode::OK);
    let del_grp_json: Value = del_grp.json().await.unwrap();
    assert!(del_grp_json["disconnected_machines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "KID-PC-TWO"));
    assert!(del_grp_json["removed_client_keys"].as_u64().unwrap() >= 2);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn profile_lifecycle_machine_overrides_and_per_client_controls_e2e() {
    let dir = temp_test_dir("profile_lifecycle");
    let cfg = test_server_config(&dir);
    let server = start_server(cfg, dir.clone()).await.expect("start server");
    let base = format!("http://{}", server.http_addr);
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // Setup admin.
    let setup_resp: Value = http
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "admin",
            "display_name": "Admin",
            "password": "StrongPassword!123",
            "enable_mfa": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let auth_hdr = format!("Bearer {}", setup_resp["token"].as_str().unwrap());

    // 1. Create a new profile from preset.
    let p_preset_resp = http
        .post(format!("{}/api/v1/profiles", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "profile_id": "kid_alex",
            "display_name": "Alex",
            "auto_match_usernames": ["alex"],
            "preset_id": "ages_10_12"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(p_preset_resp.status(), StatusCode::CREATED);

    // 2. Duplicate profile_id rejected with 400.
    let dup_resp = http
        .post(format!("{}/api/v1/profiles", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "profile_id": "kid_alex",
            "display_name": "Alex Dup"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Create by cloning an existing profile and create blank profile.
    let p_clone_resp = http
        .post(format!("{}/api/v1/profiles", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "profile_id": "kid_alex_clone",
            "display_name": "Alex Clone",
            "clone_from_profile_id": "kid_alex"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(p_clone_resp.status(), StatusCode::CREATED);

    let p_blank_resp = http
        .post(format!("{}/api/v1/profiles", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "profile_id": "kid_blank",
            "display_name": "Blank Kid"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(p_blank_resp.status(), StatusCode::CREATED);

    // 4. PUT /api/v1/policy with per-device machine_overrides.
    let mut policy_doc: Value = http
        .get(format!("{}/api/v1/policy", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["policy"]
        .clone();
    let alex = policy_doc["profiles"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|p| p["profile_id"] == "kid_alex")
        .expect("kid_alex present");
    alex["machine_overrides"] = json!({
        "ALEX-LAPTOP": {
            "trust_mode": true,
            "weekday_budget_minutes": 45,
            "extra_blocked_domains": ["twitch.tv"],
            "dns_service_overrides": { "youtube": false }
        }
    });
    let put_resp = http
        .put(format!("{}/api/v1/policy", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "policy": policy_doc }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    // 5. GET /api/v1/machines exposes live_kid_statuses.
    let machines_json: Value = http
        .get(format!("{}/api/v1/machines", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(machines_json["live_kid_statuses"].is_object());

    // 6. Seed a bound account for kid_alex, then DELETE /api/v1/profiles/kid_alex and confirm unbind.
    server
        .state
        .store
        .upsert_discovered_account(&guard_server::storage::DiscoveredAccountRecord {
            machine_id: "ALEX-LAPTOP".to_string(),
            os_user_id: "S-1-5-21-999-888-777-1010".to_string(),
            username: "alex".to_string(),
            display_name: "Alex".to_string(),
            is_admin: false,
            group_sids: vec!["S-1-5-32-545".to_string()],
            bound_profile_id: Some("kid_alex".to_string()),
            last_seen_epoch: now_unix_epoch(),
            os_family: Some(guard_policy::OsFamily::Windows),
        })
        .expect("seed discovered account");

    let del_resp = http
        .delete(format!("{}/api/v1/profiles/kid_alex", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let del_json: Value = del_resp.json().await.unwrap();
    assert_eq!(del_json["deleted"], json!(true));
    assert_eq!(del_json["unbound_accounts"], json!(1));

    let accounts = server
        .state
        .store
        .list_discovered_accounts(Some("ALEX-LAPTOP"), false)
        .unwrap();
    assert!(accounts[0].bound_profile_id.is_none());

    // 7. Per-machine kid action on remaining profile returns 200.
    let act_resp = http
        .post(format!("{}/api/v1/kids/kid_alex_clone/actions", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "action": "toggle_homework",
            "enabled": true,
            "machine_id": "ALEX-LAPTOP"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(act_resp.status(), StatusCode::OK);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn config_editor_api_reads_validates_saves_and_triggers_restart() {
    let dir = temp_test_dir("config-editor-e2e");
    let cfg = test_server_config(&dir);
    let server = start_server(cfg, dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // Initial setup as admin parent.
    let setup: Value = http
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Admin Parent",
            "password": "StrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let token = setup["token"].as_str().expect("token").to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 0. Embedded UI serves cache-busted asset URLs and revalidation headers.
    let index_resp = http
        .get(format!("{}/", base))
        .send()
        .await
        .expect("GET /");
    assert_eq!(index_resp.status(), StatusCode::OK);
    assert_eq!(
        index_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache, must-revalidate")
    );
    let index_html = index_resp.text().await.expect("index html");
    assert!(
        index_html.contains("/assets/app.js?v="),
        "index.html must cache-bust /assets/app.js"
    );
    assert!(
        index_html.contains("/assets/styles.css?v="),
        "index.html must cache-bust /assets/styles.css"
    );
    for asset_path in ["/assets/app.js", "/assets/styles.css"] {
        let a_resp = http
            .get(format!("{}{}", base, asset_path))
            .send()
            .await
            .expect("GET embedded asset");
        assert_eq!(a_resp.status(), StatusCode::OK);
        assert_eq!(
            a_resp
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-cache, must-revalidate")
        );
        assert!(
            a_resp.headers().get("etag").is_some(),
            "{} must include an ETag header",
            asset_path
        );
    }

    // 1. GET /api/v1/server/config-files returns all 4 files with curated key_settings.
    let list_resp = http
        .get(format!("{}/api/v1/server/config-files", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .expect("get config files");
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: Value = list_resp.json().await.expect("list json");
    let files = list_json["files"].as_array().expect("files array");
    assert_eq!(files.len(), 4);

    for id in ["config.toml", "policy.json", "rules.toml", "dns_config.json"] {
        let entry = files
            .iter()
            .find(|f| f["id"] == id)
            .unwrap_or_else(|| panic!("missing file {}", id));
        assert!(
            !entry["content"].as_str().unwrap_or("").trim().is_empty(),
            "file {} content must be non-empty",
            id
        );
        assert!(
            !entry["key_settings"].as_array().unwrap().is_empty(),
            "file {} key_settings must be non-empty",
            id
        );
    }

    let orig_config_toml = files
        .iter()
        .find(|f| f["id"] == "config.toml")
        .unwrap()["content"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_policy_json = files
        .iter()
        .find(|f| f["id"] == "policy.json")
        .unwrap()["content"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_rules_toml = files
        .iter()
        .find(|f| f["id"] == "rules.toml")
        .unwrap()["content"]
        .as_str()
        .unwrap()
        .to_string();
    let orig_dns_json = files
        .iter()
        .find(|f| f["id"] == "dns_config.json")
        .unwrap()["content"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Reject invalid config.toml.
    let bad_toml = http
        .put(format!("{}/api/v1/server/config-files/config.toml", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": "this is = [not valid toml" }))
        .send()
        .await
        .expect("bad config.toml");
    assert_eq!(bad_toml.status(), StatusCode::BAD_REQUEST);

    // 3. Reject invalid http_bind address in config.toml.
    let bad_bind_toml = orig_config_toml.replace(
        "127.0.0.1:0",
        "not-a-socket-addr",
    );
    let bad_bind_resp = http
        .put(format!("{}/api/v1/server/config-files/config.toml", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": bad_bind_toml }))
        .send()
        .await
        .expect("bad bind");
    assert_eq!(bad_bind_resp.status(), StatusCode::BAD_REQUEST);

    // 4. validate_only = true does NOT write config.toml to disk.
    let cfg_path = dir.join("config.toml");
    assert!(!cfg_path.exists());
    let val_resp = http
        .put(format!("{}/api/v1/server/config-files/config.toml", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "content": orig_config_toml,
            "validate_only": true
        }))
        .send()
        .await
        .expect("validate config.toml");
    assert_eq!(val_resp.status(), StatusCode::OK);
    let val_json: Value = val_resp.json().await.unwrap();
    assert_eq!(val_json["validated"], true);
    assert_eq!(val_json["saved"], false);
    assert!(!cfg_path.exists());

    // 5. Save config.toml with modified public_url -> persisted to disk.
    let updated_toml = orig_config_toml.replace(
        "http://127.0.0.1",
        "https://guard.family.test",
    );
    let updated_toml = if updated_toml == orig_config_toml {
        orig_config_toml.replace(
            "https://guard.example.lan",
            "https://guard.family.test",
        )
    } else {
        updated_toml
    };
    let save_cfg_resp = http
        .put(format!("{}/api/v1/server/config-files/config.toml", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "content": updated_toml,
            "restart": false
        }))
        .send()
        .await
        .expect("save config.toml");
    assert_eq!(save_cfg_resp.status(), StatusCode::OK);
    let save_cfg_json: Value = save_cfg_resp.json().await.unwrap();
    assert_eq!(save_cfg_json["saved"], true);
    assert_eq!(save_cfg_json["restarting"], false);
    assert_eq!(save_cfg_json["requires_restart"], true);
    assert!(cfg_path.is_file());
    let disk_toml = std::fs::read_to_string(&cfg_path).expect("read config.toml");
    assert!(disk_toml.contains("guard.family.test") || disk_toml == updated_toml);

    // 6. policy.json rejects exempt_admin_accounts = false and accepts valid edit.
    let mut bad_policy: Value = serde_json::from_str(&orig_policy_json).unwrap();
    bad_policy["defaults"]["exempt_admin_accounts"] = json!(false);
    let bad_pol_resp = http
        .put(format!("{}/api/v1/server/config-files/policy.json", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": serde_json::to_string_pretty(&bad_policy).unwrap() }))
        .send()
        .await
        .expect("bad policy");
    assert_eq!(bad_pol_resp.status(), StatusCode::BAD_REQUEST);

    let ok_pol_resp = http
        .put(format!("{}/api/v1/server/config-files/policy.json", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": orig_policy_json }))
        .send()
        .await
        .expect("ok policy");
    assert_eq!(ok_pol_resp.status(), StatusCode::OK);
    let ok_pol_json: Value = ok_pol_resp.json().await.unwrap();
    assert!(ok_pol_json["revision_id"].is_string());

    // 7. rules.toml and dns_config.json save cleanly.
    let ok_rules_resp = http
        .put(format!("{}/api/v1/server/config-files/rules.toml", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": orig_rules_toml }))
        .send()
        .await
        .expect("ok rules");
    assert_eq!(ok_rules_resp.status(), StatusCode::OK);

    let ok_dns_resp = http
        .put(format!("{}/api/v1/server/config-files/dns_config.json", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": orig_dns_json }))
        .send()
        .await
        .expect("ok dns");
    assert_eq!(ok_dns_resp.status(), StatusCode::OK);

    // 8. Reject misspelled/unknown keys across all 4 config files.
    let typo_cfg = orig_config_toml.replace("http_bind =", "htp_bind =");
    assert_ne!(typo_cfg, orig_config_toml);
    let typo_cfg_resp = http
        .put(format!("{}/api/v1/server/config-files/config.toml", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": typo_cfg }))
        .send()
        .await
        .expect("typo config.toml");
    assert_eq!(typo_cfg_resp.status(), StatusCode::BAD_REQUEST);
    let typo_cfg_body = typo_cfg_resp.text().await.unwrap();
    assert!(
        typo_cfg_body.contains("server.htp_bind"),
        "expected server.htp_bind in error, got: {}",
        typo_cfg_body
    );

    let mut typo_pol: Value = serde_json::from_str(&orig_policy_json).unwrap();
    typo_pol["profiles"][0]["weekday_minuts"] = json!(30);
    let typo_pol_resp = http
        .put(format!("{}/api/v1/server/config-files/policy.json", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": serde_json::to_string_pretty(&typo_pol).unwrap() }))
        .send()
        .await
        .expect("typo policy.json");
    assert_eq!(typo_pol_resp.status(), StatusCode::BAD_REQUEST);
    let typo_pol_body = typo_pol_resp.text().await.unwrap();
    assert!(
        typo_pol_body.contains("weekday_minuts"),
        "expected weekday_minuts in error, got: {}",
        typo_pol_body
    );

    let typo_rules = format!("{}\nseverty = \"High\"\n", orig_rules_toml.trim_end());
    let typo_rules_resp = http
        .put(format!("{}/api/v1/server/config-files/rules.toml", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": typo_rules }))
        .send()
        .await
        .expect("typo rules.toml");
    assert_eq!(typo_rules_resp.status(), StatusCode::BAD_REQUEST);
    let typo_rules_body = typo_rules_resp.text().await.unwrap();
    assert!(
        typo_rules_body.contains("severty"),
        "expected severty in error, got: {}",
        typo_rules_body
    );

    let mut typo_dns: Value = serde_json::from_str(&orig_dns_json).unwrap();
    typo_dns["upstrem_url"] = json!("https://family.adguard-dns.com/dns-query");
    let typo_dns_resp = http
        .put(format!("{}/api/v1/server/config-files/dns_config.json", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "content": serde_json::to_string_pretty(&typo_dns).unwrap() }))
        .send()
        .await
        .expect("typo dns_config.json");
    assert_eq!(typo_dns_resp.status(), StatusCode::BAD_REQUEST);
    let typo_dns_body = typo_dns_resp.text().await.unwrap();
    assert!(
        typo_dns_body.contains("upstrem_url"),
        "expected upstrem_url in error, got: {}",
        typo_dns_body
    );

    // 9. Save & Restart triggers delayed restart signal on AppState without dropping HTTP response.
    assert!(!server.state.is_restart_requested());
    let restart_resp = http
        .put(format!("{}/api/v1/server/config-files/config.toml", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "content": updated_toml,
            "restart": true
        }))
        .send()
        .await
        .expect("save and restart");
    assert_eq!(restart_resp.status(), StatusCode::OK);
    let restart_json: Value = restart_resp.json().await.unwrap();
    assert_eq!(restart_json["restarting"], true);

    tokio::time::sleep(std::time::Duration::from_millis(450)).await;
    assert!(server.state.is_restart_requested());

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proxy_detection_and_remote_lockdown_e2e() {
    use guard_agent::{
        load_tunnel_client_config, run_tunnel_loop_with_runner, AgentConfig, AgentStore,
        DnsRuntimeState, EnforcementEngine, MockHostPlatform, MockLockdownRunner,
    };
    use guard_policy::{
        DiscoveredAccount, LockdownAction, SelfProtectionScope, ADMIN_GROUP_SID,
    };
    use std::sync::{Arc, RwLock};
    use tokio::sync::Mutex;
    use tokio_util::sync::CancellationToken;

    let srv_dir = temp_test_dir("lockdown-e2e-srv");
    let agt_dir = temp_test_dir("lockdown-e2e-agt");
    let cfg = test_server_config(&srv_dir);
    let server = start_server(cfg, srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Setup parent admin account.
    let setup: Value = http
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Admin Parent",
            "password": "StrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let token = setup["token"].as_str().expect("token").to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 2. Verify reverse-proxy detection on GET /api/v1/machines.
    let m_direct: Value = http
        .get(format!("{}/api/v1/machines", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m_direct["behind_reverse_proxy"], false);
    assert!(m_direct["reverse_proxy_provider"].is_null());

    let m_cf: Value = http
        .get(format!("{}/api/v1/machines", base))
        .header("Authorization", &auth_hdr)
        .header("CF-Ray", "1234567890abcdef-ORD")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m_cf["behind_reverse_proxy"], true);
    assert_eq!(m_cf["reverse_proxy_provider"], "Cloudflare");

    let m_xf: Value = http
        .get(format!("{}/api/v1/machines", base))
        .header("Authorization", &auth_hdr)
        .header("X-Forwarded-For", "203.0.113.5")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m_xf["behind_reverse_proxy"], true);
    assert_eq!(m_xf["reverse_proxy_provider"], "Reverse Proxy");

    // 3. Offline machine lockdown request returns 409 Conflict.
    let offline_resp = http
        .post(format!("{}/api/v1/machines/KIDS-OFFLINE/lockdown", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "action": "verify" }))
        .send()
        .await
        .unwrap();
    assert_eq!(offline_resp.status(), StatusCode::CONFLICT);

    // 4. Enroll and connect a mock agent with one bound kid account and one admin account.
    let enroll: Value = http
        .post(format!("{}/api/v1/machines/enroll", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "device_name": "KIDS-LD-PC",
            "label": "Lockdown E2E",
            "server_addr": server.tunnel_addr.to_string(),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let profile_path = agt_dir.join("agent.tethercfg");
    std::fs::create_dir_all(&agt_dir).unwrap();
    std::fs::write(&profile_path, enroll["profile_json"].as_str().unwrap()).unwrap();

    // Update server policy so "maya" auto-matches kid_younger.
    let (mut policy, _rev) = server.state.current_policy().unwrap();
    let target_pid = policy.profiles[0].profile_id.clone();
    policy.profiles[0].auto_match_usernames.push("maya".to_string());
    let policy_json = serde_json::to_string(&policy).unwrap();
    let _ = server.state.store.save_policy(&policy, "rev-ld-1", 1_766_500_000);

    let mut acfg = AgentConfig::default();
    acfg.machine_id = "KIDS-LD-PC".to_string();
    acfg.data_dir = agt_dir.clone();
    acfg.tunnel.profile_path = Some(profile_path);
    acfg.dns_proxy.enabled = false;

    let agt_mk = tether_core::MasterKey::load_or_create(&agt_dir).unwrap();
    let agt_store = AgentStore::open(&acfg.sqlite_path(), agt_mk).unwrap();
    let platform = Arc::new(MockHostPlatform::new());
    {
        let mut st = platform.state.lock().unwrap();
        st.local_accounts = vec![
            DiscoveredAccount {
                sid: "S-1-5-21-1-2-3-500".to_string(),
                username: "DadAdmin".to_string(),
                machine_id: "KIDS-LD-PC".to_string(),
                is_admin: true,
                group_sids: vec![ADMIN_GROUP_SID.to_string()],
            },
            DiscoveredAccount {
                sid: "S-1-5-21-1-2-3-1009".to_string(),
                username: "Maya".to_string(),
                machine_id: "KIDS-LD-PC".to_string(),
                is_admin: false,
                group_sids: vec!["S-1-5-32-545".to_string()],
            },
        ];
    }
    let init_policy = guard_policy::PolicyDocument::from_json_str(&policy_json).unwrap();
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            init_policy.clone(),
            None,
            SelfProtectionScope::default(),
            acfg.dns_proxy.sinkhole_mode,
        )
        .unwrap(),
    ));
    let engine = Arc::new(Mutex::new(
        EnforcementEngine::new(acfg.clone(), agt_store, platform, init_policy, None, dns_state)
            .unwrap(),
    ));
    let tunnel_cfg = load_tunnel_client_config(&acfg).unwrap().expect("tunnel cfg");
    let shutdown = CancellationToken::new();
    let mock_runner = Arc::new(MockLockdownRunner::new(
        true,
        Some(true),
        "All 9 mock lockdown checks passed",
        "[PASS] Firewall\n[PASS] Browser DoH",
    ));
    let agt_task = tokio::spawn(run_tunnel_loop_with_runner(
        tunnel_cfg,
        Arc::clone(&engine),
        Duration::from_secs(60),
        shutdown.clone(),
        mock_runner,
    ));

    // Wait for agent to connect and auto-bind Maya (never DadAdmin).
    let mut bound_ok = false;
    for _ in 0..40 {
        let online = server.state.agents.online_machine_ids().await;
        let accts = server
            .state
            .store
            .list_discovered_accounts(Some("KIDS-LD-PC"), false)
            .unwrap_or_default();
        if online.iter().any(|m| m == "KIDS-LD-PC")
            && accts
                .iter()
                .any(|a| a.username == "Maya" && a.bound_profile_id.as_deref() == Some(target_pid.as_str()))
        {
            bound_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(bound_ok, "expected agent online and Maya auto-bound");

    // 5. Trigger remote lockdown Verify from Parent API.
    let ld_resp = http
        .post(format!("{}/api/v1/machines/KIDS-LD-PC/lockdown", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "action": "verify" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ld_resp.status(), StatusCode::ACCEPTED);
    let ld_json: Value = ld_resp.json().await.unwrap();
    assert_eq!(ld_json["ok"], true);
    let kids = ld_json["kid_accounts"].as_array().unwrap();
    assert_eq!(kids.len(), 1);
    assert_eq!(kids[0], "Maya");

    // 6. Wait for agent LockdownResult to be persisted and exposed in GET /api/v1/machines.
    let mut got_status = false;
    for _ in 0..40 {
        let m: Value = http
            .get(format!("{}/api/v1/machines", base))
            .header("Authorization", &auth_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(st) = m["lockdown_statuses"]["KIDS-LD-PC"].as_object() {
            assert_eq!(st["ok"], true);
            assert_eq!(st["compliant"], true);
            assert_eq!(st["action"], serde_json::to_value(LockdownAction::Verify).unwrap());
            assert_eq!(st["summary"], "All 9 mock lockdown checks passed");
            assert_eq!(st["kid_accounts"], json!(["Maya"]));
            got_status = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(got_status, "expected persisted lockdown_statuses entry for KIDS-LD-PC");

    // Verify audit log recorded both dispatch and result.
    let audit = server.state.store.list_audit(20).unwrap();
    assert!(audit.iter().any(|e| e.action == "lockdown.verify"));
    assert!(audit.iter().any(|e| e.action == "lockdown.verify_result"));

    shutdown.cancel();
    let _ = agt_task.await;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    let _ = std::fs::remove_dir_all(&agt_dir);
}

#[tokio::test]
async fn account_dispositions_prune_defaults_lockdown_exempt_and_homework_alert_app_name() {
    let srv_dir = temp_test_dir("disp-e2e-srv");
    let cfg = test_server_config(&srv_dir);
    let server = start_server(cfg, srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    let setup: Value = http
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Admin Parent",
            "password": "StrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = setup["token"].as_str().unwrap().to_string();
    let auth_hdr = format!("Bearer {}", token);

    // Seed a default Windows account row and verify prune_default_windows_accounts removes it.
    server
        .state
        .store
        .upsert_discovered_account(&guard_server::storage::DiscoveredAccountRecord {
            machine_id: "DISP-PC".to_string(),
            os_user_id: "S-1-5-21-1-2-3-501".to_string(),
            username: "Guest".to_string(),
            display_name: "Guest".to_string(),
            is_admin: false,
            group_sids: vec![],
            bound_profile_id: None,
            last_seen_epoch: 1_766_500_000,
            os_family: Some(guard_policy::OsFamily::Windows),
        })
        .unwrap();
    assert_eq!(server.state.store.prune_default_windows_accounts().unwrap(), 1);

    // Seed an OS admin, a standard backup parent account, and a spare service account.
    server
        .state
        .store
        .upsert_discovered_account(&guard_server::storage::DiscoveredAccountRecord {
            machine_id: "DISP-PC".to_string(),
            os_user_id: "S-1-5-21-1-2-3-1001".to_string(),
            username: "parent@example.com".to_string(),
            display_name: "Parent MSA".to_string(),
            is_admin: true,
            group_sids: vec![ADMIN_GROUP_SID.to_string()],
            bound_profile_id: None,
            last_seen_epoch: 1_766_500_000,
            os_family: Some(guard_policy::OsFamily::Windows),
        })
        .unwrap();
    server
        .state
        .store
        .upsert_discovered_account(&guard_server::storage::DiscoveredAccountRecord {
            machine_id: "DISP-PC".to_string(),
            os_user_id: "S-1-5-21-1-2-3-1020".to_string(),
            username: "BackupParent".to_string(),
            display_name: "Backup Parent".to_string(),
            is_admin: false,
            group_sids: vec!["S-1-5-32-545".to_string()],
            bound_profile_id: None,
            last_seen_epoch: 1_766_500_000,
            os_family: Some(guard_policy::OsFamily::Windows),
        })
        .unwrap();
    server
        .state
        .store
        .upsert_discovered_account(&guard_server::storage::DiscoveredAccountRecord {
            machine_id: "DISP-PC".to_string(),
            os_user_id: "S-1-5-21-1-2-3-1021".to_string(),
            username: "PrinterHelper".to_string(),
            display_name: "Printer Helper".to_string(),
            is_admin: false,
            group_sids: vec!["S-1-5-32-545".to_string()],
            bound_profile_id: None,
            last_seen_epoch: 1_766_500_000,
            os_family: Some(guard_policy::OsFamily::Windows),
        })
        .unwrap();

    // Refuse downgrading OS Administrator.
    let bad_admin = http
        .post(format!("{}/api/v1/accounts/disposition", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "machine_id": "DISP-PC",
            "os_user_id": "S-1-5-21-1-2-3-1001",
            "disposition": "ignored"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_admin.status(), StatusCode::BAD_REQUEST);

    // Mark BackupParent as manual ExemptAdmin.
    let ok_exempt = http
        .post(format!("{}/api/v1/accounts/disposition", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "machine_id": "DISP-PC",
            "os_user_id": "S-1-5-21-1-2-3-1020",
            "disposition": "exempt_admin",
            "username": "BackupParent"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_exempt.status(), StatusCode::OK);

    // Binding while manually overridden must be rejected with 400.
    let (policy, _) = server.state.current_policy().unwrap();
    let pid = policy.profiles[0].profile_id.clone();
    let bind_while_ov = http
        .post(format!("{}/api/v1/accounts/bind", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "machine_id": "DISP-PC",
            "os_user_id": "S-1-5-21-1-2-3-1020",
            "profile_id": pid,
            "username": "BackupParent"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bind_while_ov.status(), StatusCode::BAD_REQUEST);

    // Mark PrinterHelper as Ignored.
    let ok_ign = http
        .post(format!("{}/api/v1/accounts/disposition", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "machine_id": "DISP-PC",
            "os_user_id": "S-1-5-21-1-2-3-1021",
            "disposition": "ignored",
            "username": "PrinterHelper"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_ign.status(), StatusCode::OK);

    // Verify GET /api/v1/accounts reports exempt_source and unassigned query excludes overrides.
    let accts: Value = http
        .get(format!("{}/api/v1/accounts?machine_id=DISP-PC", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = accts["accounts"].as_array().unwrap();
    let os_row = arr.iter().find(|a| a["username"] == "parent@example.com").unwrap();
    assert_eq!(os_row["status"], "exempt_admin");
    assert_eq!(os_row["exempt_source"], "os");
    let man_row = arr.iter().find(|a| a["username"] == "BackupParent").unwrap();
    assert_eq!(man_row["status"], "exempt_admin");
    assert_eq!(man_row["exempt_source"], "manual");
    let ign_row = arr.iter().find(|a| a["username"] == "PrinterHelper").unwrap();
    assert_eq!(ign_row["status"], "ignored");

    let unassigned: Value = http
        .get(format!("{}/api/v1/accounts?machine_id=DISP-PC&unassigned=true", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unassigned["accounts"].as_array().unwrap().len(), 0);

    // Register a fake online agent sink for DISP-PC and verify RunLockdown includes both OS and manual exempt admins.
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(16);
    let (raw_tx, _raw_rx) = tokio::sync::mpsc::channel(16);
    server
        .state
        .agents
        .register(guard_server::tunnel_server::ConnectedAgent {
            machine_id: "DISP-PC".to_string(),
            key_id: "key_disp".to_string(),
            group_id: "default".to_string(),
            cert_sha256: "deadbeef".to_string(),
            peer_addr: "127.0.0.1:1".to_string(),
            tx: cmd_tx,
            raw_tx,
            remote_viewer: Arc::new(tokio::sync::RwLock::new(None)),
            cancel: CancellationToken::new(),
        })
        .await;
    let ld_resp = http
        .post(format!("{}/api/v1/machines/DISP-PC/lockdown", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({ "action": "verify" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ld_resp.status(), StatusCode::ACCEPTED);
    match cmd_rx.recv().await.expect("lockdown cmd") {
        guard_policy::GuardServerCommand::RunLockdown {
            exempt_admin_accounts,
            ..
        } => {
            assert!(exempt_admin_accounts.iter().any(|x| x == "parent@example.com"));
            assert!(exempt_admin_accounts.iter().any(|x| x == "BackupParent"));
        }
        other => panic!("expected RunLockdown, got {:?}", other),
    }

    // Clear manual ExemptAdmin override back to unassigned.
    let cleared = http
        .post(format!("{}/api/v1/accounts/disposition", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "machine_id": "DISP-PC",
            "os_user_id": "S-1-5-21-1-2-3-1020",
            "disposition": "unassigned"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cleared.status(), StatusCode::OK);
    let unassigned_after: Value = http
        .get(format!("{}/api/v1/accounts?machine_id=DISP-PC&unassigned=true", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unassigned_after["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(unassigned_after["accounts"][0]["username"], "BackupParent");

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}

#[tokio::test]
async fn remote_control_ws_rbac_origin_and_relay_e2e() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let srv_dir = temp_test_dir("remote-ws-e2e");
    let cfg = test_server_config(&srv_dir);
    let server = start_server(cfg, srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let ws_base = format!("ws://{}", server.http_addr);
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    let setup: Value = http
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Admin Parent",
            "password": "StrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_token = setup["token"].as_str().unwrap().to_string();
    let admin_hdr = format!("Bearer {}", admin_token);

    // Create a Viewer parent and mint a session token to verify Admin-only RBAC on /remote-ws.
    let _viewer_create = http
        .post(format!("{}/api/v1/auth/parents", base))
        .header("Authorization", &admin_hdr)
        .json(&json!({
            "id": "viewer_1",
            "display_name": "Viewer Parent",
            "password": "ViewerPassword!1",
            "role": "viewer"
        }))
        .send()
        .await
        .unwrap();
    let viewer_login: Value = http
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({
            "id": "viewer_1",
            "password": "ViewerPassword!1"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let viewer_token = viewer_login["token"].as_str().unwrap().to_string();

    // 1. Offline machine returns 409 Conflict for Admin.
    let offline_req = format!("{}/api/v1/machines/RC-PC/remote-ws", ws_base);
    let mut r_off = offline_req.into_client_request().unwrap();
    r_off
        .headers_mut()
        .insert("Authorization", admin_hdr.parse().unwrap());
    let off_err = tokio_tungstenite::connect_async(r_off).await.unwrap_err();
    match off_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 409);
        }
        other => panic!("expected 409 HTTP error for offline machine, got {:?}", other),
    }

    // 2. Register a mock online agent for RC-PC.
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(32);
    let (raw_tx, mut raw_rx) = tokio::sync::mpsc::channel(32);
    let remote_viewer = Arc::new(tokio::sync::RwLock::new(None::<guard_server::tunnel_server::RemoteViewerSink>));
    server
        .state
        .agents
        .register(guard_server::tunnel_server::ConnectedAgent {
            machine_id: "RC-PC".to_string(),
            key_id: "key_rc".to_string(),
            group_id: "default".to_string(),
            cert_sha256: "cafebabe".to_string(),
            peer_addr: "127.0.0.1:2".to_string(),
            tx: cmd_tx,
            raw_tx,
            remote_viewer: Arc::clone(&remote_viewer),
            cancel: CancellationToken::new(),
        })
        .await;

    // 3. Viewer role rejected with 403 Forbidden.
    let mut r_view = format!("{}/api/v1/machines/RC-PC/remote-ws", ws_base)
        .into_client_request()
        .unwrap();
    r_view.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", viewer_token).parse().unwrap(),
    );
    let view_err = tokio_tungstenite::connect_async(r_view).await.unwrap_err();
    match view_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 403);
        }
        other => panic!("expected 403 for Viewer role, got {:?}", other),
    }

    // 4. Cross-origin Origin header rejected with 403 Forbidden (CSWSH protection).
    let mut r_cors = format!("{}/api/v1/machines/RC-PC/remote-ws", ws_base)
        .into_client_request()
        .unwrap();
    r_cors
        .headers_mut()
        .insert("Authorization", admin_hdr.parse().unwrap());
    r_cors
        .headers_mut()
        .insert("Origin", "https://evil.example".parse().unwrap());
    let cors_err = tokio_tungstenite::connect_async(r_cors).await.unwrap_err();
    match cors_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status().as_u16(), 403);
        }
        other => panic!("expected 403 for cross-origin WS, got {:?}", other),
    }

    // 5. Admin connects cleanly and relays control + binary TerminalData frames.
    let mut r_ok = format!("{}/api/v1/machines/RC-PC/remote-ws", ws_base)
        .into_client_request()
        .unwrap();
    r_ok.headers_mut()
        .insert("Authorization", admin_hdr.parse().unwrap());
    let (mut ws, _resp) = tokio_tungstenite::connect_async(r_ok)
        .await
        .expect("admin remote-ws connect");

    let ready_msg = ws.next().await.expect("ready msg").expect("ws ok");
    let ready_json: Value = serde_json::from_str(ready_msg.to_text().unwrap()).unwrap();
    assert_eq!(ready_json["type"], "session_ready");
    assert_eq!(ready_json["machine_id"], "RC-PC");

    // Send FsListDir and verify agent receives RemoteSession { FsListDir }.
    ws.send(WsMsg::Text(
        json!({ "type": "fs_list_dir", "req_id": 9, "path": "C:\\" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    match cmd_rx.recv().await.expect("cmd") {
        guard_policy::GuardServerCommand::RemoteSession {
            message: tether_core::ServerMessage::FsListDir { req_id, path },
        } => {
            assert_eq!(req_id, 9);
            assert_eq!(path, "C:\\");
        }
        other => panic!("expected FsListDir, got {:?}", other),
    }

    // Send TermOpen and binary TerminalData.
    ws.send(WsMsg::Text(
        json!({ "type": "term_open", "session_id": 1, "shell": "powershell", "cols": 80, "rows": 24 })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    assert!(matches!(
        cmd_rx.recv().await.unwrap(),
        guard_policy::GuardServerCommand::RemoteSession {
            message: tether_core::ServerMessage::TermOpen { session_id: 1, .. }
        }
    ));

    let term_frame = tether_core::WireFrame::terminal_data(1, b"echo hi\r\n");
    ws.send(WsMsg::Binary(term_frame.to_ws_binary().into()))
        .await
        .unwrap();
    let got_raw = raw_rx.recv().await.expect("raw terminal frame");
    assert_eq!(got_raw.frame_type, tether_core::FrameType::TerminalData);

    // Relay a TermOpened reply from agent back to browser WS.
    {
        let sink = remote_viewer.read().await.clone().expect("viewer sink");
        sink.ctrl_tx
            .send(
                tether_core::WireFrame::control(&tether_core::ClientMessage::TermOpened {
                    session_id: 1,
                    shell: "powershell.exe".to_string(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
    }
    let reply_msg = ws.next().await.expect("term opened").expect("ws ok");
    let reply_json: Value = serde_json::from_str(reply_msg.to_text().unwrap()).unwrap();
    assert_eq!(reply_json["type"], "term_opened");

    // Close browser WS and confirm automatic TermClose cleanup + audit entries.
    ws.close(None).await.unwrap();
    let cleanup = tokio::time::timeout(Duration::from_secs(2), cmd_rx.recv())
        .await
        .expect("cleanup timeout")
        .expect("cleanup cmd");
    assert!(matches!(
        cleanup,
        guard_policy::GuardServerCommand::RemoteSession {
            message: tether_core::ServerMessage::TermClose { session_id: 1 }
        }
    ));

    tokio::time::sleep(Duration::from_millis(80)).await;
    let audit = server.state.store.list_audit(50).unwrap();
    assert!(audit.iter().any(|e| e.action == "remote_session.started"));
    assert!(audit.iter().any(|e| e.action == "remote_terminal.opened"));
    assert!(audit.iter().any(|e| e.action == "remote_session.ended"));

    // Verify /remote.html serves strict CSP HTML with embedded xterm assets.
    let remote_html = http.get(format!("{}/remote.html", base)).send().await.unwrap();
    assert_eq!(remote_html.status(), StatusCode::OK);
    let body = remote_html.text().await.unwrap();
    assert!(body.contains("remote.js"));
    assert!(body.contains("vendor/xterm.js"));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}

#[tokio::test]
async fn phase1_security_hardening_headers_setup_ws_ssrf_and_discord() {
    use futures_util::StreamExt;
    use guard_server::config::DiscordAdapterConfig;
    use tether_core::Ed25519SigningKey;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    // 1. Atomic initial parent creation (A2): concurrent calls allow only 1 admin.
    let race_dir = temp_test_dir("p1-race");
    let race_key = tether_core::MasterKey::from_raw_bytes([9u8; 32], tether_core::MasterKeySource::Memory);
    let race_store = guard_server::storage::ServerStore::open(
        &race_dir.join("race.db"),
        &race_dir.join("snaps"),
        race_key,
    )
    .expect("open race store");
    let mut handles = Vec::new();
    for i in 0..4 {
        let s = race_store.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            guard_server::auth::setup_initial_parent(
                &s,
                &format!("admin_{}", i),
                "Admin",
                "StrongPassword!1",
                false,
            )
            .is_ok()
        }));
    }
    let mut winners = 0;
    for h in handles {
        if h.await.expect("join") {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "Only one concurrent setup_initial_parent call may succeed");
    assert_eq!(race_store.count_parents().unwrap(), 1);
    let _ = std::fs::remove_dir_all(&race_dir);

    // 2. Non-loopback setup token (A1), health redaction (A6), security headers (W1),
    //    WS CSWSH/revocation/logout CSRF (W2), push SSRF, and Discord allowlist/replay (A3/A4).
    let discord_key = Ed25519SigningKey::generate().expect("discord key");
    let pubkey_env = "TETHERGUARD_P1_TEST_DISCORD_PUBKEY";
    std::env::set_var(pubkey_env, discord_key.public_key_hex());

    let srv_dir = temp_test_dir("p1-srv");
    let mut cfg = test_server_config(&srv_dir);
    cfg.server.trust_proxy_headers = true;
    cfg.adapters.push.allowed_push_hosts = vec!["192.168.1.50".to_string()];
    cfg.adapters.discord = DiscordAdapterConfig {
        enabled: true,
        webhook_url_env: "UNUSED".to_string(),
        min_severity: Severity::Medium,
        send_approval_requests: true,
        interactive_bot_token_env: "UNUSED".to_string(),
        interaction_public_key_env: pubkey_env.to_string(),
        allowed_user_ids: vec!["111222".to_string()],
    };

    let server = start_server(cfg, srv_dir.clone())
        .await
        .expect("start phase1 server");
    let base = format!("http://{}", server.http_addr);
    let ws_base = format!("ws://{}", server.http_addr);
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");

    // 2a. Health omits version and signals setup_token_required for non-loopback XFF (A6/A1).
    let health_resp = http
        .get(format!("{}/api/v1/health", base))
        .header("X-Forwarded-For", "203.0.113.5")
        .send()
        .await
        .expect("health");
    assert_eq!(health_resp.status(), StatusCode::OK);
    // W1 security headers on plain HTTP (no HSTS).
    assert_eq!(
        health_resp.headers().get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        health_resp.headers().get("referrer-policy").and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        health_resp.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(health_resp.headers().get("permissions-policy").is_some());
    assert!(health_resp.headers().get("strict-transport-security").is_none());
    let health_json: Value = health_resp.json().await.expect("health json");
    assert!(health_json.get("version").is_none(), "health must omit version");
    assert_eq!(health_json["setup_required"], true);
    assert_eq!(health_json["setup_token_required"], true);

    // W1 CSP includes frame-ancestors 'none' on index.html.
    let idx = http.get(format!("{}/", base)).send().await.expect("index");
    let csp = idx
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("base-uri 'self'"));
    assert!(csp.contains("form-action 'self'"));

    // 2b. Non-loopback setup rejected without setup token, succeeds with setup.token (A1).
    let token_path = srv_dir.join("setup.token");
    let setup_token = std::fs::read_to_string(&token_path)
        .expect("setup.token written")
        .trim()
        .to_string();
    assert!(!setup_token.is_empty());

    let denied_setup = http
        .post(format!("{}/api/v1/auth/setup", base))
        .header("X-Forwarded-For", "203.0.113.5")
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Parent",
            "password": "StrongPassword!1",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("denied setup");
    assert_eq!(denied_setup.status(), StatusCode::FORBIDDEN);

    let ok_setup = http
        .post(format!("{}/api/v1/auth/setup", base))
        .header("X-Forwarded-For", "203.0.113.5")
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Parent",
            "password": "StrongPassword!1",
            "enable_mfa": false,
            "setup_token": setup_token
        }))
        .send()
        .await
        .expect("ok setup");
    assert_eq!(ok_setup.status(), StatusCode::OK);
    let cookie_val = ok_setup
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .to_string();
    let setup_json: Value = ok_setup.json().await.expect("setup json");
    let token = setup_json["token"].as_str().expect("token").to_string();
    assert!(!token_path.exists(), "setup.token must be deleted after setup");

    // 2c. Logout CSRF (W2): cookie logout requires X-Requested-With; Bearer logout does not.
    let csrf_logout = http
        .post(format!("{}/api/v1/auth/logout", base))
        .header("Cookie", &cookie_val)
        .send()
        .await
        .expect("csrf logout");
    assert_eq!(csrf_logout.status(), StatusCode::FORBIDDEN);

    // 2d. WS CSWSH & cookie Origin requirement (W2).
    let mut r_cross = format!("{}/api/v1/ws", ws_base).into_client_request().unwrap();
    r_cross.headers_mut().insert(
        "Authorization",
        format!("Bearer {}", token).parse().unwrap(),
    );
    r_cross
        .headers_mut()
        .insert("Origin", "https://evil.example".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(r_cross).await.is_err());

    let mut r_cookie_no_origin = format!("{}/api/v1/ws", ws_base).into_client_request().unwrap();
    r_cookie_no_origin
        .headers_mut()
        .insert("Cookie", cookie_val.parse().unwrap());
    assert!(tokio_tungstenite::connect_async(r_cookie_no_origin).await.is_err());

    // Open a valid Bearer WS and verify live revocation closes it (W2).
    let mut r_ok = format!("{}/api/v1/ws", ws_base).into_client_request().unwrap();
    r_ok.headers_mut()
        .insert("Authorization", format!("Bearer {}", token).parse().unwrap());
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(r_ok)
        .await
        .expect("valid ws connect");

    // Bearer logout without X-Requested-With succeeds AND closes the live WS stream.
    let bearer_logout = http
        .post(format!("{}/api/v1/auth/logout", base))
        .bearer_auth(&token)
        .send()
        .await
        .expect("bearer logout");
    assert_eq!(bearer_logout.status(), StatusCode::OK);

    let ws_closed = tokio::time::timeout(Duration::from_secs(2), ws_stream.next()).await;
    match ws_closed {
        Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))) | Ok(None) => {}
        other => panic!("Expected WS close after session revocation, got {:?}", other),
    }

    // Re-login to obtain a fresh Bearer token for push-token SSRF checks.
    let login_json: Value = http
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({
            "id": "parent_admin",
            "password": "StrongPassword!1"
        }))
        .send()
        .await
        .expect("login")
        .json()
        .await
        .expect("login json");
    let fresh_token = login_json["token"].as_str().expect("fresh token").to_string();

    for bad_ep in [
        "http://ntfy.example.com/topic",
        "https://127.0.0.1/topic",
        "https://169.254.169.254/latest/meta-data",
        "https://192.168.1.5/topic",
        "https://localhost/topic",
    ] {
        let r = http
            .post(format!("{}/api/v1/auth/push-token", base))
            .bearer_auth(&fresh_token)
            .json(&json!({ "provider": "unifiedpush", "endpoint": bad_ep }))
            .send()
            .await
            .expect("bad push token");
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "expected 400 for {}", bad_ep);
    }
    for ok_ep in ["https://ntfy.example.com/topic", "https://192.168.1.50/topic"] {
        let r = http
            .post(format!("{}/api/v1/auth/push-token", base))
            .bearer_auth(&fresh_token)
            .json(&json!({ "provider": "unifiedpush", "endpoint": ok_ep }))
            .send()
            .await
            .expect("ok push token");
        assert_eq!(r.status(), StatusCode::OK, "expected 200 for {}", ok_ep);
    }

    // 2e. Discord timestamp freshness (A4), replay dedupe (A4), and user allowlist (A3).
    let sign_discord = |ts: &str, body: &[u8]| {
        let mut msg = ts.as_bytes().to_vec();
        msg.extend_from_slice(body);
        discord_key.sign_hex(&msg)
    };
    let ping_body = br#"{"type":1}"#;
    let stale_ts = "1700000000";
    let stale_sig = sign_discord(stale_ts, ping_body);
    let r_stale = http
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .header("X-Signature-Ed25519", stale_sig)
        .header("X-Signature-Timestamp", stale_ts)
        .body(ping_body.to_vec())
        .send()
        .await
        .expect("stale discord");
    assert_eq!(r_stale.status(), StatusCode::UNAUTHORIZED);

    let now_ts = now_unix_epoch().to_string();
    let unlisted_body = serde_json::to_vec(&json!({
        "id": "disc-unlisted-1",
        "type": 3,
        "member": { "user": { "id": "999999", "username": "Stranger" } },
        "data": { "custom_id": "tg:action:kid_younger:lock" }
    }))
    .unwrap();
    let unlisted_sig = sign_discord(&now_ts, &unlisted_body);
    let r_unlisted = http
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .header("X-Signature-Ed25519", &unlisted_sig)
        .header("X-Signature-Timestamp", &now_ts)
        .body(unlisted_body.clone())
        .send()
        .await
        .expect("unlisted discord");
    assert_eq!(r_unlisted.status(), StatusCode::FORBIDDEN);

    // Replaying the same interaction id must fail with 401.
    let r_replay = http
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .header("X-Signature-Ed25519", &unlisted_sig)
        .header("X-Signature-Timestamp", &now_ts)
        .body(unlisted_body)
        .send()
        .await
        .expect("replay discord");
    assert_eq!(r_replay.status(), StatusCode::UNAUTHORIZED);

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
    std::env::remove_var(pubkey_env);

    // 2f. HTTPS response sets Strict-Transport-Security (W1).
    let tls_dir = temp_test_dir("p1-tls");
    let mut tls_cfg = test_server_config(&tls_dir);
    tls_cfg.server.tls.enabled = true;
    tls_cfg.server.tls.auto_acme = false;
    let tls_server = start_server(tls_cfg, tls_dir.clone())
        .await
        .expect("start tls server");
    let https_client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("https client");
    let h_resp = https_client
        .get(format!("https://{}/api/v1/health", tls_server.http_addr))
        .send()
        .await
        .expect("https health");
    assert_eq!(
        h_resp.headers().get("strict-transport-security").and_then(|v| v.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );
    tls_server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tls_dir);
}

#[tokio::test]
async fn phase4_fleet_enrollment_defaults_alerts_and_idle_timeout() {
    let srv_dir = temp_test_dir("p4-fleet");
    let mut cfg = test_server_config(&srv_dir);
    cfg.server.tls.enabled = false;
    let server = start_server(cfg, srv_dir.clone()).await.expect("start server");
    let base = format!("http://{}", server.http_addr);
    let tunnel_addr = server.tunnel_addr.to_string();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // Setup initial parent and obtain bearer token.
    let setup_resp = http
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "p4_admin",
            "display_name": "Parent",
            "password": "StrongPassword!123",
            "enable_mfa": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let login_resp = http
        .post(format!("{}/api/v1/auth/login", base))
        .json(&json!({
            "id": "p4_admin",
            "password": "StrongPassword!123",
            "device_label": "Phase4 Test"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json: Value = login_resp.json().await.unwrap();
    let auth_hdr = format!("Bearer {}", login_json["token"].as_str().unwrap());

    // Mint a fleet enrollment profile WITHOUT specifying enrollment_ttl_hours or max_enrollments.
    let fleet_resp = http
        .post(format!("{}/api/v1/machines/enroll", base))
        .header("Authorization", &auth_hdr)
        .json(&json!({
            "device_name": "",
            "use_hostname": true,
            "label": "phase4-default-cap",
            "server_addr": tunnel_addr,
            "auto_persist": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fleet_resp.status(), StatusCode::OK);
    let fleet_json: Value = fleet_resp.json().await.unwrap();
    assert_eq!(
        fleet_json["key_record"]["max_enrollments"],
        json!(tether_core::DEFAULT_MAX_ENROLLMENTS)
    );
    assert!(fleet_json["key_record"]["enrollment_expires_at"].as_u64().is_some());
    let fleet_key_id = fleet_json["key_record"]["id"].as_str().unwrap().to_string();
    let fleet_stamped =
        tether_core::verify_profile_input(fleet_json["profile_json"].as_str().unwrap())
            .expect("verify fleet profile");

    // 1. Successful fleet enrollment must emit AlertTriggered / fleet_device_enrolled.
    let fleet_hello = |hostname: &str, uid: &str| {
        let fs = fleet_stamped.clone();
        let addr = tunnel_addr.clone();
        let h = hostname.to_string();
        let u = uid.to_string();
        async move {
            let tls_cfg = tether_core::build_tls_client_config_for_stamped(&fs).unwrap();
            let mut framed = tether_core::tunnel::connect_mtls(
                &addr,
                &fs.server_sni,
                tls_cfg,
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await
            .expect("connect fleet mTLS");
            framed
                .send_frame(
                    &tether_core::WireFrame::control(&guard_policy::GuardAgentEvent::Hello {
                        machine_id: h.clone(),
                        agent_version: "1.1.0".to_string(),
                        active_revision_id: None,
                        hostname: Some(h),
                        hardware_machine_id: Some(u),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            let frame = framed
                .recv_frame_with_timeout(Duration::from_secs(5))
                .await
                .expect("recv frame")
                .expect("expected command frame");
            frame
                .parse_control::<guard_policy::GuardServerCommand>()
                .expect("parse command")
        }
    };

    match fleet_hello("P4-KID-LAPTOP", "4444444444444444").await {
        guard_policy::GuardServerCommand::EnrollIdentity { device_name, .. } => {
            assert_eq!(device_name, "P4-KID-LAPTOP");
        }
        other => panic!("expected EnrollIdentity, got {:?}", other),
    }

    // 2. Expire the fleet key and verify denied enrollment emits TamperDetected / fleet_enrollment_denied.
    {
        let mut pki = server.state.pki.lock().unwrap();
        assert!(pki.set_enrollment_expires_at_for_test(&fleet_key_id, Some(1)));
    }
    match fleet_hello("P4-ROGUE-LAPTOP", "5555555555555555").await {
        guard_policy::GuardServerCommand::Revoked { reason } => {
            assert!(
                reason.to_lowercase().contains("expired"),
                "unexpected revocation reason: {}",
                reason
            );
        }
        other => panic!("expected Revoked for expired fleet key, got {:?}", other),
    }

    // Verify both persisted alerts via the REST API.
    let alerts_resp = http
        .get(format!("{}/api/v1/alerts", base))
        .header("Authorization", &auth_hdr)
        .send()
        .await
        .unwrap();
    assert_eq!(alerts_resp.status(), StatusCode::OK);
    let alerts_json: Value = alerts_resp.json().await.unwrap();
    let alerts = alerts_json["alerts"].as_array().expect("alerts array");
    assert!(
        alerts.iter().any(|a| {
            a["event_kind"] == "AlertTriggered" && a["rule_id"] == "fleet_device_enrolled"
        }),
        "expected fleet_device_enrolled alert in {:?}",
        alerts
    );
    assert!(
        alerts.iter().any(|a| {
            a["event_kind"] == "TamperDetected" && a["rule_id"] == "fleet_enrollment_denied"
        }),
        "expected fleet_enrollment_denied alert in {:?}",
        alerts
    );

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}

#[tokio::test]
async fn alerts_export_batch_ack_approve_exe_and_auto_update_toggle_e2e() {
    let srv_dir = temp_test_dir("alerts-updates-e2e");
    let mut cfg = test_server_config(&srv_dir);
    cfg.server.tls.enabled = false;

    let server = start_server(cfg, srv_dir.clone())
        .await
        .expect("start server");
    let base = format!("http://{}", server.http_addr);
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Setup parent admin account.
    let setup_resp: Value = http
        .post(format!("{}/api/v1/auth/setup", base))
        .json(&json!({
            "id": "parent_admin",
            "display_name": "Derrick",
            "password": "TestPassword123!",
            "enable_mfa": false
        }))
        .send()
        .await
        .expect("setup")
        .json()
        .await
        .expect("setup json");
    let bearer = setup_resp["token"].as_str().expect("token").to_string();

    // 2. Verify /remote.html allows SAMEORIGIN framing while / retains DENY.
    let remote_resp = http
        .get(format!("{}/remote.html", base))
        .send()
        .await
        .expect("remote.html");
    assert_eq!(remote_resp.status(), StatusCode::OK);
    assert_eq!(
        remote_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("SAMEORIGIN")
    );
    let remote_csp = remote_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(remote_csp.contains("frame-ancestors 'self'"));

    // 3. Seed duplicate AppBlocked alerts + a formula-prefixed summary for export sanitization test.
    let now = 1_766_900_000u64;
    let id1 = server
        .state
        .store
        .insert_alert_event(
            "OLI-PC",
            Some("kid_younger"),
            "AppBlocked",
            Severity::Low,
            None,
            None,
            now,
            &json!({
                "app_name": "Malwarebytes.exe",
                "exe_path": r"C:\Program Files\Malwarebytes\Anti-Malware\Malwarebytes.exe",
                "reason": "Blocked while Homework Mode is active",
                "matched_rule": "homework_mode"
            }),
        )
        .expect("insert alert 1");
    let id2 = server
        .state
        .store
        .insert_alert_event(
            "OLI-PC",
            Some("kid_younger"),
            "AppBlocked",
            Severity::Low,
            None,
            None,
            now + 5,
            &json!({
                "app_name": "Malwarebytes.exe",
                "exe_path": r"C:\Program Files\Malwarebytes\Anti-Malware\Malwarebytes.exe",
                "reason": "Blocked while Homework Mode is active",
                "matched_rule": "homework_mode"
            }),
        )
        .expect("insert alert 2");
    let id3 = server
        .state
        .store
        .insert_alert_event(
            "OLI-PC",
            Some("kid_younger"),
            "AppBlocked",
            Severity::Low,
            None,
            None,
            now + 10,
            &json!({
                "app_name": "OneDrive.exe",
                "exe_path": r"C:\Users\olibu\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
                "summary": "=CMD('evil') formula test",
                "matched_rule": "homework_mode"
            }),
        )
        .expect("insert alert 3");

    // 4. Test CSV export & formula-injection neutralization + JSON export.
    let csv_resp = http
        .get(format!(
            "{}/api/v1/alerts/export?format=csv&kind=AppBlocked&unacked_only=true",
            base
        ))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("export csv");
    assert_eq!(csv_resp.status(), StatusCode::OK);
    let csv_body = csv_resp.text().await.expect("csv text");
    assert!(csv_body.starts_with("id,created_at_utc,severity,event_kind,"));
    assert!(csv_body.contains("Malwarebytes.exe"));
    assert!(
        csv_body.contains("'=CMD('evil') formula test"),
        "CSV must neutralize leading '=' formula cells: {}",
        csv_body
    );

    let json_resp = http
        .get(format!("{}/api/v1/alerts/export?format=json&kind=AppBlocked", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("export json");
    assert_eq!(json_resp.status(), StatusCode::OK);
    let json_body: Value = json_resp.json().await.expect("export json parse");
    assert_eq!(json_body["count"], 3);

    // 5. Permanently approve Malwarebytes.exe globally from alert #id1; verify policy updated AND both id1 & id2 auto-acknowledged while id3 stays unacked.
    let approve_resp = http
        .post(format!("{}/api/v1/alerts/{}/approve-exe", base, id1))
        .bearer_auth(&bearer)
        .json(&json!({
            "scope": "global",
            "match_mode": "exact_path",
            "include_homework": true,
            "acknowledge_matching": true
        }))
        .send()
        .await
        .expect("approve exe");
    assert_eq!(approve_resp.status(), StatusCode::OK);
    let approve_json: Value = approve_resp.json().await.expect("approve json");
    assert_eq!(approve_json["scope"], "global");
    assert_eq!(approve_json["acknowledged_count"], 2);

    let (policy_after, _) = server.state.current_policy().expect("load policy");
    assert!(policy_after
        .defaults
        .global_allowed_apps
        .iter()
        .any(|g| g.eq_ignore_ascii_case(r"C:\Program Files\Malwarebytes\Anti-Malware\Malwarebytes.exe")));
    assert!(server.state.store.get_alert_event(id1).unwrap().unwrap().acknowledged);
    assert!(server.state.store.get_alert_event(id2).unwrap().unwrap().acknowledged);
    assert!(!server.state.store.get_alert_event(id3).unwrap().unwrap().acknowledged);

    // 6. Test batch acknowledge on remaining alert #id3.
    let batch_resp = http
        .post(format!("{}/api/v1/alerts/ack-batch", base))
        .bearer_auth(&bearer)
        .json(&json!({ "ids": [id3] }))
        .send()
        .await
        .expect("ack batch");
    assert_eq!(batch_resp.status(), StatusCode::OK);
    let batch_json: Value = batch_resp.json().await.expect("batch json");
    assert_eq!(batch_json["acknowledged_count"], 1);
    assert!(server.state.store.get_alert_event(id3).unwrap().unwrap().acknowledged);

    // 7. Test auto-update-on-connect toggle persistence & API response.
    let upd_before: Value = http
        .get(format!("{}/api/v1/updates", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get updates")
        .json()
        .await
        .expect("updates json");
    assert_eq!(upd_before["auto_update_on_connect"], false);
    assert_eq!(upd_before["server_version"], env!("CARGO_PKG_VERSION"));

    let toggle_resp = http
        .post(format!("{}/api/v1/updates/auto-update", base))
        .bearer_auth(&bearer)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .expect("set auto-update");
    assert_eq!(toggle_resp.status(), StatusCode::OK);

    let machines_after: Value = http
        .get(format!("{}/api/v1/machines", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("get machines")
        .json()
        .await
        .expect("machines json");
    assert_eq!(machines_after["auto_update_on_connect"], true);
    assert_eq!(machines_after["server_version"], env!("CARGO_PKG_VERSION"));

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&srv_dir);
}
