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
    assert!(!parsed.adapters.push.enabled);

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
    let update_payload = b"MZ-SIGNED-GUARD-AGENT-v0.2.0-RELEASE-BYTES";
    let pub_resp: Value = client
        .post(format!("{}/api/v1/updates/publish", base))
        .bearer_auth(&bearer)
        .json(&json!({
            "version": "0.2.0",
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

    // Download binary via GET /api/v1/updates/0.2.0/binary and check headers.
    let dl = client
        .get(format!("{}/api/v1/updates/0.2.0/binary", base))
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
    // writes .bak, and arms clean restart!
    let push_resp: Value = client
        .post(format!("{}/api/v1/updates/0.2.0/push", base))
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

    let bak_path = agt_dir.join("guard-agent.exe.bak");
    let mut swapped_ok = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if target_exe_path.exists()
            && std::fs::read(&target_exe_path).unwrap_or_default() == update_payload
            && bak_path.exists()
            && std::fs::read(&bak_path).unwrap_or_default() == b"OLD-GUARD-AGENT-v0.1.0"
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
    let ping_body = br#"{"type":1}"#;
    let ping_ts = "1700000010";
    let mut ping_msg = ping_ts.as_bytes().to_vec();
    ping_msg.extend_from_slice(ping_body);
    let ping_sig = discord_key.sign_hex(&ping_msg);
    let ping_resp = client
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .header("X-Signature-Ed25519", ping_sig)
        .header("X-Signature-Timestamp", ping_ts)
        .body(ping_body.to_vec())
        .send()
        .await
        .expect("discord ping");
    assert_eq!(ping_resp.status(), StatusCode::OK);
    let ping_json: Value = ping_resp.json().await.expect("ping json");
    assert_eq!(ping_json["type"], 1);

    // 1c. Signed Approve button click resolves the bonus request & writes multi-parent audit entry.
    let approve_body = serde_json::to_vec(&json!({
        "type": 3,
        "member": { "user": { "id": "998877", "username": "DadDiscord" } },
        "data": { "custom_id": format!("tg:approve:{}", bonus_id) }
    }))
    .unwrap();
    let app_ts = "1700000020";
    let mut app_msg = app_ts.as_bytes().to_vec();
    app_msg.extend_from_slice(&approve_body);
    let app_sig = discord_key.sign_hex(&app_msg);
    let approve_resp = client
        .post(format!("{}/api/v1/adapters/discord/interactions", base))
        .header("X-Signature-Ed25519", app_sig)
        .header("X-Signature-Timestamp", app_ts)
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
                "version": "0.9.0",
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
    assert_eq!(updates_arr.len(), 3, "All 3 OS/arch variants of v0.9.0 must coexist");

    // Target-specific binary download returns exact bytes and x-tetherguard-target header.
    let dl_lin = client
        .get(format!("{}/api/v1/updates/0.9.0/binary?target=linux-x64", base))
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
        .get(format!("{}/api/v1/updates/0.9.0/binary?target=macos-arm64", base))
        .bearer_auth(&bearer)
        .send()
        .await
        .expect("dl mac");
    assert_eq!(dl_mac.status(), StatusCode::OK);
    assert_eq!(dl_mac.bytes().await.unwrap().as_ref(), mac_bin.as_slice());

    // Explicit OS mismatch push (linux-x64 -> KIDS-WIN-1) MUST be rejected with 400 Bad Request.
    let bad_push = client
        .post(format!("{}/api/v1/updates/0.9.0/push", base))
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
        .post(format!("{}/api/v1/updates/0.9.0/push", base))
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
            "version": "1.2.0",
            "target": host_target,
            "release_notes": "Chunked >1MiB update",
            "binary_base64": BASE64.encode(&payload)
        }))
        .send()
        .await
        .expect("publish chunked update");
    assert_eq!(pub_resp.status(), StatusCode::OK);

    let push_resp: Value = client
        .post(format!("{}/api/v1/updates/1.2.0/push", base))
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
    assert_eq!(
        std::fs::read(agt_dir.join("guard-agent.exe.bak")).unwrap(),
        b"OLD-BINARY-V1"
    );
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
