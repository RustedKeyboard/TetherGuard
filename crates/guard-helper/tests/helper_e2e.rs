use base64::Engine as _;
use guard_agent::{
    serve_ipc_stream, AgentConfig, AgentStore, DnsRuntimeState, DnsSinkholeMode, EnforcementEngine,
    HostPlatform, MockHostPlatform, VerifiedIpcPeer,
};
use guard_helper::{
    ActivitySample, DesktopObserver, HelperConfig, HelperRuntime, HelperUi, MockDesktopObserver,
    MockHelperUi, MockSnapshotCapturer, MockUiaProbe, SnapshotCapturer, UiAction, UiaProbe,
    UiaProbeResult,
};
use guard_policy::{
    bind_discovered_account, DiscoveredAccount, HelperToAgent, LocalDate, LocalDateTime, LocalTime,
    OfflineTotpConfig, OfflineTotpVerifier, PolicyDocument, RulesDocument, ADMIN_GROUP_SID,
};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tether_core::{MasterKey, MasterKeySource};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

const EXAMPLE_POLICY_JSON: &str = include_str!("../../../config/policy.example.json");
const EXAMPLE_RULES_TOML: &str = include_str!("../../../config/rules.example.toml");

fn test_master_key() -> MasterKey {
    MasterKey::from_raw_bytes([0x55u8; 32], MasterKeySource::EnvVar("TEST_KEY".to_string()))
}

fn build_test_engine(kid_sid: &str) -> EnforcementEngine {
    let mut policy = PolicyDocument::from_json_str(EXAMPLE_POLICY_JSON).expect("valid policy");
    let rules = RulesDocument::from_toml_str(EXAMPLE_RULES_TOML).expect("valid rules");
    let kid_acct = DiscoveredAccount {
        sid: kid_sid.to_string(),
        username: "kid1".to_string(),
        machine_id: "KIDS-PC-01".to_string(),
        is_admin: false,
        group_sids: vec!["S-1-5-32-545".to_string()],
    };
    bind_discovered_account(&mut policy, &kid_acct, "2026-12-24T12:00:00Z")
        .expect("bind kid1 to kid_younger");

    let cfg = AgentConfig::default();
    let store = AgentStore::open_in_memory(test_master_key()).expect("in-memory sqlite");
    let platform = Arc::new(MockHostPlatform::new());
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            Some(&rules),
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .expect("dns runtime state"),
    ));

    EnforcementEngine::new(
        cfg,
        store,
        platform as Arc<dyn HostPlatform>,
        policy,
        Some(rules),
        dns_state,
    )
    .expect("enforcement engine")
}

#[tokio::test]
async fn helper_agent_e2e_transparency_activity_uia_critical_snapshot_roundtrip() {
    let kid_sid = "S-1-5-21-100-200-300-1005";
    let engine = Arc::new(Mutex::new(build_test_engine(kid_sid)));
    let now_epoch = 1_766_500_020u64;
    let now_dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(14, 0).unwrap(),
    );

    let (helper_stream, agent_stream) = tokio::io::duplex(256 * 1024);
    let peer = VerifiedIpcPeer {
        pid: 7777,
        session_id: 2,
        user_sid: kid_sid.to_string(),
        group_sids: vec!["S-1-5-32-545".to_string()],
    };

    let eng_for_server = Arc::clone(&engine);
    let handler = Arc::new(move |p: VerifiedIpcPeer, msg: HelperToAgent| {
        let eng = Arc::clone(&eng_for_server);
        async move {
            let mut g = eng.lock().await;
            g.handle_helper_message(p, msg, now_dt, now_epoch).unwrap()
        }
    });
    let server_task = tokio::spawn(async move {
        serve_ipc_stream(agent_stream, peer, handler)
            .await
            .expect("ipc server clean exit");
    });

    let observer = Arc::new(MockDesktopObserver::new(ActivitySample {
        active_window_title: "Browser Chat".to_string(),
        active_process_name: "msedge.exe".to_string(),
        idle_secs: 420,
        audio_playing: true,
    }));
    let uia_probe = Arc::new(MockUiaProbe::new(Some(UiaProbeResult {
        process_name: "msedge.exe".to_string(),
        window_title: "Browser Chat".to_string(),
        text: "thinking about s3lf h4rm tonight".to_string(),
    })));
    let capturer = Arc::new(MockSnapshotCapturer::new());
    let ui = Arc::new(MockHelperUi::new());

    let mut cfg = HelperConfig::default();
    cfg.activity_poll_secs = 1;
    cfg.status_poll_secs = 60;
    cfg.uia_dedupe_window_secs = 30;
    cfg.enable_tray_ui = false;

    let mut runtime = HelperRuntime::new(
        cfg,
        Arc::clone(&observer) as Arc<dyn DesktopObserver>,
        Arc::clone(&uia_probe) as Arc<dyn UiaProbe>,
        Arc::clone(&capturer) as Arc<dyn SnapshotCapturer>,
        Arc::clone(&ui) as Arc<dyn HelperUi>,
    )
    .expect("create helper runtime");

    let (action_tx, mut action_rx) = mpsc::unbounded_channel();
    let shutdown = CancellationToken::new();
    let rt_shutdown = shutdown.clone();
    let helper_task = tokio::spawn(async move {
        runtime
            .run_connected_session(helper_stream, &mut action_rx, rt_shutdown)
            .await
            .expect("helper session clean exit")
    });

    // Wait up to 3s for first activity + UIA tick -> SnapshotTrigger -> SnapshotCaptured -> encrypted SQLite outbox.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let has_snapshot = {
            let g = engine.lock().await;
            g.store()
                .peek_outbox(50)
                .unwrap()
                .iter()
                .any(|e| e.event_kind == "AlertSnapshot")
        };
        if has_snapshot {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timed out waiting for AlertSnapshot to persist in encrypted outbox"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Switch foreground to a non-allowlisted process (`notepad.exe`) and wait for one poll tick.
    let invocations_before_notepad = uia_probe.invocations();
    observer.set_sample(ActivitySample {
        active_window_title: "Notes".to_string(),
        active_process_name: "notepad.exe".to_string(),
        idle_secs: 5,
        audio_playing: false,
    });
    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert_eq!(
        uia_probe.invocations(),
        invocations_before_notepad,
        "Non-allowlisted notepad.exe must never trigger UIA probe"
    );

    // Clean shutdown of helper and server.
    let _ = action_tx.send(UiAction::Quit);
    shutdown.cancel();
    let _ = helper_task.await.expect("helper join");
    server_task.await.expect("server join");

    // Verify UI received status + chores + exactly one transparency banner.
    let ui_state = ui.snapshot();
    assert!(!ui_state.statuses.is_empty());
    assert_eq!(
        ui_state.statuses[0].profile_id.as_deref(),
        Some("kid_younger")
    );
    assert!(
        !ui_state.statuses[0].chores.is_empty(),
        "StatusUpdate must deliver live chores to guard-helper"
    );
    assert_eq!(
        ui_state.transparency_banners,
        vec!["Younger Kid".to_string()],
        "Transparency banner must be shown once on first login"
    );

    // Verify snapshot capturer ran once and outbox contains linked Alert + valid JPEG AlertSnapshot.
    assert_eq!(capturer.capture_count(), 1);
    let outbox = engine.lock().await.store().peek_outbox(50).unwrap();
    let alert_row = outbox
        .iter()
        .find(|e| e.event_kind == "Alert" && e.payload_json["rule_id"] == "safety_self_harm")
        .expect("Critical self-harm Alert in outbox");
    let snap_row = outbox
        .iter()
        .find(|e| e.event_kind == "AlertSnapshot")
        .expect("AlertSnapshot in outbox");
    assert_eq!(
        snap_row.payload_json["alert_id"],
        alert_row.payload_json["alert_id"]
    );
    assert_eq!(snap_row.payload_json["rule_id"], "safety_self_harm");
    assert_eq!(snap_row.payload_json["mime_type"], "image/jpeg");

    let jpeg_b64 = snap_row.payload_json["jpeg_base64"]
        .as_str()
        .expect("jpeg_base64 string");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(jpeg_b64)
        .expect("valid base64 jpeg");
    assert_eq!(&decoded[..2], &[0xFF, 0xD8]);
    assert_eq!(&decoded[decoded.len() - 2..], &[0xFF, 0xD9]);
}

#[tokio::test]
async fn helper_agent_e2e_offline_totp_unlock_replay_rejection_and_chore_completion() {
    let kid_sid = "S-1-5-21-100-200-300-1005";
    let mut engine = build_test_engine(kid_sid);
    let now_epoch = 1_766_500_020u64;
    let now_dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(14, 0).unwrap(),
    );

    let secret = OfflineTotpVerifier::generate_secret_base32().expect("generate totp secret");
    engine
        .set_offline_totp_secret(&secret, now_epoch)
        .expect("save totp secret");
    let valid_code = OfflineTotpVerifier::from_base32_secret(&secret, OfflineTotpConfig::default())
        .unwrap()
        .generate_at(now_epoch)
        .unwrap();

    let shared_engine = Arc::new(Mutex::new(engine));
    let (helper_stream, agent_stream) = tokio::io::duplex(128 * 1024);
    let peer = VerifiedIpcPeer {
        pid: 8888,
        session_id: 2,
        user_sid: kid_sid.to_string(),
        group_sids: vec!["S-1-5-32-545".to_string()],
    };

    let eng_for_server = Arc::clone(&shared_engine);
    let handler = Arc::new(move |p: VerifiedIpcPeer, msg: HelperToAgent| {
        let eng = Arc::clone(&eng_for_server);
        async move {
            let mut g = eng.lock().await;
            g.handle_helper_message(p, msg, now_dt, now_epoch).unwrap()
        }
    });
    let server_task = tokio::spawn(async move {
        serve_ipc_stream(agent_stream, peer, handler)
            .await
            .expect("ipc server clean exit");
    });

    let ui = Arc::new(MockHelperUi::new());
    let mut cfg = HelperConfig::default();
    cfg.activity_poll_secs = 60;
    cfg.status_poll_secs = 60;
    cfg.enable_tray_ui = false;

    let mut runtime = HelperRuntime::new(
        cfg,
        Arc::new(MockDesktopObserver::new(ActivitySample::default())),
        Arc::new(MockUiaProbe::new(None)),
        Arc::new(MockSnapshotCapturer::new()),
        Arc::clone(&ui) as Arc<dyn HelperUi>,
    )
    .expect("create runtime");

    let (action_tx, mut action_rx) = mpsc::unbounded_channel();
    let shutdown = CancellationToken::new();
    let rt_shutdown = shutdown.clone();
    let helper_task = tokio::spawn(async move {
        runtime
            .run_connected_session(helper_stream, &mut action_rx, rt_shutdown)
            .await
            .expect("helper clean exit")
    });

    // Wait for initial StatusUpdate.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ui.snapshot().statuses.is_empty() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let initial_remaining = ui.snapshot().statuses[0].remaining_minutes;

    // 1. Valid TOTP unlock -> granted; replaying same code -> rejected.
    action_tx
        .send(UiAction::SubmitTotpUnlock {
            code: valid_code.clone(),
            duration_minutes: 30,
        })
        .unwrap();
    action_tx
        .send(UiAction::SubmitTotpUnlock {
            code: valid_code,
            duration_minutes: 30,
        })
        .unwrap();

    // 2. Submit chore `clean_room` (+20m) twice -> first submitted for parent approval (auto_approve=false),
    //    second rejected (max_per_day=1).
    action_tx
        .send(UiAction::CompleteChore {
            chore_id: "clean_room".to_string(),
        })
        .unwrap();
    action_tx
        .send(UiAction::CompleteChore {
            chore_id: "clean_room".to_string(),
        })
        .unwrap();

    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let st = ui.snapshot();
        if st.unlock_results.len() >= 2 && st.chore_results.len() >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "Timed out waiting for unlock + chore UI results: {:?}",
            st
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let _ = action_tx.send(UiAction::Quit);
    shutdown.cancel();
    let _ = helper_task.await.expect("helper join");
    server_task.await.expect("server join");

    let final_ui = ui.snapshot();
    assert!(final_ui.unlock_results[0].0, "First TOTP code must succeed");
    assert!(
        !final_ui.unlock_results[1].0,
        "Replayed TOTP code must be rejected"
    );
    assert!(
        !final_ui.chore_results[0].0,
        "Default clean_room chore must submit for parent approval instead of auto-granting"
    );
    assert_eq!(final_ui.chore_results[0].1, 0);
    assert!(
        final_ui.chore_results[0]
            .2
            .to_lowercase()
            .contains("parent approval"),
        "Expected parent approval message, got: {}",
        final_ui.chore_results[0].2
    );
    assert!(
        !final_ui.chore_results[1].0,
        "Second clean_room chore on same day must be rejected"
    );
    assert_eq!(final_ui.chore_results[1].1, 0);
    assert!(
        final_ui.chore_results[1]
            .2
            .to_lowercase()
            .contains("daily limit"),
        "Expected daily limit message, got: {}",
        final_ui.chore_results[1].2
    );
    assert_eq!(
        final_ui.statuses.last().unwrap().remaining_minutes,
        initial_remaining
    );
}

#[tokio::test]
async fn helper_agent_e2e_admin_session_exempt_no_banner_no_uia_no_snapshots() {
    let kid_sid = "S-1-5-21-100-200-300-1005";
    let admin_sid = "S-1-5-21-100-200-300-1001";
    let shared_engine = Arc::new(Mutex::new(build_test_engine(kid_sid)));
    let now_epoch = 1_766_500_020u64;
    let now_dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(14, 0).unwrap(),
    );

    let (helper_stream, agent_stream) = tokio::io::duplex(128 * 1024);
    let admin_peer = VerifiedIpcPeer {
        pid: 9999,
        session_id: 1,
        user_sid: admin_sid.to_string(),
        group_sids: vec![ADMIN_GROUP_SID.to_string()],
    };

    let eng_for_server = Arc::clone(&shared_engine);
    let handler = Arc::new(move |p: VerifiedIpcPeer, msg: HelperToAgent| {
        let eng = Arc::clone(&eng_for_server);
        async move {
            let mut g = eng.lock().await;
            g.handle_helper_message(p, msg, now_dt, now_epoch).unwrap()
        }
    });
    let server_task = tokio::spawn(async move {
        serve_ipc_stream(agent_stream, admin_peer, handler)
            .await
            .expect("ipc server clean exit");
    });

    let observer = Arc::new(MockDesktopObserver::new(ActivitySample {
        active_window_title: "Admin Edge".to_string(),
        active_process_name: "msedge.exe".to_string(),
        idle_secs: 0,
        audio_playing: true,
    }));
    let uia_probe = Arc::new(MockUiaProbe::new(Some(UiaProbeResult {
        process_name: "msedge.exe".to_string(),
        window_title: "Admin Edge".to_string(),
        text: "thinking about s3lf h4rm tonight".to_string(),
    })));
    let capturer = Arc::new(MockSnapshotCapturer::new());
    let ui = Arc::new(MockHelperUi::new());

    let mut cfg = HelperConfig::default();
    cfg.activity_poll_secs = 1;
    cfg.status_poll_secs = 60;
    cfg.enable_tray_ui = false;

    let mut runtime = HelperRuntime::new(
        cfg,
        Arc::clone(&observer) as Arc<dyn DesktopObserver>,
        Arc::clone(&uia_probe) as Arc<dyn UiaProbe>,
        Arc::clone(&capturer) as Arc<dyn SnapshotCapturer>,
        Arc::clone(&ui) as Arc<dyn HelperUi>,
    )
    .expect("create admin helper runtime");

    let (action_tx, mut action_rx) = mpsc::unbounded_channel();
    let shutdown = CancellationToken::new();
    let rt_shutdown = shutdown.clone();
    let helper_task = tokio::spawn(async move {
        runtime
            .run_connected_session(helper_stream, &mut action_rx, rt_shutdown)
            .await
            .expect("helper clean exit")
    });

    // Wait across one activity tick to verify Admin sessions are never probed or alerted.
    tokio::time::sleep(Duration::from_millis(1250)).await;

    let _ = action_tx.send(UiAction::Quit);
    shutdown.cancel();
    let _ = helper_task.await.expect("helper join");
    server_task.await.expect("server join");

    let ui_state = ui.snapshot();
    assert!(!ui_state.statuses.is_empty());
    assert_eq!(ui_state.statuses[0].profile_id, None);
    assert_eq!(ui_state.statuses[0].display_name, "Administrator (Exempt)");
    assert_eq!(ui_state.statuses[0].remaining_minutes, u32::MAX);
    assert!(
        ui_state.transparency_banners.is_empty(),
        "Admin sessions must never display kid transparency banners"
    );
    assert_eq!(
        uia_probe.invocations(),
        0,
        "Admin sessions must NEVER be probed via UI Automation"
    );
    assert_eq!(
        capturer.capture_count(),
        0,
        "Admin sessions must NEVER trigger desktop snapshots"
    );
    assert!(
        shared_engine.lock().await.store().peek_outbox(50).unwrap().is_empty(),
        "Admin session activity must not emit alerts into outbox"
    );
}

#[tokio::test]
async fn phase12_helper_kid_request_bonus_and_flag_something_weird_e2e() {
    let kid_sid = "S-1-5-21-100-200-300-1005";
    let shared_engine = Arc::new(Mutex::new(build_test_engine(kid_sid)));
    let now_epoch = 1_766_500_020u64;
    let now_dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(14, 0).unwrap(),
    );

    let (helper_stream, agent_stream) = tokio::io::duplex(256 * 1024);
    let peer = VerifiedIpcPeer {
        pid: 7788,
        session_id: 2,
        user_sid: kid_sid.to_string(),
        group_sids: vec!["S-1-5-32-545".to_string()],
    };

    let eng_for_server = Arc::clone(&shared_engine);
    let handler = Arc::new(move |p: VerifiedIpcPeer, msg: HelperToAgent| {
        let eng = Arc::clone(&eng_for_server);
        async move {
            let mut g = eng.lock().await;
            g.handle_helper_message(p, msg, now_dt, now_epoch).unwrap()
        }
    });
    let server_task = tokio::spawn(async move {
        serve_ipc_stream(agent_stream, peer, handler)
            .await
            .expect("ipc server clean exit");
    });

    let capturer = Arc::new(MockSnapshotCapturer::new());
    let ui = Arc::new(MockHelperUi::new());
    let mut cfg = HelperConfig::default();
    cfg.activity_poll_secs = 60;
    cfg.status_poll_secs = 60;
    cfg.enable_tray_ui = false;

    let mut runtime = HelperRuntime::new(
        cfg,
        Arc::new(MockDesktopObserver::new(ActivitySample::default())),
        Arc::new(MockUiaProbe::new(None)),
        Arc::clone(&capturer) as Arc<dyn SnapshotCapturer>,
        Arc::clone(&ui) as Arc<dyn HelperUi>,
    )
    .expect("create helper runtime");

    let (action_tx, mut action_rx) = mpsc::unbounded_channel();
    let shutdown = CancellationToken::new();
    let rt_shutdown = shutdown.clone();
    let helper_task = tokio::spawn(async move {
        runtime
            .run_connected_session(helper_stream, &mut action_rx, rt_shutdown)
            .await
            .expect("helper clean exit")
    });

    // Wait for initial StatusUpdate.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ui.snapshot().statuses.is_empty() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 1. Kid requests +30 min bonus time.
    action_tx
        .send(UiAction::RequestBonusTime {
            minutes: 30,
            reason: "Finishing school essay".to_string(),
        })
        .unwrap();

    // 2. Kid clicks "Flag Something Weird" -> captures snapshot + enqueues KidFlagged & AlertSnapshot.
    action_tx
        .send(UiAction::FlagSomethingWeird {
            note: "Strange link in chat".to_string(),
        })
        .unwrap();

    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if ui.snapshot().request_results.len() >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "Timed out waiting for RequestResult callbacks: {:?}",
            ui.snapshot().request_results
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let _ = action_tx.send(UiAction::Quit);
    shutdown.cancel();
    let _ = helper_task.await.expect("helper join");
    server_task.await.expect("server join");

    let ui_state = ui.snapshot();
    assert_eq!(ui_state.request_results.len(), 2);
    assert!(ui_state.request_results[0].0);
    assert!(ui_state.request_results[1].0);
    assert_eq!(capturer.capture_count(), 1);

    let outbox = shared_engine
        .lock()
        .await
        .store()
        .peek_outbox(50)
        .unwrap();
    assert!(outbox.iter().any(|e| {
        e.event_kind == "BonusRequested"
            && e.payload_json["profile_id"] == "kid_younger"
            && e.payload_json["requested_minutes"] == 30
    }));
    assert!(outbox.iter().any(|e| {
        e.event_kind == "KidFlagged"
            && e.payload_json["profile_id"] == "kid_younger"
            && e.payload_json["note"] == "Strange link in chat"
    }));
    assert!(outbox
        .iter()
        .any(|e| e.event_kind == "AlertSnapshot" && e.payload_json["rule_id"] == "kid_flagged"));
}
