use guard_agent::{
    dispatch_server_command, read_ipc_message, serve_ipc_stream, write_ipc_message, ActiveSession,
    AgentConfig, AgentStore, AgentToHelper, DnsProxyConfig, DnsProxyEvent, DnsRuntimeState,
    DnsSinkholeMode, EnforcementEngine, GuardServerCommand, HelperToAgent, HostPlatform,
    MockHostPlatform, MockUpstreamResolver, RunningDnsProxy, RunningProcess, UpstreamResolver,
    VerifiedIpcPeer,
};
use guard_policy::{
    AccountResolution, AllowInstallsClaims, BudgetState, DiscoveredAccount, LocalDate,
    LocalDateTime, LocalTime, OfflineTotpConfig, OfflineTotpVerifier, PolicyDocument,
    RulesDocument, Severity, SignedAllowInstallsToken, ADMIN_GROUP_SID,
};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use tether_core::{Ed25519SigningKey, MasterKey, MasterKeySource};
use tokio::io::BufReader;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

const EXAMPLE_POLICY_JSON: &str = include_str!("../../../config/policy.example.json");
const EXAMPLE_RULES_TOML: &str = include_str!("../../../config/rules.example.toml");

fn load_example_policy() -> PolicyDocument {
    PolicyDocument::from_json_str(EXAMPLE_POLICY_JSON).expect("valid example policy.json")
}

fn load_example_rules() -> RulesDocument {
    RulesDocument::from_toml_str(EXAMPLE_RULES_TOML).expect("valid example rules.toml")
}

fn test_master_key() -> MasterKey {
    MasterKey::from_raw_bytes([0x42u8; 32], MasterKeySource::EnvVar("TEST_KEY".to_string()))
}

fn make_account(sid: &str, username: &str, is_admin: bool) -> DiscoveredAccount {
    DiscoveredAccount {
        sid: sid.to_string(),
        username: username.to_string(),
        machine_id: "KIDS-PC-01".to_string(),
        is_admin,
        group_sids: if is_admin {
            vec![ADMIN_GROUP_SID.to_string()]
        } else {
            vec!["S-1-5-32-545".to_string()]
        },
    }
}

async fn send_udp_dns_query(server_addr: SocketAddr, domain: &str, rtype: RecordType) -> Message {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind test udp client");
    let mut msg = Message::new(0xBEEF, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    let fqdn = format!("{}.", domain.trim_end_matches('.'));
    msg.add_query(Query::query(Name::from_str(&fqdn).unwrap(), rtype));
    let wire = msg.to_vec().expect("encode dns query");

    sock.send_to(&wire, server_addr).await.expect("send dns");
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        sock.recv_from(&mut buf),
    )
    .await
    .expect("dns response timeout")
    .expect("recv dns");
    Message::from_vec(&buf[..n]).expect("decode dns response")
}

#[test]
fn encrypted_sqlite_store_persists_across_restart_without_plaintext_leakage() {
    let dir = std::env::temp_dir().join(format!(
        "tetherguard_sqlite_test_{}",
        uuid::Uuid::new_v4()
    ));
    let db_path = dir.join("guard-agent.db");
    let policy = load_example_policy();
    let dns_cfg = DnsProxyConfig::default();
    let now = 1_766_500_000u64;

    {
        let store = AgentStore::open(&db_path, test_master_key()).expect("open sqlite");
        store.save_policy(&policy, now).expect("save policy");
        store
            .save_rules_toml(EXAMPLE_RULES_TOML, now)
            .expect("save rules");
        store
            .save_dns_config(&dns_cfg, now)
            .expect("save dns config");
        store
            .save_offline_totp_secret("JBSWY3DPEHPK3PXP", now)
            .expect("save totp secret");
        store
            .save_totp_last_used_step(58_883_333, now)
            .expect("save totp step");
        store
            .arm_rollback_snapshot("rev-001", now, now + 60, &policy, &dns_cfg)
            .expect("arm rollback");
        store
            .enqueue_outbox(
                now,
                "Alert",
                &json!({"marker": "s3lf_harm_secret_payload_xyz"}),
            )
            .expect("enqueue outbox");

        let mut b = BudgetState::default();
        b.banked_minutes = 25;
        b.chore_bonus_minutes = 20;
        store
            .save_budget_state("S-1-5-21-1-2-3-1005", "2026-12-24", &b, 1200)
            .expect("save budget");
    }

    // Reopen fresh from disk and verify full round-trip.
    {
        let store = AgentStore::open(&db_path, test_master_key()).expect("reopen sqlite");
        assert_eq!(store.load_policy().unwrap().unwrap(), policy);
        assert_eq!(
            store.load_rules().unwrap().unwrap().rules.len(),
            load_example_rules().rules.len()
        );
        assert_eq!(store.load_dns_config().unwrap().unwrap(), dns_cfg);
        assert_eq!(
            store.load_offline_totp_secret().unwrap().as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        assert_eq!(store.load_totp_last_used_step().unwrap(), Some(58_883_333));
        assert_eq!(
            store.load_rollback_snapshot().unwrap().unwrap().revision_id,
            "rev-001"
        );
        let outbox = store.peek_outbox(10).unwrap();
        assert_eq!(outbox.len(), 1);
        assert_eq!(
            outbox[0].payload_json["marker"],
            "s3lf_harm_secret_payload_xyz"
        );
        let (loaded_budget, secs) = store
            .load_budget_state("S-1-5-21-1-2-3-1005", "2026-12-24")
            .unwrap();
        assert_eq!(secs, 1200);
        assert_eq!(loaded_budget.used_minutes, 20);
        assert_eq!(loaded_budget.banked_minutes, 25);
        assert_eq!(loaded_budget.chore_bonus_minutes, 20);
    }

    // Inspect raw bytes of the SQLite file (and WAL if present) to confirm sensitive data is encrypted at rest.
    let mut raw_bytes = std::fs::read(&db_path).expect("read sqlite file");
    let wal_path = dir.join("guard-agent.db-wal");
    if wal_path.exists() {
        raw_bytes.extend_from_slice(&std::fs::read(&wal_path).unwrap());
    }
    let raw_lossy = String::from_utf8_lossy(&raw_bytes);
    assert!(
        !raw_lossy.contains("JBSWY3DPEHPK3PXP"),
        "TOTP secret must never appear in plaintext on disk"
    );
    assert!(
        !raw_lossy.contains("s3lf_harm_secret_payload_xyz"),
        "Alert outbox payload must never appear in plaintext on disk"
    );
    assert!(
        !raw_lossy.contains("home-default-v1"),
        "Policy JSON must never appear in plaintext on disk"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn embedded_hickory_dns_proxy_enforces_per_sid_rules_safesearch_homework_and_failsafe() {
    let policy = load_example_policy();
    let rules = load_example_rules();
    let mut cfg = AgentConfig::default();
    cfg.dns_proxy.sinkhole_mode = DnsSinkholeMode::ZeroIp;
    cfg.dns_proxy.always_exempt_domains = vec!["family.adguard-dns.com".to_string()];

    // Normal daytime slot (Mon 2026-12-07 12:00 — outside homework 15:30..17:00).
    let clock_slot = Arc::new(RwLock::new(LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(12, 0).unwrap(),
    )));
    let clock_ref = Arc::clone(&clock_slot);

    let mut rt_state = DnsRuntimeState::new(
        policy,
        Some(&rules),
        cfg.self_protection_scope(),
        DnsSinkholeMode::ZeroIp,
    )
    .expect("init dns runtime state");
    rt_state.clock = Arc::new(move || *clock_ref.read().unwrap());
    rt_state.active_console_resolution = AccountResolution::MatchedBound {
        profile_id: "kid_younger".to_string(),
    };
    let shared_state = Arc::new(RwLock::new(rt_state));

    let upstream = Arc::new(MockUpstreamResolver::new());
    upstream.insert_a("cdn.discord.com", Ipv4Addr::new(162, 159, 135, 232));
    upstream.insert_a("forcesafesearch.google.com", Ipv4Addr::new(216, 239, 38, 120));
    upstream.insert_a("en.wikipedia.org", Ipv4Addr::new(208, 80, 154, 224));
    upstream.insert_a("youtube.com", Ipv4Addr::new(142, 250, 190, 78));
    upstream.insert_a("family.adguard-dns.com", Ipv4Addr::new(94, 140, 14, 15));

    let mock_platform = Arc::new(MockHostPlatform::new());
    let fallback_dns = vec![IpAddr::from([1, 1, 1, 3]), IpAddr::from([1, 0, 0, 3])];
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

    let proxy = RunningDnsProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&shared_state),
        Arc::clone(&upstream) as Arc<dyn UpstreamResolver>,
        Some(ev_tx),
        Some((
            Arc::clone(&mock_platform) as Arc<dyn HostPlatform>,
            fallback_dns.clone(),
        )),
    )
    .await
    .expect("start embedded hickory dns proxy");

    assert_eq!(
        mock_platform.state.lock().unwrap().configured_dns_history,
        vec![vec![IpAddr::from([127, 0, 0, 1])]]
    );

    // 1. kid_younger has Discord disabled -> sinkholed to 0.0.0.0 (TTL 60s).
    let resp = send_udp_dns_query(proxy.udp_addr, "cdn.discord.com", RecordType::A).await;
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(resp.answers[0].ttl, 60);
    assert_eq!(
        resp.answers[0].data,
        RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::UNSPECIFIED))
    );
    match ev_rx.try_recv().expect("blocked event") {
        DnsProxyEvent::Blocked {
            profile_id, domain, ..
        } => {
            assert_eq!(profile_id, "kid_younger");
            assert_eq!(domain, "cdn.discord.com");
        }
        other => panic!("Expected Blocked event, got {:?}", other),
    }

    // 2. Switch active console to ExemptAdmin -> cdn.discord.com immediately resolves upstream!
    shared_state.write().unwrap().active_console_resolution = AccountResolution::ExemptAdmin {
        reason: "Windows Administrator",
    };
    let admin_resp = send_udp_dns_query(proxy.udp_addr, "cdn.discord.com", RecordType::A).await;
    assert_eq!(admin_resp.answers.len(), 1);
    assert_eq!(
        admin_resp.answers[0].data,
        RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(
            162, 159, 135, 232
        )))
    );

    // 3. Switch to kid_older (Discord enabled) -> cdn.discord.com resolves upstream!
    shared_state.write().unwrap().active_console_resolution = AccountResolution::MatchedBound {
        profile_id: "kid_older".to_string(),
    };
    let older_resp = send_udp_dns_query(proxy.udp_addr, "cdn.discord.com", RecordType::A).await;
    assert_eq!(
        older_resp.answers[0].data,
        RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(
            162, 159, 135, 232
        )))
    );

    // 4. Switch back to kid_younger -> www.google.com gets SafeSearch CNAME + A record.
    shared_state.write().unwrap().active_console_resolution = AccountResolution::MatchedBound {
        profile_id: "kid_younger".to_string(),
    };
    let ss_resp = send_udp_dns_query(proxy.udp_addr, "www.google.com", RecordType::A).await;
    assert_eq!(ss_resp.answers.len(), 2);
    assert!(matches!(ss_resp.answers[0].data, RData::CNAME(ref c) if c.0.to_utf8().contains("forcesafesearch.google.com")));
    assert_eq!(
        ss_resp.answers[1].data,
        RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(
            216, 239, 38, 120
        )))
    );

    // 5. Move clock into Homework Mode (Mon 16:00): Wikipedia & always_exempt_domains allowed, YouTube sinkholed.
    *clock_slot.write().unwrap() = LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(16, 0).unwrap(),
    );
    let wiki_resp = send_udp_dns_query(proxy.udp_addr, "en.wikipedia.org", RecordType::A).await;
    assert_eq!(
        wiki_resp.answers[0].data,
        RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(
            208, 80, 154, 224
        )))
    );
    let exempt_resp =
        send_udp_dns_query(proxy.udp_addr, "family.adguard-dns.com", RecordType::A).await;
    assert_eq!(
        exempt_resp.answers[0].data,
        RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(94, 140, 14, 15)))
    );
    let yt_resp = send_udp_dns_query(proxy.udp_addr, "youtube.com", RecordType::A).await;
    assert_eq!(
        yt_resp.answers[0].data,
        RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::UNSPECIFIED))
    );

    // 6. Clean shutdown restores failsafe fallback DNS via DnsFailsafeGuard!
    proxy.shutdown().await;
    assert_eq!(
        mock_platform.state.lock().unwrap().restored_dns_history,
        vec![fallback_dns]
    );
}

#[test]
fn enforcement_loop_safety_invariants_install_blocker_trust_mode_rollback_and_clock_drift() {
    let policy = load_example_policy();
    let rules = load_example_rules();
    let parent_signing_key = Ed25519SigningKey::generate().expect("generate ed25519 key");

    let mut cfg = AgentConfig::default();
    cfg.machine_id = "KIDS-PC-01".to_string();
    cfg.dead_mans_switch_ack_secs = 60;
    cfg.max_clock_drift_secs = 120;
    cfg.tunnel.parent_signing_pubkey_hex = Some(hex::encode(parent_signing_key.public_key_bytes()));

    let store = AgentStore::open_in_memory(test_master_key()).expect("in-memory sqlite");
    let mock_platform = Arc::new(MockHostPlatform::new());
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            Some(&rules),
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .unwrap(),
    ));

    let mut engine = EnforcementEngine::new(
        cfg,
        store,
        Arc::clone(&mock_platform) as Arc<dyn HostPlatform>,
        policy,
        Some(rules),
        Arc::clone(&dns_state),
    )
    .expect("build enforcement engine");

    let admin_acct = make_account("S-1-5-21-100-200-300-1001", "ParentAdmin", true);
    let kid1_acct = make_account("S-1-5-21-100-200-300-1005", "kid1", false);
    let kid2_acct = make_account("S-1-5-21-100-200-300-1006", "kid2", false);
    let guest_acct = make_account("S-1-5-21-100-200-300-1099", "guest_friend", false);

    {
        let mut st = mock_platform.state.lock().unwrap();
        st.local_accounts = vec![
            admin_acct.clone(),
            kid1_acct.clone(),
            kid2_acct.clone(),
            guest_acct.clone(),
        ];
        st.active_sessions = vec![
            ActiveSession {
                session_id: 1,
                account: admin_acct.clone(),
                is_console_active: false,
                is_locked: false,
            },
            ActiveSession {
                session_id: 2,
                account: kid1_acct.clone(),
                is_console_active: true,
                is_locked: false,
            },
            ActiveSession {
                session_id: 3,
                account: kid2_acct.clone(),
                is_console_active: false,
                is_locked: false,
            },
        ];
        st.processes = vec![
            // Admin session processes — MUST NEVER be terminated!
            RunningProcess {
                pid: 1001,
                session_id: 1,
                owner_sid: Some(admin_acct.sid.clone()),
                exe_path: r"C:\Program Files\Brave\brave.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 1002,
                session_id: 1,
                owner_sid: Some(admin_acct.sid.clone()),
                exe_path: r"C:\Users\ParentAdmin\Downloads\setup.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            // Self-protection binaries — MUST NEVER be terminated even inside kid session!
            RunningProcess {
                pid: 2000,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\ProgramData\TetherGuard\guard-agent.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 2001,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\ProgramData\TetherGuard\guard-helper.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            // Kid 1 violations: unapproved browser, off-window Roblox (Mon 12:00), unsigned Downloads installer.
            RunningProcess {
                pid: 2002,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Program Files\Brave\brave.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 2003,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Users\kid1\AppData\Local\Roblox\Versions\version-1\RobloxPlayerBeta.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 2004,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Users\kid1\Downloads\free_robux_setup.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            // Kid 2 (trust_mode: true): PowerShell (hard blocked!) + Steam game (soft-warned when budget=0).
            RunningProcess {
                pid: 3001,
                session_id: 3,
                owner_sid: Some(kid2_acct.sid.clone()),
                exe_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 3002,
                session_id: 3,
                owner_sid: Some(kid2_acct.sid.clone()),
                exe_path: r"C:\Program Files (x86)\Steam\steamapps\common\Portal\portal.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
        ];
        st.file_hashes.insert(
            r"C:\Users\kid1\Downloads\free_robux_setup.exe".to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        );
    }

    // Pre-exhaust kid2's weekday budget (120m) so we can verify trust_mode soft warning on Portal.exe.
    let mon_date = LocalDate::new(2026, 12, 7).unwrap();
    let mut exhausted = BudgetState::default();
    exhausted.used_minutes = 120;
    engine
        .store()
        .save_budget_state(&kid2_acct.sid, &mon_date.to_string(), &exhausted, 120 * 60)
        .unwrap();

    // Tick 1: Monday 12:00 (inside daytime hours, outside Roblox 16:00..19:30).
    let now_dt = LocalDateTime::new(mon_date, LocalTime::new(12, 0).unwrap());
    let now_epoch = 1_765_108_800u64;
    let report = engine
        .run_enforcement_tick(now_dt, now_epoch, 5)
        .expect("run enforcement tick 1");

    // Verify automatic SID binding & Admin exemption.
    assert!(engine
        .policy()
        .profile("kid_younger")
        .unwrap()
        .bound_accounts
        .iter()
        .any(|b| b.sid == kid1_acct.sid));
    assert!(engine
        .policy()
        .profile("kid_older")
        .unwrap()
        .bound_accounts
        .iter()
        .any(|b| b.sid == kid2_acct.sid));
    // Admin MUST NEVER be bound to any profile.
    assert!(!engine
        .policy()
        .profiles
        .iter()
        .any(|p| p.bound_accounts.iter().any(|b| b.sid == admin_acct.sid)));

    // Verify exact terminated PIDs:
    // - Admin PIDs 1001, 1002 untouched
    // - Self-protection PIDs 2000, 2001 untouched
    // - Kid1 violations 2002 (brave), 2003 (off-window Roblox), 2004 (unsigned Downloads installer) KILLED
    // - Kid2 PowerShell 3001 KILLED; Portal 3002 NOT killed (trust_mode soft-warn!)
    assert!(!report.terminated_pids.contains(&1001));
    assert!(!report.terminated_pids.contains(&1002));
    assert!(!report.terminated_pids.contains(&2000));
    assert!(!report.terminated_pids.contains(&2001));
    assert!(report.terminated_pids.contains(&2002));
    assert!(report.terminated_pids.contains(&2003));
    assert!(report.terminated_pids.contains(&2004));
    assert!(report.terminated_pids.contains(&3001));
    assert!(!report.terminated_pids.contains(&3002));

    // Verify trust_mode soft warning toast & outbox event for kid2 (session 3).
    assert!(report
        .toasts_by_session
        .get(&3)
        .is_some_and(|v| !v.is_empty()));
    let outbox = engine.store().peek_outbox(50).unwrap();
    assert!(outbox.iter().any(|e| e.event_kind == "AppSoftWarn"));
    assert!(outbox
        .iter()
        .any(|e| e.event_kind == "UnassignedAccountDiscovered"
            && e.payload_json["sid"] == guest_acct.sid));

    // Now push a valid Ed25519 SignedAllowInstallsToken for kid1 + free_robux_setup.exe and re-launch PID 2005!
    let claims = AllowInstallsClaims {
        token_id: "tok-001".to_string(),
        profile_id: "kid_younger".to_string(),
        machine_id: "KIDS-PC-01".to_string(),
        issued_by: "parent".to_string(),
        issued_at_epoch: now_epoch,
        expires_at_epoch: now_epoch + 1800,
        reason: "Approved school installer".to_string(),
        allowed_sha256: Some(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ),
    };
    let signed_token = SignedAllowInstallsToken::sign(&claims, &parent_signing_key).unwrap();
    dispatch_server_command(
        &mut engine,
        GuardServerCommand::PushAllowInstallsToken {
            token: signed_token,
        },
        now_dt,
        now_epoch + 1,
    )
    .expect("push allow token");

    mock_platform
        .state
        .lock()
        .unwrap()
        .processes
        .push(RunningProcess {
            pid: 2005,
            session_id: 2,
            owner_sid: Some(kid1_acct.sid.clone()),
            exe_path: r"C:\Users\kid1\Downloads\free_robux_setup.exe".to_string(),
            is_removable_drive: false,
            ..Default::default()
        });

    let report2 = engine
        .run_enforcement_tick(now_dt, now_epoch + 5, 5)
        .expect("run tick 2 with signed install token");
    assert!(
        !report2.terminated_pids.contains(&2005),
        "Signed AllowInstallsToken must allow the matching installer"
    );

    // Tick 3: Curfew hours (Mon 21:00) -> kid1 session locked & hardware curfew applied, admin session untouched!
    let curfew_dt = LocalDateTime::new(mon_date, LocalTime::new(21, 0).unwrap());
    let report3 = engine
        .run_enforcement_tick(curfew_dt, now_epoch + 10, 5)
        .expect("run curfew tick");
    assert!(report3.locked_sessions.contains(&2));
    assert!(!report3.locked_sessions.contains(&1));
    assert!(mock_platform
        .state
        .lock()
        .unwrap()
        .hardware_actions
        .iter()
        .any(|(sid, hw)| *sid == 2 && hw.disable_mic && hw.disable_webcam && hw.mute_audio));

    // Dead-Man's Switch: push a broken policy update and fail to ACK within 60s -> automatic rollback!
    let mut bad_policy = engine.policy().clone();
    bad_policy.policy_id = "broken-unacked-rev".to_string();
    dispatch_server_command(
        &mut engine,
        GuardServerCommand::PolicyPush {
            revision_id: "rev-bad-99".to_string(),
            policy: bad_policy,
            dns_config: None,
        },
        curfew_dt,
        now_epoch + 20,
    )
    .expect("stage bad policy");
    assert_eq!(engine.policy().policy_id, "broken-unacked-rev");

    let rolled_back = engine
        .check_dead_mans_switch(now_epoch + 85)
        .expect("check dead-man switch");
    assert_eq!(rolled_back.as_deref(), Some("rev-bad-99"));
    assert_eq!(engine.policy().policy_id, "home-default-v1");

    // Clock-drift tamper detection (600s skew > 120s tolerance).
    dispatch_server_command(
        &mut engine,
        GuardServerCommand::ServerTimeSync {
            server_utc_epoch: now_epoch + 700,
        },
        curfew_dt,
        now_epoch + 100,
    )
    .expect("server time sync");

    let final_outbox = engine.store().peek_outbox(100).unwrap();
    assert!(final_outbox
        .iter()
        .any(|e| e.event_kind == "RollbackOccurred"));
    assert!(final_outbox
        .iter()
        .any(|e| e.event_kind == "ClockDriftTamper"
            && e.payload_json["severity"] == json!(Severity::High)));
}

#[tokio::test]
async fn helper_ipc_duplex_uia_alerts_offline_totp_antireplay_and_chores() {
    let mut policy = load_example_policy();
    let rules = load_example_rules();
    let kid1_sid = "S-1-5-21-100-200-300-1005";
    let kid1_acct = make_account(kid1_sid, "kid1", false);
    guard_policy::bind_discovered_account(&mut policy, &kid1_acct, "2026-12-24T12:00:00Z")
        .expect("bind kid1");

    let cfg = AgentConfig::default();
    let store = AgentStore::open_in_memory(test_master_key()).unwrap();
    let mock_platform = Arc::new(MockHostPlatform::new());
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            Some(&rules),
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .unwrap(),
    ));

    let mut engine = EnforcementEngine::new(
        cfg,
        store,
        Arc::clone(&mock_platform) as Arc<dyn HostPlatform>,
        policy,
        Some(rules),
        dns_state,
    )
    .unwrap();

    let totp_secret = OfflineTotpVerifier::generate_secret_base32().unwrap();
    let now_epoch = 1_766_500_020u64;
    let now_dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(14, 0).unwrap(),
    );
    engine
        .set_offline_totp_secret(&totp_secret, now_epoch)
        .unwrap();

    let valid_code = OfflineTotpVerifier::from_base32_secret(&totp_secret, OfflineTotpConfig::default())
        .unwrap()
        .generate_at(now_epoch)
        .unwrap();

    let shared_engine = Arc::new(Mutex::new(engine));
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);

    let peer = VerifiedIpcPeer {
        pid: 4444,
        session_id: 2,
        user_sid: kid1_sid.to_string(),
        group_sids: vec!["S-1-5-32-545".to_string()],
    };

    let handler_engine = Arc::clone(&shared_engine);
    let handler = Arc::new(move |p: VerifiedIpcPeer, msg: HelperToAgent| {
        let eng = Arc::clone(&handler_engine);
        async move {
            let mut guard = eng.lock().await;
            guard
                .handle_helper_message(p, msg, now_dt, now_epoch)
                .unwrap()
        }
    });

    let server_task = tokio::spawn(async move {
        serve_ipc_stream(server_stream, peer, handler)
            .await
            .expect("ipc server stream clean exit");
    });

    let (client_r, mut client_w) = tokio::io::split(client_stream);
    let mut client_reader = BufReader::new(client_r);

    // 1. Hello -> StatusUpdate with transparency banner required on first login.
    write_ipc_message(
        &mut client_w,
        &HelperToAgent::Hello {
            helper_version: "0.1.0".to_string(),
        },
    )
    .await
    .unwrap();
    let reply1: AgentToHelper = read_ipc_message(&mut client_reader)
        .await
        .unwrap()
        .expect("hello reply");
    match reply1 {
        AgentToHelper::StatusUpdate {
            profile_id,
            transparency_banner_required,
            ..
        } => {
            assert_eq!(profile_id.as_deref(), Some("kid_younger"));
            assert!(transparency_banner_required);
        }
        other => panic!("Expected StatusUpdate, got {:?}", other),
    }

    // 2. UIA text sample with leetspeak self-harm triggers Critical Alert + SnapshotTrigger.
    write_ipc_message(
        &mut client_w,
        &HelperToAgent::UiaTextSample {
            process_name: "msedge.exe".to_string(),
            window_title: "Chat".to_string(),
            text: "thinking about s3lf h4rm tonight".to_string(),
        },
    )
    .await
    .unwrap();
    let reply2: AgentToHelper = read_ipc_message(&mut client_reader)
        .await
        .unwrap()
        .expect("snapshot trigger");
    match reply2 {
        AgentToHelper::SnapshotTrigger { rule_id, .. } => {
            assert_eq!(rule_id, "safety_self_harm");
        }
        other => panic!("Expected SnapshotTrigger, got {:?}", other),
    }

    // 3. Offline TOTP unlock succeeds once, then replay of the exact same code is rejected!
    write_ipc_message(
        &mut client_w,
        &HelperToAgent::OfflineTotpUnlockRequest {
            code: valid_code.clone(),
            duration_minutes: 30,
        },
    )
    .await
    .unwrap();
    let reply3: AgentToHelper = read_ipc_message(&mut client_reader)
        .await
        .unwrap()
        .expect("unlock granted");
    assert!(matches!(
        reply3,
        AgentToHelper::UnlockResult { granted: true, .. }
    ));

    write_ipc_message(
        &mut client_w,
        &HelperToAgent::OfflineTotpUnlockRequest {
            code: valid_code,
            duration_minutes: 30,
        },
    )
    .await
    .unwrap();
    let reply4: AgentToHelper = read_ipc_message(&mut client_reader)
        .await
        .unwrap()
        .expect("unlock replay rejected");
    assert!(matches!(
        reply4,
        AgentToHelper::UnlockResult { granted: false, .. }
    ));

    // 4. Chore claim submits for parent approval by default (K5) without self-awarding local minutes,
    //    and rejects duplicate claims beyond max_per_day=1.
    write_ipc_message(
        &mut client_w,
        &HelperToAgent::ChoreCompletedRequest {
            chore_id: "clean_room".to_string(),
        },
    )
    .await
    .unwrap();
    let reply5: AgentToHelper = read_ipc_message(&mut client_reader)
        .await
        .unwrap()
        .expect("chore submitted");
    assert!(matches!(
        reply5,
        AgentToHelper::ChoreResult {
            granted: false,
            reward_minutes: 0,
            ..
        }
    ));

    write_ipc_message(
        &mut client_w,
        &HelperToAgent::ChoreCompletedRequest {
            chore_id: "clean_room".to_string(),
        },
    )
    .await
    .unwrap();
    let reply6: AgentToHelper = read_ipc_message(&mut client_reader)
        .await
        .unwrap()
        .expect("chore duplicate rejected");
    assert!(matches!(
        reply6,
        AgentToHelper::ChoreResult { granted: false, .. }
    ));

    drop(client_w);
    drop(client_reader);
    server_task.await.unwrap();

    // Confirm Critical Alert, OfflineTotpUnlock, OfflineTotpFailed, and ChoreSubmitted landed in SQLite outbox.
    let guard = shared_engine.lock().await;
    let outbox = guard.store().peek_outbox(50).unwrap();
    assert!(outbox.iter().any(|e| e.event_kind == "Alert"
        && e.payload_json["rule_id"] == "safety_self_harm"
        && e.payload_json["effective_severity"] == json!(Severity::Critical)));
    assert!(outbox.iter().any(|e| e.event_kind == "OfflineTotpUnlock"));
    assert!(outbox.iter().any(|e| e.event_kind == "OfflineTotpFailed"));
    assert!(outbox.iter().any(|e| e.event_kind == "ChoreSubmitted"));
    assert!(!outbox.iter().any(|e| e.event_kind == "ChoreCompleted"));
}

#[test]
fn renamed_binaries_cannot_bypass_install_blocker_app_rules_or_keyword_scan() {
    let policy = load_example_policy();
    let rules = load_example_rules();

    let mut cfg = AgentConfig::default();
    cfg.machine_id = "KIDS-PC-01".to_string();

    let store = AgentStore::open_in_memory(test_master_key()).expect("in-memory sqlite");
    let mock_platform = Arc::new(MockHostPlatform::new());
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            Some(&rules),
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .unwrap(),
    ));

    let mut engine = EnforcementEngine::new(
        cfg,
        store,
        Arc::clone(&mock_platform) as Arc<dyn HostPlatform>,
        policy,
        Some(rules),
        dns_state,
    )
    .expect("build enforcement engine");

    let kid1_acct = make_account("S-1-5-21-100-200-300-1005", "kid1", false);
    {
        let mut st = mock_platform.state.lock().unwrap();
        st.local_accounts = vec![kid1_acct.clone()];
        st.active_sessions = vec![ActiveSession {
            session_id: 2,
            account: kid1_acct.clone(),
            is_console_active: true,
            is_locked: false,
        }];
        st.processes = vec![
            // Renamed executables in Downloads and removable drive -> MUST be blocked by install blocker.
            RunningProcess {
                pid: 4001,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Users\kid1\Downloads\guard-helper.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 4002,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Users\kid1\Downloads\guard-agent.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 4003,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Users\kid1\Downloads\tether-agent.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 4004,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"E:\guard-helper.exe".to_string(),
                is_removable_drive: true,
                ..Default::default()
            },
            // Renamed executable on Desktop during Homework Mode -> MUST be blocked by app rules.
            RunningProcess {
                pid: 4005,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Users\kid1\Desktop\guard-helper.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            // Renamed executable with VPN keyword in path -> MUST be scanned by RuleSource::Process.
            RunningProcess {
                pid: 4006,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Users\kid1\Desktop\psiphon\guard-helper.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            // Legitimate self-protection binaries in Program Files / ProgramData -> MUST remain untouched.
            RunningProcess {
                pid: 5001,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Program Files\TetherGuard\guard-agent.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 5002,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\ProgramData\TetherGuard\guard-agent.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            // SYSTEM-owned tether-agent process inside kid's session_id -> MUST remain untouched.
            RunningProcess {
                pid: 5003,
                session_id: 2,
                owner_sid: Some("S-1-5-18".to_string()),
                exe_path: r"C:\ProgramData\Tether\agents\abc123\tether-agent.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
        ];
    }

    // Monday 16:00 is inside kid_younger's Homework Mode (15:30..17:00).
    let hw_dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(16, 0).unwrap(),
    );
    let now_epoch = 1_765_123_200u64;
    let report = engine
        .run_enforcement_tick(hw_dt, now_epoch, 5)
        .expect("run enforcement tick during homework mode");

    // Install-blocker targets terminate immediately; Homework Mode targets receive graceful close first.
    for pid in [4001, 4002, 4003, 4004] {
        assert!(
            report.terminated_pids.contains(&pid),
            "Renamed installer binary PID {} MUST be terminated immediately",
            pid
        );
    }
    for pid in [4005, 4006] {
        assert!(
            report.graceful_closed_pids.contains(&pid),
            "Homework Mode blocked PID {} MUST receive graceful close first",
            pid
        );
    }

    // After the 15s graceful_close_secs window expires, Homework Mode targets escalate to hard terminate.
    let report_after_grace = engine
        .run_enforcement_tick(hw_dt, now_epoch + 20, 5)
        .expect("run enforcement tick after grace window");
    for pid in [4005, 4006] {
        assert!(
            report_after_grace.terminated_pids.contains(&pid),
            "Renamed Homework Mode binary PID {} MUST be terminated after grace period",
            pid
        );
    }
    for pid in [5001, 5002, 5003] {
        assert!(
            !report.terminated_pids.contains(&pid)
                && !report.graceful_closed_pids.contains(&pid)
                && !report_after_grace.terminated_pids.contains(&pid),
            "Legitimate/SYSTEM PID {} MUST NOT be terminated",
            pid
        );
    }

    let outbox = engine.store().peek_outbox(100).unwrap();
    for pid in [4001, 4002, 4003, 4004] {
        assert!(
            outbox
                .iter()
                .any(|e| e.event_kind == "InstallBlocked" && e.payload_json["pid"] == pid),
            "Expected InstallBlocked event for PID {}",
            pid
        );
    }
    assert!(
        outbox
            .iter()
            .any(|e| e.event_kind == "AppBlocked" && e.payload_json["pid"] == 4005),
        "Expected AppBlocked event for PID 4005"
    );
    assert!(
        outbox.iter().any(|e| e.event_kind == "Alert"
            && e.payload_json["context"]["pid"] == 4006
            && e.payload_json["rule_id"] == "evasion_vpn_proxy"),
        "Expected Process keyword Alert event for PID 4006"
    );
}

#[test]
fn phase12_soft_landing_curfew_toasts_graceful_close_background_usage_pool_sync_and_snapshot_toast() {
    let mut policy = load_example_policy();
    // Ensure Roblox has `count_in_background: false` and 45m daily cap in kid_younger.
    let younger = policy.profile_mut("kid_younger").unwrap();
    for app in &mut younger.app_rules.budgeted {
        if app.name == "Roblox" {
            app.count_in_background = false;
            app.daily_cap_minutes = Some(45);
        }
    }
    let rules = load_example_rules();

    let mut cfg = AgentConfig::default();
    cfg.machine_id = "KIDS-PC-01".to_string();

    let store = AgentStore::open_in_memory(test_master_key()).expect("in-memory sqlite");
    let mock_platform = Arc::new(MockHostPlatform::new());
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            Some(&rules),
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .unwrap(),
    ));

    let mut engine = EnforcementEngine::new(
        cfg,
        store,
        Arc::clone(&mock_platform) as Arc<dyn HostPlatform>,
        policy,
        Some(rules),
        dns_state,
    )
    .expect("build enforcement engine");

    let kid1_acct = make_account("S-1-5-21-100-200-300-1005", "kid1", false);
    let mon_date = LocalDate::new(2026, 12, 7).unwrap();
    let date_str = mon_date.to_string();
    {
        let mut st = mock_platform.state.lock().unwrap();
        st.local_accounts = vec![kid1_acct.clone()];
        st.active_sessions = vec![ActiveSession {
            session_id: 2,
            account: kid1_acct.clone(),
            is_console_active: true,
            is_locked: false,
        }];
        st.processes = vec![
            RunningProcess {
                pid: 6001,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Users\kid1\AppData\Local\Roblox\Versions\v1\RobloxPlayerBeta.exe"
                    .to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
            RunningProcess {
                pid: 6002,
                session_id: 2,
                owner_sid: Some(kid1_acct.sid.clone()),
                exe_path: r"C:\Windows\System32\notepad.exe".to_string(),
                is_removable_drive: false,
                ..Default::default()
            },
        ];
    }

    // 1. count_in_background: false -> when foreground app is notepad.exe, Roblox usage MUST NOT accrue.
    let peer = VerifiedIpcPeer {
        pid: 7000,
        session_id: 2,
        user_sid: kid1_acct.sid.clone(),
        group_sids: vec!["S-1-5-32-545".to_string()],
    };
    let active_time = LocalDateTime::new(mon_date, LocalTime::new(17, 15).unwrap());
    let base_epoch = 1_765_127_700u64;
    engine
        .handle_helper_message(
            peer.clone(),
            HelperToAgent::ActivityReport {
                active_window_title: "Homework - Notepad".to_string(),
                active_process_name: "notepad.exe".to_string(),
                idle_secs: 0,
                audio_playing: false,
            },
            active_time,
            base_epoch,
        )
        .unwrap();

    engine
        .run_enforcement_tick(active_time, base_epoch, 60)
        .expect("tick with notepad foreground");
    assert_eq!(
        engine
            .store()
            .get_app_usage_minutes(&kid1_acct.sid, &date_str, "Roblox")
            .unwrap(),
        0,
        "Background Roblox must not accrue app time when count_in_background is false"
    );

    // Switch foreground to RobloxPlayerBeta.exe -> 120s tick accrues 2 minutes + pending pool delta!
    engine
        .handle_helper_message(
            peer.clone(),
            HelperToAgent::ActivityReport {
                active_window_title: "Roblox".to_string(),
                active_process_name: "RobloxPlayerBeta.exe".to_string(),
                idle_secs: 0,
                audio_playing: true,
            },
            active_time,
            base_epoch + 60,
        )
        .unwrap();
    engine
        .run_enforcement_tick(active_time, base_epoch + 60, 120)
        .expect("tick with roblox foreground");
    assert_eq!(
        engine
            .store()
            .get_app_usage_minutes(&kid1_acct.sid, &date_str, "Roblox")
            .unwrap(),
        2,
        "Foreground Roblox must accrue app usage"
    );

    // Verify drain_usage_delta_reports returns pending UsageDeltaReport with active + app deltas.
    let deltas = engine
        .drain_usage_delta_reports()
        .expect("drain deltas");
    assert_eq!(deltas.len(), 1);
    match &deltas[0] {
        guard_policy::GuardAgentEvent::UsageDeltaReport {
            profile_id,
            local_date,
            delta_used_seconds,
            app_usage_deltas,
            ..
        } => {
            assert_eq!(profile_id, "kid_younger");
            assert_eq!(local_date, &date_str);
            assert_eq!(*delta_used_seconds, 180);
            assert_eq!(app_usage_deltas.get("Roblox").copied(), Some(120));
        }
        other => panic!("Expected UsageDeltaReport, got {:?}", other),
    }

    // 2. Per-app cap soft landing: push BudgetPoolSync showing 45m (2700s) Roblox usage ->
    //    first tick sends graceful_close (`request_graceful_close`), NOT terminate_process;
    //    tick during grace window still waits; tick after 15s escalates to terminate_process.
    let mut pooled_apps = std::collections::BTreeMap::new();
    pooled_apps.insert("Roblox".to_string(), 45 * 60);
    dispatch_server_command(
        &mut engine,
        GuardServerCommand::BudgetPoolSync {
            profile_id: "kid_younger".to_string(),
            local_date: date_str.clone(),
            pooled_used_seconds: 45 * 60,
            banked_minutes: 0,
            chore_bonus_minutes: 0,
            parent_bonus_minutes: 0,
            lease_seconds: 600,
            lease_expires_at_epoch: base_epoch + 700,
            pooled_app_used_seconds: pooled_apps,
        },
        active_time,
        base_epoch + 100,
    )
    .expect("apply budget pool sync");

    let cap_tick1 = engine
        .run_enforcement_tick(active_time, base_epoch + 105, 5)
        .expect("cap tick 1");
    assert!(cap_tick1.graceful_closed_pids.contains(&6001));
    assert!(!cap_tick1.terminated_pids.contains(&6001));
    assert!(mock_platform
        .state
        .lock()
        .unwrap()
        .graceful_closed_pids
        .contains(&6001));

    // Mid-grace-window tick (+10s < 15s): still not hard-terminated.
    let cap_tick2 = engine
        .run_enforcement_tick(active_time, base_epoch + 115, 5)
        .expect("cap tick 2 inside grace");
    assert!(!cap_tick2.terminated_pids.contains(&6001));

    // Post-grace-window tick (+20s >= 15s): escalates to hard terminate!
    let cap_tick3 = engine
        .run_enforcement_tick(active_time, base_epoch + 125, 5)
        .expect("cap tick 3 post grace");
    assert!(cap_tick3.terminated_pids.contains(&6001));

    // Remove terminated Roblox from mock processes, keep Notepad open.
    mock_platform
        .state
        .lock()
        .unwrap()
        .processes
        .retain(|p| p.pid != 6001);

    // 3. Pre-curfew countdown toast: weekday bedtime for kid_younger is 20:00.
    //    At 19:45 (15m before curfew), a pre-curfew countdown toast fires once (no duplicate on next tick).
    let pre_curfew_dt = LocalDateTime::new(mon_date, LocalTime::new(19, 45).unwrap());
    let curfew_warn_tick1 = engine
        .run_enforcement_tick(pre_curfew_dt, base_epoch + 200, 5)
        .expect("pre-curfew tick 1");
    let toasts1 = curfew_warn_tick1
        .toasts_by_session
        .get(&2)
        .cloned()
        .unwrap_or_default();
    assert!(
        toasts1.iter().any(|t| matches!(
            t,
            AgentToHelper::ToastNotification { title, body, .. }
                if title == "Curfew Approaching" && body.contains("15 minute")
        )),
        "Expected pre-curfew countdown toast at 19:45, got {:?}",
        toasts1
    );
    let curfew_warn_tick2 = engine
        .run_enforcement_tick(pre_curfew_dt, base_epoch + 205, 5)
        .expect("pre-curfew tick 2");
    let toasts2 = curfew_warn_tick2
        .toasts_by_session
        .get(&2)
        .cloned()
        .unwrap_or_default();
    assert!(
        !toasts2.iter().any(|t| matches!(
            t,
            AgentToHelper::ToastNotification { title, .. } if title == "Curfew Approaching"
        )),
        "Pre-curfew toast must not fire duplicate notifications for the same threshold"
    );

    // 4. Daily budget exhaustion soft-landing: exhaust weekday_minutes (90m) ->
    //    locks session 2 & enqueues BudgetExpired WITHOUT killing open Notepad (PID 6002)!
    dispatch_server_command(
        &mut engine,
        GuardServerCommand::BudgetPoolSync {
            profile_id: "kid_younger".to_string(),
            local_date: date_str.clone(),
            pooled_used_seconds: 90 * 60,
            banked_minutes: 0,
            chore_bonus_minutes: 0,
            parent_bonus_minutes: 0,
            lease_seconds: 0,
            lease_expires_at_epoch: base_epoch + 900,
            pooled_app_used_seconds: std::collections::BTreeMap::new(),
        },
        active_time,
        base_epoch + 300,
    )
    .expect("exhaust daily budget via pool sync");

    let exhausted_tick = engine
        .run_enforcement_tick(active_time, base_epoch + 305, 5)
        .expect("budget exhausted tick");
    assert!(
        exhausted_tick.locked_sessions.contains(&2),
        "Soft-landing must lock session 2 on daily budget exhaustion"
    );
    assert!(
        !exhausted_tick.terminated_pids.contains(&6002),
        "Soft-landing must preserve open user apps (Notepad) when locking session"
    );
    assert!(engine
        .store()
        .peek_outbox(100)
        .unwrap()
        .iter()
        .any(|e| e.event_kind == "BudgetExpired"));

    // 5. Parent RequestSnapshot emits kid-visible transparency toast alongside SnapshotTrigger!
    dispatch_server_command(
        &mut engine,
        GuardServerCommand::RequestSnapshot {
            profile_id: "kid_younger".to_string(),
            reason: "Safety check".to_string(),
        },
        active_time,
        base_epoch + 310,
    )
    .expect("request snapshot");
    let replies = engine
        .handle_helper_message(peer, HelperToAgent::StatusRequest, active_time, base_epoch + 311)
        .unwrap();
    assert!(
        replies.iter().any(|r| matches!(
            r,
            AgentToHelper::ToastNotification { title, .. } if title == "Parent Safety Check"
        )),
        "RequestSnapshot must deliver kid-visible transparency toast, got {:?}",
        replies
    );
    assert!(
        replies
            .iter()
            .any(|r| matches!(r, AgentToHelper::SnapshotTrigger { .. })),
        "RequestSnapshot must also deliver SnapshotTrigger"
    );
}

#[test]
fn phase13_downloads_quarantine_vpn_safe_mode_gap_and_vm_wsl_detection() {
    let mut policy = load_example_policy();
    policy.defaults.tamper_detection.allowed_vpn_interfaces = vec!["Tailscale*".to_string()];
    policy.defaults.tamper_detection.heartbeat_gap_alert_secs = 600;
    policy.defaults.tamper_detection.block_unauthorized_vm_wsl = false;
    let rules = load_example_rules();

    let parent_signing_key = Ed25519SigningKey::generate().expect("generate ed25519 key");
    let mut cfg = AgentConfig::default();
    cfg.machine_id = "KIDS-PC-13".to_string();
    cfg.tunnel.parent_signing_pubkey_hex =
        Some(hex::encode(parent_signing_key.public_key_bytes()));

    let store = AgentStore::open_in_memory(test_master_key()).expect("in-memory sqlite");
    let mock_platform = Arc::new(MockHostPlatform::new());
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            Some(&rules),
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .unwrap(),
    ));

    let mut engine = EnforcementEngine::new(
        cfg,
        store,
        Arc::clone(&mock_platform) as Arc<dyn HostPlatform>,
        policy,
        Some(rules),
        dns_state,
    )
    .expect("build enforcement engine");

    let admin_acct = make_account("S-1-5-21-130-200-300-1001", "ParentAdmin", true);
    let kid_acct = make_account("S-1-5-21-130-200-300-1005", "kid1", false);
    let mon_date = LocalDate::new(2026, 12, 7).unwrap();
    let tick_dt = LocalDateTime::new(mon_date, LocalTime::new(14, 0).unwrap());
    let base_epoch = 1_765_200_000u64;

    let dl_installer = r"C:\Users\kid1\Downloads\cool_mod_setup.exe".to_string();
    let dl_hash = "1111111111111111111111111111111111111111111111111111111111111111".to_string();

    // 1. Admin-only session with an active WireGuard VPN & WSL process MUST NOT fire VPN or VM/WSL alerts!
    {
        let mut st = mock_platform.state.lock().unwrap();
        st.local_accounts = vec![admin_acct.clone(), kid_acct.clone()];
        st.active_sessions = vec![ActiveSession {
            session_id: 1,
            account: admin_acct.clone(),
            is_console_active: true,
            is_locked: false,
        }];
        st.boot_info = guard_agent::HostBootInfo {
            safe_mode: false,
            safe_mode_detail: None,
            uptime_secs: 1000,
        };
        st.network_interfaces = vec![
            guard_agent::NetworkInterfaceInfo {
                name: "Ethernet".to_string(),
                description: "Realtek PCIe".to_string(),
                is_up: true,
                is_vpn_or_tunnel: false,
            },
            guard_agent::NetworkInterfaceInfo {
                name: "wg0".to_string(),
                description: "WireGuard Tunnel".to_string(),
                is_up: true,
                is_vpn_or_tunnel: true,
            },
        ];
        st.processes = vec![RunningProcess {
            pid: 9001,
            session_id: 1,
            owner_sid: Some(admin_acct.sid.clone()),
            exe_path: r"C:\Windows\System32\wsl.exe".to_string(),
            ..Default::default()
        }];
    }
    engine
        .run_enforcement_tick(tick_dt, base_epoch, 5)
        .expect("admin tick");
    let admin_outbox = engine.store().peek_outbox(50).unwrap();
    assert!(
        !admin_outbox
            .iter()
            .any(|e| e.event_kind == "VpnInterfaceDetected" || e.event_kind == "VmWslEvasion"),
        "Admin-only session must NEVER trigger VPN or VM/WSL tamper alerts"
    );

    // 2. Normal powered-off overnight sleep (uptime resets from 1000 -> 120 across 12h gap) MUST NOT fire UnexplainedAgentGap!
    mock_platform.state.lock().unwrap().boot_info.uptime_secs = 120;
    engine
        .run_enforcement_tick(tick_dt, base_epoch + 43_200, 5)
        .expect("post-reboot tick");
    assert!(
        !engine
            .store()
            .peek_outbox(50)
            .unwrap()
            .iter()
            .any(|e| e.event_kind == "UnexplainedAgentGap"),
        "Normal reboot/power-off must not trigger UnexplainedAgentGap"
    );

    // 3. Switch to active kid session with:
    //    - Safe Mode boot detected
    //    - Unexplained 900s gap while uptime stayed running (120 -> 1020)
    //    - Allowlisted Tailscale0 (ignored) + unauthorized NordLynx VPN (alerted!)
    //    - WSL process in kid session (alerted, NOT killed because block_unauthorized_vm_wsl=false)
    //    - Newly downloaded unsigned executable in kid Downloads (quarantined with SHA-256 + size + toast!)
    {
        let mut st = mock_platform.state.lock().unwrap();
        st.active_sessions = vec![ActiveSession {
            session_id: 2,
            account: kid_acct.clone(),
            is_console_active: true,
            is_locked: false,
        }];
        st.boot_info = guard_agent::HostBootInfo {
            safe_mode: true,
            safe_mode_detail: Some("Windows Safe Mode with Networking".to_string()),
            uptime_secs: 1020,
        };
        st.network_interfaces = vec![
            guard_agent::NetworkInterfaceInfo {
                name: "Tailscale".to_string(),
                description: "Tailscale Tunnel".to_string(),
                is_up: true,
                is_vpn_or_tunnel: true,
            },
            guard_agent::NetworkInterfaceInfo {
                name: "NordLynx".to_string(),
                description: "NordLynx Tunnel".to_string(),
                is_up: true,
                is_vpn_or_tunnel: true,
            },
        ];
        st.processes = vec![RunningProcess {
            pid: 9101,
            session_id: 2,
            owner_sid: Some(kid_acct.sid.clone()),
            exe_path: r"C:\Windows\System32\wsl.exe".to_string(),
            ..Default::default()
        }];
        st.user_downloads.insert(
            kid_acct.sid.clone(),
            vec![guard_agent::DownloadedFileInfo {
                path: dl_installer.clone(),
                file_name: "cool_mod_setup.exe".to_string(),
                size_bytes: 2_450_000,
                modified_epoch: base_epoch + 44_000,
            }],
        );
        st.file_hashes.insert(dl_installer.clone(), dl_hash.clone());
        st.file_sizes.insert(dl_installer.clone(), 2_450_000);
    }

    let report = engine
        .run_enforcement_tick(tick_dt, base_epoch + 44_100, 5)
        .expect("kid tamper & quarantine tick");

    // WSL was alert-only by default (not terminated).
    assert!(!report.terminated_pids.contains(&9101));
    // Kid received "Download Held for Parent Approval" toast.
    assert!(report.toasts_by_session.get(&2).is_some_and(|toasts| {
        toasts.iter().any(|t| matches!(
            t,
            AgentToHelper::ToastNotification { title, .. }
                if title == "Download Held for Parent Approval"
        ))
    }));

    let outbox = engine.store().peek_outbox(100).unwrap();
    assert!(outbox.iter().any(|e| e.event_kind == "SafeModeBoot"));
    assert!(outbox.iter().any(|e| e.event_kind == "UnexplainedAgentGap"));
    assert!(
        outbox.iter().any(|e| e.event_kind == "VpnInterfaceDetected"
            && e.payload_json["interface_name"] == "NordLynx"),
        "Unauthorized NordLynx VPN must trigger VpnInterfaceDetected"
    );
    assert!(
        !outbox.iter().any(|e| e.event_kind == "VpnInterfaceDetected"
            && e.payload_json["interface_name"] == "Tailscale"),
        "Allowlisted Tailscale VPN must not alert"
    );
    assert!(outbox.iter().any(|e| e.event_kind == "VmWslEvasion"
        && e.payload_json["process_name"] == "wsl.exe"
        && e.payload_json["terminated"] == false));
    assert!(outbox.iter().any(|e| e.event_kind == "InstallBlocked"
        && e.payload_json["file_name"] == "cool_mod_setup.exe"
        && e.payload_json["sha256"] == dl_hash
        && e.payload_json["file_size_bytes"] == 2_450_000
        && e.payload_json["quarantine_scope"] == "single_sha256"
        && e.payload_json["source"] == "downloads_quarantine"));

    // Running another tick MUST deduplicate the same quarantined download (still only 1 InstallBlocked).
    let install_count_before = outbox
        .iter()
        .filter(|e| e.event_kind == "InstallBlocked")
        .count();
    engine
        .run_enforcement_tick(tick_dt, base_epoch + 44_105, 5)
        .expect("dedup tick");
    let install_count_after = engine
        .store()
        .peek_outbox(100)
        .unwrap()
        .iter()
        .filter(|e| e.event_kind == "InstallBlocked")
        .count();
    assert_eq!(install_count_before, install_count_after);
}

#[tokio::test]
async fn machine_overrides_tailor_apps_and_dns_per_client() {
    let dir = std::env::temp_dir().join(format!(
        "tetherguard-machine-ov-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let mut policy = load_example_policy();
    let rules = load_example_rules();

    let mut ov = guard_policy::MachinePolicyOverride::default();
    ov.extra_blocked_apps.push(guard_policy::AppRule {
        name: "Notepad Blocked On Laptop".to_string(),
        path_glob: "*\\notepad.exe".to_string(),
        cmdline_glob: None,
        parent_path_glob: None,
    });
    ov.extra_blocked_domains.push("example-game.com".to_string());
    ov.dns_service_overrides.insert("youtube".to_string(), false);
    policy
        .profile_mut("kid_younger")
        .unwrap()
        .machine_overrides
        .insert("SCHOOL-LAPTOP".to_string(), ov);
    policy.validate().expect("valid policy with override");

    let mut cfg = AgentConfig::default();
    cfg.machine_id = "school-laptop".to_string(); // case-insensitive match
    cfg.data_dir = dir.clone();
    cfg.dns_proxy.configure_host_adapters = false;
    cfg.tunnel.parent_signing_pubkey_hex = None;

    let store = AgentStore::open(&cfg.sqlite_path(), test_master_key()).expect("open store");
    let mock_platform = Arc::new(MockHostPlatform::new());
    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            Some(&rules),
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .unwrap()
        .with_machine_id(cfg.machine_id.clone()),
    ));
    let mut engine = EnforcementEngine::new(
        cfg,
        store,
        Arc::clone(&mock_platform) as Arc<dyn HostPlatform>,
        policy.clone(),
        Some(rules),
        Arc::clone(&dns_state),
    )
    .expect("build engine");

    let kid1 = DiscoveredAccount {
        sid: "S-1-5-21-100-200-300-1005".to_string(),
        username: "kid1".to_string(),
        machine_id: "school-laptop".to_string(),
        is_admin: false,
        group_sids: vec!["S-1-5-32-545".to_string()],
    };
    {
        let mut st = mock_platform.state.lock().unwrap();
        st.local_accounts = vec![kid1.clone()];
        st.active_sessions = vec![ActiveSession {
            session_id: 2,
            account: kid1.clone(),
            is_console_active: true,
            is_locked: false,
        }];
        st.processes = vec![RunningProcess {
            pid: 7777,
            session_id: 2,
            owner_sid: Some(kid1.sid.clone()),
            exe_path: r"C:\Windows\System32\notepad.exe".to_string(),
            is_removable_drive: false,
            ..Default::default()
        }];
    }

    let dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 7).unwrap(),
        LocalTime::new(17, 15).unwrap(),
    );
    let report = engine
        .run_enforcement_tick(dt, 1_765_127_700, 5)
        .expect("tick on school laptop");
    assert!(
        report.terminated_pids.contains(&7777),
        "expected notepad.exe terminated due to SCHOOL-LAPTOP override, got {:?}",
        report.terminated_pids
    );

    // DNS proxy check: effective profile blocks example-game.com & youtube on school-laptop,
    // while keeping them allowed on gaming-desktop.
    let eff_laptop = policy
        .effective_profile_for_machine("kid_younger", "school-laptop")
        .unwrap();
    let eff_desktop = policy
        .effective_profile_for_machine("kid_younger", "gaming-desktop")
        .unwrap();
    assert!(matches!(
        guard_policy::evaluate_dns_query(
            &policy,
            &eff_laptop,
            &guard_policy::SelfProtectionScope::default(),
            dt,
            "example-game.com"
        ),
        guard_policy::DnsDecision::Block { .. }
    ));
    assert!(matches!(
        guard_policy::evaluate_dns_query(
            &policy,
            &eff_desktop,
            &guard_policy::SelfProtectionScope::default(),
            dt,
            "example-game.com"
        ),
        guard_policy::DnsDecision::Allow { .. }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn default_windows_filtered_homework_alert_names_app_and_remote_toast() {
    let dir = std::env::temp_dir().join(format!(
        "tetherguard_parts1234_test_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = AgentConfig::default();
    cfg.machine_id = "KIDS-PC-01".to_string();
    cfg.data_dir = dir.clone();
    cfg.dns_proxy.enabled = false;

    let store = AgentStore::open(&cfg.sqlite_path(), test_master_key()).expect("store");
    let platform = Arc::new(MockHostPlatform::new());
    let mut policy = load_example_policy();
    let kid_acct = make_account("S-1-5-21-1-2-3-1055", "kid1", false);
    {
        let prof = policy.profile_mut("kid_younger").unwrap();
        prof.homework_mode.enabled_manual = true;
        prof.homework_mode.allowed_apps.clear();
        prof.app_rules.blocked.clear();
        prof.bound_accounts.push(guard_policy::BoundAccount {
            sid: kid_acct.sid.clone(),
            username: kid_acct.username.clone(),
            machine_id: kid_acct.machine_id.clone(),
            bound_at: "2026-12-27T00:00:00Z".to_string(),
            source: guard_policy::BindingSource::Manual,
        });
    }
    policy.defaults.soft_landing.graceful_close_secs = 0;
    policy.defaults.soft_landing.notify_on_parent_snapshot = true;

    {
        let mut st = platform.state.lock().unwrap();
        st.local_accounts = vec![
            kid_acct.clone(),
            make_account("S-1-5-21-1-2-3-501", "Guest", false),
            make_account("S-1-5-21-1-2-3-503", "DefaultAccount", false),
            make_account("S-1-5-21-1-2-3-504", "WDAGUtilityAccount", false),
            make_account("S-1-5-90-0-1", "DWM-1", false),
        ];
        st.active_sessions = vec![ActiveSession {
            session_id: 2,
            account: kid_acct.clone(),
            is_console_active: true,
            is_locked: false,
        }];
        st.processes = vec![RunningProcess {
            pid: 8888,
            session_id: 2,
            owner_sid: Some(kid_acct.sid.clone()),
            exe_path: r"C:\Games\RobloxPlayerBeta.exe".to_string(),
            is_removable_drive: false,
            ..Default::default()
        }];
    }

    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            None,
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .unwrap(),
    ));
    let mut engine = EnforcementEngine::new(cfg, store, platform, policy, None, dns_state)
        .expect("engine");

    // 1. Default Windows accounts are filtered from reported inventory.
    let inv = engine.collect_account_inventory().expect("inventory");
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].username, "kid1");

    // 2. Homework Mode AppBlocked outbox event includes exact app_name and summary.
    let dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 27).unwrap(),
        LocalTime::new(16, 0).unwrap(),
    );
    let report = engine
        .run_enforcement_tick(dt, 1_766_851_200, 5)
        .expect("tick");
    assert!(report.terminated_pids.contains(&8888));
    let outbox = engine.store().peek_outbox(50).expect("outbox");
    let app_blocked = outbox
        .iter()
        .find(|e| e.event_kind == "AppBlocked")
        .expect("AppBlocked event");
    assert_eq!(app_blocked.payload_json["app_name"], "RobloxPlayerBeta.exe");
    let summary = app_blocked.payload_json["summary"].as_str().unwrap_or("");
    assert!(
        summary.contains("RobloxPlayerBeta.exe"),
        "expected RobloxPlayerBeta.exe in AppBlocked summary, got: {}",
        summary
    );

    // 3. Remote assistance transparency toast queues cleanly on bound kid session.
    assert_eq!(engine.notify_remote_assistance_toast(true).unwrap(), 1);
    assert_eq!(engine.notify_remote_assistance_toast(false).unwrap(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase2_totp_lockout_idle_antispoof_and_chore_auto_approve() {
    let dir = std::env::temp_dir().join(format!("tetherguard_p2_sec_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let platform = Arc::new(MockHostPlatform::new());
    let kid = make_account("S-1-5-21-999-1001", "kid1", false);
    {
        let mut st = platform.state.lock().unwrap();
        st.local_accounts = vec![kid.clone()];
        st.active_sessions = vec![ActiveSession {
            session_id: 2,
            account: kid.clone(),
            is_locked: false,
            is_console_active: true,
        }];
    }

    let mut policy = load_example_policy();
    policy.profiles[0].auto_match_usernames = vec!["kid1".to_string()];
    policy.profiles[0].chores.push(guard_policy::ChoreDefinition {
        id: "auto_chore".to_string(),
        label: "Auto Approved Chore".to_string(),
        reward_minutes: 10,
        max_per_day: 1,
        auto_approve: true,
    });
    let mut cfg = AgentConfig::default();
    cfg.machine_id = "WIN-P2".to_string();
    cfg.data_dir = dir.clone();
    cfg.dns_proxy.enabled = false;
    let store = AgentStore::open(&cfg.sqlite_path(), test_master_key()).expect("store");
    let secret = OfflineTotpVerifier::generate_secret_base32().unwrap();
    store
        .save_offline_totp_secret(&secret, 1_766_851_200)
        .unwrap();
    let verifier =
        OfflineTotpVerifier::from_base32_secret(&secret, OfflineTotpConfig::default()).unwrap();

    let dns_state = Arc::new(RwLock::new(
        DnsRuntimeState::new(
            policy.clone(),
            None,
            cfg.self_protection_scope(),
            DnsSinkholeMode::ZeroIp,
        )
        .unwrap(),
    ));
    let mut engine = EnforcementEngine::new(
        cfg,
        store,
        platform,
        policy,
        None,
        dns_state,
    )
    .expect("engine");

    let peer = VerifiedIpcPeer {
        pid: 4242,
        session_id: 2,
        user_sid: kid.sid.clone(),
        group_sids: vec![],
    };
    let dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 27).unwrap(),
        LocalTime::new(16, 0).unwrap(),
    );
    let t0 = 1_766_851_200u64;

    // 1. I1: 5 consecutive failed TOTP attempts trigger 15-minute lockout and block even valid code.
    let valid_code = verifier.generate_at(t0).unwrap();
    for i in 0..5 {
        let replies = engine
            .handle_helper_message(
                peer.clone(),
                HelperToAgent::OfflineTotpUnlockRequest {
                    code: "000000".to_string(),
                    duration_minutes: 30,
                },
                dt,
                t0 + i,
            )
            .unwrap();
        assert!(matches!(
            replies.as_slice(),
            [AgentToHelper::UnlockResult { granted: false, .. }]
        ));
    }
    let outbox_before = engine.store().peek_outbox(100).unwrap().len();
    let locked_reply = engine
        .handle_helper_message(
            peer.clone(),
            HelperToAgent::OfflineTotpUnlockRequest {
                code: valid_code.clone(),
                duration_minutes: 30,
            },
            dt,
            t0 + 10,
        )
        .unwrap();
    assert!(matches!(
        locked_reply.as_slice(),
        [AgentToHelper::UnlockResult { granted: false, message, .. }] if message.contains("Too many failed")
    ));
    // Must not enqueue extra outbox rows while locked out.
    assert_eq!(engine.store().peek_outbox(100).unwrap().len(), outbox_before);

    // After 15m (900s), a fresh valid code succeeds and clears lockout.
    let fresh_code = verifier.generate_at(t0 + 905).unwrap();
    let post_lockout = engine
        .handle_helper_message(
            peer.clone(),
            HelperToAgent::OfflineTotpUnlockRequest {
                code: fresh_code,
                duration_minutes: 30,
            },
            dt,
            t0 + 905,
        )
        .unwrap();
    assert!(matches!(
        post_lockout.as_slice(),
        [AgentToHelper::UnlockResult { granted: true, .. }]
    ));

    // 2. K3: First report spoofing idle_secs=999999 must not freeze budget,
    //    and stale report (>60s) falls back to is_console_active.
    engine
        .handle_helper_message(
            peer.clone(),
            HelperToAgent::ActivityReport {
                active_window_title: "Roblox".to_string(),
                active_process_name: "RobloxPlayerBeta.exe".to_string(),
                idle_secs: 999_999,
                audio_playing: false,
            },
            dt,
            t0,
        )
        .unwrap();
    engine.run_enforcement_tick(dt, t0 + 5, 10).unwrap();
    let date_str = dt.date.to_string();
    let (_, used_secs_1) = engine.store().load_budget_state(&kid.sid, &date_str).unwrap();
    assert_eq!(used_secs_1, 10, "spoofed idle_secs=999999 must not freeze usage tracking");
    // Tick at t0+120 (stale >60s) MUST still count time (falls back to console_active=true).
    engine.run_enforcement_tick(dt, t0 + 120, 60).unwrap();
    let (b2, used_secs_2) = engine.store().load_budget_state(&kid.sid, &date_str).unwrap();
    assert_eq!(used_secs_2, 70);
    assert_eq!(b2.used_minutes, 1);

    // 3. K5: Default chore submits for approval; auto_approve=true chore grants immediately.
    let auto_reply = engine
        .handle_helper_message(
            peer,
            HelperToAgent::ChoreCompletedRequest {
                chore_id: "auto_chore".to_string(),
            },
            dt,
            t0 + 125,
        )
        .unwrap();
    assert!(matches!(
        auto_reply.as_slice(),
        [AgentToHelper::ChoreResult {
            granted: true,
            reward_minutes: 10,
            ..
        }]
    ));

    // 4. I2: Windows System32 helper produces absolute path.
    #[cfg(windows)]
    {
        let p = guard_agent::platform::windows::windows_system32_exe("netsh.exe");
        assert!(p.is_absolute());
        assert!(p
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains(r"\system32\netsh.exe"));
    }

    let _ = std::fs::remove_dir_all(&dir);
}
