use guard_policy::{
    app_rule_matches, apply_chore_reward, bind_discovered_account, compute_end_of_day_rollover,
    evaluate_app_launch, evaluate_budget, evaluate_curfew, evaluate_dns_query, evaluate_install,
    evaluate_usb_device, is_holiday, is_homework_mode_active, resolve_account, AccountResolution,
    AgentToHelper, AlertEscalationEngine, AllowInstallsClaims, AppLaunchContext, BindOutcome,
    BudgetState, BudgetedAppRule, CurfewSource, DiscoveredAccount, DnsDecision, GuardAgentEvent,
    GuardServerCommand, HelperToAgent, InstallCheckContext, LocalDate, LocalDateTime, LocalTime,
    OfflineTotpConfig, OfflineTotpVerifier, PolicyAction, PolicyDocument, PolicyError, RuleScanner,
    RuleSource, RulesDocument, SelfProtectionScope, Severity, SignedAllowInstallsToken,
    UnassignedAccountMode, UsbDecision, ADMIN_GROUP_SID,
};
use std::fs;
use std::path::PathBuf;
use tether_core::signing::Ed25519SigningKey;

fn load_example_policy() -> PolicyDocument {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("config")
        .join("policy.example.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    PolicyDocument::from_json_str(&raw).expect("policy.example.json must parse and validate")
}

fn load_example_rules() -> RulesDocument {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("config")
        .join("rules.example.toml");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    RulesDocument::from_toml_str(&raw).expect("rules.example.toml must parse and validate")
}

#[test]
fn policy_validation_enforces_admin_exemption_invariant() {
    let mut policy = load_example_policy();
    policy.defaults.exempt_admin_accounts = false;
    let err = policy.validate().unwrap_err();
    assert!(matches!(err, PolicyError::AdminExemptionDisabled));
}

#[test]
fn sid_binding_exempts_admins_and_auto_binds_standard_kids() {
    let mut policy = load_example_policy();

    // Admin account even if username collides with "kid1" MUST be exempt and refused binding.
    let admin_named_kid1 = DiscoveredAccount {
        sid: "S-1-5-21-111-222-333-1001".to_string(),
        username: "HOMEPC\\kid1".to_string(),
        machine_id: "homepc-01".to_string(),
        is_admin: false,
        group_sids: vec![ADMIN_GROUP_SID.to_string()],
    };
    assert!(matches!(
        resolve_account(&policy, &admin_named_kid1),
        AccountResolution::ExemptAdmin { .. }
    ));
    let bind_err = bind_discovered_account(&mut policy, &admin_named_kid1, "2026-12-24T12:00:00Z")
        .unwrap_err();
    assert!(matches!(
        bind_err,
        PolicyError::ExemptAccountBindingRefused { .. }
    ));

    // Standard kid1 account auto-matches and binds persistently by SID.
    let standard_kid1 = DiscoveredAccount {
        sid: "s-1-5-21-111-222-333-1005".to_string(),
        username: "HOMEPC\\Kid1".to_string(),
        machine_id: "homepc-01".to_string(),
        is_admin: false,
        group_sids: vec!["S-1-5-32-545".to_string()],
    };
    assert_eq!(
        resolve_account(&policy, &standard_kid1),
        AccountResolution::AutoMatched {
            profile_id: "kid_younger".to_string(),
            matched_username: "kid1".to_string(),
        }
    );

    let outcome =
        bind_discovered_account(&mut policy, &standard_kid1, "2026-12-24T12:00:00Z").unwrap();
    assert_eq!(
        outcome,
        BindOutcome::NewlyBound {
            profile_id: "kid_younger".to_string(),
            matched_username: "kid1".to_string(),
        }
    );

    // Even if the Windows display username is renamed later, the immutable SID stays bound!
    let renamed_kid1 = DiscoveredAccount {
        sid: "S-1-5-21-111-222-333-1005".to_string(),
        username: "HOMEPC\\TotallyRenamed".to_string(),
        machine_id: "homepc-01".to_string(),
        is_admin: false,
        group_sids: vec!["S-1-5-32-545".to_string()],
    };
    assert_eq!(
        resolve_account(&policy, &renamed_kid1),
        AccountResolution::MatchedBound {
            profile_id: "kid_younger".to_string(),
        }
    );
    assert_eq!(
        bind_discovered_account(&mut policy, &renamed_kid1, "2026-12-25T12:00:00Z").unwrap(),
        BindOutcome::AlreadyBound {
            profile_id: "kid_younger".to_string(),
        }
    );

    // Unknown standard account falls back to Unassigned(NotifyOnly).
    let guest_kid = DiscoveredAccount {
        sid: "S-1-5-21-111-222-333-1099".to_string(),
        username: "HOMEPC\\visitor".to_string(),
        machine_id: "homepc-01".to_string(),
        is_admin: false,
        group_sids: vec!["S-1-5-32-545".to_string()],
    };
    assert_eq!(
        resolve_account(&policy, &guest_kid),
        AccountResolution::Unassigned {
            mode: UnassignedAccountMode::NotifyOnly,
        }
    );
}

#[test]
fn schedules_holidays_recurrence_time_bank_and_chores_work_end_to_end() {
    let policy = load_example_policy();
    let younger = policy.profile("kid_younger").unwrap();

    // Winter Break cross-year holiday range (2026-12-21..2027-01-04).
    let dec_24 = LocalDate::parse("2026-12-24").unwrap(); // Thursday inside Winter Break
    let jan_02 = LocalDate::parse("2027-01-02").unwrap(); // Saturday inside Winter Break
    let jan_05 = LocalDate::parse("2027-01-05").unwrap(); // Tuesday after Winter Break
    assert!(is_holiday(younger, dec_24));
    assert!(is_holiday(younger, jan_02));
    assert!(!is_holiday(younger, jan_05));

    // On Dec 24 (holiday Thursday), weekend curfew (07:30..21:30) and weekend budget (150m) apply.
    let holiday_evening = LocalDateTime::new(dec_24, LocalTime::parse("21:00").unwrap());
    let holiday_curfew = evaluate_curfew(younger, holiday_evening);
    assert!(holiday_curfew.allowed);
    assert_eq!(holiday_curfew.source, CurfewSource::WeekendOrHoliday);
    assert_eq!(holiday_curfew.minutes_until_curfew, Some(30));

    // After 21:30 curfew, hardware controls activate for kid_younger.
    let after_curfew = LocalDateTime::new(dec_24, LocalTime::parse("21:45").unwrap());
    let locked = evaluate_curfew(younger, after_curfew);
    assert!(!locked.allowed);
    assert!(locked.hardware_actions.disable_mic);
    assert!(locked.hardware_actions.disable_webcam);
    assert!(locked.hardware_actions.alert_mic_after_curfew);
    assert!(locked.hardware_actions.mute_audio);

    // First Friday Movie Night: 2026-12-04 is first Friday -> allow_end 22:00 and +30 bonus minutes.
    let first_fri = LocalDate::parse("2026-12-04").unwrap();
    let movie_night = evaluate_curfew(
        younger,
        LocalDateTime::new(first_fri, LocalTime::parse("21:30").unwrap()),
    );
    assert!(movie_night.allowed);
    assert_eq!(movie_night.bonus_minutes, 30);
    assert_eq!(movie_night.allow_end, LocalTime::parse("22:00").unwrap());
    assert!(matches!(
        movie_night.source,
        CurfewSource::RecurrenceOverride { ref rule, .. } if rule == "first_friday"
    ));

    // Homework mode: Mon 16:00 is inside 15:30..17:00 for kid_younger; Fri 16:00 is not.
    let mon_hw = LocalDateTime::new(
        LocalDate::parse("2026-12-07").unwrap(),
        LocalTime::parse("16:00").unwrap(),
    );
    let fri_afternoon = LocalDateTime::new(first_fri, LocalTime::parse("16:00").unwrap());
    assert!(is_homework_mode_active(younger, mon_hw));
    assert!(!is_homework_mode_active(younger, fri_afternoon));

    // Budget evaluation + chore rewards + warning thresholds + time bank rollover cap.
    let mut state = BudgetState {
        used_minutes: 0,
        banked_minutes: 45,
        ..BudgetState::default()
    };
    let reward = apply_chore_reward(younger, &mut state, "clean_room").unwrap();
    assert_eq!(reward, 20);
    // Second completion of clean_room same day exceeds max_per_day = 1.
    assert!(apply_chore_reward(younger, &mut state, "clean_room").is_err());

    // Normal weekday (Jan 5): 60 base + 45 bank + 20 chore = 125 total.
    state.used_minutes = 112; // 13 min left -> triggers 15-min warning
    let eval = evaluate_budget(&policy.defaults, younger, jan_05, &state);
    assert_eq!(eval.total_allowance_minutes, 125);
    assert_eq!(eval.remaining_minutes, 13);
    assert_eq!(eval.newly_triggered_warnings, vec![15]);

    // End-of-day rollover cap test: unused weekday 40 min * 50% = 20 min + existing 50 bank = 70 -> capped at 60.
    let low_usage = BudgetState {
        used_minutes: 20,
        banked_minutes: 50,
        ..BudgetState::default()
    };
    assert_eq!(compute_end_of_day_rollover(younger, jan_05, &low_usage), 60);
}

#[test]
fn app_launch_install_blocker_usb_and_dns_enforce_policy_and_trust_mode() {
    let policy = load_example_policy();
    let younger = policy.profile("kid_younger").unwrap();
    let older = policy.profile("kid_older").unwrap();
    let self_protect = SelfProtectionScope::default()
        .with_exempt_domains(["guard.home.internal", "1.1.1.1.cloudflare-dns.com"]);

    let normal_weekday = LocalDate::parse("2027-01-05").unwrap(); // Tuesday (not holiday)
    let afternoon_1715 = LocalDateTime::new(normal_weekday, LocalTime::parse("17:15").unwrap());
    let afternoon_1500 = LocalDateTime::new(normal_weekday, LocalTime::parse("15:00").unwrap());

    // 1. Self-protection ALWAYS allows guard-agent.exe even after curfew with 0 budget.
    let midnight = LocalDateTime::new(normal_weekday, LocalTime::parse("02:00").unwrap());
    let agent_dec = evaluate_app_launch(
        &policy,
        younger,
        &self_protect,
        AppLaunchContext {
            exe_path: "C:\\ProgramData\\TetherGuard\\guard-agent.exe",
            cmdline: None,
            parent_exe_path: None,
            dt: midnight,
            daily_budget_remaining_mins: 0,
            app_used_minutes_today: 999,
        },
    );
    assert_eq!(agent_dec.action, PolicyAction::Allow);

    // 2. Unapproved browser (brave.exe) is hard-blocked even in trust_mode (kid_older).
    let brave_older = evaluate_app_launch(
        &policy,
        older,
        &self_protect,
        AppLaunchContext {
            exe_path: "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
            cmdline: None,
            parent_exe_path: None,
            dt: afternoon_1500,
            daily_budget_remaining_mins: 100,
            app_used_minutes_today: 0,
        },
    );
    assert_eq!(brave_older.action, PolicyAction::Block);
    assert!(!brave_older.trust_mode_softened);

    // 3. Explicitly blocked app (powershell.exe) is hard-blocked even in trust_mode (kid_older).
    let ps_older = evaluate_app_launch(
        &policy,
        older,
        &self_protect,
        AppLaunchContext {
            exe_path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmdline: None,
            parent_exe_path: None,
            dt: afternoon_1500,
            daily_budget_remaining_mins: 100,
            app_used_minutes_today: 0,
        },
    );
    assert_eq!(ps_older.action, PolicyAction::Block);

    // 4. Roblox for kid_younger: blocked outside 16:00..19:30 window (at 15:00), allowed at 17:15.
    let roblox_early = evaluate_app_launch(
        &policy,
        younger,
        &self_protect,
        AppLaunchContext {
            exe_path: "C:\\Users\\kid1\\AppData\\Local\\Roblox\\Versions\\v1\\RobloxPlayerBeta.exe",
            cmdline: None,
            parent_exe_path: None,
            dt: afternoon_1500,
            daily_budget_remaining_mins: 60,
            app_used_minutes_today: 0,
        },
    );
    assert_eq!(roblox_early.action, PolicyAction::Block);

    let roblox_ok = evaluate_app_launch(
        &policy,
        younger,
        &self_protect,
        AppLaunchContext {
            exe_path: "C:\\Users\\kid1\\AppData\\Local\\Roblox\\Versions\\v1\\RobloxPlayerBeta.exe",
            cmdline: None,
            parent_exe_path: None,
            dt: afternoon_1715,
            daily_budget_remaining_mins: 30,
            app_used_minutes_today: 10,
        },
    );
    assert_eq!(roblox_ok.action, PolicyAction::Allow);

    // 5. trust_mode softens budget exhaustion & curfew to WarnAndLog for kid_older.
    let discord_over_budget = evaluate_app_launch(
        &policy,
        older,
        &self_protect,
        AppLaunchContext {
            exe_path: "C:\\Users\\kid2\\AppData\\Local\\Discord\\app-1.0\\Discord.exe",
            cmdline: None,
            parent_exe_path: None,
            dt: LocalDateTime::new(normal_weekday, LocalTime::parse("18:00").unwrap()),
            daily_budget_remaining_mins: 0,
            app_used_minutes_today: 95,
        },
    );
    assert_eq!(discord_over_budget.action, PolicyAction::WarnAndLog);
    assert!(discord_over_budget.trust_mode_softened);

    // 6. Install blocker: unsigned exe in Downloads is blocked, Valve Corp. publisher allowed for kid_older,
    //    and Ed25519-signed AllowInstallsToken overrides block for kid_younger.
    let dl_exe = "C:\\Users\\kid1\\Downloads\\installer.exe";
    let blocked_install = evaluate_install(
        &policy,
        younger,
        &self_protect,
        InstallCheckContext {
            file_path: dl_exe,
            file_sha256: Some(&"b".repeat(64)),
            verified_publisher: None,
            from_removable_drive: false,
            now_epoch: 1_760_000_050,
            machine_id: "homepc-01",
            allow_installs_token: None,
            parent_signing_pubkey: None,
        },
    );
    assert_eq!(blocked_install.action, PolicyAction::Block);

    let valve_older = evaluate_install(
        &policy,
        older,
        &self_protect,
        InstallCheckContext {
            file_path: "C:\\Users\\kid2\\Downloads\\SteamSetup.exe",
            file_sha256: None,
            verified_publisher: Some("Valve Corp."),
            from_removable_drive: false,
            now_epoch: 1_760_000_050,
            machine_id: "homepc-01",
            allow_installs_token: None,
            parent_signing_pubkey: None,
        },
    );
    assert_eq!(valve_older.action, PolicyAction::Allow);

    let signing_key = Ed25519SigningKey::generate().unwrap();
    let pubkey = signing_key.public_key_bytes();
    let token = SignedAllowInstallsToken::sign(
        &AllowInstallsClaims {
            token_id: "allow-42".to_string(),
            profile_id: "kid_younger".to_string(),
            machine_id: "homepc-01".to_string(),
            issued_by: "parent_primary".to_string(),
            issued_at_epoch: 1_760_000_000,
            expires_at_epoch: 1_760_000_600,
            reason: "Approved school STEM tool".to_string(),
            allowed_sha256: Some("b".repeat(64)),
        },
        &signing_key,
    )
    .unwrap();

    let override_install = evaluate_install(
        &policy,
        younger,
        &self_protect,
        InstallCheckContext {
            file_path: dl_exe,
            file_sha256: Some(&"b".repeat(64)),
            verified_publisher: None,
            from_removable_drive: false,
            now_epoch: 1_760_000_050,
            machine_id: "homepc-01",
            allow_installs_token: Some(&token),
            parent_signing_pubkey: Some(&pubkey),
        },
    );
    assert_eq!(override_install.action, PolicyAction::Allow);

    // 7. USB whitelist: Family School Drive allowed for kid_younger, unknown USB blocked.
    assert!(matches!(
        evaluate_usb_device(
            younger,
            "USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA\\01",
            Some("EXAMPLE_SERIAL_0001")
        ),
        UsbDecision::Allow { ref label } if label == "Family School Drive"
    ));
    assert!(matches!(
        evaluate_usb_device(younger, "USBSTOR\\DISK&VEN_UNKNOWN", Some("9999")),
        UsbDecision::Block { .. }
    ));

    // 8. DNS evaluation:
    // - At 18:00 (outside homework mode for both kids), discord.com is blocked for kid_younger
    //   (enabled_services.discord = false) and allowed for kid_older.
    // - At 17:15 (inside kid_older's 16:00..17:30 homework mode), discord.com is blocked for kid_older too.
    // - www.google.com is rewritten to SafeSearch CNAME.
    // - During Homework Mode (Tue 16:00), wikipedia.org allowed, roblox.com blocked, guard.home.internal always exempt.
    let evening_1800 = LocalDateTime::new(normal_weekday, LocalTime::parse("18:00").unwrap());
    assert!(matches!(
        evaluate_dns_query(&policy, younger, &self_protect, evening_1800, "cdn.discord.com"),
        DnsDecision::Block { ref matched_rule, .. } if matched_rule == "service_bundle:discord"
    ));
    assert!(matches!(
        evaluate_dns_query(&policy, older, &self_protect, evening_1800, "cdn.discord.com"),
        DnsDecision::Allow { .. }
    ));
    assert!(matches!(
        evaluate_dns_query(&policy, older, &self_protect, afternoon_1715, "cdn.discord.com"),
        DnsDecision::Block { ref matched_rule, .. } if matched_rule == "homework_mode"
    ));
    assert!(matches!(
        evaluate_dns_query(&policy, younger, &self_protect, evening_1800, "www.google.com."),
        DnsDecision::RewriteCname {
            target: "forcesafesearch.google.com",
            ..
        }
    ));

    let hw_time = LocalDateTime::new(normal_weekday, LocalTime::parse("16:00").unwrap());
    assert!(matches!(
        evaluate_dns_query(&policy, younger, &self_protect, hw_time, "en.wikipedia.org"),
        DnsDecision::Allow { .. }
    ));
    assert!(matches!(
        evaluate_dns_query(&policy, younger, &self_protect, hw_time, "www.roblox.com"),
        DnsDecision::Block { ref matched_rule, .. } if matched_rule == "homework_mode"
    ));
    assert!(matches!(
        evaluate_dns_query(&policy, younger, &self_protect, hw_time, "guard.home.internal"),
        DnsDecision::Allow { .. }
    ));
}

#[test]
fn rules_example_scanner_and_sliding_window_escalation() {
    let rules_doc = load_example_rules();
    let scanner = RuleScanner::new(&rules_doc).expect("rules.example.toml compiles");

    // 1. Punctuation + zero-width obfuscated VPN search matches evasion_vpn_proxy.
    let vpn_hits = scanner.scan(RuleSource::WindowTitle, "Best f.\u{200B}r.e.e v.p.n for school");
    assert!(vpn_hits.iter().any(|m| m.rule_id == "evasion_vpn_proxy"));

    // 2. Leetspeak self-harm triggers Critical safety_self_harm.
    let harm_hits = scanner.scan(RuleSource::Uia, "thinking about s3lf h4rm");
    assert!(harm_hits
        .iter()
        .any(|m| m.rule_id == "safety_self_harm" && m.severity == Severity::Critical));

    // 3. Emoji shorthand matches slang_substances_emojis.
    let emoji_hits = scanner.scan(RuleSource::Uia, "hit up my friend 🔌🍁 tonight");
    assert!(emoji_hits
        .iter()
        .any(|m| m.rule_id == "slang_substances_emojis" && m.severity == Severity::Medium));

    // 4. Per-rule stopword suppresses "point of sale" / "pos", while "cd9" fires.
    let benign_pos = scanner.scan(RuleSource::Uia, "learning point of sale pos math");
    assert!(benign_pos.is_empty());

    let cd9_hits = scanner.scan(RuleSource::Uia, "yo cd9 quick close tab");
    assert!(cd9_hits
        .iter()
        .any(|m| m.rule_id == "slang_parent_alert_codes" && m.severity == Severity::Low));

    // 5. Global educational allowlist suppresses benign Wikipedia articles.
    let wiki_hits = scanner.scan(RuleSource::WindowTitle, "Wikipedia - Proxy server and free vpn");
    assert!(wiki_hits.is_empty());

    // 6. Sliding-window escalation: Low (10) + Medium (25) + late-night mic bonus (35) = 70 >= 50 -> escalated to High!
    let mut engine = AlertEscalationEngine::new(rules_doc.escalation.clone());
    let alerts1 = engine.evaluate_matches("S-1-5-21-kid1", 1_000, cd9_hits.clone(), false);
    assert_eq!(alerts1.len(), 1);
    assert_eq!(alerts1[0].effective_severity, Severity::Low);
    assert!(!alerts1[0].escalated);

    // Same rule within cooldown (900s) is suppressed.
    let alerts_cd = engine.evaluate_matches("S-1-5-21-kid1", 1_060, cd9_hits, false);
    assert!(alerts_cd.is_empty());

    // Medium alert 2 minutes later with late-night mic active pushes score to 10 + 25 + 35 = 70 >= 50 -> High!
    let alerts2 = engine.evaluate_matches("S-1-5-21-kid1", 1_120, emoji_hits, true);
    assert_eq!(alerts2.len(), 1);
    assert_eq!(alerts2[0].base_severity, Severity::Medium);
    assert_eq!(alerts2[0].effective_severity, Severity::High);
    assert!(alerts2[0].escalated);
    assert!(alerts2[0].trigger_snapshot);
    assert_eq!(alerts2[0].window_score, 70);
}

#[test]
fn offline_totp_parent_unlock_end_to_end() {
    let secret = OfflineTotpVerifier::generate_secret_base32().unwrap();
    let mut verifier =
        OfflineTotpVerifier::from_base32_secret(&secret, OfflineTotpConfig::default()).unwrap();

    let epoch = 1_766_580_000u64;
    let code = verifier.generate_at(epoch).unwrap();
    assert!(verifier.verify_at(&code, epoch).unwrap());
    // Replaying the same code fails.
    assert!(!verifier.verify_at(&code, epoch).unwrap());
    // Next 30s window succeeds.
    let next_code = verifier.generate_at(epoch + 30).unwrap();
    assert!(verifier.verify_at(&next_code, epoch + 30).unwrap());
}

#[test]
fn phase12_cmdline_and_parent_glob_matching_soft_landing_defaults_and_proto_roundtrip() {
    // 1. Existing policy.example.json deserializes with default SoftLandingConfig.
    let mut policy = load_example_policy();
    assert!(policy.defaults.soft_landing.lock_session_on_budget_exhausted);
    assert_eq!(
        policy.defaults.soft_landing.curfew_warning_thresholds_mins,
        vec![15, 5, 1]
    );
    assert_eq!(policy.defaults.soft_landing.graceful_close_secs, 15);
    assert!(policy.defaults.soft_landing.notify_on_parent_snapshot);

    // 2. cmdline_glob distinguishes Minecraft (`javaw.exe` + `*minecraft*`) from generic Java IDE.
    let mc_rule = BudgetedAppRule {
        name: "Minecraft Java".to_string(),
        path_glob: "javaw.exe".to_string(),
        cmdline_glob: Some("*minecraft*".to_string()),
        parent_path_glob: None,
        daily_cap_minutes: Some(30),
        allowed_window: None,
        count_in_background: false,
    };
    assert!(app_rule_matches(
        &mc_rule.path_glob,
        mc_rule.cmdline_glob.as_deref(),
        mc_rule.parent_path_glob.as_deref(),
        r"C:\Program Files\Java\bin\javaw.exe",
        Some(r"javaw.exe -Xmx2G -Dminecraft.launcher.brand=minecraft-launcher net.minecraft.client.main.Main"),
        Some(r"C:\Program Files\Minecraft Launcher\MinecraftLauncher.exe"),
    ));
    assert!(!app_rule_matches(
        &mc_rule.path_glob,
        mc_rule.cmdline_glob.as_deref(),
        mc_rule.parent_path_glob.as_deref(),
        r"C:\Program Files\Java\bin\javaw.exe",
        Some(r"javaw.exe -jar C:\School\BlueJ\bluej.jar"),
        Some(r"C:\School\BlueJ\bluej.exe"),
    ));

    // 3. parent_path_glob matches child processes launched by Steam while ignoring standalone launches.
    let steam_child_rule = BudgetedAppRule {
        name: "Steam Games".to_string(),
        path_glob: "*.exe".to_string(),
        cmdline_glob: None,
        parent_path_glob: Some("*\\Steam\\steam.exe".to_string()),
        daily_cap_minutes: Some(45),
        allowed_window: None,
        count_in_background: false,
    };
    policy.profiles[0].app_rules.budgeted.push(mc_rule);
    policy.profiles[0].app_rules.budgeted.push(steam_child_rule);

    let self_protect = SelfProtectionScope::default();
    let younger = policy.profile("kid_younger").unwrap();
    let dt = LocalDateTime::new(
        LocalDate::new(2026, 12, 8).unwrap(),
        LocalTime::new(14, 0).unwrap(),
    );

    // Steam child exceeding 45m cap -> blocked with budgeted_cap:Steam Games.
    let steam_over_cap = evaluate_app_launch(
        &policy,
        younger,
        &self_protect,
        AppLaunchContext {
            exe_path: r"C:\Games\IndieGame\game.exe",
            cmdline: Some("game.exe"),
            parent_exe_path: Some(r"C:\Program Files (x86)\Steam\steam.exe"),
            dt,
            daily_budget_remaining_mins: 60,
            app_used_minutes_today: 45,
        },
    );
    assert_eq!(steam_over_cap.action, PolicyAction::Block);
    assert_eq!(
        steam_over_cap.matched_rule.as_deref(),
        Some("budgeted_cap:Steam Games")
    );

    // Same exe launched directly (not by Steam) is NOT matched by the Steam parent rule.
    let standalone_ok = evaluate_app_launch(
        &policy,
        younger,
        &self_protect,
        AppLaunchContext {
            exe_path: r"C:\Games\IndieGame\game.exe",
            cmdline: Some("game.exe"),
            parent_exe_path: Some(r"C:\Windows\explorer.exe"),
            dt,
            daily_budget_remaining_mins: 60,
            app_used_minutes_today: 45,
        },
    );
    assert_eq!(standalone_ok.action, PolicyAction::Allow);

    // 4. Round-trip serialization for new Phase 12 tunnel & IPC protocol variants.
    let mut app_deltas = std::collections::BTreeMap::new();
    app_deltas.insert("Roblox".to_string(), 120u64);
    let delta_ev = GuardAgentEvent::UsageDeltaReport {
        report_id: "rep-123".to_string(),
        machine_id: "KIDS-PC-01".to_string(),
        profile_id: "kid_younger".to_string(),
        os_user_id: "S-1-5-21-1-2-3-1005".to_string(),
        local_date: "2026-12-08".to_string(),
        delta_used_seconds: 180,
        app_usage_deltas: app_deltas.clone(),
    };
    let roundtrip_ev: GuardAgentEvent =
        serde_json::from_str(&serde_json::to_string(&delta_ev).unwrap()).unwrap();
    assert!(matches!(
        roundtrip_ev,
        GuardAgentEvent::UsageDeltaReport {
            delta_used_seconds: 180,
            ..
        }
    ));

    let sync_cmd = GuardServerCommand::BudgetPoolSync {
        profile_id: "kid_younger".to_string(),
        local_date: "2026-12-08".to_string(),
        pooled_used_seconds: 600,
        banked_minutes: 15,
        chore_bonus_minutes: 20,
        parent_bonus_minutes: 30,
        lease_seconds: 600,
        lease_expires_at_epoch: 1_765_100_600,
        pooled_app_used_seconds: app_deltas,
    };
    let roundtrip_cmd: GuardServerCommand =
        serde_json::from_str(&serde_json::to_string(&sync_cmd).unwrap()).unwrap();
    assert!(matches!(
        roundtrip_cmd,
        GuardServerCommand::BudgetPoolSync {
            pooled_used_seconds: 600,
            parent_bonus_minutes: 30,
            ..
        }
    ));

    let bonus_ipc = HelperToAgent::BonusTimeRequest {
        requested_minutes: 30,
        reason: "Finishing math project".to_string(),
    };
    assert_eq!(
        serde_json::from_str::<HelperToAgent>(&serde_json::to_string(&bonus_ipc).unwrap()).unwrap(),
        bonus_ipc
    );

    let flag_ipc = HelperToAgent::FlagToParent {
        note: "Pop-up looked suspicious".to_string(),
        jpeg_base64: Some("abc123".to_string()),
        width: 800,
        height: 600,
    };
    assert_eq!(
        serde_json::from_str::<HelperToAgent>(&serde_json::to_string(&flag_ipc).unwrap()).unwrap(),
        flag_ipc
    );

    let res_ipc = AgentToHelper::RequestResult {
        ok: true,
        message: "Sent to parent".to_string(),
    };
    assert_eq!(
        serde_json::from_str::<AgentToHelper>(&serde_json::to_string(&res_ipc).unwrap()).unwrap(),
        res_ipc
    );
}

#[test]
fn phase13_tamper_detection_and_quarantine_defaults_and_text_glob_matching() {
    let policy = load_example_policy();
    // Existing policy.example.json deserializes cleanly with default TamperDetectionConfig & quarantine fields.
    assert!(policy.defaults.tamper_detection.enabled);
    assert!(policy.defaults.tamper_detection.detect_vpn_interfaces);
    assert!(policy.defaults.tamper_detection.allowed_vpn_interfaces.is_empty());
    assert!(policy.defaults.tamper_detection.detect_boot_and_sleep_gaps);
    assert_eq!(policy.defaults.tamper_detection.heartbeat_gap_alert_secs, 900);
    assert!(policy.defaults.tamper_detection.detect_vm_and_wsl_processes);
    assert!(!policy.defaults.tamper_detection.block_unauthorized_vm_wsl);

    assert!(policy.defaults.install_blocker.watch_downloads_quarantine);
    assert!(policy
        .defaults
        .install_blocker
        .quarantine_extensions
        .iter()
        .any(|e| e == ".exe"));
    assert!(policy
        .defaults
        .install_blocker
        .quarantine_extensions
        .iter()
        .any(|e| e == ".msi"));
    assert!(policy
        .defaults
        .install_blocker
        .quarantine_extensions
        .iter()
        .any(|e| e == ".appimage"));

    // Case-insensitive wildcard matching for VPN interface allowlists.
    assert!(guard_policy::text_glob_matches("Tailscale*", "tailscale0"));
    assert!(guard_policy::text_glob_matches("*wireguard*", "WireGuard Tunnel"));
    assert!(!guard_policy::text_glob_matches("Tailscale*", "NordLynx"));
}

#[test]
fn phase14_age_tiered_presets_validate_and_preserve_bound_accounts_into_trust_mode() {
    let presets = guard_policy::list_age_presets();
    assert_eq!(presets.len(), 4);
    assert_eq!(presets[0].id, "ages_6_9");
    assert!(!presets[0].trust_mode);
    assert_eq!(presets[3].id, "ages_16_plus_trust");
    assert!(presets[3].trust_mode);

    // Every preset builds a profile that passes full PolicyDocument validation.
    let base_policy = load_example_policy();
    for preset in &presets {
        let mut doc = base_policy.clone();
        let prof = guard_policy::build_profile_from_preset(
            &preset.id,
            &format!("kid_{}", preset.id),
            &preset.label,
            vec!["kid_test".to_string()],
        )
        .expect("build profile from preset");
        doc.profiles.push(prof);
        doc.validate()
            .unwrap_or_else(|e| panic!("Preset '{}' failed PolicyDocument::validate(): {}", preset.id, e));
    }

    // Applying ages_16_plus_trust to an existing bound profile preserves bound_accounts & auto_match_usernames.
    let mut doc = load_example_policy();
    let original_bounds = doc.profile("kid_younger").unwrap().bound_accounts.clone();
    let original_autos = doc.profile("kid_younger").unwrap().auto_match_usernames.clone();
    assert!(!original_bounds.is_empty());

    guard_policy::apply_preset_to_profile(
        doc.profile_mut("kid_younger").unwrap(),
        "ages_16_plus_trust",
    )
    .expect("apply trust preset");
    doc.validate().expect("policy remains valid");

    let updated = doc.profile("kid_younger").unwrap();
    assert!(updated.trust_mode);
    assert_eq!(updated.budgets.weekday_minutes, 180);
    assert_eq!(updated.bound_accounts, original_bounds);
    assert_eq!(updated.auto_match_usernames, original_autos);
    assert!(doc.defaults.exempt_admin_accounts);

    // Unknown preset returns a clean validation error.
    assert!(guard_policy::build_profile_from_preset("ages_unknown", "k", "K", vec![]).is_err());
}
