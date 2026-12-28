use crate::error::PolicyError;
use crate::schema::{
    AppRule, AppRulesConfig, BudgetConfig, BudgetedAppRule, ChoreDefinition, CurfewConfig,
    CurfewWindow, HardwareControlsConfig, HomeworkModeConfig, HomeworkSchedule, InstallWhitelist,
    KidProfile, ProfileDnsConfig, TimeBankConfig, TimeRange,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Metadata summarizing a built-in age-tiered starter policy preset.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgePresetSummary {
    pub id: String,
    pub label: String,
    pub age_range: String,
    pub summary: String,
    pub weekday_minutes: u32,
    pub weekend_minutes: u32,
    pub weekday_curfew: String,
    pub weekend_curfew: String,
    pub trust_mode: bool,
    pub next_step_hint: String,
}

/// Return all 4 built-in age-tiered starter presets ordered from youngest to Trust Mode.
pub fn list_age_presets() -> Vec<AgePresetSummary> {
    vec![
        AgePresetSummary {
            id: "ages_6_9".to_string(),
            label: "Ages 6–9 — Guided Discovery".to_string(),
            age_range: "6–9".to_string(),
            summary: "Strict SafeSearch, short weekday sessions, early bedtime curfew, Homework Mode allowlist, Discord/TikTok blocked, and 30m game caps.".to_string(),
            weekday_minutes: 60,
            weekend_minutes: 90,
            weekday_curfew: "07:30..19:30".to_string(),
            weekend_curfew: "07:30..20:30".to_string(),
            trust_mode: false,
            next_step_hint: "Graduate to Ages 10–12 when ready for longer weekend budgets and collaborative school tools.".to_string(),
        },
        AgePresetSummary {
            id: "ages_10_12".to_string(),
            label: "Ages 10–12 — Balanced Independence".to_string(),
            age_range: "10–12".to_string(),
            summary: "90m weekday / 150m weekend budget with Time Bank rollover, Homework Mode, SafeSearch enforced, TikTok blocked, and 60m game caps.".to_string(),
            weekday_minutes: 90,
            weekend_minutes: 150,
            weekday_curfew: "07:00..20:30".to_string(),
            weekend_curfew: "07:30..21:30".to_string(),
            trust_mode: false,
            next_step_hint: "Graduate to Ages 13–15 when ready for supervised Discord/Steam access and later evening hours.".to_string(),
        },
        AgePresetSummary {
            id: "ages_13_15".to_string(),
            label: "Ages 13–15 — Teen Guardrails".to_string(),
            age_range: "13–15".to_string(),
            summary: "2h weekday / 3.5h weekend budget with 75% Time Bank rollover, Discord & Steam allowed with healthy caps, later curfews, and Homework Mode.".to_string(),
            weekday_minutes: 120,
            weekend_minutes: 210,
            weekday_curfew: "07:00..22:00".to_string(),
            weekend_curfew: "07:30..23:00".to_string(),
            trust_mode: false,
            next_step_hint: "Graduate to Ages 16+ Trust Mode once consistent self-regulation is established.".to_string(),
        },
        AgePresetSummary {
            id: "ages_16_plus_trust".to_string(),
            label: "Ages 16+ — Trust Mode".to_string(),
            age_range: "16+".to_string(),
            summary: "Trust Mode enabled: soft reminders and weekly audit transparency instead of hard locks, while preserving safety, anti-tamper, and install-blocker invariants.".to_string(),
            weekday_minutes: 180,
            weekend_minutes: 300,
            weekday_curfew: "06:30..23:00".to_string(),
            weekend_curfew: "07:00..23:59".to_string(),
            trust_mode: true,
            next_step_hint: "Full Trust Mode active — review Weekly Family Digests together rather than hard-locking sessions.".to_string(),
        },
    ]
}

fn common_always_allowed_apps() -> Vec<AppRule> {
    vec![
        AppRule {
            name: "Microsoft Edge".to_string(),
            path_glob: "*\\msedge.exe".to_string(),
            cmdline_glob: None,
            parent_path_glob: None,
        },
        AppRule {
            name: "Google Chrome".to_string(),
            path_glob: "*\\chrome.exe".to_string(),
            cmdline_glob: None,
            parent_path_glob: None,
        },
        AppRule {
            name: "Notepad".to_string(),
            path_glob: "*\\notepad.exe".to_string(),
            cmdline_glob: None,
            parent_path_glob: None,
        },
    ]
}

fn common_blocked_apps() -> Vec<AppRule> {
    vec![AppRule {
        name: "PowerShell".to_string(),
        path_glob: "*\\powershell.exe".to_string(),
        cmdline_glob: None,
        parent_path_glob: None,
    }]
}

fn common_homework_days() -> Vec<String> {
    vec![
        "mon".to_string(),
        "tue".to_string(),
        "wed".to_string(),
        "thu".to_string(),
    ]
}

/// Build a complete, validated `KidProfile` from one of the 4 built-in age-tiered presets.
pub fn build_profile_from_preset(
    preset_id: &str,
    profile_id: &str,
    display_name: &str,
    auto_match_usernames: Vec<String>,
) -> Result<KidProfile, PolicyError> {
    let pid = profile_id.trim();
    if pid.is_empty() {
        return Err(PolicyError::Validation {
            field: "profile_id".to_string(),
            reason: "must not be empty".to_string(),
        });
    }
    let name = if display_name.trim().is_empty() {
        pid.to_string()
    } else {
        display_name.trim().to_string()
    };

    let mut services = BTreeMap::new();
    match preset_id.trim() {
        "ages_6_9" => {
            services.insert("youtube".to_string(), false);
            services.insert("roblox".to_string(), true);
            services.insert("discord".to_string(), false);
            services.insert("minecraft".to_string(), true);
            services.insert("wikipedia".to_string(), true);
            services.insert("microsoft_365".to_string(), true);
            services.insert("school_portals".to_string(), true);

            Ok(KidProfile {
                profile_id: pid.to_string(),
                display_name: name,
                auto_match_usernames,
                bound_accounts: Vec::new(),
                machine_overrides: BTreeMap::new(),
                trust_mode: false,
                holiday_override_active: false,
                holiday_date_ranges: Vec::new(),
                budgets: BudgetConfig {
                    weekday_minutes: 60,
                    weekend_minutes: 90,
                    time_bank: TimeBankConfig {
                        enabled: true,
                        rollover_percent: 50,
                        max_bank_minutes: 45,
                    },
                },
                curfews: CurfewConfig {
                    weekday: CurfewWindow {
                        allow_start: "07:30".to_string(),
                        allow_end: "19:30".to_string(),
                    },
                    weekend: CurfewWindow {
                        allow_start: "07:30".to_string(),
                        allow_end: "20:30".to_string(),
                    },
                    recurrence_overrides: Vec::new(),
                },
                homework_mode: HomeworkModeConfig {
                    enabled_manual: false,
                    schedules: vec![HomeworkSchedule {
                        days: common_homework_days(),
                        start: "15:30".to_string(),
                        end: "17:00".to_string(),
                    }],
                    allowed_apps: vec![
                        "msedge.exe".to_string(),
                        "chrome.exe".to_string(),
                        "notepad.exe".to_string(),
                    ],
                    allowed_service_bundles: vec![
                        "wikipedia".to_string(),
                        "microsoft_365".to_string(),
                        "school_portals".to_string(),
                    ],
                    allowed_domains: vec!["khanacademy.org".to_string(), "ixl.com".to_string()],
                },
                app_rules: AppRulesConfig {
                    always_allowed: common_always_allowed_apps(),
                    budgeted: vec![
                        BudgetedAppRule {
                            name: "Roblox".to_string(),
                            path_glob: "*\\RobloxPlayerBeta.exe".to_string(),
                            cmdline_glob: None,
                            parent_path_glob: None,
                            count_in_background: false,
                            daily_cap_minutes: Some(30),
                            allowed_window: Some(TimeRange {
                                start: "15:00".to_string(),
                                end: "19:00".to_string(),
                            }),
                        },
                        BudgetedAppRule {
                            name: "Minecraft".to_string(),
                            path_glob: "javaw.exe".to_string(),
                            cmdline_glob: Some("*minecraft*".to_string()),
                            parent_path_glob: None,
                            count_in_background: false,
                            daily_cap_minutes: Some(30),
                            allowed_window: None,
                        },
                    ],
                    blocked: common_blocked_apps(),
                },
                install_whitelist: InstallWhitelist::default(),
                usb_whitelist: Vec::new(),
                dns: ProfileDnsConfig {
                    safe_search_enforced: true,
                    enabled_services: services,
                    custom_allow: vec!["pbskids.org".to_string()],
                    custom_block: vec!["tiktok.com".to_string(), "reddit.com".to_string()],
                },
                hardware_controls: HardwareControlsConfig {
                    mic_curfew_disable: true,
                    webcam_curfew_disable: true,
                    mic_alert_after_curfew: true,
                    night_audio_mute: true,
                },
                chores: vec![
                    ChoreDefinition {
                        id: "clean_room".to_string(),
                        label: "Clean Bedroom".to_string(),
                        reward_minutes: 15,
                        max_per_day: 1,
                        auto_approve: false,
                    },
                    ChoreDefinition {
                        id: "reading_20m".to_string(),
                        label: "Read for 20 Minutes".to_string(),
                        reward_minutes: 20,
                        max_per_day: 1,
                        auto_approve: false,
                    },
                ],
            })
        }
        "ages_10_12" => {
            services.insert("youtube".to_string(), true);
            services.insert("roblox".to_string(), true);
            services.insert("discord".to_string(), false);
            services.insert("minecraft".to_string(), true);
            services.insert("wikipedia".to_string(), true);
            services.insert("microsoft_365".to_string(), true);
            services.insert("school_portals".to_string(), true);

            Ok(KidProfile {
                profile_id: pid.to_string(),
                display_name: name,
                auto_match_usernames,
                bound_accounts: Vec::new(),
                machine_overrides: BTreeMap::new(),
                trust_mode: false,
                holiday_override_active: false,
                holiday_date_ranges: Vec::new(),
                budgets: BudgetConfig {
                    weekday_minutes: 90,
                    weekend_minutes: 150,
                    time_bank: TimeBankConfig {
                        enabled: true,
                        rollover_percent: 50,
                        max_bank_minutes: 60,
                    },
                },
                curfews: CurfewConfig {
                    weekday: CurfewWindow {
                        allow_start: "07:00".to_string(),
                        allow_end: "20:30".to_string(),
                    },
                    weekend: CurfewWindow {
                        allow_start: "07:30".to_string(),
                        allow_end: "21:30".to_string(),
                    },
                    recurrence_overrides: Vec::new(),
                },
                homework_mode: HomeworkModeConfig {
                    enabled_manual: false,
                    schedules: vec![HomeworkSchedule {
                        days: common_homework_days(),
                        start: "15:30".to_string(),
                        end: "17:00".to_string(),
                    }],
                    allowed_apps: vec![
                        "msedge.exe".to_string(),
                        "chrome.exe".to_string(),
                        "notepad.exe".to_string(),
                    ],
                    allowed_service_bundles: vec![
                        "wikipedia".to_string(),
                        "microsoft_365".to_string(),
                        "school_portals".to_string(),
                    ],
                    allowed_domains: vec!["khanacademy.org".to_string()],
                },
                app_rules: AppRulesConfig {
                    always_allowed: common_always_allowed_apps(),
                    budgeted: vec![
                        BudgetedAppRule {
                            name: "Roblox".to_string(),
                            path_glob: "*\\RobloxPlayerBeta.exe".to_string(),
                            cmdline_glob: None,
                            parent_path_glob: None,
                            count_in_background: false,
                            daily_cap_minutes: Some(60),
                            allowed_window: Some(TimeRange {
                                start: "15:30".to_string(),
                                end: "20:00".to_string(),
                            }),
                        },
                        BudgetedAppRule {
                            name: "Minecraft".to_string(),
                            path_glob: "javaw.exe".to_string(),
                            cmdline_glob: Some("*minecraft*".to_string()),
                            parent_path_glob: None,
                            count_in_background: false,
                            daily_cap_minutes: Some(60),
                            allowed_window: None,
                        },
                    ],
                    blocked: common_blocked_apps(),
                },
                install_whitelist: InstallWhitelist::default(),
                usb_whitelist: Vec::new(),
                dns: ProfileDnsConfig {
                    safe_search_enforced: true,
                    enabled_services: services,
                    custom_allow: Vec::new(),
                    custom_block: vec!["tiktok.com".to_string()],
                },
                hardware_controls: HardwareControlsConfig {
                    mic_curfew_disable: true,
                    webcam_curfew_disable: true,
                    mic_alert_after_curfew: true,
                    night_audio_mute: true,
                },
                chores: vec![
                    ChoreDefinition {
                        id: "clean_room".to_string(),
                        label: "Clean Room".to_string(),
                        reward_minutes: 20,
                        max_per_day: 1,
                        auto_approve: false,
                    },
                    ChoreDefinition {
                        id: "homework_done".to_string(),
                        label: "Finish Homework Early".to_string(),
                        reward_minutes: 20,
                        max_per_day: 1,
                        auto_approve: false,
                    },
                    ChoreDefinition {
                        id: "dishes".to_string(),
                        label: "Unload Dishwasher".to_string(),
                        reward_minutes: 15,
                        max_per_day: 1,
                        auto_approve: false,
                    },
                ],
            })
        }
        "ages_13_15" => {
            services.insert("youtube".to_string(), true);
            services.insert("roblox".to_string(), true);
            services.insert("discord".to_string(), true);
            services.insert("minecraft".to_string(), true);
            services.insert("wikipedia".to_string(), true);
            services.insert("microsoft_365".to_string(), true);
            services.insert("school_portals".to_string(), true);

            Ok(KidProfile {
                profile_id: pid.to_string(),
                display_name: name,
                auto_match_usernames,
                bound_accounts: Vec::new(),
                machine_overrides: BTreeMap::new(),
                trust_mode: false,
                holiday_override_active: false,
                holiday_date_ranges: Vec::new(),
                budgets: BudgetConfig {
                    weekday_minutes: 120,
                    weekend_minutes: 210,
                    time_bank: TimeBankConfig {
                        enabled: true,
                        rollover_percent: 75,
                        max_bank_minutes: 90,
                    },
                },
                curfews: CurfewConfig {
                    weekday: CurfewWindow {
                        allow_start: "07:00".to_string(),
                        allow_end: "22:00".to_string(),
                    },
                    weekend: CurfewWindow {
                        allow_start: "07:30".to_string(),
                        allow_end: "23:00".to_string(),
                    },
                    recurrence_overrides: Vec::new(),
                },
                homework_mode: HomeworkModeConfig {
                    enabled_manual: false,
                    schedules: vec![HomeworkSchedule {
                        days: common_homework_days(),
                        start: "16:00".to_string(),
                        end: "17:30".to_string(),
                    }],
                    allowed_apps: vec![
                        "msedge.exe".to_string(),
                        "chrome.exe".to_string(),
                        "notepad.exe".to_string(),
                    ],
                    allowed_service_bundles: vec![
                        "wikipedia".to_string(),
                        "microsoft_365".to_string(),
                        "school_portals".to_string(),
                    ],
                    allowed_domains: vec!["github.com".to_string()],
                },
                app_rules: AppRulesConfig {
                    always_allowed: common_always_allowed_apps(),
                    budgeted: vec![
                        BudgetedAppRule {
                            name: "Discord".to_string(),
                            path_glob: "*\\Discord.exe".to_string(),
                            cmdline_glob: None,
                            parent_path_glob: None,
                            count_in_background: false,
                            daily_cap_minutes: Some(90),
                            allowed_window: None,
                        },
                        BudgetedAppRule {
                            name: "Steam Games".to_string(),
                            path_glob: "*.exe".to_string(),
                            cmdline_glob: None,
                            parent_path_glob: Some("*\\Steam\\steam.exe".to_string()),
                            count_in_background: false,
                            daily_cap_minutes: Some(90),
                            allowed_window: None,
                        },
                    ],
                    blocked: common_blocked_apps(),
                },
                install_whitelist: InstallWhitelist::default(),
                usb_whitelist: Vec::new(),
                dns: ProfileDnsConfig {
                    safe_search_enforced: true,
                    enabled_services: services,
                    custom_allow: Vec::new(),
                    custom_block: Vec::new(),
                },
                hardware_controls: HardwareControlsConfig {
                    mic_curfew_disable: true,
                    webcam_curfew_disable: true,
                    mic_alert_after_curfew: true,
                    night_audio_mute: false,
                },
                chores: vec![
                    ChoreDefinition {
                        id: "clean_room".to_string(),
                        label: "Keep Room Tidy".to_string(),
                        reward_minutes: 20,
                        max_per_day: 1,
                        auto_approve: false,
                    },
                    ChoreDefinition {
                        id: "dishes".to_string(),
                        label: "Kitchen Cleanup".to_string(),
                        reward_minutes: 20,
                        max_per_day: 1,
                        auto_approve: false,
                    },
                ],
            })
        }
        "ages_16_plus_trust" => {
            services.insert("youtube".to_string(), true);
            services.insert("roblox".to_string(), true);
            services.insert("discord".to_string(), true);
            services.insert("minecraft".to_string(), true);
            services.insert("wikipedia".to_string(), true);
            services.insert("microsoft_365".to_string(), true);
            services.insert("school_portals".to_string(), true);

            Ok(KidProfile {
                profile_id: pid.to_string(),
                display_name: name,
                auto_match_usernames,
                bound_accounts: Vec::new(),
                machine_overrides: BTreeMap::new(),
                trust_mode: true,
                holiday_override_active: false,
                holiday_date_ranges: Vec::new(),
                budgets: BudgetConfig {
                    weekday_minutes: 180,
                    weekend_minutes: 300,
                    time_bank: TimeBankConfig {
                        enabled: true,
                        rollover_percent: 100,
                        max_bank_minutes: 120,
                    },
                },
                curfews: CurfewConfig {
                    weekday: CurfewWindow {
                        allow_start: "06:30".to_string(),
                        allow_end: "23:00".to_string(),
                    },
                    weekend: CurfewWindow {
                        allow_start: "07:00".to_string(),
                        allow_end: "23:59".to_string(),
                    },
                    recurrence_overrides: Vec::new(),
                },
                homework_mode: HomeworkModeConfig {
                    enabled_manual: false,
                    schedules: Vec::new(),
                    allowed_apps: vec![
                        "msedge.exe".to_string(),
                        "chrome.exe".to_string(),
                        "notepad.exe".to_string(),
                    ],
                    allowed_service_bundles: vec![
                        "wikipedia".to_string(),
                        "microsoft_365".to_string(),
                        "school_portals".to_string(),
                    ],
                    allowed_domains: vec!["github.com".to_string()],
                },
                app_rules: AppRulesConfig {
                    always_allowed: common_always_allowed_apps(),
                    budgeted: vec![BudgetedAppRule {
                        name: "Steam Games".to_string(),
                        path_glob: "*.exe".to_string(),
                        cmdline_glob: None,
                        parent_path_glob: Some("*\\Steam\\steam.exe".to_string()),
                        count_in_background: false,
                        daily_cap_minutes: Some(150),
                        allowed_window: None,
                    }],
                    blocked: common_blocked_apps(),
                },
                install_whitelist: InstallWhitelist::default(),
                usb_whitelist: Vec::new(),
                dns: ProfileDnsConfig {
                    safe_search_enforced: true,
                    enabled_services: services,
                    custom_allow: Vec::new(),
                    custom_block: Vec::new(),
                },
                hardware_controls: HardwareControlsConfig {
                    mic_curfew_disable: false,
                    webcam_curfew_disable: false,
                    mic_alert_after_curfew: true,
                    night_audio_mute: false,
                },
                chores: vec![ChoreDefinition {
                    id: "weekly_review".to_string(),
                    label: "Weekly Check-In".to_string(),
                    reward_minutes: 30,
                    max_per_day: 1,
                    auto_approve: false,
                }],
            })
        }
        other => Err(PolicyError::Validation {
            field: "preset_id".to_string(),
            reason: format!(
                "unknown preset '{}' (expected: ages_6_9, ages_10_12, ages_13_15, ages_16_plus_trust)",
                other
            ),
        }),
    }
}

/// Apply an age-tiered starter preset to an existing `KidProfile` while strictly preserving its
/// identity, `bound_accounts`, `auto_match_usernames`, `install_whitelist`, and `usb_whitelist`.
pub fn apply_preset_to_profile(
    existing: &mut KidProfile,
    preset_id: &str,
) -> Result<(), PolicyError> {
    let mut template = build_profile_from_preset(
        preset_id,
        &existing.profile_id,
        &existing.display_name,
        existing.auto_match_usernames.clone(),
    )?;
    template.bound_accounts = existing.bound_accounts.clone();
    template.install_whitelist = existing.install_whitelist.clone();
    template.usb_whitelist = existing.usb_whitelist.clone();
    template.holiday_override_active = existing.holiday_override_active;
    template.holiday_date_ranges = existing.holiday_date_ranges.clone();
    template.machine_overrides = existing.machine_overrides.clone();
    *existing = template;
    Ok(())
}
