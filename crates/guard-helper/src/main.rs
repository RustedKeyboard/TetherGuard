use clap::Parser;
use guard_helper::{
    format_tray_tooltip, send_oneshot_request, HeadlessHelperUi, HelperConfig, HelperRuntime,
    HelperStatusSnapshot, HelperUi, NativeDesktopObserver, NativeNamedPipeConnector,
    NativeSnapshotCapturer, NativeUiaProbe, UiAction,
};
use guard_policy::{AgentToHelper, HelperToAgent, DEFAULT_HELPER_PIPE_NAME};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Parser)]
#[command(
    name = "guard-helper",
    version,
    about = "TetherGuard user-session desktop tray companion"
)]
struct Cli {
    /// Named Pipe path exposed by the LocalSystem guard-agent service.
    #[arg(long, default_value = DEFAULT_HELPER_PIPE_NAME)]
    pipe: String,

    /// Activity & UIA poll interval in seconds.
    #[arg(long, default_value_t = 5)]
    activity_poll_secs: u64,

    /// Periodic status refresh interval in seconds.
    #[arg(long, default_value_t = 15)]
    status_poll_secs: u64,

    /// Run without registering a Win32 system tray icon (headless logging mode).
    #[arg(long)]
    no_tray: bool,

    /// One-shot CLI command: query and print current user status from guard-agent.
    #[arg(long)]
    status: bool,

    /// One-shot CLI command: submit a 6-digit offline parent TOTP unlock code.
    #[arg(long)]
    unlock_code: Option<String>,

    /// Unlock duration in minutes used with `--unlock-code`.
    #[arg(long, default_value_t = 30)]
    unlock_mins: u32,

    /// One-shot CLI command: report completion of a chore ID (e.g., `clean_room`).
    #[arg(long)]
    chore: Option<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let mut config = HelperConfig::default();
    config.pipe_name = cli.pipe;
    config.activity_poll_secs = cli.activity_poll_secs;
    config.status_poll_secs = cli.status_poll_secs;
    config.enable_tray_ui = cfg!(windows) && !cli.no_tray;

    if let Err(e) = config.validate() {
        eprintln!("Invalid guard-helper configuration: {}", e);
        std::process::exit(2);
    }

    let connector = Arc::new(NativeNamedPipeConnector::new(config.pipe_name.clone()));

    // Handle one-shot CLI operations without launching a tray icon.
    if cli.status {
        match send_oneshot_request(connector.as_ref(), HelperToAgent::StatusRequest).await {
            Ok(AgentToHelper::StatusUpdate {
                profile_id,
                display_name,
                remaining_minutes,
                curfew_active,
                homework_mode_active,
                trust_mode,
                chores,
                ..
            }) => {
                let snap = HelperStatusSnapshot {
                    profile_id,
                    display_name,
                    remaining_minutes,
                    curfew_active,
                    homework_mode_active,
                    trust_mode,
                    chores,
                };
                println!("{}", format_tray_tooltip(&snap));
                std::process::exit(0);
            }
            Ok(other) => {
                println!("{:?}", other);
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("Status request failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    if let Some(code) = cli.unlock_code {
        let req = HelperToAgent::OfflineTotpUnlockRequest {
            code,
            duration_minutes: cli.unlock_mins,
        };
        match send_oneshot_request(connector.as_ref(), req).await {
            Ok(AgentToHelper::UnlockResult {
                granted, message, ..
            }) => {
                println!("{}", message);
                std::process::exit(if granted { 0 } else { 1 });
            }
            Ok(other) => {
                eprintln!("Unexpected response: {:?}", other);
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Offline unlock failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    if let Some(chore_id) = cli.chore {
        let req = HelperToAgent::ChoreCompletedRequest { chore_id };
        match send_oneshot_request(connector.as_ref(), req).await {
            Ok(AgentToHelper::ChoreResult {
                granted, message, ..
            }) => {
                println!("{}", message);
                std::process::exit(if granted { 0 } else { 1 });
            }
            Ok(other) => {
                eprintln!("Unexpected response: {:?}", other);
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("Chore request failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<UiAction>();
    let ui: Arc<dyn HelperUi> = build_ui(&config, action_tx);

    let mut runtime = match HelperRuntime::new(
        config,
        Arc::new(NativeDesktopObserver::new()),
        Arc::new(NativeUiaProbe::new()),
        Arc::new(NativeSnapshotCapturer::new()),
        ui,
    ) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Failed to initialize guard-helper runtime: {}", e);
            std::process::exit(1);
        }
    };

    let shutdown = CancellationToken::new();
    let sig_shutdown = shutdown.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            sig_shutdown.cancel();
        }
    });

    if let Err(e) = runtime
        .run_forever(connector, &mut action_rx, shutdown)
        .await
    {
        eprintln!("guard-helper exited with error: {}", e);
        std::process::exit(1);
    }
}

fn build_ui(
    config: &HelperConfig,
    action_tx: mpsc::UnboundedSender<UiAction>,
) -> Arc<dyn HelperUi> {
    #[cfg(windows)]
    {
        if config.enable_tray_ui {
            match guard_helper::win_ui::Win32HelperUi::start(action_tx) {
                Ok(win_ui) => return Arc::new(win_ui),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "Falling back to headless helper UI because Win32 tray init failed"
                    );
                }
            }
        }
        Arc::new(HeadlessHelperUi::new())
    }
    #[cfg(not(windows))]
    {
        let _ = (config, action_tx);
        Arc::new(HeadlessHelperUi::new())
    }
}
