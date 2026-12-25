use crate::config::HelperConfig;
use crate::error::HelperError;
use crate::ipc_client::{read_agent_msg, write_helper_msg, IpcConnector};
use crate::observer::DesktopObserver;
use crate::snapshot::SnapshotCapturer;
use crate::ui::{HelperStatusSnapshot, HelperUi, UiAction};
use crate::uia_probe::{UiaProbe, UiaProbeGuard};
use base64::Engine as _;
use guard_policy::{AgentToHelper, HelperToAgent, UiaProbeConfig};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Core async coordinator for the user-session `guard-helper` process.
pub struct HelperRuntime {
    config: HelperConfig,
    observer: Arc<dyn DesktopObserver>,
    uia_guard: UiaProbeGuard,
    capturer: Arc<dyn SnapshotCapturer>,
    ui: Arc<dyn HelperUi>,
    cached_profile_id: Option<String>,
    cached_uia_config: Option<UiaProbeConfig>,
    transparency_shown: bool,
}

impl HelperRuntime {
    pub fn new(
        config: HelperConfig,
        observer: Arc<dyn DesktopObserver>,
        uia_probe: Arc<dyn UiaProbe>,
        capturer: Arc<dyn SnapshotCapturer>,
        ui: Arc<dyn HelperUi>,
    ) -> Result<Self, HelperError> {
        config.validate()?;
        let dedupe_window = Duration::from_secs(config.uia_dedupe_window_secs);
        Ok(Self {
            config,
            observer,
            uia_guard: UiaProbeGuard::new(uia_probe, dedupe_window),
            capturer,
            ui,
            cached_profile_id: None,
            cached_uia_config: None,
            transparency_shown: false,
        })
    }

    /// Reconnect loop with exponential backoff until `shutdown` is cancelled or UI requests `Quit`.
    pub async fn run_forever(
        &mut self,
        connector: Arc<dyn IpcConnector>,
        action_rx: &mut mpsc::UnboundedReceiver<UiAction>,
        shutdown: CancellationToken,
    ) -> Result<(), HelperError> {
        let mut backoff_secs = self.config.reconnect_min_secs;

        loop {
            if shutdown.is_cancelled() {
                break;
            }
            match connector.connect().await {
                Ok(stream) => {
                    backoff_secs = self.config.reconnect_min_secs;
                    match self
                        .run_connected_session(stream, action_rx, shutdown.clone())
                        .await
                    {
                        Ok(SessionExit::ShutdownRequested) => break,
                        Ok(SessionExit::Disconnected) => {
                            tracing::info!("guard-agent IPC disconnected; reconnecting");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "guard-agent IPC session error; reconnecting");
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(
                        error = %e,
                        retry_in_secs = backoff_secs,
                        "Unable to connect to guard-agent IPC pipe"
                    );
                }
            }

            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                maybe_action = action_rx.recv() => {
                    if matches!(maybe_action, Some(UiAction::Quit) | None) {
                        break;
                    }
                }
            }

            backoff_secs = (backoff_secs.saturating_mul(2)).min(self.config.reconnect_max_secs);
        }

        Ok(())
    }

    /// Drive a single connected bidirectional IPC session (Named Pipe or `tokio::io::duplex`).
    pub async fn run_connected_session<S>(
        &mut self,
        stream: S,
        action_rx: &mut mpsc::UnboundedReceiver<UiAction>,
        shutdown: CancellationToken,
    ) -> Result<SessionExit, HelperError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);

        write_helper_msg(
            &mut write_half,
            &HelperToAgent::Hello {
                helper_version: env!("CARGO_PKG_VERSION").to_string(),
            },
        )
        .await?;

        let mut activity_interval =
            tokio::time::interval(Duration::from_secs(self.config.activity_poll_secs));
        activity_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate first tick so `Hello` -> `StatusUpdate` populates `cached_uia_config` first.
        activity_interval.tick().await;
        let mut status_interval =
            tokio::time::interval(Duration::from_secs(self.config.status_poll_secs));
        status_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate first status tick because `Hello` already requests initial status.
        status_interval.tick().await;

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    return Ok(SessionExit::ShutdownRequested);
                }
                inbound = read_agent_msg(&mut reader) => {
                    match inbound? {
                        Some(msg) => {
                            if let Some(reply) = self.handle_agent_message(msg).await? {
                                write_helper_msg(&mut write_half, &reply).await?;
                            }
                        }
                        None => return Ok(SessionExit::Disconnected),
                    }
                }
                _ = activity_interval.tick() => {
                    if let Ok(sample) = self.observer.sample() {
                        let proc_name = sample.active_process_name.clone();
                        write_helper_msg(
                            &mut write_half,
                            &HelperToAgent::ActivityReport {
                                active_window_title: sample.active_window_title,
                                active_process_name: sample.active_process_name,
                                idle_secs: sample.idle_secs,
                                audio_playing: sample.audio_playing,
                            },
                        )
                        .await?;

                        if let Some(uia_res) = self
                            .uia_guard
                            .poll_if_eligible(
                                self.cached_uia_config.as_ref(),
                                self.cached_profile_id.as_deref(),
                                &proc_name,
                            )
                            .await
                        {
                            write_helper_msg(
                                &mut write_half,
                                &HelperToAgent::UiaTextSample {
                                    process_name: uia_res.process_name,
                                    window_title: uia_res.window_title,
                                    text: uia_res.text,
                                },
                            )
                            .await?;
                        }
                    }
                }
                _ = status_interval.tick() => {
                    write_helper_msg(&mut write_half, &HelperToAgent::StatusRequest).await?;
                }
                maybe_action = action_rx.recv() => {
                    match maybe_action {
                        Some(UiAction::SubmitTotpUnlock { code, duration_minutes }) => {
                            write_helper_msg(
                                &mut write_half,
                                &HelperToAgent::OfflineTotpUnlockRequest {
                                    code,
                                    duration_minutes,
                                },
                            )
                            .await?;
                        }
                        Some(UiAction::CompleteChore { chore_id }) => {
                            write_helper_msg(
                                &mut write_half,
                                &HelperToAgent::ChoreCompletedRequest { chore_id },
                            )
                            .await?;
                        }
                        Some(UiAction::RequestBonusTime { minutes, reason }) => {
                            write_helper_msg(
                                &mut write_half,
                                &HelperToAgent::BonusTimeRequest {
                                    requested_minutes: minutes,
                                    reason,
                                },
                            )
                            .await?;
                        }
                        Some(UiAction::FlagSomethingWeird { note }) => {
                            let capturer = Arc::clone(&self.capturer);
                            let max_width = self.config.snapshot_max_width;
                            let quality = self.config.snapshot_jpeg_quality;
                            let max_bytes = self.config.snapshot_max_bytes;
                            let (jpeg_base64, width, height) = match tokio::task::spawn_blocking(
                                move || {
                                    capturer.capture_primary_jpeg(max_width, quality, max_bytes)
                                },
                            )
                            .await
                            {
                                Ok(Ok(snap)) => (
                                    Some(
                                        base64::engine::general_purpose::STANDARD
                                            .encode(&snap.jpeg_bytes),
                                    ),
                                    snap.width,
                                    snap.height,
                                ),
                                Ok(Err(e)) => {
                                    tracing::warn!(error = %e, "FlagSomethingWeird snapshot capture failed; sending note only");
                                    (None, 0, 0)
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "FlagSomethingWeird snapshot task failed; sending note only");
                                    (None, 0, 0)
                                }
                            };
                            write_helper_msg(
                                &mut write_half,
                                &HelperToAgent::FlagToParent {
                                    note,
                                    jpeg_base64,
                                    width,
                                    height,
                                },
                            )
                            .await?;
                        }
                        Some(UiAction::RefreshStatus) => {
                            write_helper_msg(&mut write_half, &HelperToAgent::StatusRequest).await?;
                        }
                        Some(UiAction::Quit) | None => {
                            return Ok(SessionExit::ShutdownRequested);
                        }
                    }
                }
            }
        }
    }

    async fn handle_agent_message(
        &mut self,
        msg: AgentToHelper,
    ) -> Result<Option<HelperToAgent>, HelperError> {
        match msg {
            AgentToHelper::StatusUpdate {
                profile_id,
                display_name,
                remaining_minutes,
                curfew_active,
                homework_mode_active,
                trust_mode,
                transparency_banner_required,
                uia_probe,
                chores,
            } => {
                self.cached_profile_id = profile_id.clone();
                self.cached_uia_config = uia_probe;

                if transparency_banner_required && !self.transparency_shown {
                    self.transparency_shown = true;
                    self.ui.show_transparency_banner(&display_name);
                }

                self.ui.update_status(HelperStatusSnapshot {
                    profile_id,
                    display_name,
                    remaining_minutes,
                    curfew_active,
                    homework_mode_active,
                    trust_mode,
                    chores,
                });
                Ok(None)
            }
            AgentToHelper::ToastNotification {
                title,
                body,
                severity,
            } => {
                self.ui.show_toast(&title, &body, severity);
                Ok(None)
            }
            AgentToHelper::UnlockResult {
                granted,
                expires_at_epoch: _,
                message,
            } => {
                self.ui.show_unlock_result(granted, &message);
                if granted {
                    Ok(Some(HelperToAgent::StatusRequest))
                } else {
                    Ok(None)
                }
            }
            AgentToHelper::ChoreResult {
                granted,
                reward_minutes,
                message,
            } => {
                self.ui
                    .show_chore_result(granted, reward_minutes, &message);
                if granted {
                    Ok(Some(HelperToAgent::StatusRequest))
                } else {
                    Ok(None)
                }
            }
            AgentToHelper::SnapshotTrigger {
                alert_id,
                rule_id,
                reason,
            } => {
                tracing::warn!(
                    %alert_id,
                    %rule_id,
                    %reason,
                    "Capturing alert-triggered desktop snapshot in memory"
                );
                let capturer = Arc::clone(&self.capturer);
                let max_width = self.config.snapshot_max_width;
                let quality = self.config.snapshot_jpeg_quality;
                let max_bytes = self.config.snapshot_max_bytes;

                let captured = tokio::task::spawn_blocking(move || {
                    capturer.capture_primary_jpeg(max_width, quality, max_bytes)
                })
                .await
                .map_err(|e| HelperError::Capture(format!("Snapshot task failed: {}", e)))?;

                match captured {
                    Ok(snap) => {
                        let jpeg_base64 =
                            base64::engine::general_purpose::STANDARD.encode(&snap.jpeg_bytes);
                        Ok(Some(HelperToAgent::SnapshotCaptured {
                            alert_id,
                            rule_id,
                            jpeg_base64,
                            width: snap.width,
                            height: snap.height,
                        }))
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, %alert_id, "Alert snapshot capture failed");
                        Ok(None)
                    }
                }
            }
            AgentToHelper::RequestResult { ok, message } => {
                self.ui.show_request_result(ok, &message);
                Ok(None)
            }
            AgentToHelper::Error { message } => {
                tracing::warn!(%message, "Received error from guard-agent");
                Ok(None)
            }
        }
    }
}

/// Reason a single connected helper IPC session exited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionExit {
    Disconnected,
    ShutdownRequested,
}

/// Helper utility for one-shot CLI IPC commands (`--status`, `--unlock-code`, `--chore`).
pub async fn send_oneshot_request(
    connector: &dyn IpcConnector,
    request: HelperToAgent,
) -> Result<AgentToHelper, HelperError> {
    let stream = connector.connect().await?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    write_helper_msg(&mut write_half, &request).await?;
    let reply = read_agent_msg(&mut reader)
        .await?
        .ok_or_else(|| HelperError::Ipc("guard-agent closed pipe before replying".to_string()))?;
    Ok(reply)
}
