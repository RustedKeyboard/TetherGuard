pub mod config;
pub mod error;
pub mod ipc_client;
pub mod linux_observer;
pub mod observer;
pub mod runtime;
pub mod snapshot;
pub mod ui;
pub mod uia_probe;

#[cfg(windows)]
pub mod win_observer;
#[cfg(windows)]
pub mod win_ui;
#[cfg(windows)]
pub mod win_uia;

pub use config::HelperConfig;
pub use error::HelperError;
pub use ipc_client::{
    read_agent_msg, write_helper_msg, AsyncIpcStream, BoxedIpcStream, IpcConnector,
    NativeNamedPipeConnector,
};
pub use observer::{
    ActivitySample, DesktopObserver, ForegroundSnapshot, MockDesktopObserver, NativeDesktopObserver,
};
pub use runtime::{send_oneshot_request, HelperRuntime, SessionExit};
pub use snapshot::{
    encode_rgba_downscaled_jpeg, CapturedSnapshot, MockSnapshotCapturer, NativeSnapshotCapturer,
    SnapshotCapturer,
};
pub use ui::{
    format_tray_tooltip, HeadlessHelperUi, HelperStatusSnapshot, HelperUi, MockHelperUi,
    RecordedUiState, UiAction,
};
pub use uia_probe::{
    sanitize_uia_text, MockUiaProbe, NativeUiaProbe, UiaProbe, UiaProbeGuard, UiaProbeResult,
    MAX_UIA_SAMPLE_CHARS,
};
