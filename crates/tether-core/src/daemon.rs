pub trait DaemonRunner {
    fn run_as_daemon<F>(name: &str, run_fn: F) -> Result<(), String>
    where
        F: FnOnce() -> Result<(), String> + Send + 'static;
}

#[cfg(target_os = "linux")]
pub struct LinuxDaemonRunner;

#[cfg(target_os = "linux")]
impl DaemonRunner for LinuxDaemonRunner {
    fn run_as_daemon<F>(_name: &str, run_fn: F) -> Result<(), String>
    where
        F: FnOnce() -> Result<(), String> + Send + 'static,
    {
        // On Linux, the standard approach with systemd is to run in the foreground
        // and let systemd handle backgrounding and lifecycle.
        run_fn()
    }
}
