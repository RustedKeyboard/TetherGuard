pub trait AgentIpc {
    fn create_server(pipe_name: &str) -> Result<(), String>;
    fn connect_client(pipe_name: &str) -> Result<(), String>;
}

#[cfg(target_os = "linux")]
pub struct LinuxAgentIpc;

#[cfg(target_os = "linux")]
impl AgentIpc for LinuxAgentIpc {
    fn create_server(pipe_name: &str) -> Result<(), String> {
        let path = format!("/run/tetherguard/{}.sock", pipe_name);
        if let Some(parent) = std::path::Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(&path);
        let _listener = std::os::unix::net::UnixListener::bind(&path)
            .map_err(|e| format!("Failed to bind {}: {}", path, e))?;
        
        // Ensure only root or the correct UID can access it
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&path)
            .map_err(|e| e.to_string())?
            .permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&path, perms).map_err(|e| e.to_string())?;
        
        // Returning success for now, in a real implementation this would return the listener
        Ok(())
    }

    fn connect_client(pipe_name: &str) -> Result<(), String> {
        let path = format!("/run/tetherguard/{}.sock", pipe_name);
        let _stream = std::os::unix::net::UnixStream::connect(&path)
            .map_err(|e| format!("Failed to connect to {}: {}", path, e))?;
        
        Ok(())
    }
}
