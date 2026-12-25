use ring::digest::{Context, SHA256};
use tether_core::{
    ClientMessage, FsEntry, FsShortcut, WireFrame, FILE_CHUNK_SIZE, FILE_FLAG_CANCEL,
    FILE_FLAG_DATA, FILE_FLAG_EOF,
};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use tokio::sync::mpsc;

struct ActiveUpload {
    part_path: PathBuf,
    final_path: PathBuf,
    file: File,
    hasher: Context,
    written: u64,
    expected_size: u64,
}

pub struct AndroidFileManager {
    storage_root: PathBuf,
    uploads: HashMap<u32, ActiveUpload>,
    download_cancels: HashMap<u32, Arc<AtomicBool>>,
}

impl AndroidFileManager {
    pub fn new(storage_root: PathBuf) -> Self {
        Self {
            storage_root,
            uploads: HashMap::new(),
            download_cancels: HashMap::new(),
        }
    }

    pub fn list_drives(&self) -> (Vec<String>, Vec<FsShortcut>) {
        let mut drives = Vec::new();
        let shared = Path::new("/storage/emulated/0");
        if shared.exists() {
            drives.push(shared.to_string_lossy().into_owned());
        }
        let app_root = self.storage_root.to_string_lossy().into_owned();
        if !app_root.is_empty() && !drives.iter().any(|d| d == &app_root) {
            drives.push(app_root.clone());
        }
        if drives.is_empty() {
            drives.push("/".to_string());
        }

        let mut shortcuts = vec![FsShortcut {
            label: "App Storage".to_string(),
            path: app_root,
        }];
        if shared.exists() {
            shortcuts.push(FsShortcut {
                label: "Internal Storage".to_string(),
                path: shared.to_string_lossy().into_owned(),
            });
            for sub in ["Download", "Documents", "DCIM", "Pictures"] {
                let p = shared.join(sub);
                if p.exists() {
                    shortcuts.push(FsShortcut {
                        label: sub.to_string(),
                        path: p.to_string_lossy().into_owned(),
                    });
                }
            }
        }
        (drives, shortcuts)
    }

    pub fn list_dir(&self, path: &str) -> Result<(String, Vec<FsEntry>), String> {
        let target = if path.trim().is_empty() {
            self.storage_root.as_path()
        } else {
            Path::new(path)
        };
        let read_dir = fs::read_dir(target)
            .map_err(|e| format!("Failed to read directory '{}': {}", target.display(), e))?;
        let mut entries = Vec::new();
        for item in read_dir.flatten() {
            let entry_path = item.path();
            let name = item.file_name().to_string_lossy().into_owned();
            let meta = match item.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let modified_epoch = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            entries.push(FsEntry {
                name,
                path: entry_path.to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                size: if meta.is_dir() { 0 } else { meta.len() },
                modified_epoch,
                readonly: meta.permissions().readonly(),
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok((target.to_string_lossy().into_owned(), entries))
    }

    pub fn mkdir(&self, path: &str) -> Result<(), String> {
        fs::create_dir_all(path).map_err(|e| format!("Failed to create directory '{}': {}", path, e))
    }

    pub fn rename(&self, from: &str, to: &str) -> Result<(), String> {
        fs::rename(from, to).map_err(|e| format!("Failed to rename '{}' -> '{}': {}", from, to, e))
    }

    pub fn delete(&self, path: &str, recursive: bool) -> Result<(), String> {
        let p = Path::new(path);
        if p == Path::new("/")
            || p == Path::new("/storage")
            || p == Path::new("/storage/emulated")
            || p == Path::new("/storage/emulated/0")
            || p == self.storage_root
        {
            return Err("Refusing to delete protected root storage path".to_string());
        }
        let meta = fs::metadata(p).map_err(|e| format!("Path '{}' not found: {}", path, e))?;
        if meta.is_dir() {
            if recursive {
                fs::remove_dir_all(p)
                    .map_err(|e| format!("Failed to remove directory '{}': {}", path, e))
            } else {
                fs::remove_dir(p)
                    .map_err(|e| format!("Failed to remove empty directory '{}': {}", path, e))
            }
        } else {
            fs::remove_file(p).map_err(|e| format!("Failed to remove file '{}': {}", path, e))
        }
    }

    pub fn start_upload(
        &mut self,
        transfer_id: u32,
        dir: &str,
        filename: &str,
        total_size: u64,
    ) -> Result<(), String> {
        let clean_name = Path::new(filename)
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "Invalid upload filename".to_string())?;
        if clean_name.is_empty() || clean_name == "." || clean_name == ".." {
            return Err("Disallowed upload filename".to_string());
        }
        let base_dir = if dir.trim().is_empty() {
            self.storage_root.as_path()
        } else {
            Path::new(dir)
        };
        if !base_dir.exists() {
            fs::create_dir_all(base_dir)
                .map_err(|e| format!("Failed to create upload directory: {}", e))?;
        }
        let final_path = base_dir.join(clean_name);
        let part_path = base_dir.join(format!(".{}.tetherpart", clean_name));
        let file = File::create(&part_path)
            .map_err(|e| format!("Failed to create upload file '{}': {}", part_path.display(), e))?;
        self.uploads.insert(
            transfer_id,
            ActiveUpload {
                part_path,
                final_path,
                file,
                hasher: Context::new(&SHA256),
                written: 0,
                expected_size: total_size,
            },
        );
        Ok(())
    }

    pub fn handle_upload_chunk(
        &mut self,
        transfer_id: u32,
        flags: u8,
        data: &[u8],
    ) -> Option<ClientMessage> {
        if flags == FILE_FLAG_CANCEL {
            if let Some(up) = self.uploads.remove(&transfer_id) {
                drop(up.file);
                let _ = fs::remove_file(&up.part_path);
            }
            return Some(ClientMessage::FsTransferError {
                transfer_id,
                error: "Upload canceled".to_string(),
            });
        }
        let Some(up) = self.uploads.get_mut(&transfer_id) else {
            return Some(ClientMessage::FsTransferError {
                transfer_id,
                error: "Unknown upload transfer_id".to_string(),
            });
        };
        if !data.is_empty() {
            if let Err(e) = up.file.write_all(data) {
                let removed = self.uploads.remove(&transfer_id);
                if let Some(u) = removed {
                    drop(u.file);
                    let _ = fs::remove_file(&u.part_path);
                }
                return Some(ClientMessage::FsTransferError {
                    transfer_id,
                    error: format!("Write error: {}", e),
                });
            }
            up.hasher.update(data);
            up.written += data.len() as u64;
        }
        if flags == FILE_FLAG_EOF {
            let mut up = self.uploads.remove(&transfer_id).unwrap();
            let _ = up.file.flush();
            drop(up.file);
            if up.expected_size > 0 && up.written != up.expected_size {
                let _ = fs::remove_file(&up.part_path);
                return Some(ClientMessage::FsTransferError {
                    transfer_id,
                    error: format!(
                        "Upload size mismatch: expected {}, received {}",
                        up.expected_size, up.written
                    ),
                });
            }
            if let Err(e) = fs::rename(&up.part_path, &up.final_path) {
                let _ = fs::remove_file(&up.part_path);
                return Some(ClientMessage::FsTransferError {
                    transfer_id,
                    error: format!("Failed to finalize uploaded file: {}", e),
                });
            }
            let digest = up.hasher.finish();
            return Some(ClientMessage::FsTransferComplete {
                transfer_id,
                bytes: up.written,
                sha256: hex::encode(digest.as_ref()),
            });
        }
        None
    }

    pub fn start_download(&mut self, transfer_id: u32, path: String, tx: mpsc::Sender<WireFrame>) {
        let cancel = Arc::new(AtomicBool::new(false));
        self.download_cancels.insert(transfer_id, Arc::clone(&cancel));
        tokio::task::spawn_blocking(move || {
            let p = Path::new(&path);
            let meta = match fs::metadata(p) {
                Ok(m) if m.is_file() => m,
                Ok(_) => {
                    if let Ok(f) = WireFrame::control(&ClientMessage::FsTransferError {
                        transfer_id,
                        error: "Path is a directory, not a file".to_string(),
                    }) {
                        let _ = tx.blocking_send(f);
                    }
                    return;
                }
                Err(e) => {
                    if let Ok(f) = WireFrame::control(&ClientMessage::FsTransferError {
                        transfer_id,
                        error: format!("Cannot read '{}': {}", path, e),
                    }) {
                        let _ = tx.blocking_send(f);
                    }
                    return;
                }
            };
            let filename = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file.bin")
                .to_string();
            let total_size = meta.len();
            if let Ok(f) = WireFrame::control(&ClientMessage::FsDownloadMeta {
                transfer_id,
                filename,
                total_size,
            }) {
                if tx.blocking_send(f).is_err() {
                    return;
                }
            }
            let mut file = match File::open(p) {
                Ok(f) => f,
                Err(e) => {
                    if let Ok(f) = WireFrame::control(&ClientMessage::FsTransferError {
                        transfer_id,
                        error: format!("Open failed: {}", e),
                    }) {
                        let _ = tx.blocking_send(f);
                    }
                    return;
                }
            };
            let mut hasher = Context::new(&SHA256);
            let mut buf = vec![0u8; FILE_CHUNK_SIZE];
            let mut seq = 0u32;
            let mut sent = 0u64;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    if let Ok(f) = WireFrame::control(&ClientMessage::FsTransferError {
                        transfer_id,
                        error: "Download canceled".to_string(),
                    }) {
                        let _ = tx.blocking_send(f);
                    }
                    return;
                }
                match file.read(&mut buf) {
                    Ok(0) => {
                        let eof = WireFrame::file_chunk(transfer_id, seq, FILE_FLAG_EOF, &[]);
                        let _ = tx.blocking_send(eof);
                        let digest = hasher.finish();
                        if let Ok(done) = WireFrame::control(&ClientMessage::FsTransferComplete {
                            transfer_id,
                            bytes: sent,
                            sha256: hex::encode(digest.as_ref()),
                        }) {
                            let _ = tx.blocking_send(done);
                        }
                        return;
                    }
                    Ok(n) => {
                        hasher.update(&buf[..n]);
                        sent += n as u64;
                        let frame =
                            WireFrame::file_chunk(transfer_id, seq, FILE_FLAG_DATA, &buf[..n]);
                        if tx.blocking_send(frame).is_err() {
                            return;
                        }
                        seq = seq.wrapping_add(1);
                    }
                    Err(e) => {
                        if let Ok(f) = WireFrame::control(&ClientMessage::FsTransferError {
                            transfer_id,
                            error: format!("Read error: {}", e),
                        }) {
                            let _ = tx.blocking_send(f);
                        }
                        return;
                    }
                }
            }
        });
    }

    pub fn cancel_transfer(&mut self, transfer_id: u32) {
        if let Some(flag) = self.download_cancels.remove(&transfer_id) {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(up) = self.uploads.remove(&transfer_id) {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
        }
    }
}
