use ring::digest::{Context, SHA256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use tether_core::{
    ClientMessage, FsEntry, FsShortcut, WireFrame, FILE_CHUNK_SIZE, FILE_FLAG_CANCEL,
    FILE_FLAG_DATA, FILE_FLAG_EOF,
};
use tokio::sync::mpsc;

pub const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_CONCURRENT_UPLOADS: usize = 8;
pub const MAX_CONCURRENT_DOWNLOADS: usize = 8;

struct DownloadSlot {
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
}

struct DoneGuard(Arc<AtomicBool>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

pub struct ActiveUpload {
    pub part_path: PathBuf,
    pub final_path: PathBuf,
    pub file: File,
    pub hasher: Context,
    pub written: u64,
    pub expected_size: u64,
}

pub struct FileTransferManager {
    uploads: HashMap<u32, ActiveUpload>,
    download_cancels: HashMap<u32, DownloadSlot>,
}

impl Default for FileTransferManager {
    fn default() -> Self {
        Self::new()
    }
}

impl FileTransferManager {
    pub fn new() -> Self {
        Self {
            uploads: HashMap::new(),
            download_cancels: HashMap::new(),
        }
    }

    pub fn list_drives(&self) -> (Vec<String>, Vec<FsShortcut>) {
        let mut drives = Vec::new();
        #[cfg(windows)]
        {
            for letter in b'A'..=b'Z' {
                let root = format!("{}:\\", letter as char);
                if Path::new(&root).exists() {
                    drives.push(root);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            drives.push("/".to_string());
            if Path::new("/Volumes").exists() {
                drives.push("/Volumes".to_string());
            }
        }
        #[cfg(target_os = "freebsd")]
        {
            drives.push("/".to_string());
            if Path::new("/mnt").exists() {
                drives.push("/mnt".to_string());
            }
        }
        #[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "freebsd")))]
        {
            drives.push("/".to_string());
        }

        let mut shortcuts = Vec::new();
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let home_path = PathBuf::from(&home);
            if home_path.exists() {
                shortcuts.push(FsShortcut {
                    label: "Home".to_string(),
                    path: home_path.to_string_lossy().into_owned(),
                });
                for sub in ["Desktop", "Documents", "Downloads"] {
                    let p = home_path.join(sub);
                    if p.exists() {
                        shortcuts.push(FsShortcut {
                            label: sub.to_string(),
                            path: p.to_string_lossy().into_owned(),
                        });
                    }
                }
            }
        }
        (drives, shortcuts)
    }

    pub fn list_dir(&self, path: &str) -> Result<(String, Vec<FsEntry>), String> {
        let p = Path::new(path);
        let read_dir = fs::read_dir(p)
            .map_err(|e| format!("Failed to read directory '{}': {}", path, e))?;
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
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        let canonical = p.to_string_lossy().into_owned();
        Ok((canonical, entries))
    }

    pub fn mkdir(&self, path: &str) -> Result<(), String> {
        fs::create_dir_all(path).map_err(|e| format!("Create folder failed: {}", e))
    }

    pub fn rename(&self, from: &str, to: &str) -> Result<(), String> {
        fs::rename(from, to).map_err(|e| format!("Rename failed: {}", e))
    }

    pub fn delete(&self, path: &str, recursive: bool) -> Result<(), String> {
        let p = Path::new(path);
        if is_protected_root_path(p) {
            return Err(format!("Refusing to delete filesystem or drive root '{}'", path));
        }
        let meta = fs::symlink_metadata(p).map_err(|e| format!("Path not found: {}", e))?;
        if meta.file_type().is_symlink() {
            if fs::remove_file(p).is_ok() {
                return Ok(());
            }
            return fs::remove_dir(p).map_err(|e| format!("Delete symlink failed: {}", e));
        }
        if meta.is_dir() {
            if recursive {
                fs::remove_dir_all(p).map_err(|e| format!("Delete folder failed: {}", e))
            } else {
                fs::remove_dir(p).map_err(|e| format!("Delete empty folder failed: {}", e))
            }
        } else {
            fs::remove_file(p).map_err(|e| format!("Delete file failed: {}", e))
        }
    }

    pub fn start_download(
        &mut self,
        transfer_id: u32,
        path: String,
        control_tx: mpsc::Sender<WireFrame>,
        raw_out_tx: mpsc::Sender<WireFrame>,
    ) {
        self.download_cancels
            .retain(|_, slot| !slot.done.load(Ordering::Relaxed));
        if self.download_cancels.len() >= MAX_CONCURRENT_DOWNLOADS {
            send_transfer_err(
                &control_tx,
                transfer_id,
                &format!(
                    "Too many concurrent downloads (limit {})",
                    MAX_CONCURRENT_DOWNLOADS
                ),
            );
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        self.download_cancels.insert(
            transfer_id,
            DownloadSlot {
                cancel: Arc::clone(&cancel),
                done: Arc::clone(&done),
            },
        );

        std::thread::spawn(move || {
            let _done_guard = DoneGuard(done);
            let p = Path::new(&path);
            let mut file = match File::open(p) {
                Ok(f) => f,
                Err(e) => {
                    send_transfer_err(&control_tx, transfer_id, &format!("Open failed: {}", e));
                    return;
                }
            };
            let total_size = file.metadata().map(|m| m.len()).unwrap_or(0);
            let filename = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "download.bin".to_string());

            if let Ok(meta_frame) = WireFrame::control(&ClientMessage::FsDownloadMeta {
                transfer_id,
                filename,
                total_size,
            }) {
                if control_tx.blocking_send(meta_frame).is_err() {
                    return;
                }
            }

            let mut buf = vec![0u8; FILE_CHUNK_SIZE];
            let mut hasher = Context::new(&SHA256);
            let mut seq: u32 = 0;
            let mut sent_bytes: u64 = 0;

            loop {
                if cancel.load(Ordering::SeqCst) {
                    let _ = raw_out_tx.blocking_send(WireFrame::file_chunk(
                        transfer_id,
                        seq,
                        FILE_FLAG_CANCEL,
                        &[],
                    ));
                    return;
                }
                match file.read(&mut buf) {
                    Ok(0) => {
                        let eof_frame =
                            WireFrame::file_chunk(transfer_id, seq, FILE_FLAG_EOF, &[]);
                        let _ = raw_out_tx.blocking_send(eof_frame);
                        let digest = hasher.finish();
                        let sha256 = hex::encode(digest.as_ref());
                        if let Ok(done) = WireFrame::control(&ClientMessage::FsTransferComplete {
                            transfer_id,
                            bytes: sent_bytes,
                            sha256,
                        }) {
                            let _ = control_tx.blocking_send(done);
                        }
                        return;
                    }
                    Ok(n) => {
                        hasher.update(&buf[..n]);
                        sent_bytes += n as u64;
                        let chunk =
                            WireFrame::file_chunk(transfer_id, seq, FILE_FLAG_DATA, &buf[..n]);
                        if raw_out_tx.blocking_send(chunk).is_err() {
                            return;
                        }
                        seq = seq.wrapping_add(1);
                    }
                    Err(e) => {
                        send_transfer_err(&control_tx, transfer_id, &format!("Read error: {}", e));
                        return;
                    }
                }
            }
        });
    }

    pub fn start_upload(
        &mut self,
        transfer_id: u32,
        dir: &str,
        filename: &str,
        total_size: u64,
    ) -> Result<(), String> {
        if total_size > MAX_UPLOAD_BYTES {
            return Err(format!(
                "Upload exceeds maximum allowed size of {} bytes",
                MAX_UPLOAD_BYTES
            ));
        }
        if self.uploads.len() >= MAX_CONCURRENT_UPLOADS {
            return Err(format!(
                "Too many concurrent uploads (limit {})",
                MAX_CONCURRENT_UPLOADS
            ));
        }
        let safe_name = Path::new(filename)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty() && n != "." && n != "..")
            .ok_or_else(|| "Invalid upload filename".to_string())?;

        let dir_path = Path::new(dir);
        let dir_meta = fs::symlink_metadata(dir_path)
            .map_err(|e| format!("Destination directory '{}' inaccessible: {}", dir, e))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(format!(
                "Destination '{}' must be a real directory (symlinks rejected)",
                dir
            ));
        }

        let final_path = dir_path.join(&safe_name);
        if let Ok(meta) = fs::symlink_metadata(&final_path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to overwrite symlink '{}'",
                    final_path.display()
                ));
            }
        }
        let part_path = dir_path.join(format!(
            ".{}.tetherguard_upload_{}.tmp",
            safe_name,
            uuid::Uuid::new_v4().simple()
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)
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
    ) -> Result<Option<(u64, String)>, String> {
        if flags == FILE_FLAG_CANCEL {
            self.cancel(transfer_id);
            return Err("Upload cancelled".to_string());
        }

        let (overflow_msg, write_err) = {
            let upload = self
                .uploads
                .get_mut(&transfer_id)
                .ok_or_else(|| format!("Unknown upload transfer {}", transfer_id))?;

            let next_written = upload.written.saturating_add(data.len() as u64);
            if next_written > MAX_UPLOAD_BYTES {
                (
                    Some(format!(
                        "Upload exceeded maximum allowed size of {} bytes",
                        MAX_UPLOAD_BYTES
                    )),
                    None,
                )
            } else if upload.expected_size > 0 && next_written > upload.expected_size {
                (
                    Some(format!(
                        "Upload exceeded declared size of {} bytes",
                        upload.expected_size
                    )),
                    None,
                )
            } else if !data.is_empty() {
                match upload.file.write_all(data) {
                    Ok(()) => {
                        upload.hasher.update(data);
                        upload.written = next_written;
                        (None, None)
                    }
                    Err(e) => (None, Some(format!("Upload write failed: {}", e))),
                }
            } else {
                (None, None)
            }
        };

        if let Some(msg) = overflow_msg.or(write_err) {
            self.cancel(transfer_id);
            return Err(msg);
        }

        if flags == FILE_FLAG_EOF {
            let mut finished = self.uploads.remove(&transfer_id).unwrap();
            let _ = finished.file.flush();
            drop(finished.file);

            if finished.expected_size > 0 && finished.written != finished.expected_size {
                let _ = fs::remove_file(&finished.part_path);
                return Err(format!(
                    "Upload size mismatch: expected {} bytes, received {}",
                    finished.expected_size, finished.written
                ));
            }
            if let Ok(meta) = fs::symlink_metadata(&finished.final_path) {
                if meta.file_type().is_symlink() {
                    let _ = fs::remove_file(&finished.part_path);
                    return Err(format!(
                        "Refusing to overwrite symlink '{}'",
                        finished.final_path.display()
                    ));
                }
            }
            if let Err(e) = fs::rename(&finished.part_path, &finished.final_path) {
                let _ = fs::remove_file(&finished.part_path);
                return Err(format!("Failed to finalize uploaded file: {}", e));
            }
            let digest = finished.hasher.finish();
            return Ok(Some((finished.written, hex::encode(digest.as_ref()))));
        }

        Ok(None)
    }

    pub fn cancel(&mut self, transfer_id: u32) {
        if let Some(slot) = self.download_cancels.remove(&transfer_id) {
            slot.cancel.store(true, Ordering::SeqCst);
        }
        if let Some(up) = self.uploads.remove(&transfer_id) {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
        }
    }

    pub fn cancel_all(&mut self) {
        for (_, slot) in self.download_cancels.drain() {
            slot.cancel.store(true, Ordering::SeqCst);
        }
        for (_, up) in self.uploads.drain() {
            drop(up.file);
            let _ = fs::remove_file(&up.part_path);
        }
    }
}

impl Drop for FileTransferManager {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_windows_segments(rest: &str) -> Vec<&str> {
    let mut stack = Vec::new();
    for seg in rest.split(|c| c == '\\' || c == '/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    stack
}

fn is_single_root_string(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "\\" {
        return true;
    }
    // Strip Windows extended-length prefix \\?\ if present from canonicalize().
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return resolve_windows_segments(&stripped[2..]).is_empty();
    }
    if let Some(unc) = stripped.strip_prefix("\\\\") {
        let mut iter = unc
            .split(|c| c == '\\' || c == '/')
            .filter(|s| !s.is_empty());
        let _server = match iter.next() {
            Some(s) => s,
            None => return true,
        };
        let _share = match iter.next() {
            Some(s) => s,
            None => return true,
        };
        let mut post_share = Vec::new();
        for seg in iter {
            if seg == "." {
                continue;
            }
            if seg == ".." {
                post_share.pop();
            } else {
                post_share.push(seg);
            }
        }
        if post_share.is_empty() {
            return true;
        }
    }
    false
}

fn is_protected_root_path(p: &Path) -> bool {
    let raw = p.to_string_lossy();
    if is_single_root_string(&raw) {
        return true;
    }
    let normalized = normalize_lexical(p);
    if is_single_root_string(&normalized.to_string_lossy()) || normalized.parent().is_none() {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(p) {
        if is_single_root_string(&canon.to_string_lossy()) || canon.parent().is_none() {
            return true;
        }
    }
    p.parent().is_none()
}

fn send_transfer_err(control_tx: &mpsc::Sender<WireFrame>, transfer_id: u32, err: &str) {
    if let Ok(frame) = WireFrame::control(&ClientMessage::FsTransferError {
        transfer_id,
        error: err.to_string(),
    }) {
        let _ = control_tx.blocking_send(frame);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_paths_are_protected_from_delete() {
        let mgr = FileTransferManager::new();
        for bad in ["/", "C:\\", "C:/", "C:", "\\\\server\\share", "", "/tmp/..", "C:\\Windows\\.."] {
            let err = mgr.delete(bad, true).unwrap_err();
            assert!(
                err.contains("Refusing to delete"),
                "Expected root protection for '{}', got: {}",
                bad,
                err
            );
        }
    }

    #[test]
    fn upload_limits_overflow_cleanup_and_randomized_temp_names() {
        let dir = std::env::temp_dir().join(format!(
            "tetherguard-files-sec-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let dir_s = dir.to_string_lossy().into_owned();
        let mut mgr = FileTransferManager::new();

        // Size cap enforced upfront.
        let over_err = mgr
            .start_upload(1, &dir_s, "huge.bin", MAX_UPLOAD_BYTES + 1)
            .unwrap_err();
        assert!(over_err.contains("maximum allowed size"));

        // Concurrency cap enforced.
        for i in 0..MAX_CONCURRENT_UPLOADS {
            mgr.start_upload(100 + i as u32, &dir_s, &format!("f{}.bin", i), 10)
                .expect("within concurrency limit");
        }
        let conc_err = mgr
            .start_upload(999, &dir_s, "extra.bin", 10)
            .unwrap_err();
        assert!(conc_err.contains("concurrent uploads"));

        // Temp filenames are hidden + randomized with UUID.
        let part_name = mgr.uploads[&100]
            .part_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(part_name.starts_with(".f0.bin.tetherguard_upload_"));
        assert!(part_name.ends_with(".tmp"));

        // Chunk overflow cancels upload and deletes temp file.
        let part_path = mgr.uploads[&100].part_path.clone();
        let err = mgr
            .handle_upload_chunk(100, FILE_FLAG_DATA, &[0u8; 16])
            .unwrap_err();
        assert!(err.contains("exceeded declared size"));
        assert!(!part_path.exists());

        mgr.cancel_all();
        let _ = fs::remove_dir_all(&dir);
    }
}
