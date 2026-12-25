//! Safe, zero-key-damage self-updater for `tether-server`.
//!
//! Only replaces the `tether-server` executable on disk — never touches `--data-dir`
//! (PKI key groups, client certificates, admin accounts, TLS certificates, or settings).
//! All paired agents automatically reconnect to the updated server using their existing keys.

use flate2::read::{DeflateDecoder, GzDecoder};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tether_core::sha256_hex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;
use tokio_rustls::TlsConnector;

pub const DEFAULT_GITHUB_REPO: &str = "RustedKeyboard/Tether";
pub const MAX_UPDATE_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_DECOMPRESSED_BINARY_BYTES: usize = 96 * 1024 * 1024;
const MAX_DECOMPRESSED_TAR_BYTES: usize = 128 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub repo: String,
    pub release_url: String,
    pub release_notes: String,
    pub published_at: String,
    pub host_platform: String,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub asset_url: Option<String>,
    pub sha256sums_url: Option<String>,
    pub auto_update_supported: bool,
    pub data_dir_preserved: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateApplyResult {
    pub status: String,
    pub previous_version: String,
    pub new_version: String,
    pub binary_sha256: String,
    pub archive_sha256: Option<String>,
    pub restart_mode: String,
    pub message: String,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    size: u64,
    browser_download_url: String,
}

pub fn host_platform_id() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn host_release_asset_name() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("tether-server-windows-x64.zip"),
        ("linux", "x86_64") => Some("tether-server-linux-x64.tar.gz"),
        ("linux", "aarch64") => Some("tether-server-linux-arm64.tar.gz"),
        ("macos", "aarch64") => Some("tether-server-macos-arm64.tar.gz"),
        _ => None,
    }
}

pub fn server_binary_filename() -> &'static str {
    if cfg!(windows) {
        "tether-server.exe"
    } else {
        "tether-server"
    }
}

pub fn normalize_version(v: &str) -> String {
    v.trim().trim_start_matches(['v', 'V']).to_string()
}

pub fn parse_semver_tuple(v: &str) -> Option<(u64, u64, u64, bool)> {
    let clean = normalize_version(v);
    let (core, is_pre) = match clean.split_once('-') {
        Some((c, pre)) => (c, !pre.trim().is_empty()),
        None => (clean.as_str(), false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch, is_pre))
}

pub fn compare_semver(a: &str, b: &str) -> Ordering {
    match (parse_semver_tuple(a), parse_semver_tuple(b)) {
        (Some((am, an, ap, apre)), Some((bm, bn, bp, bpre))) => {
            (am, an, ap).cmp(&(bm, bn, bp)).then_with(|| match (apre, bpre) {
                (false, true) => Ordering::Greater,
                (true, false) => Ordering::Less,
                _ => Ordering::Equal,
            })
        }
        _ => normalize_version(a).cmp(&normalize_version(b)),
    }
}

pub fn parse_sha256sums(text: &str, target_filename: &str) -> Option<String> {
    let wanted = target_filename.trim().trim_start_matches("./");
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut split = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
        let hash = split.next()?.trim();
        let rest = split.next()?.trim().trim_start_matches('*').trim_start_matches("./");
        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && rest == wanted {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn validate_repo_slug(repo: &str) -> Result<String, String> {
    let trimmed = repo.trim().trim_matches('/');
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err("Repository must be in 'owner/repo' format".to_string());
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        return Err("Invalid GitHub repository slug".to_string());
    }
    Ok(format!("{}/{}", owner, name))
}

fn is_allowed_github_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "api.github.com"
        || h == "github.com"
        || h.ends_with(".githubusercontent.com")
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("Refusing non-HTTPS update URL: {}", url))?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("Invalid HTTPS authority in URL: {}", url));
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if !h.contains(']') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in URL: {}", url))?;
            (h.to_string(), parsed)
        } else {
            (authority.to_string(), 443)
        }
    } else {
        (authority.to_string(), 443)
    };
    if port != 443 || !is_allowed_github_host(&host) {
        return Err(format!(
            "Refusing update download from non-GitHub host '{}:{}'",
            host, port
        ));
    }
    Ok((host, port, path_and_query.to_string()))
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("Malformed chunked HTTP response (missing size CRLF)".to_string());
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| "Invalid UTF-8 in chunk size".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("Invalid chunk size '{}'", hex_part))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("HTTP download exceeded {} byte limit", max_bytes));
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err("Truncated chunked HTTP response".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}

#[allow(deprecated)]
pub async fn https_get(
    url: &str,
    accept: &str,
    current_version: &str,
    max_bytes: usize,
    total_timeout: Duration,
) -> Result<Vec<u8>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let mut current_url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (host, port, path_and_query) = parse_https_url(&current_url)?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("Invalid TLS hostname '{}'", host))?;

        let stream = time::timeout(Duration::from_secs(15), TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| format!("Timed out connecting to {}:{}", host, port))?
            .map_err(|e| format!("Failed connecting to {}:{}: {}", host, port, e))?;

        let mut tls = time::timeout(Duration::from_secs(15), connector.connect(server_name, stream))
            .await
            .map_err(|_| format!("TLS handshake timed out with {}", host))?
            .map_err(|e| format!("TLS handshake failed with {}: {}", host, e))?;

        let host_hdr = if port == 443 {
            host.clone()
        } else {
            format!("{}:{}", host, port)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: tether-server/{}\r\nAccept: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path_and_query, host_hdr, current_version, accept
        );
        time::timeout(Duration::from_secs(15), tls.write_all(req.as_bytes()))
            .await
            .map_err(|_| "Timed out sending HTTPS request".to_string())?
            .map_err(|e| format!("Failed writing HTTPS request: {}", e))?;
        let _ = tls.flush().await;

        let mut raw = Vec::with_capacity(8192);
        let mut buf = [0u8; 32 * 1024];
        let header_end: usize;
        let read_fut = async {
            loop {
                let n = tls
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("HTTPS read error: {}", e))?;
                if n == 0 {
                    break;
                }
                if raw.len().saturating_add(n) > max_bytes.saturating_add(64 * 1024) {
                    return Err(format!("HTTPS response exceeded {} byte limit", max_bytes));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Ok::<(), String>(())
        };
        time::timeout(total_timeout, read_fut)
            .await
            .map_err(|_| format!("Timed out downloading {}", current_url))??;

        let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("Invalid HTTPS response (missing header terminator)".to_string());
        };
        header_end = pos;
        let header_text = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("Malformed HTTP status line: '{}'", status_line))?;

        let mut location: Option<String> = None;
        let mut is_chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("location") {
                    location = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let loc = location
                .ok_or_else(|| format!("HTTP {} redirect missing Location header", status_code))?;
            current_url = if loc.starts_with("https://") {
                loc
            } else if loc.starts_with('/') {
                format!("https://{}{}", host_hdr, loc)
            } else {
                return Err(format!("Refusing unsafe redirect target '{}'", loc));
            };
            continue;
        }

        let body_slice = &raw[header_end + 4..];
        let body = if is_chunked {
            decode_chunked_body(body_slice, max_bytes)?
        } else {
            if body_slice.len() > max_bytes {
                return Err(format!("HTTPS body exceeded {} byte limit", max_bytes));
            }
            body_slice.to_vec()
        };

        if !(200..300).contains(&status_code) {
            let snippet = String::from_utf8_lossy(&body[..body.len().min(200)]);
            return Err(format!(
                "HTTPS request to {} failed with HTTP {}: {}",
                current_url, status_code, snippet
            ));
        }

        return Ok(body);
    }

    Err(format!("Too many HTTPS redirects (>{})", MAX_REDIRECTS))
}

pub async fn check_latest_github_release(
    repo: Option<&str>,
    current_version: &str,
    data_dir: &Path,
) -> Result<UpdateCheckResult, String> {
    let repo_slug = validate_repo_slug(repo.unwrap_or(DEFAULT_GITHUB_REPO))?;
    let api_url = format!("https://api.github.com/repos/{}/releases/latest", repo_slug);
    let body = https_get(
        &api_url,
        "application/vnd.github+json",
        current_version,
        2 * 1024 * 1024,
        Duration::from_secs(20),
    )
    .await?;

    let rel: GitHubRelease = serde_json::from_slice(&body)
        .map_err(|e| format!("Failed to parse GitHub release JSON: {}", e))?;
    let latest_version = normalize_version(&rel.tag_name);
    let update_available = compare_semver(&latest_version, current_version) == Ordering::Greater;
    let wanted_asset = host_release_asset_name();

    let matched_asset = wanted_asset
        .and_then(|name| rel.assets.iter().find(|a| a.name == name));
    let sums_asset = rel.assets.iter().find(|a| a.name == "SHA256SUMS.txt");

    let release_notes = rel
        .body
        .unwrap_or_default()
        .chars()
        .take(2000)
        .collect::<String>();

    Ok(UpdateCheckResult {
        current_version: normalize_version(current_version),
        latest_version,
        latest_tag: rel.tag_name,
        update_available,
        repo: repo_slug.clone(),
        release_url: rel
            .html_url
            .unwrap_or_else(|| format!("https://github.com/{}/releases", repo_slug)),
        release_notes,
        published_at: rel.published_at.unwrap_or_default(),
        host_platform: host_platform_id(),
        asset_name: matched_asset.map(|a| a.name.clone()),
        asset_size: matched_asset.map(|a| a.size),
        asset_url: matched_asset.map(|a| a.browser_download_url.clone()),
        sha256sums_url: sums_asset.map(|a| a.browser_download_url.clone()),
        auto_update_supported: matched_asset.is_some() && sums_asset.is_some(),
        data_dir_preserved: data_dir.to_string_lossy().to_string(),
    })
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    if off + 2 > buf.len() {
        return Err("Unexpected EOF in archive header".to_string());
    }
    Ok(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    if off + 4 > buf.len() {
        return Err("Unexpected EOF in archive header".to_string());
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

/// Pure-Rust ZIP extractor supporting Stored (0) and Deflate (8) entries.
pub fn extract_from_zip(zip_bytes: &[u8], target_basename: &str) -> Result<Vec<u8>, String> {
    if zip_bytes.len() < 22 {
        return Err("ZIP archive is too small".to_string());
    }
    let search_start = zip_bytes.len().saturating_sub(65_557);
    let eocd_pos = (search_start..=zip_bytes.len() - 22)
        .rev()
        .find(|&i| &zip_bytes[i..i + 4] == b"PK\x05\x06")
        .ok_or_else(|| "ZIP End-of-Central-Directory record not found".to_string())?;

    let total_entries = read_u16_le(zip_bytes, eocd_pos + 10)? as usize;
    let cd_size = read_u32_le(zip_bytes, eocd_pos + 12)? as usize;
    let cd_offset = read_u32_le(zip_bytes, eocd_pos + 16)? as usize;
    if cd_offset.saturating_add(cd_size) > zip_bytes.len() {
        return Err("ZIP central directory out of bounds".to_string());
    }

    let mut pos = cd_offset;
    for _ in 0..total_entries {
        if pos + 46 > zip_bytes.len() || &zip_bytes[pos..pos + 4] != b"PK\x01\x02" {
            return Err("Invalid ZIP central directory entry".to_string());
        }
        let method = read_u16_le(zip_bytes, pos + 10)?;
        let comp_size = read_u32_le(zip_bytes, pos + 20)? as usize;
        let uncomp_size = read_u32_le(zip_bytes, pos + 24)? as usize;
        let name_len = read_u16_le(zip_bytes, pos + 28)? as usize;
        let extra_len = read_u16_le(zip_bytes, pos + 30)? as usize;
        let comment_len = read_u16_le(zip_bytes, pos + 32)? as usize;
        let local_hdr_off = read_u32_le(zip_bytes, pos + 42)? as usize;

        if pos + 46 + name_len + extra_len + comment_len > zip_bytes.len() {
            return Err("ZIP entry metadata exceeds archive bounds".to_string());
        }
        let name = String::from_utf8_lossy(&zip_bytes[pos + 46..pos + 46 + name_len]);
        let basename = name.rsplit(['/', '\\']).next().unwrap_or("");
        pos += 46 + name_len + extra_len + comment_len;

        if basename.eq_ignore_ascii_case(target_basename) {
            if uncomp_size == 0 || uncomp_size > MAX_DECOMPRESSED_BINARY_BYTES {
                return Err(format!(
                    "Extracted binary size {} bytes is outside allowed limits",
                    uncomp_size
                ));
            }
            if local_hdr_off + 30 > zip_bytes.len()
                || &zip_bytes[local_hdr_off..local_hdr_off + 4] != b"PK\x03\x04"
            {
                return Err("Invalid ZIP local file header".to_string());
            }
            let l_name_len = read_u16_le(zip_bytes, local_hdr_off + 26)? as usize;
            let l_extra_len = read_u16_le(zip_bytes, local_hdr_off + 28)? as usize;
            let data_start = local_hdr_off + 30 + l_name_len + l_extra_len;
            if data_start.saturating_add(comp_size) > zip_bytes.len() {
                return Err("ZIP compressed data exceeds archive bounds".to_string());
            }
            let comp_slice = &zip_bytes[data_start..data_start + comp_size];
            return match method {
                0 => Ok(comp_slice.to_vec()),
                8 => {
                    let mut dec = DeflateDecoder::new(comp_slice).take((MAX_DECOMPRESSED_BINARY_BYTES + 1) as u64);
                    let mut out = Vec::with_capacity(uncomp_size);
                    dec.read_to_end(&mut out)
                        .map_err(|e| format!("Failed inflating ZIP entry '{}': {}", name, e))?;
                    if out.len() != uncomp_size {
                        return Err(format!(
                            "ZIP inflated size mismatch (expected {}, got {})",
                            uncomp_size,
                            out.len()
                        ));
                    }
                    Ok(out)
                }
                other => Err(format!("Unsupported ZIP compression method {}", other)),
            };
        }
    }

    Err(format!(
        "ZIP archive does not contain '{}'",
        target_basename
    ))
}

fn parse_tar_octal(field: &[u8]) -> Result<usize, String> {
    let s = std::str::from_utf8(field)
        .map_err(|_| "Invalid UTF-8 in tar octal field".to_string())?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(s, 8).map_err(|_| format!("Invalid tar octal size '{}'", s))
}

/// Pure-Rust `.tar.gz` extractor for USTAR/GNU tarballs.
pub fn extract_from_tar_gz(tar_gz_bytes: &[u8], target_basename: &str) -> Result<Vec<u8>, String> {
    let mut gz = GzDecoder::new(tar_gz_bytes).take((MAX_DECOMPRESSED_TAR_BYTES + 1) as u64);
    let mut tar = Vec::new();
    gz.read_to_end(&mut tar)
        .map_err(|e| format!("Failed decompressing .tar.gz archive: {}", e))?;
    if tar.len() > MAX_DECOMPRESSED_TAR_BYTES {
        return Err("Decompressed .tar.gz exceeded safety size limit".to_string());
    }

    let mut pos = 0usize;
    let mut gnu_long_name: Option<String> = None;
    while pos + 512 <= tar.len() {
        let hdr = &tar[pos..pos + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let size = parse_tar_octal(&hdr[124..136])?;
        let typeflag = hdr[156];
        let raw_name = std::str::from_utf8(&hdr[0..100])
            .unwrap_or("")
            .trim_end_matches('\0');
        let prefix = std::str::from_utf8(&hdr[345..500])
            .unwrap_or("")
            .trim_end_matches('\0');
        let full_name = if let Some(long) = gnu_long_name.take() {
            long
        } else if !prefix.is_empty() {
            format!("{}/{}", prefix, raw_name)
        } else {
            raw_name.to_string()
        };

        let data_start = pos + 512;
        if data_start.saturating_add(size) > tar.len() {
            return Err("Truncated .tar.gz entry".to_string());
        }
        let data = &tar[data_start..data_start + size];
        let padded = size.div_ceil(512) * 512;
        pos = data_start + padded;

        if typeflag == b'L' {
            gnu_long_name = Some(
                String::from_utf8_lossy(data)
                    .trim_end_matches('\0')
                    .to_string(),
            );
            continue;
        }

        if typeflag == 0 || typeflag == b'0' {
            let basename = full_name.rsplit('/').next().unwrap_or("");
            if basename.eq_ignore_ascii_case(target_basename) {
                if data.is_empty() || data.len() > MAX_DECOMPRESSED_BINARY_BYTES {
                    return Err("Extracted binary size outside allowed limits".to_string());
                }
                return Ok(data.to_vec());
            }
        }
    }

    Err(format!(
        "tar.gz archive does not contain '{}'",
        target_basename
    ))
}

pub fn check_host_executable_magic(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 64 {
        return Err("Update binary is too small to be a valid executable".to_string());
    }
    #[cfg(windows)]
    {
        if &bytes[0..2] != b"MZ" {
            return Err("Update binary is not a valid Windows PE executable (missing MZ header)".to_string());
        }
    }
    #[cfg(target_os = "linux")]
    {
        if &bytes[0..4] != b"\x7fELF" {
            return Err("Update binary is not a valid Linux ELF executable".to_string());
        }
    }
    #[cfg(target_os = "macos")]
    {
        let magic = &bytes[0..4];
        let ok = magic == [0xFE, 0xED, 0xFA, 0xCE]
            || magic == [0xFE, 0xED, 0xFA, 0xCF]
            || magic == [0xCE, 0xFA, 0xED, 0xFE]
            || magic == [0xCF, 0xFA, 0xED, 0xFE]
            || magic == [0xCA, 0xFE, 0xBA, 0xBE];
        if !ok {
            return Err("Update binary is not a valid macOS Mach-O executable".to_string());
        }
    }
    Ok(())
}

/// Extracts `tether-server` from a `.zip`, `.tar.gz`, or accepts a raw host executable directly.
pub fn extract_server_binary(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 4 {
        return Err("Uploaded update payload is empty or truncated".to_string());
    }
    let bin_name = server_binary_filename();
    let extracted = if &bytes[0..4] == b"PK\x03\x04" {
        extract_from_zip(bytes, bin_name)?
    } else if bytes[0] == 0x1F && bytes[1] == 0x8B {
        extract_from_tar_gz(bytes, bin_name)?
    } else {
        bytes.to_vec()
    };
    check_host_executable_magic(&extracted)?;
    Ok(extracted)
}

/// Filters out internal self-update handoff arguments while preserving all user CLI flags
/// (`--bind-addr`, `--agent-bind-addr`, `--data-dir`, `--no-tls`, `--tls-cert`, etc.).
pub fn preserved_restart_args(raw_args: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(raw_args.len());
    let mut i = 0;
    while i < raw_args.len() {
        let s = raw_args[i].to_string_lossy();
        if s == "--wait-pid" || s == "--cleanup-old" {
            i += 2;
            continue;
        }
        if s.starts_with("--wait-pid=") || s.starts_with("--cleanup-old=") {
            i += 1;
            continue;
        }
        out.push(raw_args[i].clone());
        i += 1;
    }
    out
}

/// Stages the extracted binary beside the current executable and verifies it runs `--version`
/// cleanly on this host BEFORE touching the running binary or `--data-dir`.
pub fn stage_and_verify_binary(
    binary_bytes: &[u8],
    current_exe: &Path,
) -> Result<(PathBuf, String, String), String> {
    check_host_executable_magic(binary_bytes)?;
    let bin_sha = sha256_hex(binary_bytes);
    let parent = current_exe
        .parent()
        .ok_or_else(|| "Cannot determine directory of current server executable".to_string())?;
    let staged_name = if cfg!(windows) {
        format!(".tether-server-update-{}.tmp.exe", std::process::id())
    } else {
        format!(".tether-server-update-{}.tmp", std::process::id())
    };
    let staged_path = parent.join(staged_name);
    fs::write(&staged_path, binary_bytes).map_err(|e| {
        format!(
            "Failed to stage updated binary at '{}' (check directory write permissions): {}",
            staged_path.display(),
            e
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755));
    }

    // Pre-flight check: confirm the new binary actually runs on this OS/arch and identifies as tether-server.
    let mut cmd = Command::new(&staged_path);
    cmd.arg("--version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_file(&staged_path);
            return Err(format!("Pre-flight verification failed to launch staged binary: {}", e));
        }
    };
    if !output.status.success() {
        let _ = fs::remove_file(&staged_path);
        return Err(format!(
            "Pre-flight verification failed: staged binary exited with {}",
            output.status
        ));
    }
    let ver_stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let verified_ver = ver_stdout
        .strip_prefix("tether-server ")
        .map(|s| normalize_version(s))
        .ok_or_else(|| {
            let _ = fs::remove_file(&staged_path);
            format!(
                "Pre-flight verification rejected binary: unexpected --version output '{}'",
                ver_stdout
            )
        })?;

    Ok((staged_path, verified_ver, bin_sha))
}

/// Atomically swaps the verified staged binary into `current_exe`, preserving all CLI flags and
/// returning the restart mode (`"systemd"` or `"respawn"`).
/// Caller MUST flush its HTTP response, wait ~250ms, and call `std::process::exit(0)`.
pub fn swap_and_schedule_restart(staged_path: &Path, current_exe: &Path) -> Result<String, String> {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let restart_args = preserved_restart_args(&raw_args);
    let my_pid = std::process::id();

    #[cfg(windows)]
    {
        let old_path = current_exe.with_extension("exe.old");
        let _ = fs::remove_file(&old_path);
        fs::rename(current_exe, &old_path).map_err(|e| {
            let _ = fs::remove_file(staged_path);
            format!(
                "Failed moving running executable '{}' aside: {}",
                current_exe.display(),
                e
            )
        })?;
        if let Err(e) = fs::rename(staged_path, current_exe) {
            let _ = fs::rename(&old_path, current_exe);
            let _ = fs::remove_file(staged_path);
            return Err(format!(
                "Failed moving updated executable into place (rolled back): {}",
                e
            ));
        }

        let is_bg = restart_args
            .iter()
            .any(|a| a.to_string_lossy() == "--background");
        let mut cmd = Command::new(current_exe);
        cmd.arg("--wait-pid")
            .arg(my_pid.to_string())
            .arg("--cleanup-old")
            .arg(&old_path);
        cmd.args(&restart_args);
        if is_bg {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if let Err(e) = cmd.spawn() {
            // Roll back on spawn failure so the current binary on disk stays intact.
            let _ = fs::remove_file(current_exe);
            let _ = fs::rename(&old_path, current_exe);
            return Err(format!(
                "Failed spawning updated server '{}' (rolled back): {}",
                current_exe.display(),
                e
            ));
        }
        Ok("respawn".to_string())
    }

    #[cfg(not(windows))]
    {
        let old_path = current_exe.with_extension("old");
        let _ = fs::remove_file(&old_path);
        let _ = fs::copy(current_exe, &old_path);

        if let Err(e) = fs::rename(staged_path, current_exe) {
            let _ = fs::remove_file(staged_path);
            return Err(format!(
                "Failed atomically replacing '{}': {}",
                current_exe.display(),
                e
            ));
        }

        // If managed by systemd (INVOCATION_ID is set), exiting 0 lets systemd Restart=always
        // launch the updated binary cleanly with zero port conflict or double-spawning.
        if std::env::var_os("INVOCATION_ID").is_some() {
            let _ = fs::remove_file(&old_path);
            return Ok("systemd".to_string());
        }

        let mut cmd = Command::new(current_exe);
        cmd.arg("--wait-pid")
            .arg(my_pid.to_string())
            .arg("--cleanup-old")
            .arg(&old_path);
        cmd.args(&restart_args);
        if let Err(e) = cmd.spawn() {
            let _ = fs::rename(&old_path, current_exe);
            return Err(format!(
                "Failed spawning updated server '{}' (rolled back): {}",
                current_exe.display(),
                e
            ));
        }
        Ok("respawn".to_string())
    }
}

/// Called at the very start of `main()` before binding sockets so the newly spawned updated
/// server cleanly waits for the old process to release its listening ports and deletes `.old`.
pub fn wait_for_previous_process_and_cleanup(wait_pid: Option<u32>, cleanup_old: Option<&Path>) {
    #[cfg(windows)]
    {
        let _ = wait_pid;
        if let Some(old) = cleanup_old {
            // Windows holds an exclusive lock on the old running .exe until the old process
            // fully terminates and closes all sockets; retrying remove_file waits cleanly.
            for _ in 0..100 {
                if !old.exists() {
                    break;
                }
                if fs::remove_file(old).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        } else if wait_pid.is_some() {
            std::thread::sleep(Duration::from_millis(600));
        }
    }

    #[cfg(not(windows))]
    {
        if let Some(pid) = wait_pid {
            for _ in 0..100 {
                let alive = Command::new("kill")
                    .args(["-0", &pid.to_string()])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !alive {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        if let Some(old) = cleanup_old {
            let _ = fs::remove_file(old);
        }
    }
}

/// End-to-end GitHub Release download, SHA-256 verification, extraction, pre-flight test, and swap.
pub async fn download_verify_and_apply_github_release(
    repo: Option<&str>,
    current_version: &str,
    data_dir: &Path,
) -> Result<UpdateApplyResult, String> {
    let check = check_latest_github_release(repo, current_version, data_dir).await?;
    let asset_name = check.asset_name.clone().ok_or_else(|| {
        format!(
            "No prebuilt release archive found for platform '{}'. Use Manual Upload instead.",
            check.host_platform
        )
    })?;
    let asset_url = check
        .asset_url
        .clone()
        .ok_or_else(|| "Release asset download URL missing".to_string())?;
    let sums_url = check
        .sha256sums_url
        .clone()
        .ok_or_else(|| "Release is missing SHA256SUMS.txt — refusing unverified download".to_string())?;

    let sums_bytes = https_get(
        &sums_url,
        "text/plain",
        current_version,
        256 * 1024,
        Duration::from_secs(20),
    )
    .await?;
    let sums_text = String::from_utf8_lossy(&sums_bytes);
    let expected_sha = parse_sha256sums(&sums_text, &asset_name).ok_or_else(|| {
        format!(
            "SHA256SUMS.txt does not contain a checksum entry for '{}'",
            asset_name
        )
    })?;

    let archive_bytes = https_get(
        &asset_url,
        "application/octet-stream",
        current_version,
        MAX_UPDATE_ARCHIVE_BYTES,
        Duration::from_secs(180),
    )
    .await?;
    let actual_sha = sha256_hex(&archive_bytes);
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        return Err(format!(
            "SHA-256 verification FAILED for '{}' (expected {}, got {})",
            asset_name, expected_sha, actual_sha
        ));
    }

    let binary_bytes = extract_server_binary(&archive_bytes)?;
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Failed resolving current executable path: {}", e))?;
    let (staged_path, new_version, binary_sha) = stage_and_verify_binary(&binary_bytes, &current_exe)?;
    let restart_mode = swap_and_schedule_restart(&staged_path, &current_exe)?;

    Ok(UpdateApplyResult {
        status: "restarting".to_string(),
        previous_version: normalize_version(current_version),
        new_version: new_version.clone(),
        binary_sha256: binary_sha,
        archive_sha256: Some(actual_sha),
        restart_mode,
        message: format!(
            "Verified v{} (SHA-256 matched) and swapped executable safely without touching '{}'. Restarting now...",
            new_version,
            data_dir.display()
        ),
    })
}

/// Offline / manual upload update: optional SHA-256 verification, archive extraction, pre-flight test, and swap.
pub fn verify_and_apply_uploaded_update(
    payload: &[u8],
    expected_sha256: Option<&str>,
    current_version: &str,
    data_dir: &Path,
) -> Result<UpdateApplyResult, String> {
    if payload.is_empty() || payload.len() > MAX_UPDATE_ARCHIVE_BYTES {
        return Err(format!(
            "Uploaded payload size {} bytes is outside allowed range (1..={} bytes)",
            payload.len(),
            MAX_UPDATE_ARCHIVE_BYTES
        ));
    }
    let payload_sha = sha256_hex(payload);
    if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        if !payload_sha.eq_ignore_ascii_case(exp) {
            return Err(format!(
                "Uploaded file SHA-256 mismatch (expected {}, got {})",
                exp, payload_sha
            ));
        }
    }

    let binary_bytes = extract_server_binary(payload)?;
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Failed resolving current executable path: {}", e))?;
    let (staged_path, new_version, binary_sha) = stage_and_verify_binary(&binary_bytes, &current_exe)?;
    let restart_mode = swap_and_schedule_restart(&staged_path, &current_exe)?;

    Ok(UpdateApplyResult {
        status: "restarting".to_string(),
        previous_version: normalize_version(current_version),
        new_version: new_version.clone(),
        binary_sha256: binary_sha,
        archive_sha256: Some(payload_sha),
        restart_mode,
        message: format!(
            "Verified uploaded v{} and swapped executable safely without touching '{}'. Restarting now...",
            new_version,
            data_dir.display()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, GzEncoder};
    use flate2::Compression;
    use std::io::Write;

    fn build_test_zip(entry_name: &str, payload: &[u8], deflate: bool) -> Vec<u8> {
        let (method, comp): (u16, Vec<u8>) = if deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(payload).unwrap();
            (8, enc.finish().unwrap())
        } else {
            (0, payload.to_vec())
        };
        let name_bytes = entry_name.as_bytes();
        let mut out = Vec::new();
        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // time/date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&comp);

        let cd_offset = out.len() as u32;
        // Central directory header
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // local header offset = 0
        out.extend_from_slice(name_bytes);
        let cd_size = (out.len() as u32) - cd_offset;

        // End of central directory
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn build_test_tar_gz(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut tar = Vec::new();
        let mut hdr = [0u8; 512];
        let nb = entry_name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        let size_oct = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[156] = b'0';
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            tar.extend(std::iter::repeat(0u8).take(512 - rem));
        }
        tar.extend(std::iter::repeat(0u8).take(1024));

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar).unwrap();
        enc.finish().unwrap()
    }

    fn fake_host_exe() -> Vec<u8> {
        let mut buf = vec![0x90u8; 256];
        #[cfg(windows)]
        {
            buf[0] = b'M';
            buf[1] = b'Z';
        }
        #[cfg(target_os = "linux")]
        {
            buf[0..4].copy_from_slice(b"\x7fELF");
        }
        #[cfg(target_os = "macos")]
        {
            buf[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        }
        buf
    }

    #[test]
    fn semver_and_sha256sums_parsing_work() {
        assert_eq!(compare_semver("v1.4.1", "1.4.0"), Ordering::Greater);
        assert_eq!(compare_semver("1.4.1", "v1.4.1"), Ordering::Equal);
        assert_eq!(compare_semver("1.4.0", "1.10.0"), Ordering::Less);
        assert_eq!(compare_semver("1.5.0-rc1", "1.5.0"), Ordering::Less);

        let sums = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  tether-server-windows-x64.zip\n\
                    bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *./tether-server-linux-x64.tar.gz\n";
        assert_eq!(
            parse_sha256sums(sums, "tether-server-windows-x64.zip").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            parse_sha256sums(sums, "tether-server-linux-x64.tar.gz").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert!(parse_sha256sums(sums, "missing.zip").is_none());

        // Host allowlist prevents redirects to arbitrary or internal hosts
        assert!(parse_https_url("https://api.github.com/repos/RustedKeyboard/Tether/releases/latest").is_ok());
        assert!(parse_https_url("https://release-assets.githubusercontent.com/file.zip").is_ok());
        assert!(parse_https_url("https://evil.example.com/file.zip").is_err());
        assert!(parse_https_url("https://127.0.0.1/file.zip").is_err());
        assert!(parse_https_url("http://github.com/file.zip").is_err());
    }

    #[test]
    fn zip_and_tar_gz_extraction_and_arg_preservation() {
        let fake_exe = fake_host_exe();
        let bin = server_binary_filename();

        let zip_stored = build_test_zip(&format!("tether/{}", bin), &fake_exe, false);
        assert_eq!(extract_server_binary(&zip_stored).unwrap(), fake_exe);

        let zip_deflate = build_test_zip(bin, &fake_exe, true);
        assert_eq!(extract_server_binary(&zip_deflate).unwrap(), fake_exe);

        let tgz = build_test_tar_gz(&format!("release/{}", bin), &fake_exe);
        assert_eq!(extract_server_binary(&tgz).unwrap(), fake_exe);

        // Invalid payload is rejected
        assert!(extract_server_binary(b"not an executable or archive at all!!").is_err());

        // Preserves user CLI flags while stripping internal handoff flags
        let raw: Vec<OsString> = vec![
            "--wait-pid",
            "1234",
            "--cleanup-old",
            "C:\\tether.exe.old",
            "--bind-addr",
            "0.0.0.0:443",
            "--data-dir",
            "./my-keys",
            "--no-tls",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let kept = preserved_restart_args(&raw);
        let kept_str: Vec<String> = kept.iter().map(|s| s.to_string_lossy().to_string()).collect();
        assert_eq!(
            kept_str,
            vec!["--bind-addr", "0.0.0.0:443", "--data-dir", "./my-keys", "--no-tls"]
        );
    }
}
