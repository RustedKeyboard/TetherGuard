//! Pure-Rust RFC 8555 / RFC 8737 / RFC 8738 ACME (Let's Encrypt) automated HTTPS provisioning
//! and renewal with:
//! - TLS-ALPN-01 directly on port 443 (`acme-tls/1`) — no port 80 required
//! - HTTP-01 on port 80 fallback (shared with `--http-redirect-port 80` or bound on demand)
//! - Automatic public IP certificates via Let's Encrypt's `shortlived` profile (RFC 8738)
//! - Domain name certificates (90-day standard profile)
//! - Persisted Web UI configuration (`data/acme_config.json`) + silent self-signed fallback
use crate::web_tls::{leaf_cert_validity_epochs_from_pem, ReloadableWebTls};
use tether_core::set_private_file_permissions;
use tokio_util::sync::CancellationToken;

/// Audit callback invoked when automatic ACME provisioning succeeds or fails:
/// `(action, target, detail)`.
pub type AcmeAuditHook = Arc<dyn Fn(&str, &str, &str) + Send + Sync>;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as RingKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time;
use tokio_rustls::TlsConnector;

const LETS_ENCRYPT_PROD_DIR: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING_DIR: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const DEFAULT_RENEW_AGE_SECS: u64 = 60 * 24 * 3600;
const MIN_RENEW_BUFFER_SECS: u64 = 12 * 3600;
const LOOP_CHECK_INTERVAL_SECS: u64 = 3600; // Check hourly so 6-day shortlived IP certs never miss renewal
const FAILURE_BACKOFF_SECS: u64 = 6 * 3600; // Back off 6h after a failed auto-attempt to protect rate limits
pub const ACME_TLS_ALPN_PROTO: &[u8] = b"acme-tls/1";
const ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];
const PUBLIC_IP_ECHO_URLS: &[&str] = &[
    "https://api.ipify.org/",
    "https://icanhazip.com/",
    "https://ifconfig.me/ip",
];

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AcmePersistedConfig {
    pub enabled: bool,
    pub domain: String,
    pub email: String,
    pub staging: bool,
    pub http_port: u16,
    pub last_target: Option<String>,
}

impl Default for AcmePersistedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            domain: String::new(),
            email: String::new(),
            staging: false,
            http_port: 80,
            last_target: None,
        }
    }
}

impl AcmePersistedConfig {
    pub fn load_or_default(data_dir: &Path) -> Self {
        let p = data_dir.join("acme_config.json");
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .map(|mut c| {
                c.sanitize();
                c
            })
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("Failed creating data dir '{}': {}", data_dir.display(), e))?;
        let p = data_dir.join("acme_config.json");
        let tmp = data_dir.join("acme_config.json.tmp");
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed serializing acme_config.json: {}", e))?;
        fs::write(&tmp, json.as_bytes())
            .map_err(|e| format!("Failed writing '{}': {}", tmp.display(), e))?;
        fs::rename(&tmp, &p)
            .map_err(|e| format!("Failed committing '{}': {}", p.display(), e))?;
        Ok(())
    }

    pub fn sanitize(&mut self) {
        self.domain = self
            .domain
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_string();
        // Strip accidental ":port" on domain or IPv4 (preserve bracketless IPv6)
        if self.domain.parse::<IpAddr>().is_err() {
            if let Some((host, port_part)) = self.domain.rsplit_once(':') {
                if !host.contains(':') && port_part.parse::<u16>().is_ok() {
                    self.domain = host.to_string();
                }
            }
        }
        self.email = self.email.trim().to_string();
        if self.http_port == 0 {
            self.http_port = 80;
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct AcmeRuntimeStatus {
    pub state: String,
    pub active_target: Option<String>,
    pub target_kind: Option<String>,
    pub challenge_method: Option<String>,
    pub last_attempt_epoch: u64,
    pub last_success_epoch: u64,
    pub last_error: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AcmeStatusView {
    pub enabled: bool,
    pub domain: String,
    pub email: String,
    pub staging: bool,
    pub http_port: u16,
    pub https_port: u16,
    pub bind_is_loopback: bool,
    pub tls_alpn01_ready: bool,
    pub custom_cli_tls: bool,
    pub state: String,
    pub active_target: Option<String>,
    pub target_kind: Option<String>,
    pub challenge_method: Option<String>,
    pub last_attempt_epoch: u64,
    pub last_success_epoch: u64,
    pub last_error: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateAcmeConfigRequest {
    pub enabled: bool,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub staging: bool,
    #[serde(default)]
    pub http_port: Option<u16>,
}

/// Shared challenge store used by both HTTP-01 (`/.well-known/acme-challenge/<token>`)
/// and TLS-ALPN-01 (`acme-tls/1` directly on port 443).
#[derive(Default)]
pub struct AcmeChallengeStore {
    http_tokens: Mutex<HashMap<String, String>>,
    tls_alpn_configs: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl AcmeChallengeStore {
    pub fn insert(&self, token: String, key_auth: String) {
        if let Ok(mut g) = self.http_tokens.lock() {
            g.insert(token, key_auth);
        }
    }

    pub fn remove(&self, token: &str) {
        if let Ok(mut g) = self.http_tokens.lock() {
            g.remove(token);
        }
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.http_tokens.lock().ok().and_then(|g| g.get(token).cloned())
    }

    pub fn insert_tls_alpn(&self, sni_key: String, cfg: Arc<ServerConfig>) {
        if let Ok(mut g) = self.tls_alpn_configs.lock() {
            g.insert(sni_key.to_ascii_lowercase(), cfg);
        }
    }

    pub fn remove_tls_alpn(&self, sni_key: &str) {
        if let Ok(mut g) = self.tls_alpn_configs.lock() {
            g.remove(&sni_key.to_ascii_lowercase());
        }
    }

    pub fn get_tls_alpn(&self, sni: Option<&str>) -> Option<Arc<ServerConfig>> {
        let g = self.tls_alpn_configs.lock().ok()?;
        if let Some(raw_sni) = sni {
            let norm = raw_sni.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Some(cfg) = g.get(&norm) {
                return Some(Arc::clone(cfg));
            }
        }
        // If only a single validation is active and SNI was omitted or differs in case/formatting,
        // still serve the active acme-tls/1 challenge cert.
        if g.len() == 1 {
            return g.values().next().cloned();
        }
        None
    }
}

/// Convert an ACME target (domain name or IPv4/IPv6 address) into the RFC 8737 / RFC 8738
/// TLS-ALPN-01 SNI lookup key.
/// - Domain names use lowercase DNS name.
/// - IPv4 uses `d.c.b.a.in-addr.arpa` (RFC 8738 Section 6).
/// - IPv6 uses 32 reversed hex nibbles + `.ip6.arpa` (RFC 8738 Section 6).
pub fn tls_alpn_sni_for_target(target: &str) -> String {
    match target.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let [a, b, c, d] = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", d, c, b, a)
        }
        Ok(IpAddr::V6(v6)) => {
            let mut out = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                let lo = byte & 0x0f;
                let hi = (byte >> 4) & 0x0f;
                out.push(char::from_digit(lo as u32, 16).unwrap_or('0'));
                out.push('.');
                out.push(char::from_digit(hi as u32, 16).unwrap_or('0'));
                out.push('.');
            }
            out.push_str("ip6.arpa");
            out
        }
        Err(_) => target.trim().trim_end_matches('.').to_ascii_lowercase(),
    }
}

/// Returns true only for globally routable public unicast IPv4/IPv6 addresses eligible for
/// Let's Encrypt IP address certificates.
pub fn is_public_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
            {
                return false;
            }
            // RFC 6598 CGNAT 100.64.0.0/10
            if a == 100 && (64..=127).contains(&b) {
                return false;
            }
            // RFC 1122 0.0.0.0/8, RFC 2544 benchmark 198.18.0.0/15, RFC 6890 192.0.0.0/24, reserved >=240
            if a == 0
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0 && c == 0)
                || a >= 240
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // Unique local fc00::/7, link-local fe80::/10, documentation 2001:db8::/32
            if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            if seg0 == 0x2001 && v6.segments()[1] == 0x0db8 {
                return false;
            }
            true
        }
    }
}

#[derive(Debug)]
struct StaticAlpnCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for StaticAlpnCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Build an RFC 8737 / RFC 8738 self-signed TLS-ALPN-01 validation `ServerConfig`
/// presenting `alpn_protocols = ["acme-tls/1"]` and the critical `id-pe-acmeIdentifier` extension.
pub fn build_tls_alpn01_server_config(
    target: &str,
    key_auth: &str,
) -> Result<Arc<ServerConfig>, String> {
    let sha = digest::digest(&digest::SHA256, key_auth.as_bytes());
    let mut octets = Vec::with_capacity(34);
    octets.push(0x04); // ASN.1 OCTET STRING tag
    octets.push(0x20); // length = 32 bytes
    octets.extend_from_slice(sha.as_ref());

    let mut ext = CustomExtension::from_oid_content(ACME_IDENTIFIER_OID, octets);
    ext.set_criticality(true);

    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("Failed generating TLS-ALPN-01 key: {}", e))?;

    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("Failed initializing TLS-ALPN-01 cert params: {}", e))?;
    params.distinguished_name = DistinguishedName::new();
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.custom_extensions = vec![ext];

    if let Ok(ip) = target.trim().parse::<IpAddr>() {
        params.subject_alt_names = vec![SanType::IpAddress(ip)];
    } else {
        let dns = target
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .try_into()
            .map_err(|e| format!("Invalid DNS SAN '{}' for TLS-ALPN-01: {}", target, e))?;
        params.subject_alt_names = vec![SanType::DnsName(dns)];
    }

    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("Failed self-signing TLS-ALPN-01 cert: {}", e))?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(key.serialize_der())
        .map_err(|e| format!("Invalid TLS-ALPN-01 private key DER: {}", e))?;

    #[allow(deprecated)]
    let provider = Arc::new(default_provider());
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|e| format!("TLS-ALPN-01 signing key error: {}", e))?;
    // Use a custom ResolvesServerCert instead of `with_single_cert` because rustls's
    // `with_single_cert` validates leaf certs via webpki, which rejects RFC 8737's critical
    // `id-pe-acmeIdentifier` (1.3.6.1.5.5.7.1.31) extension.
    let certified_key = Arc::new(rustls::sign::CertifiedKey::new(vec![cert_der], signing_key));
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS-ALPN-01 protocol config error: {}", e))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(StaticAlpnCertResolver(certified_key)));
    cfg.alpn_protocols = vec![ACME_TLS_ALPN_PROTO.to_vec()];
    Ok(Arc::new(cfg))
}

pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

fn load_or_create_account_key(data_dir: &Path) -> Result<EcdsaKeyPair, String> {
    let key_path = data_dir.join("acme_account.pkcs8");
    let rng = SystemRandom::new();
    let pkcs8_bytes = if key_path.exists() {
        fs::read(&key_path)
            .map_err(|e| format!("Failed reading ACME account key '{}': {}", key_path.display(), e))?
    } else {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("Failed creating data dir '{}': {}", data_dir.display(), e))?;
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "Failed generating ACME ES256 account key".to_string())?;
        fs::write(&key_path, doc.as_ref())
            .map_err(|e| format!("Failed writing ACME account key '{}': {}", key_path.display(), e))?;
        set_private_file_permissions(&key_path);
        doc.as_ref().to_vec()
    };
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_bytes, &rng)
        .map_err(|_| "Failed loading ACME ES256 account key".to_string())
}

pub fn es256_jwk(key: &EcdsaKeyPair) -> Result<serde_json::Value, String> {
    let pub_bytes = key.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("Unexpected P-256 public key encoding".to_string());
    }
    let x = base64url_encode(&pub_bytes[1..33]);
    let y = base64url_encode(&pub_bytes[33..65]);
    Ok(serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y
    }))
}

pub fn es256_jwk_thumbprint(key: &EcdsaKeyPair) -> Result<String, String> {
    let jwk = es256_jwk(key)?;
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap_or(""),
        jwk["y"].as_str().unwrap_or("")
    );
    let d = digest::digest(&digest::SHA256, canonical.as_bytes());
    Ok(base64url_encode(d.as_ref()))
}

pub fn sign_jws_es256(
    key: &EcdsaKeyPair,
    url: &str,
    nonce: &str,
    kid: Option<&str>,
    payload: Option<&str>,
) -> Result<String, String> {
    let protected_val = match kid {
        Some(k) => serde_json::json!({
            "alg": "ES256",
            "kid": k,
            "nonce": nonce,
            "url": url
        }),
        None => serde_json::json!({
            "alg": "ES256",
            "jwk": es256_jwk(key)?,
            "nonce": nonce,
            "url": url
        }),
    };
    let protected_b64 = base64url_encode(protected_val.to_string().as_bytes());
    let payload_b64 = match payload {
        Some(p) => base64url_encode(p.as_bytes()),
        None => String::new(),
    };
    let signing_input = format!("{}.{}", protected_b64, payload_b64);
    let rng = SystemRandom::new();
    let sig = key
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| "ES256 JWS signing failed".to_string())?;
    let sig_b64 = base64url_encode(sig.as_ref());
    Ok(serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64
    })
    .to_string())
}

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("ACME endpoint must use https:// (got '{}')", url))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rfind(':') {
        Some(i) => {
            if let Ok(p) = authority[i + 1..].parse::<u16>() {
                (&authority[..i], p)
            } else {
                (authority, 443)
            }
        }
        None => (authority, 443),
    };
    Ok((host.to_string(), port, path.to_string()))
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < raw.len() {
        let Some(crlf) = raw[idx..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = String::from_utf8_lossy(&raw[idx..idx + crlf]);
        let size_hex = len_str.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        idx += crlf + 2;
        if size == 0 || idx + size > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[idx..idx + size]);
        idx += size + 2;
    }
    out
}

async fn acme_https_request_timeout(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: Option<&str>,
    timeout_secs: u64,
) -> Result<HttpResp, String> {
    let (host, port, path) = parse_https_url(url)?;
    let tcp = time::timeout(
        Duration::from_secs(timeout_secs),
        TcpStream::connect(format!("{}:{}", host, port)),
    )
    .await
    .map_err(|_| format!("Timed out connecting to {}", host))?
    .map_err(|e| format!("Failed connecting to {}: {}", host, e))?;

    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)]
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from(host.clone())
        .map_err(|_| format!("Invalid TLS SNI host '{}'", host))?;
    let mut tls = time::timeout(Duration::from_secs(timeout_secs), connector.connect(sni, tcp))
        .await
        .map_err(|_| format!("TLS handshake timed out with {}", host))?
        .map_err(|e| format!("TLS handshake failed with {}: {}", host, e))?;

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Tether/{}\r\nAccept: application/json, application/pem-certificate-chain, text/plain\r\nConnection: close\r\n",
        method,
        path,
        host,
        env!("CARGO_PKG_VERSION")
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {}\r\n", ct));
    }
    if !payload.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("HTTPS write failed: {}", e))?;
    tls.flush().await.ok();

    let mut raw = Vec::new();
    let _ = time::timeout(Duration::from_secs(timeout_secs + 5), tls.read_to_end(&mut raw)).await;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("Malformed HTTP response from {}", host))?;
    let hdr_txt = String::from_utf8_lossy(&raw[..split]);
    let mut lines = hdr_txt.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_slice = &raw[split + 4..];
    let body_bytes = if headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        decode_chunked_body(body_slice)
    } else {
        body_slice.to_vec()
    };

    Ok(HttpResp {
        status,
        headers,
        body: body_bytes,
    })
}

async fn acme_https_request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: Option<&str>,
) -> Result<HttpResp, String> {
    acme_https_request_timeout(method, url, content_type, body, 15).await
}

/// Detect the server's public IP address by querying lightweight HTTPS echo endpoints.
pub async fn detect_public_ip() -> Result<IpAddr, String> {
    let mut last_err = String::new();
    for url in PUBLIC_IP_ECHO_URLS {
        match acme_https_request_timeout("GET", url, None, None, 4).await {
            Ok(resp) if (200..300).contains(&resp.status) => {
                let text = String::from_utf8_lossy(&resp.body);
                let trimmed = text.trim();
                if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    if is_public_unicast_ip(ip) {
                        return Ok(ip);
                    }
                    last_err = format!("Detected non-public IP '{}'", ip);
                } else {
                    last_err = format!("Unparseable IP echo response from {}", url);
                }
            }
            Ok(resp) => {
                last_err = format!("IP echo {} returned HTTP {}", url, resp.status);
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(format!(
        "Could not auto-detect a public IP address ({})",
        last_err
    ))
}

async fn run_http01_challenge_server(listener: TcpListener, challenges: Arc<AcmeChallengeStore>) {
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let store = Arc::clone(&challenges);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let Ok(Ok(n)) = time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await else {
                return;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("");
            if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
                let clean = token.split('?').next().unwrap_or(token).trim();
                if let Some(key_auth) = store.get(clean) {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        key_auth.len(),
                        key_auth
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
            }
            let _ = sock
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found",
                )
                .await;
        });
    }
}

fn format_acme_problem(body: &[u8], status: u16) -> String {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(detail) = v["detail"].as_str() {
            return format!("HTTP {}: {}", status, detail);
        }
    }
    let raw = String::from_utf8_lossy(body);
    let snippet: String = raw.chars().take(240).collect();
    format!("HTTP {}: {}", status, snippet.trim())
}

fn extract_authz_error_detail(pj: &serde_json::Value) -> String {
    if let Some(arr) = pj["challenges"].as_array() {
        for c in arr {
            if let Some(detail) = c["error"]["detail"].as_str() {
                return detail.to_string();
            }
        }
    }
    if let Some(detail) = pj["error"]["detail"].as_str() {
        return detail.to_string();
    }
    let raw = pj.to_string();
    raw.chars().take(240).collect()
}

async fn acme_signed_post(
    account_key: &EcdsaKeyPair,
    url: &str,
    nonce: &mut String,
    kid: Option<&str>,
    payload: Option<&str>,
) -> Result<HttpResp, String> {
    for attempt in 0..2 {
        let jws = sign_jws_es256(account_key, url, nonce, kid, payload)?;
        let resp = acme_https_request("POST", url, Some("application/jose+json"), Some(&jws)).await?;
        if let Some(n) = resp.headers.get("replay-nonce") {
            *nonce = n.clone();
        }
        if resp.status == 400 && attempt == 0 {
            let is_bad_nonce = serde_json::from_slice::<serde_json::Value>(&resp.body)
                .ok()
                .and_then(|v| v["type"].as_str().map(|t| t.contains("badNonce")))
                .unwrap_or(false);
            if is_bad_nonce && !nonce.is_empty() {
                continue;
            }
        }
        return Ok(resp);
    }
    Err("ACME signed POST failed after badNonce retry".to_string())
}

pub fn acme_cert_needs_renewal(data_dir: &Path, desired_target: &str, last_target: Option<&str>) -> bool {
    let cert_path = data_dir.join("acme_cert.pem");
    let key_path = data_dir.join("acme_key.pem");
    if !cert_path.exists() || !key_path.exists() {
        return true;
    }
    if let Some(prev) = last_target {
        if !prev.eq_ignore_ascii_case(desired_target) {
            return true;
        }
    }
    let Ok(cert_pem) = fs::read_to_string(&cert_path) else {
        return true;
    };
    if let Some((not_before, not_after)) = leaf_cert_validity_epochs_from_pem(&cert_pem) {
        let now = now_epoch_secs();
        if now >= not_after {
            return true;
        }
        let total = not_after.saturating_sub(not_before);
        let remaining = not_after.saturating_sub(now);
        // Renew once less than 1/3 of certificate lifetime remains (min 12h buffer).
        // 90-day domain cert => renews with <= 30 days left;
        // 6.6-day shortlived IP cert => renews with <= ~53 hours left.
        let threshold = (total / 3).max(MIN_RENEW_BUFFER_SECS);
        return remaining <= threshold;
    }
    match fs::metadata(&cert_path).and_then(|m| m.modified()) {
        Ok(mtime) => {
            let age = SystemTime::now()
                .duration_since(mtime)
                .map(|d| d.as_secs())
                .unwrap_or(DEFAULT_RENEW_AGE_SECS);
            age >= DEFAULT_RENEW_AGE_SECS
        }
        Err(_) => true,
    }
}

/// Build the RFC 8555 / RFC 8738 `newOrder` JSON payload for either a DNS domain or public IP.
pub fn build_new_order_payload(target: &str) -> Result<(String, bool), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("ACME target domain or IP cannot be empty".to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if !is_public_unicast_ip(ip) {
            return Err(format!(
                "IP address '{}' is private/non-routable; Let's Encrypt only issues certificates for public IPs",
                ip
            ));
        }
        // Let's Encrypt requires the `shortlived` profile (~6 days) for IP address certificates.
        let payload = serde_json::json!({
            "identifiers": [{ "type": "ip", "value": ip.to_string() }],
            "profile": "shortlived"
        })
        .to_string();
        Ok((payload, true))
    } else {
        let dns = trimmed.trim_end_matches('.').to_ascii_lowercase();
        let payload = serde_json::json!({
            "identifiers": [{ "type": "dns", "value": dns }]
        })
        .to_string();
        Ok((payload, false))
    }
}

fn build_leaf_csr(target: &str, leaf_key: &KeyPair) -> Result<Vec<u8>, String> {
    let mut csr_params = if let Ok(ip) = target.trim().parse::<IpAddr>() {
        let mut p = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| format!("CSR params error: {}", e))?;
        p.subject_alt_names = vec![SanType::IpAddress(ip)];
        p
    } else {
        CertificateParams::new(vec![target.trim().trim_end_matches('.').to_ascii_lowercase()])
            .map_err(|e| format!("CSR params error: {}", e))?
    };
    // Empty DN (no CommonName) — required by Let's Encrypt `shortlived` IP profile and recommended for DNS.
    csr_params.distinguished_name = DistinguishedName::new();
    let csr = csr_params
        .serialize_request(leaf_key)
        .map_err(|e| format!("CSR generation error: {}", e))?;
    Ok(csr.der().to_vec())
}

struct ProvisionContext<'a> {
    data_dir: &'a Path,
    target: &'a str,
    email: &'a str,
    staging: bool,
    http_port: u16,
    https_port: u16,
    http_redirect_port: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcmeChallengeMethod {
    TlsAlpn01,
    Http01,
}

impl AcmeChallengeMethod {
    fn as_str(self) -> &'static str {
        match self {
            AcmeChallengeMethod::TlsAlpn01 => "tls-alpn-01",
            AcmeChallengeMethod::Http01 => "http-01",
        }
    }
}

async fn provision_acme_cert_once(
    ctx: &ProvisionContext<'_>,
    challenges: &Arc<AcmeChallengeStore>,
    tls: &Arc<ReloadableWebTls>,
) -> Result<AcmeChallengeMethod, String> {
    let (order_payload, is_ip) = build_new_order_payload(ctx.target)?;
    let dir_url = if ctx.staging {
        LETS_ENCRYPT_STAGING_DIR
    } else {
        LETS_ENCRYPT_PROD_DIR
    };
    let account_key = load_or_create_account_key(ctx.data_dir)?;
    let thumbprint = es256_jwk_thumbprint(&account_key)?;

    // 1. Fetch ACME directory
    let dir_resp = acme_https_request("GET", dir_url, None, None).await?;
    if !(200..300).contains(&dir_resp.status) {
        return Err(format!(
            "Failed fetching ACME directory ({})",
            format_acme_problem(&dir_resp.body, dir_resp.status)
        ));
    }
    let dir_json: serde_json::Value = serde_json::from_slice(&dir_resp.body)
        .map_err(|e| format!("Invalid ACME directory JSON: {}", e))?;
    let new_nonce_url = dir_json["newNonce"]
        .as_str()
        .ok_or("Missing newNonce in ACME directory")?;
    let new_account_url = dir_json["newAccount"]
        .as_str()
        .ok_or("Missing newAccount in ACME directory")?;
    let new_order_url = dir_json["newOrder"]
        .as_str()
        .ok_or("Missing newOrder in ACME directory")?;

    // 2. Get initial replay nonce
    let nonce_resp = acme_https_request("HEAD", new_nonce_url, None, None).await?;
    let mut nonce = nonce_resp
        .headers
        .get("replay-nonce")
        .cloned()
        .ok_or("ACME server did not return Replay-Nonce")?;

    // 3. Register / lookup ACME account (email is optional)
    let acct_payload = if ctx.email.trim().is_empty() {
        serde_json::json!({
            "termsOfServiceAgreed": true
        })
        .to_string()
    } else {
        serde_json::json!({
            "termsOfServiceAgreed": true,
            "contact": [format!("mailto:{}", ctx.email.trim())]
        })
        .to_string()
    };
    let acct_resp = acme_signed_post(
        &account_key,
        new_account_url,
        &mut nonce,
        None,
        Some(&acct_payload),
    )
    .await?;
    let kid = acct_resp
        .headers
        .get("location")
        .cloned()
        .ok_or_else(|| {
            format!(
                "ACME account registration failed ({})",
                format_acme_problem(&acct_resp.body, acct_resp.status)
            )
        })?;

    // 4. Create new order (DNS standard or IP `shortlived` profile)
    let order_resp = acme_signed_post(
        &account_key,
        new_order_url,
        &mut nonce,
        Some(&kid),
        Some(&order_payload),
    )
    .await?;
    if !(200..300).contains(&order_resp.status) {
        return Err(format!(
            "ACME newOrder failed ({})",
            format_acme_problem(&order_resp.body, order_resp.status)
        ));
    }
    let order_url = order_resp.headers.get("location").cloned().unwrap_or_default();
    let order_json: serde_json::Value = serde_json::from_slice(&order_resp.body)
        .map_err(|e| format!("Invalid ACME order JSON: {}", e))?;
    let finalize_url = order_json["finalize"]
        .as_str()
        .ok_or("Missing finalize URL in ACME order")?
        .to_string();

    // 5. Complete authorizations using TLS-ALPN-01 (when listening on 443) or HTTP-01 (port 80)
    let mut used_method = if ctx.https_port == 443 {
        AcmeChallengeMethod::TlsAlpn01
    } else {
        AcmeChallengeMethod::Http01
    };

    if let Some(authzs) = order_json["authorizations"].as_array() {
        for authz_val in authzs {
            let Some(authz_url) = authz_val.as_str() else {
                continue;
            };
            let authz_resp =
                acme_signed_post(&account_key, authz_url, &mut nonce, Some(&kid), None).await?;
            let authz_json: serde_json::Value = serde_json::from_slice(&authz_resp.body)
                .map_err(|e| format!("Invalid ACME authz JSON: {}", e))?;
            if authz_json["status"].as_str() == Some("valid") {
                continue;
            }

            let challenge_list = authz_json["challenges"]
                .as_array()
                .ok_or("ACME authorization did not include challenges")?;
            let tls_alpn_chal = challenge_list
                .iter()
                .find(|c| c["type"].as_str() == Some("tls-alpn-01"));
            let http_chal = challenge_list
                .iter()
                .find(|c| c["type"].as_str() == Some("http-01"));

            let use_tls_alpn = ctx.https_port == 443 && tls_alpn_chal.is_some();

            let (chosen_type, chosen_chal, temp_http_handle) = if use_tls_alpn {
                used_method = AcmeChallengeMethod::TlsAlpn01;
                ("tls-alpn-01", tls_alpn_chal.unwrap(), None)
            } else if let Some(hc) = http_chal {
                used_method = AcmeChallengeMethod::Http01;
                // If `--http-redirect-port` already binds this HTTP port and shares `challenges`,
                // reuse it; otherwise bind an on-demand HTTP-01 listener just for validation.
                let handle = if ctx.http_redirect_port == Some(ctx.http_port) {
                    None
                } else {
                    let bind_addr = SocketAddr::from(([0, 0, 0, 0], ctx.http_port));
                    match TcpListener::bind(bind_addr).await {
                        Ok(listener) => {
                            let store_clone = Arc::clone(challenges);
                            Some(tokio::spawn(run_http01_challenge_server(
                                listener,
                                store_clone,
                            )))
                        }
                        Err(e) => {
                            return Err(format!(
                                "Cannot validate via HTTP-01 on port {} ({}), and HTTPS listener is on port {} (TLS-ALPN-01 requires port 443)",
                                ctx.http_port, e, ctx.https_port
                            ));
                        }
                    }
                };
                ("http-01", hc, handle)
            } else {
                return Err(
                    "ACME authorization does not offer tls-alpn-01 or http-01 challenge"
                        .to_string(),
                );
            };

            let token = chosen_chal["token"]
                .as_str()
                .ok_or("Missing challenge token")?
                .to_string();
            let chal_url = chosen_chal["url"]
                .as_str()
                .ok_or("Missing challenge URL")?
                .to_string();
            let key_auth = format!("{}.{}", token, thumbprint);

            let alpn_sni_key = if chosen_type == "tls-alpn-01" {
                let sni_key = tls_alpn_sni_for_target(ctx.target);
                let alpn_cfg = build_tls_alpn01_server_config(ctx.target, &key_auth)?;
                challenges.insert_tls_alpn(sni_key.clone(), alpn_cfg);
                Some(sni_key)
            } else {
                challenges.insert(token.clone(), key_auth);
                None
            };

            let cleanup = || {
                if let Some(ref sni_key) = alpn_sni_key {
                    challenges.remove_tls_alpn(sni_key);
                } else {
                    challenges.remove(&token);
                }
                if let Some(ref h) = temp_http_handle {
                    h.abort();
                }
            };

            let chal_resp = acme_signed_post(
                &account_key,
                &chal_url,
                &mut nonce,
                Some(&kid),
                Some("{}"),
            )
            .await;
            if let Err(e) = chal_resp {
                cleanup();
                return Err(e);
            }

            // Poll authorization status
            let mut valid = false;
            for _ in 0..20 {
                time::sleep(Duration::from_secs(2)).await;
                let poll_resp =
                    match acme_signed_post(&account_key, authz_url, &mut nonce, Some(&kid), None)
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            cleanup();
                            return Err(e);
                        }
                    };
                if let Ok(pj) = serde_json::from_slice::<serde_json::Value>(&poll_resp.body) {
                    match pj["status"].as_str() {
                        Some("valid") => {
                            valid = true;
                            break;
                        }
                        Some("invalid") => {
                            cleanup();
                            let detail = extract_authz_error_detail(&pj);
                            return Err(format!(
                                "Let's Encrypt {} validation failed for '{}': {}",
                                chosen_type, ctx.target, detail
                            ));
                        }
                        _ => {}
                    }
                }
            }
            cleanup();
            if !valid {
                return Err(format!(
                    "Timed out waiting for Let's Encrypt {} validation of '{}'",
                    chosen_type, ctx.target
                ));
            }
        }
    }

    // 6. Generate leaf ECDSA P-256 keypair + CSR and finalize order
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("Failed generating ACME leaf key: {}", e))?;
    let csr_der = build_leaf_csr(ctx.target, &leaf_key)?;
    let finalize_payload = serde_json::json!({
        "csr": base64url_encode(&csr_der)
    })
    .to_string();
    let fin_resp = acme_signed_post(
        &account_key,
        &finalize_url,
        &mut nonce,
        Some(&kid),
        Some(&finalize_payload),
    )
    .await?;
    if !(200..300).contains(&fin_resp.status) {
        return Err(format!(
            "ACME finalize failed ({})",
            format_acme_problem(&fin_resp.body, fin_resp.status)
        ));
    }
    let mut fin_json: serde_json::Value = serde_json::from_slice(&fin_resp.body)
        .map_err(|e| format!("Invalid ACME finalize JSON: {}", e))?;

    let mut cert_url = fin_json["certificate"].as_str().map(str::to_string);
    if cert_url.is_none() && !order_url.is_empty() {
        for _ in 0..15 {
            time::sleep(Duration::from_secs(2)).await;
            let poll_resp =
                acme_signed_post(&account_key, &order_url, &mut nonce, Some(&kid), None).await?;
            if let Ok(pj) = serde_json::from_slice::<serde_json::Value>(&poll_resp.body) {
                fin_json = pj;
                if let Some(cu) = fin_json["certificate"].as_str() {
                    cert_url = Some(cu.to_string());
                    break;
                }
                if fin_json["status"].as_str() == Some("invalid") {
                    return Err(format!(
                        "ACME order became invalid during finalization: {}",
                        extract_authz_error_detail(&fin_json)
                    ));
                }
            }
        }
    }

    let cert_download_url = cert_url.ok_or("ACME order did not return certificate URL")?;
    let dl_resp = acme_signed_post(
        &account_key,
        &cert_download_url,
        &mut nonce,
        Some(&kid),
        None,
    )
    .await?;
    let cert_chain_pem = String::from_utf8(dl_resp.body)
        .map_err(|_| "ACME certificate chain was not valid UTF-8 PEM".to_string())?;
    let leaf_key_pem = leaf_key.serialize_pem();

    let source_label = if is_ip {
        if ctx.staging {
            "Let's Encrypt Staging (Short-Lived IP)"
        } else {
            "Let's Encrypt (Short-Lived IP)"
        }
    } else if ctx.staging {
        "Let's Encrypt Staging"
    } else {
        "Let's Encrypt"
    };

    tls.reload_from_pem(
        &cert_chain_pem,
        &leaf_key_pem,
        "acme",
        source_label,
        Some(ctx.target.to_string()),
        "acme_cert.pem",
        "acme_key.pem",
    )?;
    Ok(used_method)
}

/// Live ACME controller shared between the background renewal loop, TLS-ALPN-01 / HTTP-01
/// listeners, and the Web UI Settings API (`/api/tls/status`, `/api/tls/acme/*`).
pub struct AcmeManager {
    data_dir: PathBuf,
    https_port: u16,
    bind_is_loopback: bool,
    http_redirect_port: Option<u16>,
    custom_cli_tls: bool,
    config: RwLock<AcmePersistedConfig>,
    status: RwLock<AcmeRuntimeStatus>,
    challenges: Arc<AcmeChallengeStore>,
    tls: Arc<ReloadableWebTls>,
    audit_hook: AcmeAuditHook,
    notify: Arc<Notify>,
    provision_lock: AsyncMutex<()>,
    force_next: AtomicBool,
}

impl AcmeManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        data_dir: PathBuf,
        initial_cfg: AcmePersistedConfig,
        https_port: u16,
        bind_is_loopback: bool,
        http_redirect_port: Option<u16>,
        custom_cli_tls: bool,
        challenges: Arc<AcmeChallengeStore>,
        tls: Arc<ReloadableWebTls>,
        audit_hook: AcmeAuditHook,
    ) -> Arc<Self> {
        let tls_st = tls.status();
        let init_status = if custom_cli_tls {
            AcmeRuntimeStatus {
                state: "disabled".to_string(),
                active_target: None,
                target_kind: None,
                challenge_method: None,
                last_attempt_epoch: 0,
                last_success_epoch: 0,
                last_error: None,
                detail: "Custom --tls-cert/--tls-key supplied via CLI; automatic Let's Encrypt is paused."
                    .to_string(),
            }
        } else if !initial_cfg.enabled {
            AcmeRuntimeStatus {
                state: "disabled".to_string(),
                active_target: initial_cfg.last_target.clone(),
                target_kind: None,
                challenge_method: None,
                last_attempt_epoch: 0,
                last_success_epoch: 0,
                last_error: None,
                detail: "Automatic Let's Encrypt is disabled.".to_string(),
            }
        } else if tls_st.mode == "acme" {
            let target = tls_st.acme_domain.clone().or(initial_cfg.last_target.clone());
            let kind = target
                .as_deref()
                .map(|t| if t.parse::<IpAddr>().is_ok() { "ip" } else { "dns" }.to_string());
            AcmeRuntimeStatus {
                state: "active".to_string(),
                active_target: target,
                target_kind: kind,
                challenge_method: if https_port == 443 {
                    Some("tls-alpn-01".to_string())
                } else {
                    Some("http-01".to_string())
                },
                last_attempt_epoch: 0,
                last_success_epoch: tls_st.last_updated_epoch,
                last_error: None,
                detail: "Loaded trusted Let's Encrypt certificate from disk; automatic renewal active."
                    .to_string(),
            }
        } else if bind_is_loopback && initial_cfg.domain.is_empty() {
            AcmeRuntimeStatus {
                state: "standby".to_string(),
                active_target: None,
                target_kind: None,
                challenge_method: None,
                last_attempt_epoch: 0,
                last_success_epoch: 0,
                last_error: None,
                detail: format!(
                    "Localhost bind (port {}) detected — using self-signed certificate. Bind to 0.0.0.0:443 (or open port 80) on a public host for zero-touch Let's Encrypt.",
                    https_port
                ),
            }
        } else {
            AcmeRuntimeStatus {
                state: "pending".to_string(),
                active_target: if initial_cfg.domain.is_empty() {
                    initial_cfg.last_target.clone()
                } else {
                    Some(initial_cfg.domain.clone())
                },
                target_kind: None,
                challenge_method: if https_port == 443 {
                    Some("tls-alpn-01".to_string())
                } else {
                    Some("http-01".to_string())
                },
                last_attempt_epoch: 0,
                last_success_epoch: 0,
                last_error: None,
                detail: "Checking public reachability and preparing automatic Let's Encrypt certificate..."
                    .to_string(),
            }
        };

        Arc::new(Self {
            data_dir,
            https_port,
            bind_is_loopback,
            http_redirect_port,
            custom_cli_tls,
            config: RwLock::new(initial_cfg),
            status: RwLock::new(init_status),
            challenges,
            tls,
            audit_hook,
            notify: Arc::new(Notify::new()),
            provision_lock: AsyncMutex::new(()),
            force_next: AtomicBool::new(false),
        })
    }

    pub fn challenges(&self) -> Arc<AcmeChallengeStore> {
        Arc::clone(&self.challenges)
    }

    pub fn status_view(&self) -> AcmeStatusView {
        let cfg = self.config.read().unwrap().clone();
        let st = self.status.read().unwrap().clone();
        AcmeStatusView {
            enabled: cfg.enabled && !self.custom_cli_tls,
            domain: cfg.domain,
            email: cfg.email,
            staging: cfg.staging,
            http_port: cfg.http_port,
            https_port: self.https_port,
            bind_is_loopback: self.bind_is_loopback,
            tls_alpn01_ready: self.https_port == 443,
            custom_cli_tls: self.custom_cli_tls,
            state: st.state,
            active_target: st.active_target,
            target_kind: st.target_kind,
            challenge_method: st.challenge_method,
            last_attempt_epoch: st.last_attempt_epoch,
            last_success_epoch: st.last_success_epoch,
            last_error: st.last_error,
            detail: st.detail,
        }
    }

    /// Update & persist ACME settings from the Web UI and wake the background loop if enabled.
    pub fn update_config(&self, req: UpdateAcmeConfigRequest) -> Result<AcmeStatusView, String> {
        if self.custom_cli_tls && req.enabled {
            return Err(
                "Server was started with --tls-cert/--tls-key; restart without those flags to manage TLS with Let's Encrypt."
                    .to_string(),
            );
        }
        let mut next = self.config.read().unwrap().clone();
        next.enabled = req.enabled;
        next.domain = req.domain;
        next.email = req.email;
        next.staging = req.staging;
        if let Some(p) = req.http_port {
            if p == 0 {
                return Err("ACME HTTP-01 port must be between 1 and 65535".to_string());
            }
            next.http_port = p;
        }
        next.sanitize();
        // Basic validation on explicit domain/IP if provided
        if !next.domain.is_empty() {
            if next.domain.chars().any(|c| c.is_whitespace()) {
                return Err("Domain or IP cannot contain whitespace".to_string());
            }
            if let Ok(ip) = next.domain.parse::<IpAddr>() {
                if !is_public_unicast_ip(ip) {
                    return Err(format!(
                        "'{}' is a private/local IP — Let's Encrypt only validates public IP addresses or domains.",
                        ip
                    ));
                }
            }
        }
        next.save(&self.data_dir)?;

        {
            let mut g = self.config.write().unwrap();
            *g = next.clone();
        }
        {
            let mut st = self.status.write().unwrap();
            if !next.enabled {
                st.state = "disabled".to_string();
                st.last_error = None;
                st.detail = "Automatic Let's Encrypt disabled by administrator.".to_string();
            } else {
                st.state = "pending".to_string();
                st.last_error = None;
                st.detail = if next.domain.is_empty() {
                    "Settings saved (Auto Public IP mode). Ready to provision.".to_string()
                } else {
                    format!("Settings saved for '{}'. Ready to provision.", next.domain)
                };
            }
        }
        if next.enabled {
            self.notify.notify_one();
        }
        Ok(self.status_view())
    }

    /// Pause automatic Let's Encrypt when an admin manually uploads a custom PEM certificate,
    /// so background renewal will not overwrite the uploaded cert.
    pub fn disable_for_custom_upload(&self) {
        let mut cfg = self.config.read().unwrap().clone();
        if cfg.enabled {
            cfg.enabled = false;
            let _ = cfg.save(&self.data_dir);
            *self.config.write().unwrap() = cfg;
        }
        let mut st = self.status.write().unwrap();
        st.state = "disabled".to_string();
        st.last_error = None;
        st.detail = "Paused after custom PEM certificate upload.".to_string();
    }

    /// Run a provisioning/renewal check (used by both the background loop and the manual
    /// "Provision / Renew Now" button). Returns `Ok(true)` if a new cert was issued,
    /// `Ok(false)` if skipped/up-to-date, or `Err(msg)` on failure.
    pub async fn run_check_once(&self, force: bool, manual: bool) -> Result<bool, String> {
        let _guard = self.provision_lock.lock().await;
        if self.custom_cli_tls {
            return Ok(false);
        }
        let cfg = self.config.read().unwrap().clone();
        if !cfg.enabled {
            return Ok(false);
        }

        // In automatic background mode, do NOT make outbound Let's Encrypt attempts on localhost
        // binds unless an explicit domain was configured or the admin explicitly clicked Provision.
        if !manual && self.bind_is_loopback && cfg.domain.is_empty() {
            let mut st = self.status.write().unwrap();
            st.state = "standby".to_string();
            st.detail = format!(
                "Localhost bind (port {}) detected — using self-signed certificate. Bind to 0.0.0.0:443 (or open port 80) on a public host for zero-touch Let's Encrypt.",
                self.https_port
            );
            return Ok(false);
        }

        // Resolve target: explicit domain/IP or auto-detected public IP.
        let target = if !cfg.domain.is_empty() {
            cfg.domain.clone()
        } else {
            {
                let mut st = self.status.write().unwrap();
                st.state = "detecting_ip".to_string();
                st.detail = "Detecting server public IP for Let's Encrypt...".to_string();
            }
            match detect_public_ip().await {
                Ok(ip) => ip.to_string(),
                Err(e) => {
                    let msg = format!(
                        "{}; staying on self-signed certificate.",
                        e
                    );
                    let mut st = self.status.write().unwrap();
                    st.state = "fallback_self_signed".to_string();
                    st.last_attempt_epoch = now_epoch_secs();
                    st.last_error = Some(msg.clone());
                    st.detail = msg.clone();
                    return Err(msg);
                }
            }
        };

        let target_kind = if target.parse::<IpAddr>().is_ok() {
            "ip".to_string()
        } else {
            "dns".to_string()
        };

        // Check if existing ACME cert is still valid and matches this target
        let needs_renew =
            force || acme_cert_needs_renewal(&self.data_dir, &target, cfg.last_target.as_deref());
        if !needs_renew {
            let mut st = self.status.write().unwrap();
            st.state = "active".to_string();
            st.active_target = Some(target);
            st.target_kind = Some(target_kind);
            st.last_error = None;
            st.detail = "Trusted Let's Encrypt certificate is active and up to date.".to_string();
            return Ok(false);
        }

        // Quick local port feasibility check before contacting Let's Encrypt so we never waste
        // rate-limit quota on hosts that can't answer either TLS-ALPN-01 (443) or HTTP-01 (80).
        let can_tls_alpn = self.https_port == 443;
        let can_http01 = if self.http_redirect_port == Some(cfg.http_port) {
            true
        } else {
            let probe_addr = SocketAddr::from(([0, 0, 0, 0], cfg.http_port));
            TcpListener::bind(probe_addr).await.is_ok()
        };
        if !can_tls_alpn && !can_http01 {
            let msg = format!(
                "Let's Encrypt requires HTTPS on port 443 (TLS-ALPN-01) or port {} free (HTTP-01). Currently listening on port {}; staying on self-signed certificate.",
                cfg.http_port, self.https_port
            );
            let mut st = self.status.write().unwrap();
            st.state = "standby".to_string();
            st.active_target = Some(target);
            st.target_kind = Some(target_kind);
            st.last_attempt_epoch = now_epoch_secs();
            st.last_error = if manual { Some(msg.clone()) } else { None };
            st.detail = msg.clone();
            return if manual { Err(msg) } else { Ok(false) };
        }

        {
            let mut st = self.status.write().unwrap();
            st.state = "provisioning".to_string();
            st.active_target = Some(target.clone());
            st.target_kind = Some(target_kind.clone());
            st.challenge_method = Some(if can_tls_alpn {
                "tls-alpn-01".to_string()
            } else {
                "http-01".to_string()
            });
            st.last_attempt_epoch = now_epoch_secs();
            st.last_error = None;
            st.detail = format!(
                "Requesting Let's Encrypt {} certificate for '{}' via {}...",
                if target_kind == "ip" {
                    "short-lived IP"
                } else {
                    "domain"
                },
                target,
                if can_tls_alpn {
                    "TLS-ALPN-01 (port 443)"
                } else {
                    "HTTP-01 (port 80)"
                }
            );
        }

        println!(
            "[ACME] Provisioning/renewing Let's Encrypt certificate for '{}' ({}, via {})...",
            target,
            target_kind,
            if can_tls_alpn {
                "tls-alpn-01"
            } else {
                "http-01"
            }
        );

        let ctx = ProvisionContext {
            data_dir: &self.data_dir,
            target: &target,
            email: &cfg.email,
            staging: cfg.staging,
            http_port: cfg.http_port,
            https_port: self.https_port,
            http_redirect_port: self.http_redirect_port,
        };

        match provision_acme_cert_once(&ctx, &self.challenges, &self.tls).await {
            Ok(method_kind) => {
                let method = method_kind.as_str();
                // Persist `last_target` so reboots immediately know which target `acme_cert.pem` matches.
                {
                    let mut g = self.config.write().unwrap();
                    g.last_target = Some(target.clone());
                    let _ = g.save(&self.data_dir);
                }
                let now = now_epoch_secs();
                {
                    let mut st = self.status.write().unwrap();
                    st.state = "active".to_string();
                    st.active_target = Some(target.clone());
                    st.target_kind = Some(target_kind.clone());
                    st.challenge_method = Some(method.to_string());
                    st.last_success_epoch = now;
                    st.last_error = None;
                    st.detail = format!(
                        "Trusted Let's Encrypt certificate active for '{}' (validated via {}).",
                        target, method
                    );
                }
                println!(
                    "[ACME] Hot-reloaded trusted Let's Encrypt certificate for '{}' (via {})",
                    target, method
                );
                (self.audit_hook)(
                    "tls.acme_renewed",
                    &target,
                    &format!(
                        "Issued & hot-reloaded Let's Encrypt {} certificate via {}",
                        target_kind, method
                    ),
                );
                Ok(true)
            }
            Err(e) => {
                eprintln!("[ACME] Certificate provisioning failed for '{}': {}", target, e);
                {
                    let mut st = self.status.write().unwrap();
                    st.state = if self.tls.status().mode == "acme" {
                        "active".to_string()
                    } else {
                        "fallback_self_signed".to_string()
                    };
                    st.active_target = Some(target.clone());
                    st.target_kind = Some(target_kind);
                    st.last_error = Some(e.clone());
                    st.detail = format!(
                        "Using fallback certificate — last Let's Encrypt attempt failed: {}",
                        e
                    );
                }
                (self.audit_hook)("tls.acme_failed", &target, &e);
                Err(e)
            }
        }
    }

    /// Spawn the background auto-provisioning & renewal loop. Never blocks server startup.
    pub fn spawn_background_loop(
        self: &Arc<Self>,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            // Brief startup delay so TCP listeners are fully accepting before Let's Encrypt probes us.
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = time::sleep(Duration::from_secs(2)) => {}
            }
            loop {
                if shutdown.is_cancelled() {
                    break;
                }
                let forced = mgr.force_next.swap(false, Ordering::SeqCst);
                let sleep_secs = tokio::select! {
                    _ = shutdown.cancelled() => break,
                    res = mgr.run_check_once(forced, false) => match res {
                        Ok(_) => LOOP_CHECK_INTERVAL_SECS,
                        Err(_) => FAILURE_BACKOFF_SECS,
                    }
                };
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = time::sleep(Duration::from_secs(sleep_secs)) => {}
                    _ = mgr.notify.notified() => {}
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8738_arpa_sni_and_public_ip_filters() {
        assert_eq!(
            tls_alpn_sni_for_target("107.174.158.3"),
            "3.158.174.107.in-addr.arpa"
        );
        assert_eq!(
            tls_alpn_sni_for_target("Tether.Example.COM."),
            "tether.example.com"
        );
        assert_eq!(
            tls_alpn_sni_for_target("2001:db8::1"),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );

        assert!(is_public_unicast_ip("107.174.158.3".parse().unwrap()));
        assert!(is_public_unicast_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("192.168.1.50".parse().unwrap()));
        assert!(!is_public_unicast_ip("10.0.0.5".parse().unwrap()));
        assert!(!is_public_unicast_ip("172.16.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("fe80::1".parse().unwrap()));
        assert!(!is_public_unicast_ip("fc00::1".parse().unwrap()));
    }

    #[test]
    fn new_order_payload_uses_shortlived_profile_for_public_ips() {
        let (ip_json, is_ip) = build_new_order_payload("107.174.158.3").unwrap();
        assert!(is_ip);
        let v: serde_json::Value = serde_json::from_str(&ip_json).unwrap();
        assert_eq!(v["profile"].as_str(), Some("shortlived"));
        assert_eq!(v["identifiers"][0]["type"].as_str(), Some("ip"));
        assert_eq!(v["identifiers"][0]["value"].as_str(), Some("107.174.158.3"));

        // Private IP must be rejected before hitting Let's Encrypt
        assert!(build_new_order_payload("192.168.1.10").is_err());

        // DNS domain uses standard profile
        let (dns_json, is_ip2) = build_new_order_payload("Tether.Example.com").unwrap();
        assert!(!is_ip2);
        let v2: serde_json::Value = serde_json::from_str(&dns_json).unwrap();
        assert!(v2.get("profile").is_none());
        assert_eq!(v2["identifiers"][0]["type"].as_str(), Some("dns"));
        assert_eq!(
            v2["identifiers"][0]["value"].as_str(),
            Some("tether.example.com")
        );
    }

    #[test]
    fn tls_alpn01_validation_cert_builds_for_ip_and_domain() {
        let cfg_ip = build_tls_alpn01_server_config("107.174.158.3", "tok123.thumb").unwrap();
        assert_eq!(cfg_ip.alpn_protocols, vec![ACME_TLS_ALPN_PROTO.to_vec()]);

        let cfg_dns = build_tls_alpn01_server_config("tether.example.com", "tok456.thumb").unwrap();
        assert_eq!(cfg_dns.alpn_protocols, vec![ACME_TLS_ALPN_PROTO.to_vec()]);

        let store = AcmeChallengeStore::default();
        let sni = tls_alpn_sni_for_target("107.174.158.3");
        store.insert_tls_alpn(sni.clone(), cfg_ip);
        assert!(store.get_tls_alpn(Some(&sni)).is_some());
        assert!(store.get_tls_alpn(Some("3.158.174.107.IN-ADDR.ARPA.")).is_some());
        store.remove_tls_alpn(&sni);
        assert!(store.get_tls_alpn(Some(&sni)).is_none());
    }

    #[test]
    fn persisted_acme_config_sanitizes_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!(
            "tether_acme_cfg_test_{}_{}",
            std::process::id(),
            now_epoch_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut cfg = AcmePersistedConfig {
            enabled: true,
            domain: " https://tether.example.com:443/dashboard ".to_string(),
            email: " ops@example.com ".to_string(),
            staging: true,
            http_port: 0,
            last_target: Some("tether.example.com".to_string()),
        };
        cfg.sanitize();
        assert_eq!(cfg.domain, "tether.example.com");
        assert_eq!(cfg.email, "ops@example.com");
        assert_eq!(cfg.http_port, 80);

        cfg.save(&dir).unwrap();
        let loaded = AcmePersistedConfig::load_or_default(&dir);
        assert_eq!(loaded.domain, "tether.example.com");
        assert_eq!(loaded.email, "ops@example.com");
        assert!(loaded.staging);
        assert_eq!(loaded.last_target.as_deref(), Some("tether.example.com"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn acme_jws_signing_and_http01_challenge_server() {
        let dir = std::env::temp_dir().join(format!("tether_acme_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let key = load_or_create_account_key(&dir).unwrap();
        let tp = es256_jwk_thumbprint(&key).unwrap();
        assert_eq!(tp.len(), 43); // 32-byte SHA-256 base64url without padding

        let jws =
            sign_jws_es256(&key, "https://example.test/acme", "nonce123", None, Some("{}")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&jws).unwrap();
        assert!(!v["protected"].as_str().unwrap().is_empty());
        assert!(!v["signature"].as_str().unwrap().is_empty());

        let store = Arc::new(AcmeChallengeStore::default());
        store.insert("tok_abc".to_string(), format!("tok_abc.{}", tp));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store_clone = Arc::clone(&store);
        tokio::spawn(run_http01_challenge_server(listener, store_clone));

        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /.well-known/acme-challenge/tok_abc HTTP/1.1\r\nHost: test\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        let txt = String::from_utf8_lossy(&resp);
        assert!(txt.starts_with("HTTP/1.1 200 OK"), "txt={}", txt);
        assert!(txt.contains(&format!("tok_abc.{}", tp)));

        let _ = fs::remove_dir_all(&dir);
    }
}
