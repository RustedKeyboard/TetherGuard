use crate::crypto::{
    set_private_dir_permissions, sha256_hex, write_private_file_atomic, EncryptedEnvelope,
    MasterKey, ENVELOPE_FORMAT,
};
use crate::signing::{
    create_signed_profile, stamp_client_binary, DesktopCodec, SignedClientProfile,
    StampedClientConfig, STAMPED_CONFIG_VERSION,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use ring::rand::{SecureRandom, SystemRandom};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_PERMISSIONS: &[&str] = &[
    "connect",
    "heartbeat",
    "inventory",
    "desktop",
    "files",
    "terminal",
];
pub const ALLOWED_PERMISSIONS: &[&str] = &[
    "connect",
    "heartbeat",
    "inventory",
    "desktop",
    "files",
    "terminal",
];

/// Parse a single X.509 certificate from PEM text into DER bytes.
pub fn pem_to_single_cert_der(pem: &str) -> Result<CertificateDer<'static>, String> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = item.map_err(|e| format!("Invalid certificate PEM: {}", e))?;
        certs.push(cert);
    }
    if certs.len() != 1 {
        return Err(format!(
            "Expected exactly 1 certificate in PEM, found {}",
            certs.len()
        ));
    }
    Ok(certs.remove(0))
}

/// Parse a private key from PEM text into `PrivateKeyDer`.
pub fn pem_to_private_key_der(pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| format!("Invalid private key PEM: {}", e))
}

/// Derive the canonical SNI name for a Key Group ID.
pub fn group_sni(group_id: &str) -> String {
    format!("{}.tether.internal", group_id)
}

/// Extract the Key Group ID from a canonical SNI name (`<group_id>.tether.internal`).
pub fn parse_group_id_from_sni(sni: &str) -> Option<&str> {
    let id = sni.strip_suffix(".tether.internal")?;
    if id.is_empty() || id.len() > 64 {
        return None;
    }
    if id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(id)
    } else {
        None
    }
}

/// Build a TLS 1.3 mTLS `ServerConfig` from PEM-encoded CA cert, server cert, and server private key.
pub fn build_server_config_from_pems(
    ca_cert_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<Arc<ServerConfig>, String> {
    let ca_cert = pem_to_single_cert_der(ca_cert_pem)?;
    let server_cert = pem_to_single_cert_der(server_cert_pem)?;
    let server_key = pem_to_private_key_der(server_key_pem)?;

    let mut roots = RootCertStore::empty();
    roots
        .add(ca_cert)
        .map_err(|e| format!("Failed to add group CA cert to verifier store: {}", e))?;

    #[allow(deprecated)]
    let provider = Arc::new(default_provider());
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| format!("Failed to build mTLS client cert verifier: {}", e))?;

    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("Failed to configure TLS 1.3 on server: {}", e))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![server_cert], server_key)
        .map_err(|e| format!("Failed to load server leaf certificate/key: {}", e))?;

    Ok(Arc::new(cfg))
}

/// Build a TLS 1.3 mTLS `ClientConfig` pinning a single CA certificate and presenting
/// a client leaf certificate + private key.
pub fn build_tls_client_config(
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>, String> {
    let ca_cert = pem_to_single_cert_der(ca_cert_pem)?;
    let client_cert = pem_to_single_cert_der(client_cert_pem)?;
    let client_key = pem_to_private_key_der(client_key_pem)?;

    let mut roots = RootCertStore::empty();
    roots
        .add(ca_cert)
        .map_err(|e| format!("Failed to load pinned server CA certificate: {}", e))?;

    #[allow(deprecated)]
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("Failed to configure TLS 1.3: {}", e))?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![client_cert], client_key)
        .map_err(|e| format!("Failed to configure client mTLS identity: {}", e))?;

    Ok(Arc::new(tls_cfg))
}

/// Convenience wrapper building a pinned TLS 1.3 mTLS `ClientConfig` directly from a `StampedClientConfig`.
pub fn build_tls_client_config_for_stamped(
    config: &StampedClientConfig,
) -> Result<Arc<ClientConfig>, String> {
    build_tls_client_config(
        &config.ca_cert_pem,
        &config.client_cert_pem,
        &config.client_key_pem,
    )
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyGroup {
    pub id: String,
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub created_at: u64,
    pub ca_fingerprint_sha256: String,
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
}

/// Safe public view of a KeyGroup (never exposes CA or server private keys).
#[derive(Clone, Debug, Serialize)]
pub struct KeyGroupPublic {
    pub id: String,
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub created_at: u64,
    pub ca_fingerprint_sha256: String,
    pub server_sni: String,
    pub client_key_count: usize,
    pub active_key_count: usize,
    pub online_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientKeyRecord {
    pub id: String,
    pub group_id: String,
    pub device_name: String,
    pub label: String,
    #[serde(default)]
    pub desktop_codec: DesktopCodec,
    #[serde(default)]
    pub auto_persist: bool,
    #[serde(default)]
    pub is_enrollment_key: bool,
    #[serde(default)]
    pub enrollment_expires_at: Option<u64>,
    #[serde(default)]
    pub max_enrollments: Option<u32>,
    #[serde(default)]
    pub enrolled_count: u32,
    #[serde(default)]
    pub enrolled_via_key_id: Option<String>,
    #[serde(default)]
    pub machine_id: Option<String>,
    pub cert_sha256: String,
    #[serde(default)]
    pub pending_cert_sha256: Option<String>,
    pub server_addr: String,
    #[serde(default)]
    pub fallback_server_addr: Option<String>,
    pub created_at: u64,
    pub last_seen_epoch: Option<u64>,
    pub last_hostname: Option<String>,
    pub last_os: Option<String>,
    pub last_peer_addr: Option<String>,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct PkiStoreFile {
    version: u32,
    groups: Vec<KeyGroup>,
    client_keys: Vec<ClientKeyRecord>,
}

const PKI_STORE_AAD: &[u8] = b"tether-pki-store-v1";
pub const DEFAULT_ENROLLMENT_TTL_HOURS: u64 = 24;
pub const DEFAULT_MAX_ENROLLMENTS: u32 = 25;
const MAX_ENROLLMENT_TTL_HOURS: u64 = 24 * 365;
const MAX_ENROLLMENTS_CAP: u32 = 100_000;

pub const CA_CERT_LIFETIME_DAYS: i64 = 365 * 5;
pub const SERVER_CERT_LIFETIME_DAYS: i64 = 365 * 2;
pub const CLIENT_CERT_LIFETIME_DAYS: i64 = 365;
const CERT_NOT_BEFORE_SKEW_MINS: i64 = 5;

fn cert_validity_window(lifetime_days: i64) -> (time::OffsetDateTime, time::OffsetDateTime) {
    let now = time::OffsetDateTime::now_utc();
    (
        now - time::Duration::minutes(CERT_NOT_BEFORE_SKEW_MINS),
        now + time::Duration::days(lifetime_days),
    )
}

pub struct PkiStore {
    store_path: PathBuf,
    master_key: Arc<MasterKey>,
    groups: Vec<KeyGroup>,
    client_keys: Vec<ClientKeyRecord>,
    /// Cached per-group TLS 1.3 ServerConfig so incoming handshakes do not re-parse PEMs.
    tls_cache: HashMap<String, Arc<ServerConfig>>,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_id(prefix: &str) -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 6];
    rng.fill(&mut bytes)
        .map_err(|_| "CSPRNG failure generating identifier".to_string())?;
    Ok(format!("{}_{}", prefix, hex::encode(bytes)))
}

pub fn sanitize_permissions(raw: Option<Vec<String>>) -> Vec<String> {
    match raw {
        Some(list) => {
            let mut out = Vec::new();
            for item in list {
                let norm = item.trim().to_ascii_lowercase();
                if ALLOWED_PERMISSIONS.contains(&norm.as_str()) && !out.contains(&norm) {
                    out.push(norm);
                }
            }
            if out.is_empty() {
                DEFAULT_PERMISSIONS.iter().map(|s| s.to_string()).collect()
            } else {
                out
            }
        }
        None => DEFAULT_PERMISSIONS.iter().map(|s| s.to_string()).collect(),
    }
}

pub fn build_group_server_config(group: &KeyGroup) -> Result<Arc<ServerConfig>, String> {
    build_server_config_from_pems(
        &group.ca_cert_pem,
        &group.server_cert_pem,
        &group.server_key_pem,
    )
}

impl PkiStore {
    pub fn load_or_create(data_dir: &Path, master_key: Arc<MasterKey>) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create data directory '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir)?;
        let store_path = data_dir.join("pki_store.json");

        let mut migrated_from_plaintext = false;
        let file_data = if store_path.exists() {
            let raw = fs::read_to_string(&store_path)
                .map_err(|e| format!("Failed to read '{}': {}", store_path.display(), e))?;
            if let Ok(env) = serde_json::from_str::<EncryptedEnvelope>(&raw) {
                if env.format == ENVELOPE_FORMAT {
                    let pt = master_key.open_bytes(PKI_STORE_AAD, &env)?;
                    serde_json::from_slice::<PkiStoreFile>(&pt).map_err(|e| {
                        format!(
                            "Failed to parse decrypted PKI store '{}': {}",
                            store_path.display(),
                            e
                        )
                    })?
                } else {
                    return Err(format!(
                        "Unsupported encrypted PKI format '{}' in '{}'",
                        env.format,
                        store_path.display()
                    ));
                }
            } else {
                // Transparently upgrade legacy plaintext pki_store.json to encrypted format.
                let legacy = serde_json::from_str::<PkiStoreFile>(&raw)
                    .map_err(|e| format!("Failed to parse '{}': {}", store_path.display(), e))?;
                migrated_from_plaintext = true;
                legacy
            }
        } else {
            PkiStoreFile {
                version: 1,
                groups: Vec::new(),
                client_keys: Vec::new(),
            }
        };

        let mut tls_cache = HashMap::new();
        for g in &file_data.groups {
            let cfg = build_group_server_config(g)?;
            tls_cache.insert(g.id.clone(), cfg);
        }

        let store = Self {
            store_path,
            master_key,
            groups: file_data.groups,
            client_keys: file_data.client_keys,
            tls_cache,
        };

        if migrated_from_plaintext {
            store.save()?;
            eprintln!(
                "Upgraded legacy plaintext PKI store '{}' to ChaCha20-Poly1305 encrypted format.",
                store.store_path.display()
            );
        }

        Ok(store)
    }

    fn save(&self) -> Result<(), String> {
        let data = PkiStoreFile {
            version: 1,
            groups: self.groups.clone(),
            client_keys: self.client_keys.clone(),
        };
        let plaintext = serde_json::to_vec(&data)
            .map_err(|e| format!("Failed to serialize PKI store: {}", e))?;
        let env = self.master_key.seal_bytes(PKI_STORE_AAD, &plaintext)?;
        let json = serde_json::to_string_pretty(&env)
            .map_err(|e| format!("Failed to serialize encrypted PKI envelope: {}", e))?;
        write_private_file_atomic(&self.store_path, json.as_bytes())?;
        Ok(())
    }

    pub fn create_group(
        &mut self,
        name: String,
        description: String,
        permissions: Option<Vec<String>>,
    ) -> Result<KeyGroup, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err("Group name must be 1-64 characters".to_string());
        }
        let desc = description.trim().chars().take(200).collect::<String>();
        let perms = sanitize_permissions(permissions);
        let group_id = random_id("grp")?;

        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| format!("Failed to generate CA Ed25519 keypair: {}", e))?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("Tether CA {}", group_id));
        let (ca_not_before, ca_not_after) = cert_validity_window(CA_CERT_LIFETIME_DAYS);
        ca_params.not_before = ca_not_before;
        ca_params.not_after = ca_not_after;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| format!("Failed to self-sign CA certificate: {}", e))?;
        let ca_issuer = Issuer::new(ca_params, &ca_key);

        let ca_fingerprint_sha256 = sha256_hex(ca_cert.der().as_ref());

        let server_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| format!("Failed to generate server Ed25519 keypair: {}", e))?;
        let sni = group_sni(&group_id);
        let mut srv_params = CertificateParams::new(vec![sni])
            .map_err(|e| format!("Failed to initialize server cert params: {}", e))?;
        srv_params.is_ca = IsCa::NoCa;
        srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        srv_params
            .distinguished_name
            .push(DnType::CommonName, format!("Tether Server {}", group_id));
        let (srv_not_before, srv_not_after) = cert_validity_window(SERVER_CERT_LIFETIME_DAYS);
        srv_params.not_before = srv_not_before;
        srv_params.not_after = srv_not_after;
        let server_cert = srv_params
            .signed_by(&server_key, &ca_issuer)
            .map_err(|e| format!("Failed to sign server leaf certificate: {}", e))?;

        let group = KeyGroup {
            id: group_id.clone(),
            name: trimmed.to_string(),
            description: desc,
            permissions: perms,
            created_at: now_epoch_secs(),
            ca_fingerprint_sha256,
            ca_cert_pem: ca_cert.pem(),
            ca_key_pem: ca_key.serialize_pem(),
            server_cert_pem: server_cert.pem(),
            server_key_pem: server_key.serialize_pem(),
        };

        let tls_cfg = build_group_server_config(&group)?;
        self.tls_cache.insert(group.id.clone(), tls_cfg);
        self.groups.push(group.clone());
        self.save()?;

        Ok(group)
    }

    pub fn delete_group(&mut self, group_id: &str) -> Result<usize, String> {
        let before = self.groups.len();
        self.groups.retain(|g| g.id != group_id);
        if self.groups.len() == before {
            return Err(format!("Key group '{}' not found", group_id));
        }
        self.tls_cache.remove(group_id);
        let keys_before = self.client_keys.len();
        self.client_keys.retain(|k| k.group_id != group_id);
        let removed_keys = keys_before - self.client_keys.len();
        self.save()?;
        Ok(removed_keys)
    }

    /// Mint a brand-new unique Ed25519 client keypair + CA-signed client cert under `group_id`.
    #[allow(clippy::too_many_arguments)]
    fn mint_client_material(
        &self,
        group_id: &str,
        device_name: String,
        label: String,
        server_addr: String,
        fallback_server_addr: Option<String>,
        desktop_codec: DesktopCodec,
        auto_persist: bool,
        use_hostname: bool,
        enrollment_ttl_hours: Option<u64>,
        max_enrollments: Option<u32>,
    ) -> Result<(ClientKeyRecord, StampedClientConfig, Vec<u8>), String> {
        let dev = if use_hostname {
            "Auto (Computer Name)"
        } else {
            let trimmed = device_name.trim();
            if trimmed.is_empty() || trimmed.len() > 64 {
                return Err("Device name must be 1-64 characters".to_string());
            }
            trimmed
        };
        let created_at = now_epoch_secs();
        let (enrollment_expires_at, clean_max_enrollments) = if use_hostname {
            let exp = match enrollment_ttl_hours {
                Some(0) => None,
                Some(hours) => {
                    let clamped = hours.min(MAX_ENROLLMENT_TTL_HOURS);
                    Some(created_at.saturating_add(clamped.saturating_mul(3600)))
                }
                None => Some(created_at.saturating_add(DEFAULT_ENROLLMENT_TTL_HOURS * 3600)),
            };
            let max_cap = match max_enrollments {
                Some(0) => {
                    return Err(
                        "Max enrollments must be at least 1 (or omit for default cap)"
                            .to_string(),
                    );
                }
                Some(n) if n > MAX_ENROLLMENTS_CAP => {
                    return Err(format!(
                        "Max enrollments cannot exceed {}",
                        MAX_ENROLLMENTS_CAP
                    ));
                }
                Some(n) => Some(n),
                None => Some(DEFAULT_MAX_ENROLLMENTS),
            };
            (exp, max_cap)
        } else {
            (None, None)
        };
        let addr = server_addr.trim();
        if addr.is_empty() || addr.len() > 128 || !addr.contains(':') {
            return Err(
                "Server connect address must be in host:port format (e.g. 127.0.0.1:8444)"
                    .to_string(),
            );
        }
        let clean_fallback = match fallback_server_addr {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else if t.len() > 128 || !t.contains(':') {
                    return Err(
                        "Fallback connect address must be in host:port format (e.g. tether.example.com:443)"
                            .to_string(),
                    );
                } else {
                    Some(t.to_string())
                }
            }
            None => None,
        };
        let clean_label = {
            let l = label.trim();
            if l.is_empty() {
                "default".to_string()
            } else {
                l.chars().take(48).collect()
            }
        };

        let group = self
            .groups
            .iter()
            .find(|g| g.id == group_id)
            .cloned()
            .ok_or_else(|| format!("Key group '{}' not found", group_id))?;

        let client_key_id = random_id("key")?;

        let ca_key = KeyPair::from_pem(&group.ca_key_pem)
            .map_err(|e| format!("Failed to load group CA private key: {}", e))?;
        let ca_issuer = Issuer::from_ca_cert_pem(&group.ca_cert_pem, &ca_key)
            .map_err(|e| format!("Failed to parse group CA cert PEM: {}", e))?;

        let client_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| format!("Failed to generate client Ed25519 keypair: {}", e))?;
        let client_san = format!("{}.{}.client.tether.internal", client_key_id, group.id);
        let mut cli_params = CertificateParams::new(vec![client_san])
            .map_err(|e| format!("Failed to initialize client cert params: {}", e))?;
        cli_params.is_ca = IsCa::NoCa;
        cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        cli_params
            .distinguished_name
            .push(DnType::CommonName, client_key_id.clone());
        let (cli_not_before, mut cli_not_after) = cert_validity_window(CLIENT_CERT_LIFETIME_DAYS);
        if use_hostname {
            if let Some(exp) = enrollment_expires_at {
                if let Ok(exp_dt) = time::OffsetDateTime::from_unix_timestamp(exp as i64) {
                    let capped = exp_dt + time::Duration::minutes(CERT_NOT_BEFORE_SKEW_MINS);
                    if capped > cli_not_before && capped < cli_not_after {
                        cli_not_after = capped;
                    }
                }
            }
        }
        cli_params.not_before = cli_not_before;
        cli_params.not_after = cli_not_after;
        let client_cert = cli_params
            .signed_by(&client_key, &ca_issuer)
            .map_err(|e| format!("Failed to sign client certificate: {}", e))?;

        let cert_sha256 = sha256_hex(client_cert.der().as_ref());

        let stamped = StampedClientConfig {
            version: STAMPED_CONFIG_VERSION,
            server_addr: addr.to_string(),
            fallback_server_addr: clean_fallback.clone(),
            server_sni: group_sni(&group.id),
            group_id: group.id.clone(),
            group_name: group.name.clone(),
            client_key_id: client_key_id.clone(),
            device_name: dev.to_string(),
            label: clean_label.clone(),
            desktop_codec,
            auto_persist,
            use_hostname,
            ca_cert_pem: group.ca_cert_pem.clone(),
            client_cert_pem: client_cert.pem(),
            client_key_pem: client_key.serialize_pem(),
        };

        let record = ClientKeyRecord {
            id: client_key_id,
            group_id: group.id,
            device_name: dev.to_string(),
            label: clean_label,
            desktop_codec,
            auto_persist,
            is_enrollment_key: use_hostname,
            enrollment_expires_at,
            max_enrollments: clean_max_enrollments,
            enrolled_count: 0,
            enrolled_via_key_id: None,
            machine_id: None,
            cert_sha256,
            pending_cert_sha256: None,
            server_addr: addr.to_string(),
            fallback_server_addr: clean_fallback,
            created_at,
            last_seen_epoch: None,
            last_hostname: None,
            last_os: None,
            last_peer_addr: None,
            revoked: false,
        };

        Ok((record, stamped, ca_key.serialize_der()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mint_and_stamp_client(
        &mut self,
        group_id: &str,
        device_name: String,
        label: String,
        server_addr: String,
        fallback_server_addr: Option<String>,
        desktop_codec: DesktopCodec,
        auto_persist: bool,
        template_bytes: &[u8],
    ) -> Result<(ClientKeyRecord, Vec<u8>), String> {
        self.mint_and_stamp_client_ex(
            group_id,
            device_name,
            label,
            server_addr,
            fallback_server_addr,
            desktop_codec,
            auto_persist,
            false,
            None,
            None,
            template_bytes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mint_and_stamp_client_ex(
        &mut self,
        group_id: &str,
        device_name: String,
        label: String,
        server_addr: String,
        fallback_server_addr: Option<String>,
        desktop_codec: DesktopCodec,
        auto_persist: bool,
        use_hostname: bool,
        enrollment_ttl_hours: Option<u64>,
        max_enrollments: Option<u32>,
        template_bytes: &[u8],
    ) -> Result<(ClientKeyRecord, Vec<u8>), String> {
        let (record, stamped, ca_key_der) = self.mint_client_material(
            group_id,
            device_name,
            label,
            server_addr,
            fallback_server_addr,
            desktop_codec,
            auto_persist,
            use_hostname,
            enrollment_ttl_hours,
            max_enrollments,
        )?;
        let exe_bytes = stamp_client_binary(template_bytes, &stamped, &ca_key_der)?;
        self.client_keys.push(record.clone());
        self.save()?;
        Ok((record, exe_bytes))
    }

    /// Mint a per-device Ed25519 client identity and return a cryptographically signed
    /// portable `.tethercfg` profile (used by Android / mobile companion apps).
    #[allow(clippy::too_many_arguments)]
    pub fn mint_signed_profile_ex(
        &mut self,
        group_id: &str,
        device_name: String,
        label: String,
        server_addr: String,
        fallback_server_addr: Option<String>,
        desktop_codec: DesktopCodec,
        auto_persist: bool,
        use_hostname: bool,
        enrollment_ttl_hours: Option<u64>,
        max_enrollments: Option<u32>,
    ) -> Result<(ClientKeyRecord, SignedClientProfile), String> {
        let (record, stamped, ca_key_der) = self.mint_client_material(
            group_id,
            device_name,
            label,
            server_addr,
            fallback_server_addr,
            desktop_codec,
            auto_persist,
            use_hostname,
            enrollment_ttl_hours,
            max_enrollments,
        )?;
        let profile = create_signed_profile(&stamped, &ca_key_der)?;
        self.client_keys.push(record.clone());
        self.save()?;
        Ok((record, profile))
    }

    /// Auto-enroll an individual machine connecting via a reusable "Use Computer Name"
    /// fleet enrollment key. Mints a unique per-machine Ed25519 mTLS identity named after
    /// the computer's hostname so each machine gets its own session and independent revocation.
    pub fn enroll_device_from_fleet_key(
        &mut self,
        fleet_key_id: &str,
        raw_hostname: &str,
        machine_id: Option<String>,
    ) -> Result<(ClientKeyRecord, String, String), String> {
        let fleet_idx = self
            .client_keys
            .iter()
            .position(|k| k.id == fleet_key_id)
            .ok_or_else(|| "Fleet enrollment key not found".to_string())?;
        let fleet_key = self.client_keys[fleet_idx].clone();
        if fleet_key.revoked || !fleet_key.is_enrollment_key {
            return Err("Fleet enrollment key is invalid or revoked".to_string());
        }
        if let Some(exp) = fleet_key.enrollment_expires_at {
            if now_epoch_secs() >= exp {
                return Err("Fleet enrollment key has expired".to_string());
            }
        }
        let group = self
            .groups
            .iter()
            .find(|g| g.id == fleet_key.group_id)
            .cloned()
            .ok_or_else(|| format!("Key group '{}' not found", fleet_key.group_id))?;

        let clean_machine_id = machine_id
            .map(|s| {
                s.trim()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .take(64)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty());

        if let Some(ref mid) = clean_machine_id {
            if self.client_keys.iter().any(|k| {
                k.group_id == group.id
                    && k.revoked
                    && k.machine_id.as_deref() == Some(mid.as_str())
            }) {
                return Err(
                    "This computer's enrolled key was revoked by an administrator".to_string(),
                );
            }
        }

        let clean_host: String = raw_hostname
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let fallback_suffix = random_id("pc")?;
        let device_name =
            if clean_host.is_empty() || clean_host.eq_ignore_ascii_case("unknown-host") {
                format!(
                    "Device-{}",
                    fallback_suffix
                        .strip_prefix("pc_")
                        .unwrap_or(&fallback_suffix)
                )
            } else {
                clean_host
            };

        // Re-use existing active key record if the same machine_id re-enrolls via the same fleet key.
        let existing_idx = clean_machine_id.as_ref().and_then(|mid| {
            self.client_keys.iter().position(|k| {
                k.group_id == group.id
                    && !k.revoked
                    && !k.is_enrollment_key
                    && k.enrolled_via_key_id.as_deref() == Some(fleet_key.id.as_str())
                    && k.machine_id.as_deref() == Some(mid.as_str())
            })
        });

        if existing_idx.is_none() {
            if let Some(limit) = fleet_key.max_enrollments {
                if fleet_key.enrolled_count >= limit {
                    return Err(format!(
                        "Fleet enrollment key reached its maximum enrollment limit ({}/{})",
                        fleet_key.enrolled_count, limit
                    ));
                }
            }
        }

        let client_key_id = match existing_idx {
            Some(idx) => self.client_keys[idx].id.clone(),
            None => random_id("key")?,
        };

        let ca_key = KeyPair::from_pem(&group.ca_key_pem)
            .map_err(|e| format!("Failed to load group CA private key: {}", e))?;
        let ca_issuer = Issuer::from_ca_cert_pem(&group.ca_cert_pem, &ca_key)
            .map_err(|e| format!("Failed to parse group CA cert PEM: {}", e))?;

        let client_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| format!("Failed to generate enrolled client Ed25519 keypair: {}", e))?;
        let client_san = format!("{}.{}.client.tether.internal", client_key_id, group.id);
        let mut cli_params = CertificateParams::new(vec![client_san])
            .map_err(|e| format!("Failed to initialize enrolled client cert params: {}", e))?;
        cli_params.is_ca = IsCa::NoCa;
        cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        cli_params
            .distinguished_name
            .push(DnType::CommonName, client_key_id.clone());
        let (cli_not_before, cli_not_after) = cert_validity_window(CLIENT_CERT_LIFETIME_DAYS);
        cli_params.not_before = cli_not_before;
        cli_params.not_after = cli_not_after;
        let client_cert = cli_params
            .signed_by(&client_key, &ca_issuer)
            .map_err(|e| format!("Failed to sign enrolled client certificate: {}", e))?;

        let cert_sha256 = sha256_hex(client_cert.der().as_ref());
        let cert_pem = client_cert.pem();
        let key_pem = client_key.serialize_pem();

        let record = if let Some(idx) = existing_idx {
            let rec = &mut self.client_keys[idx];
            rec.device_name = device_name;
            rec.cert_sha256 = cert_sha256;
            rec.pending_cert_sha256 = None;
            rec.clone()
        } else {
            let label = if fleet_key.label.is_empty() || fleet_key.label == "default" {
                "auto-enrolled".to_string()
            } else {
                format!("auto:{}", fleet_key.label)
                    .chars()
                    .take(48)
                    .collect()
            };
            let rec = ClientKeyRecord {
                id: client_key_id,
                group_id: group.id,
                device_name,
                label,
                desktop_codec: fleet_key.desktop_codec,
                auto_persist: fleet_key.auto_persist,
                is_enrollment_key: false,
                enrollment_expires_at: None,
                max_enrollments: None,
                enrolled_count: 0,
                enrolled_via_key_id: Some(fleet_key.id.clone()),
                machine_id: clean_machine_id,
                cert_sha256,
                pending_cert_sha256: None,
                server_addr: fleet_key.server_addr.clone(),
                fallback_server_addr: fleet_key.fallback_server_addr.clone(),
                created_at: now_epoch_secs(),
                last_seen_epoch: None,
                last_hostname: None,
                last_os: None,
                last_peer_addr: None,
                revoked: false,
            };
            self.client_keys[fleet_idx].enrolled_count =
                self.client_keys[fleet_idx].enrolled_count.saturating_add(1);
            self.client_keys.push(rec.clone());
            rec
        };

        self.save()?;
        Ok((record, cert_pem, key_pem))
    }

    pub fn set_enrollment_expires_at_for_test(
        &mut self,
        key_id: &str,
        expires_at: Option<u64>,
    ) -> bool {
        if let Some(rec) = self.client_keys.iter_mut().find(|k| k.id == key_id) {
            rec.enrollment_expires_at = expires_at;
            let _ = self.save();
            return true;
        }
        false
    }

    /// Re-stamp an existing non-revoked client key onto an updated `template_bytes` binary
    /// for over-the-wire self-update. Mints a fresh client cert/key under the same `key_id`
    /// and stores its fingerprint in `pending_cert_sha256` so the existing mTLS session remains
    /// valid until the updated binary reconnects and promotes the new cert automatically.
    pub fn restamp_existing_client(
        &mut self,
        key_id: &str,
        template_bytes: &[u8],
    ) -> Result<(ClientKeyRecord, Vec<u8>), String> {
        let rec_idx = self
            .client_keys
            .iter()
            .position(|k| k.id == key_id)
            .ok_or_else(|| format!("Client key '{}' not found", key_id))?;
        let existing = self.client_keys[rec_idx].clone();
        if existing.revoked {
            return Err(format!("Cannot update revoked client key '{}'", key_id));
        }

        let group = self
            .groups
            .iter()
            .find(|g| g.id == existing.group_id)
            .cloned()
            .ok_or_else(|| format!("Key group '{}' not found", existing.group_id))?;

        let ca_key = KeyPair::from_pem(&group.ca_key_pem)
            .map_err(|e| format!("Failed to load group CA private key: {}", e))?;
        let ca_issuer = Issuer::from_ca_cert_pem(&group.ca_cert_pem, &ca_key)
            .map_err(|e| format!("Failed to parse group CA cert PEM: {}", e))?;

        let client_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| format!("Failed to generate replacement client keypair: {}", e))?;
        let client_san = format!("{}.{}.client.tether.internal", existing.id, group.id);
        let mut cli_params = CertificateParams::new(vec![client_san])
            .map_err(|e| format!("Failed to initialize client cert params: {}", e))?;
        cli_params.is_ca = IsCa::NoCa;
        cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        cli_params
            .distinguished_name
            .push(DnType::CommonName, existing.id.clone());
        let (cli_not_before, cli_not_after) = cert_validity_window(CLIENT_CERT_LIFETIME_DAYS);
        cli_params.not_before = cli_not_before;
        cli_params.not_after = cli_not_after;
        let client_cert = cli_params
            .signed_by(&client_key, &ca_issuer)
            .map_err(|e| format!("Failed to sign replacement client certificate: {}", e))?;

        let new_cert_sha256 = sha256_hex(client_cert.der().as_ref());

        let stamped = StampedClientConfig {
            version: STAMPED_CONFIG_VERSION,
            server_addr: existing.server_addr.clone(),
            fallback_server_addr: existing.fallback_server_addr.clone(),
            server_sni: group_sni(&group.id),
            group_id: group.id.clone(),
            group_name: group.name.clone(),
            client_key_id: existing.id.clone(),
            device_name: existing.device_name.clone(),
            label: existing.label.clone(),
            desktop_codec: existing.desktop_codec,
            auto_persist: existing.auto_persist,
            use_hostname: existing.is_enrollment_key,
            ca_cert_pem: group.ca_cert_pem.clone(),
            client_cert_pem: client_cert.pem(),
            client_key_pem: client_key.serialize_pem(),
        };

        let exe_bytes =
            stamp_client_binary(template_bytes, &stamped, ca_key.serialize_der().as_slice())?;

        self.client_keys[rec_idx].pending_cert_sha256 = Some(new_cert_sha256);
        let updated = self.client_keys[rec_idx].clone();
        self.save()?;

        Ok((updated, exe_bytes))
    }

    pub fn revoke_client_key(&mut self, key_id: &str) -> Result<ClientKeyRecord, String> {
        let rec = self
            .client_keys
            .iter_mut()
            .find(|k| k.id == key_id)
            .ok_or_else(|| format!("Client key '{}' not found", key_id))?;
        rec.revoked = true;
        let cloned = rec.clone();
        self.save()?;
        Ok(cloned)
    }

    pub fn delete_client_key(&mut self, key_id: &str) -> Result<(), String> {
        let before = self.client_keys.len();
        self.client_keys.retain(|k| k.id != key_id);
        if self.client_keys.len() == before {
            return Err(format!("Client key '{}' not found", key_id));
        }
        self.save()?;
        Ok(())
    }

    pub fn get_group_tls_config(&self, group_id: &str) -> Option<Arc<ServerConfig>> {
        self.tls_cache.get(group_id).cloned()
    }

    pub fn get_group(&self, group_id: &str) -> Option<&KeyGroup> {
        self.groups.iter().find(|g| g.id == group_id)
    }

    pub fn groups(&self) -> &[KeyGroup] {
        &self.groups
    }

    pub fn client_keys(&self) -> &[ClientKeyRecord] {
        &self.client_keys
    }

    /// Authorize an mTLS-authenticated peer certificate against active keys in `group_id`.
    /// Accepts either the primary `cert_sha256` or a `pending_cert_sha256` during self-update transition.
    pub fn authorize_client_cert(
        &self,
        group_id: &str,
        cert_sha256: &str,
    ) -> Option<(KeyGroup, ClientKeyRecord)> {
        let group = self.groups.iter().find(|g| g.id == group_id)?;
        let key = self.client_keys.iter().find(|k| {
            k.group_id == group_id
                && !k.revoked
                && (k.cert_sha256 == cert_sha256
                    || k.pending_cert_sha256.as_deref() == Some(cert_sha256))
        })?;
        Some((group.clone(), key.clone()))
    }

    /// Promote `pending_cert_sha256` to primary `cert_sha256` once the updated client reconnects with it.
    pub fn promote_pending_cert_if_matched(&mut self, key_id: &str, cert_sha256: &str) -> bool {
        if let Some(rec) = self.client_keys.iter_mut().find(|k| k.id == key_id) {
            if rec.pending_cert_sha256.as_deref() == Some(cert_sha256) {
                rec.cert_sha256 = cert_sha256.to_string();
                rec.pending_cert_sha256 = None;
                let _ = self.save();
                return true;
            }
        }
        false
    }

    pub fn record_client_activity(
        &mut self,
        key_id: &str,
        hostname: Option<&str>,
        os: Option<&str>,
        peer_addr: Option<&str>,
    ) {
        if let Some(rec) = self.client_keys.iter_mut().find(|k| k.id == key_id) {
            rec.last_seen_epoch = Some(now_epoch_secs());
            if let Some(h) = hostname {
                rec.last_hostname = Some(h.to_string());
            }
            if let Some(o) = os {
                rec.last_os = Some(o.to_string());
            }
            if let Some(p) = peer_addr {
                rec.last_peer_addr = Some(p.to_string());
            }
            let _ = self.save();
        }
    }

    pub fn list_groups_public<F>(&self, is_online: F) -> Vec<KeyGroupPublic>
    where
        F: Fn(&str) -> bool,
    {
        self.groups
            .iter()
            .map(|g| {
                let mut total = 0;
                let mut active = 0;
                let mut online = 0;
                for k in self.client_keys.iter().filter(|k| k.group_id == g.id) {
                    total += 1;
                    if !k.revoked {
                        active += 1;
                    }
                    if is_online(&k.id) {
                        online += 1;
                    }
                }
                KeyGroupPublic {
                    id: g.id.clone(),
                    name: g.name.clone(),
                    description: g.description.clone(),
                    permissions: g.permissions.clone(),
                    created_at: g.created_at,
                    ca_fingerprint_sha256: g.ca_fingerprint_sha256.clone(),
                    server_sni: group_sni(&g.id),
                    client_key_count: total,
                    active_key_count: active,
                    online_count: online,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKeySource;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "tether-core-pki-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn sni_round_trip_and_rejection() {
        assert_eq!(group_sni("grp_abc123"), "grp_abc123.tether.internal");
        assert_eq!(
            parse_group_id_from_sni("grp_abc123.tether.internal"),
            Some("grp_abc123")
        );
        assert_eq!(parse_group_id_from_sni("evil.example.com"), None);
        assert_eq!(parse_group_id_from_sni(".tether.internal"), None);
        assert_eq!(parse_group_id_from_sni("../bad.tether.internal"), None);
    }

    #[test]
    fn pki_store_create_mint_revoke_and_reload() {
        let dir = unique_temp_dir("lifecycle");
        let mk = Arc::new(MasterKey::from_raw_bytes(
            [0x11u8; 32],
            MasterKeySource::Memory,
        ));
        let mut store = PkiStore::load_or_create(&dir, Arc::clone(&mk)).unwrap();
        let group = store
            .create_group("Family PCs".to_string(), "Home fleet".to_string(), None)
            .unwrap();
        assert!(store.get_group_tls_config(&group.id).is_some());

        let template = b"MZ\x90\x00dummy-template-binary";
        let (rec, exe) = store
            .mint_and_stamp_client(
                &group.id,
                "Kids-Desktop".to_string(),
                "home".to_string(),
                "127.0.0.1:9443".to_string(),
                None,
                DesktopCodec::Auto,
                false,
                template,
            )
            .unwrap();
        let extracted = crate::signing::extract_and_verify_config(&exe).unwrap();
        assert_eq!(extracted.client_key_id, rec.id);
        assert!(store.authorize_client_cert(&group.id, &rec.cert_sha256).is_some());

        // Reload encrypted store from disk.
        let mut reloaded = PkiStore::load_or_create(&dir, mk).unwrap();
        assert_eq!(reloaded.groups().len(), 1);
        assert!(reloaded
            .authorize_client_cert(&group.id, &rec.cert_sha256)
            .is_some());

        // Revoke key and confirm rejection.
        reloaded.revoke_client_key(&rec.id).unwrap();
        assert!(reloaded
            .authorize_client_cert(&group.id, &rec.cert_sha256)
            .is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn certs_use_dynamic_validity_and_bounded_lifetimes() {
        use x509_parser::prelude::{FromDer, X509Certificate};

        let dir = unique_temp_dir("validity");
        let mk = Arc::new(MasterKey::from_raw_bytes(
            [0x22u8; 32],
            MasterKeySource::Memory,
        ));
        let mut store = PkiStore::load_or_create(&dir, mk).unwrap();
        let group = store
            .create_group("Validity".to_string(), "".to_string(), None)
            .unwrap();
        let (_rec, profile) = store
            .mint_signed_profile_ex(
                &group.id,
                "Kid-PC".to_string(),
                "home".to_string(),
                "127.0.0.1:9443".to_string(),
                None,
                DesktopCodec::Auto,
                false,
                false,
                None,
                None,
            )
            .unwrap();
        let stamped = crate::signing::verify_signed_profile(&profile).unwrap();
        let now = now_epoch_secs() as i64;

        let check_window = |pem: &str, expected_days: i64| {
            let der = pem_to_single_cert_der(pem).unwrap();
            let (_, cert) = X509Certificate::from_der(der.as_ref()).unwrap();
            let nb = cert.validity().not_before.timestamp();
            let na = cert.validity().not_after.timestamp();
            assert!(
                (now - nb).abs() < 3600,
                "not_before should be near now (now={}, nb={})",
                now,
                nb
            );
            let span_days = (na - nb) / 86_400;
            assert!(
                (span_days - expected_days).abs() <= 1,
                "expected ~{} day lifetime, got {}",
                expected_days,
                span_days
            );
        };

        check_window(&group.ca_cert_pem, CA_CERT_LIFETIME_DAYS);
        check_window(&group.server_cert_pem, SERVER_CERT_LIFETIME_DAYS);
        check_window(&stamped.client_cert_pem, CLIENT_CERT_LIFETIME_DAYS);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fleet_enrollment_defaults_to_finite_ttl_and_max_enrollments() {
        let dir = unique_temp_dir("fleet-defaults");
        let mk = Arc::new(MasterKey::from_raw_bytes(
            [0x33u8; 32],
            MasterKeySource::Memory,
        ));
        let mut store = PkiStore::load_or_create(&dir, mk).unwrap();
        let group = store
            .create_group("Fleet".to_string(), "".to_string(), None)
            .unwrap();
        let (rec, _profile) = store
            .mint_signed_profile_ex(
                &group.id,
                "".to_string(),
                "fleet".to_string(),
                "127.0.0.1:9443".to_string(),
                None,
                DesktopCodec::Auto,
                true,
                true,
                None,
                None,
            )
            .unwrap();
        assert!(rec.is_enrollment_key);
        assert_eq!(rec.max_enrollments, Some(DEFAULT_MAX_ENROLLMENTS));
        let exp = rec.enrollment_expires_at.expect("default finite expiry");
        let ttl = exp.saturating_sub(rec.created_at);
        assert_eq!(ttl, DEFAULT_ENROLLMENT_TTL_HOURS * 3600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pem_helpers_parse_and_reject_via_rustls_pki_types() {
        assert!(pem_to_single_cert_der("not a pem").is_err());
        assert!(pem_to_private_key_der("not a key").is_err());

        let dir = unique_temp_dir("pem-helpers");
        let mk = Arc::new(MasterKey::from_raw_bytes(
            [0x44u8; 32],
            MasterKeySource::Memory,
        ));
        let mut store = PkiStore::load_or_create(&dir, mk).unwrap();
        let group = store
            .create_group("PemTest".to_string(), "".to_string(), None)
            .unwrap();
        assert!(!pem_to_single_cert_der(&group.ca_cert_pem).unwrap().as_ref().is_empty());
        assert!(pem_to_private_key_der(&group.server_key_pem).is_ok());

        let doubled = format!("{}\n{}", group.ca_cert_pem, group.server_cert_pem);
        assert!(pem_to_single_cert_der(&doubled).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
