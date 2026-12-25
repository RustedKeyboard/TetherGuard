use crate::crypto::{
    set_private_dir_permissions, set_private_file_permissions, EncryptedEnvelope, MasterKey,
};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use constant_time_eq::constant_time_eq;
use qrcode::render::svg;
use qrcode::QrCode;
use ring::rand::{SecureRandom, SystemRandom};
use tether_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use totp_rs::{Algorithm, Builder as TotpBuilder, Secret, Totp};

pub const SESSION_COOKIE_NAME: &str = "tether_session";
pub const SESSION_TTL_SECS: u64 = 12 * 3600;
const TOTP_AAD: &[u8] = b"tether-totp-secret-v1";
const LOGIN_MAX_FAILURES: usize = 10;
const LOGIN_WINDOW: Duration = Duration::from_secs(300);
const RECOVERY_CODE_COUNT: usize = 8;
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    #[default]
    Admin,
    Operator,
    Viewer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
        }
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Admin)
    }

    pub fn can_operate(&self) -> bool {
        matches!(self, Self::Admin | Self::Operator)
    }
}

#[derive(Clone, Debug)]
pub struct AuthedUser {
    pub username: String,
    pub role: Role,
    pub all_groups: bool,
    pub allowed_group_ids: Vec<String>,
}

impl AuthedUser {
    pub fn is_admin(&self) -> bool {
        self.role.is_admin()
    }

    pub fn can_operate(&self) -> bool {
        self.role.can_operate()
    }

    pub fn can_access_group(&self, group_id: &str) -> bool {
        if self.role.is_admin() || self.all_groups {
            return true;
        }
        self.allowed_group_ids.iter().any(|g| g == group_id)
    }
}

/// Legacy single-admin auth.json (v1) for transparent upgrade to v2 multi-user RBAC.
#[derive(Clone, Debug, Deserialize)]
struct AuthStoreFileV1 {
    username: String,
    password_hash: String,
    totp_enabled: bool,
    totp_secret_enc: Option<EncryptedEnvelope>,
    #[serde(default)]
    recovery_code_hashes: Vec<String>,
    created_at: u64,
    updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct UserRecord {
    id: String,
    username: String,
    #[serde(default)]
    role: Role,
    #[serde(default)]
    all_groups: bool,
    #[serde(default)]
    allowed_group_ids: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    password_hash: String,
    totp_enabled: bool,
    totp_secret_enc: Option<EncryptedEnvelope>,
    #[serde(default)]
    recovery_code_hashes: Vec<String>,
    created_at: u64,
    updated_at: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthStoreFileV2 {
    version: u32,
    users: Vec<UserRecord>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UserPublicView {
    pub id: String,
    pub username: String,
    pub role: Role,
    pub all_groups: bool,
    pub allowed_group_ids: Vec<String>,
    pub enabled: bool,
    pub totp_enabled: bool,
    pub recovery_codes_remaining: usize,
    pub created_at: u64,
    pub updated_at: u64,
}

struct SessionRecord {
    id: String,
    username: String,
    peer_ip: String,
    user_agent: String,
    created_at_epoch: u64,
    last_active_epoch: u64,
    last_active_instant: Instant,
    expires_at: Instant,
    revoked_tx: watch::Sender<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionPublicView {
    pub id: String,
    pub username: String,
    pub peer_ip: String,
    pub user_agent: String,
    pub created_at: u64,
    pub last_active: u64,
    pub is_current: bool,
}

#[derive(Clone)]
struct PendingTotp {
    secret_bytes: Vec<u8>,
    created_at: Instant,
}

pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_url: String,
    pub qr_svg: String,
}

pub enum LoginOutcome {
    Authenticated {
        token: String,
        username: String,
        role: Role,
        used_recovery_code: bool,
    },
    TotpRequired,
}

#[derive(Debug)]
pub enum AuthError {
    BadRequest(String),
    Unauthorized(String),
    Conflict(String),
    RateLimited(String),
    Internal(String),
}

impl AuthError {
    pub fn status_and_msg(&self) -> (u16, &'static str, &str) {
        match self {
            Self::BadRequest(m) => (400, "Bad Request", m.as_str()),
            Self::Unauthorized(m) => (401, "Unauthorized", m.as_str()),
            Self::Conflict(m) => (409, "Conflict", m.as_str()),
            Self::RateLimited(m) => (429, "Too Many Requests", m.as_str()),
            Self::Internal(m) => (500, "Internal Server Error", m.as_str()),
        }
    }
}

struct AuthInner {
    auth_path: PathBuf,
    master_key: Arc<MasterKey>,
    users: Vec<UserRecord>,
    sessions: HashMap<String, SessionRecord>,
    pending_totp: HashMap<String, PendingTotp>,
    last_totp_step: HashMap<String, u64>,
    failed_logins: HashMap<String, Vec<Instant>>,
}

pub struct AuthManager {
    inner: Mutex<AuthInner>,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex(len: usize) -> Result<String, AuthError> {
    let rng = SystemRandom::new();
    let mut bytes = vec![0u8; len];
    rng.fill(&mut bytes)
        .map_err(|_| AuthError::Internal("CSPRNG failure".to_string()))?;
    Ok(hex::encode(bytes))
}

fn random_session_token() -> Result<String, AuthError> {
    random_hex(32)
}

fn random_session_id() -> Result<String, AuthError> {
    Ok(format!("sess_{}", random_hex(4)?))
}

fn random_user_id() -> Result<String, AuthError> {
    Ok(format!("usr_{}", random_hex(6)?))
}

fn sanitize_ua(raw: Option<&str>) -> String {
    let s = raw.unwrap_or("Unknown client").trim();
    if s.is_empty() {
        return "Unknown client".to_string();
    }
    s.chars().filter(|c| !c.is_control()).take(96).collect()
}

fn validate_username(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 32 {
        return Err(AuthError::BadRequest(
            "Username must be 3-32 characters".to_string(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AuthError::BadRequest(
            "Username may only contain letters, numbers, '.', '_', and '-'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_password(raw: &str) -> Result<(), AuthError> {
    if raw.len() < 10 || raw.len() > 128 {
        return Err(AuthError::BadRequest(
            "Password must be 10-128 characters".to_string(),
        ));
    }
    Ok(())
}

fn sanitize_group_ids(raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for g in raw {
        let t = g.trim();
        if !t.is_empty()
            && t.len() <= 64
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && !out.iter().any(|x| x == t)
        {
            out.push(t.to_string());
        }
    }
    out
}

fn hash_password(password: &str) -> Result<String, AuthError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Internal(format!("Password hashing failed: {}", e)))
}

fn verify_password(password: &str, phc: &str) -> bool {
    let parsed = match PasswordHash::new(phc) {
        Ok(p) => p,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn build_totp(secret_bytes: Vec<u8>) -> Result<Totp, AuthError> {
    TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(Secret::new(secret_bytes.into_boxed_slice()))
        .build()
        .map_err(|e| AuthError::Internal(format!("Failed to initialize TOTP: {}", e)))
}

fn build_otpauth_url(username: &str, secret_base32: &str) -> String {
    format!(
        "otpauth://totp/Tether:{}?secret={}&issuer=Tether&algorithm=SHA1&digits=6&period=30",
        username, secret_base32
    )
}

fn verify_totp_no_replay(
    secret_bytes: &[u8],
    code: &str,
    last_totp_step: &mut Option<u64>,
) -> Result<bool, AuthError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let totp = build_totp(secret_bytes.to_vec())?;
    let current_step = now_epoch_secs() / 30;
    let steps = [
        current_step.saturating_sub(1),
        current_step,
        current_step.saturating_add(1),
    ];

    for step in steps {
        let expected = totp.generate(step * 30).to_string();
        if constant_time_eq(expected.as_bytes(), code.as_bytes()) {
            if let Some(prev) = *last_totp_step {
                if step <= prev {
                    return Ok(false);
                }
            }
            *last_totp_step = Some(step);
            return Ok(true);
        }
    }
    Ok(false)
}

fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn generate_recovery_codes() -> Result<(Vec<String>, Vec<String>), AuthError> {
    let rng = SystemRandom::new();
    let mut plain_codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashed_codes = Vec::with_capacity(RECOVERY_CODE_COUNT);

    for _ in 0..RECOVERY_CODE_COUNT {
        let mut raw = [0u8; 8];
        rng.fill(&mut raw)
            .map_err(|_| AuthError::Internal("CSPRNG failure generating recovery code".into()))?;
        let chars: Vec<char> = raw
            .iter()
            .map(|b| RECOVERY_ALPHABET[(*b as usize) % RECOVERY_ALPHABET.len()] as char)
            .collect();
        let formatted = format!(
            "{}-{}",
            chars[0..4].iter().collect::<String>(),
            chars[4..8].iter().collect::<String>()
        );
        let norm = normalize_recovery_code(&formatted);
        let hash = hash_recovery_code(&norm)?;
        plain_codes.push(formatted);
        hashed_codes.push(hash);
    }

    Ok((plain_codes, hashed_codes))
}

fn hash_recovery_code(norm: &str) -> Result<String, AuthError> {
    let salt_hex = random_hex(16)?;
    let digest = sha256_hex(format!("{}:{}", salt_hex, norm).as_bytes());
    Ok(format!("{}:{}", salt_hex, digest))
}

fn verify_recovery_code(norm: &str, stored: &str) -> bool {
    let (salt_hex, expected_digest) = match stored.split_once(':') {
        Some(pair) => pair,
        None => return false,
    };
    let actual_digest = sha256_hex(format!("{}:{}", salt_hex, norm).as_bytes());
    constant_time_eq(actual_digest.as_bytes(), expected_digest.as_bytes())
}

pub fn extract_session_token(cookie_header: Option<&str>) -> Option<String> {
    let header = cookie_header?;
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{}=", SESSION_COOKIE_NAME)) {
            let v = val.trim();
            if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn is_same_origin(
    origin: Option<&str>,
    host: Option<&str>,
    sec_fetch_site: Option<&str>,
) -> bool {
    if let Some(sfs) = sec_fetch_site {
        if sfs.trim().eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }
    let origin_raw = match origin.map(str::trim).filter(|s| !s.is_empty()) {
        Some(o) => o,
        None => return true,
    };
    let host_raw = match host.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => h,
        None => return false,
    };

    let (scheme_port, rest) = if let Some(r) = origin_raw.strip_prefix("https://") {
        (Some("443"), r)
    } else if let Some(r) = origin_raw.strip_prefix("http://") {
        (Some("80"), r)
    } else {
        return false;
    };

    let origin_authority = rest.split('/').next().unwrap_or("");
    if origin_authority.eq_ignore_ascii_case(host_raw) {
        return true;
    }

    if let Some(default_port) = scheme_port {
        let strip_default = |auth: &str| -> String {
            let suffix = format!(":{}", default_port);
            if let Some(stripped) = auth.strip_suffix(&suffix) {
                stripped.to_ascii_lowercase()
            } else {
                auth.to_ascii_lowercase()
            }
        };
        if strip_default(origin_authority) == strip_default(host_raw) {
            return true;
        }
    }
    false
}

pub fn build_session_set_cookie(token: &str, tls_enabled: bool) -> String {
    if tls_enabled {
        format!(
            "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}; Secure",
            SESSION_COOKIE_NAME, token, SESSION_TTL_SECS
        )
    } else {
        format!(
            "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
            SESSION_COOKIE_NAME, token, SESSION_TTL_SECS
        )
    }
}

pub fn build_clear_session_cookie(tls_enabled: bool) -> String {
    if tls_enabled {
        format!(
            "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure",
            SESSION_COOKIE_NAME
        )
    } else {
        format!(
            "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
            SESSION_COOKIE_NAME
        )
    }
}

fn is_session_expired(sess: &SessionRecord, now: Instant, idle_timeout_mins: u64) -> bool {
    if sess.expires_at <= now {
        return true;
    }
    if idle_timeout_mins > 0 {
        let idle_limit = Duration::from_secs(idle_timeout_mins.saturating_mul(60));
        if now.duration_since(sess.last_active_instant) > idle_limit {
            return true;
        }
    }
    false
}

fn prune_expired_sessions(sessions: &mut HashMap<String, SessionRecord>, idle_timeout_mins: u64) {
    let now = Instant::now();
    sessions.retain(|_, s| {
        if is_session_expired(s, now, idle_timeout_mins) {
            let _ = s.revoked_tx.send(true);
            false
        } else {
            true
        }
    });
}

fn insert_session(
    sessions: &mut HashMap<String, SessionRecord>,
    username: &str,
    peer_ip: &str,
    user_agent: Option<&str>,
) -> Result<String, AuthError> {
    let token = random_session_token()?;
    let id = random_session_id()?;
    let now_inst = Instant::now();
    let now_ep = now_epoch_secs();
    let (revoked_tx, _rx) = watch::channel(false);
    sessions.insert(
        token.clone(),
        SessionRecord {
            id,
            username: username.to_string(),
            peer_ip: peer_ip.chars().take(64).collect(),
            user_agent: sanitize_ua(user_agent),
            created_at_epoch: now_ep,
            last_active_epoch: now_ep,
            last_active_instant: now_inst,
            expires_at: now_inst + Duration::from_secs(SESSION_TTL_SECS),
            revoked_tx,
        },
    );
    Ok(token)
}

fn user_to_public(u: &UserRecord) -> UserPublicView {
    UserPublicView {
        id: u.id.clone(),
        username: u.username.clone(),
        role: u.role,
        all_groups: u.role.is_admin() || u.all_groups,
        allowed_group_ids: u.allowed_group_ids.clone(),
        enabled: u.enabled,
        totp_enabled: u.totp_enabled,
        recovery_codes_remaining: u.recovery_code_hashes.len(),
        created_at: u.created_at,
        updated_at: u.updated_at,
    }
}

fn revoke_user_sessions(
    sessions: &mut HashMap<String, SessionRecord>,
    username: &str,
    keep_token: Option<&str>,
) -> usize {
    let mut removed = 0usize;
    sessions.retain(|tok, s| {
        if !s.username.eq_ignore_ascii_case(username) {
            return true;
        }
        let keep = keep_token.map(|k| k == tok).unwrap_or(false);
        if !keep {
            let _ = s.revoked_tx.send(true);
            removed += 1;
        }
        keep
    });
    removed
}

fn count_active_admins(users: &[UserRecord]) -> usize {
    users
        .iter()
        .filter(|u| u.enabled && u.role.is_admin())
        .count()
}

impl AuthManager {
    pub fn load_or_create(data_dir: &Path, master_key: Arc<MasterKey>) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create auth data dir '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir);
        let auth_path = data_dir.join("auth.json");

        let mut migrated = false;
        let users = if auth_path.exists() {
            let raw = fs::read_to_string(&auth_path)
                .map_err(|e| format!("Failed to read '{}': {}", auth_path.display(), e))?;
            set_private_file_permissions(&auth_path);
            if let Ok(v2) = serde_json::from_str::<AuthStoreFileV2>(&raw) {
                v2.users
            } else {
                let v1 = serde_json::from_str::<AuthStoreFileV1>(&raw)
                    .map_err(|e| format!("Failed to parse '{}': {}", auth_path.display(), e))?;
                migrated = true;
                vec![UserRecord {
                    id: random_user_id().unwrap_or_else(|_| "usr_admin".to_string()),
                    username: v1.username,
                    role: Role::Admin,
                    all_groups: true,
                    allowed_group_ids: Vec::new(),
                    enabled: true,
                    password_hash: v1.password_hash,
                    totp_enabled: v1.totp_enabled,
                    totp_secret_enc: v1.totp_secret_enc,
                    recovery_code_hashes: v1.recovery_code_hashes,
                    created_at: v1.created_at,
                    updated_at: v1.updated_at,
                }]
            }
        } else {
            Vec::new()
        };

        if migrated {
            let _ = save_auth_file(&auth_path, &users);
        }

        Ok(Self {
            inner: Mutex::new(AuthInner {
                auth_path,
                master_key,
                users,
                sessions: HashMap::new(),
                pending_totp: HashMap::new(),
                last_totp_step: HashMap::new(),
                failed_logins: HashMap::new(),
            }),
        })
    }

    pub fn is_setup_required(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.users.is_empty())
            .unwrap_or(true)
    }

    pub fn user_count(&self) -> usize {
        self.inner.lock().map(|g| g.users.len()).unwrap_or(0)
    }

    pub fn totp_enabled(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.users.iter().any(|u| u.role.is_admin() && u.totp_enabled))
            .unwrap_or(false)
    }

    pub fn user_totp_enabled(&self, username: &str) -> bool {
        self.inner
            .lock()
            .map(|g| {
                g.users
                    .iter()
                    .find(|u| u.username.eq_ignore_ascii_case(username))
                    .map(|u| u.totp_enabled)
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    pub fn user_recovery_codes_remaining(&self, username: &str) -> usize {
        self.inner
            .lock()
            .map(|g| {
                g.users
                    .iter()
                    .find(|u| u.username.eq_ignore_ascii_case(username))
                    .map(|u| u.recovery_code_hashes.len())
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    pub fn validate_session_with_watch(
        &self,
        token: &str,
        idle_timeout_mins: u64,
    ) -> Option<(AuthedUser, watch::Receiver<bool>)> {
        let mut guard = self.inner.lock().ok()?;
        prune_expired_sessions(&mut guard.sessions, idle_timeout_mins);
        let (username, rx) = {
            let sess = guard.sessions.get_mut(token)?;
            sess.last_active_instant = Instant::now();
            sess.last_active_epoch = now_epoch_secs();
            (sess.username.clone(), sess.revoked_tx.subscribe())
        };
        let user = guard
            .users
            .iter()
            .find(|u| u.username.eq_ignore_ascii_case(&username) && u.enabled)?;
        Some((
            AuthedUser {
                username: user.username.clone(),
                role: user.role,
                all_groups: user.role.is_admin() || user.all_groups,
                allowed_group_ids: user.allowed_group_ids.clone(),
            },
            rx,
        ))
    }

    pub fn validate_cookie_header(
        &self,
        cookie_header: Option<&str>,
        idle_timeout_mins: u64,
    ) -> Option<AuthedUser> {
        let token = extract_session_token(cookie_header)?;
        self.validate_session_with_watch(&token, idle_timeout_mins)
            .map(|(u, _)| u)
    }

    pub fn validate_cookie_header_with_watch(
        &self,
        cookie_header: Option<&str>,
        idle_timeout_mins: u64,
    ) -> Option<(AuthedUser, watch::Receiver<bool>)> {
        let token = extract_session_token(cookie_header)?;
        self.validate_session_with_watch(&token, idle_timeout_mins)
    }

    pub fn list_sessions(
        &self,
        actor: &AuthedUser,
        current_token: Option<&str>,
        idle_timeout_mins: u64,
    ) -> Vec<SessionPublicView> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        prune_expired_sessions(&mut guard.sessions, idle_timeout_mins);
        let mut list: Vec<SessionPublicView> = guard
            .sessions
            .iter()
            .filter(|(_, s)| actor.is_admin() || s.username.eq_ignore_ascii_case(&actor.username))
            .map(|(tok, s)| SessionPublicView {
                id: s.id.clone(),
                username: s.username.clone(),
                peer_ip: s.peer_ip.clone(),
                user_agent: s.user_agent.clone(),
                created_at: s.created_at_epoch,
                last_active: s.last_active_epoch,
                is_current: current_token.map(|c| c == tok).unwrap_or(false),
            })
            .collect();
        list.sort_by(|a, b| b.last_active.cmp(&a.last_active));
        list
    }

    pub fn revoke_session_by_id(&self, actor: &AuthedUser, session_id: &str) -> bool {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let target_tok = guard
            .sessions
            .iter()
            .find(|(_, s)| {
                s.id == session_id
                    && (actor.is_admin() || s.username.eq_ignore_ascii_case(&actor.username))
            })
            .map(|(tok, _)| tok.clone());
        if let Some(tok) = target_tok {
            if let Some(removed) = guard.sessions.remove(&tok) {
                let _ = removed.revoked_tx.send(true);
                return true;
            }
        }
        false
    }

    pub fn revoke_other_sessions(&self, actor: &AuthedUser, keep_token: Option<&str>) -> usize {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return 0,
        };
        revoke_user_sessions(&mut guard.sessions, &actor.username, keep_token)
    }

    pub fn setup_admin(
        &self,
        username: &str,
        password: &str,
        peer_ip: &str,
        user_agent: Option<&str>,
    ) -> Result<(String, String), AuthError> {
        let clean_user = validate_username(username)?;
        validate_password(password)?;

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        if !guard.users.is_empty() {
            return Err(AuthError::Conflict(
                "Administrator account is already configured".to_string(),
            ));
        }

        let password_hash = hash_password(password)?;
        let now = now_epoch_secs();
        let user = UserRecord {
            id: random_user_id()?,
            username: clean_user.clone(),
            role: Role::Admin,
            all_groups: true,
            allowed_group_ids: Vec::new(),
            enabled: true,
            password_hash,
            totp_enabled: false,
            totp_secret_enc: None,
            recovery_code_hashes: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        guard.users.push(user);
        save_auth_file(&guard.auth_path, &guard.users)?;

        let token = insert_session(&mut guard.sessions, &clean_user, peer_ip, user_agent)?;
        Ok((token, clean_user))
    }

    pub fn login(
        &self,
        peer_ip: &str,
        user_agent: Option<&str>,
        username: &str,
        password: &str,
        totp_code: Option<&str>,
    ) -> Result<LoginOutcome, AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let now = Instant::now();
        {
            let attempts = guard.failed_logins.entry(peer_ip.to_string()).or_default();
            attempts.retain(|t| now.duration_since(*t) < LOGIN_WINDOW);
            if attempts.len() >= LOGIN_MAX_FAILURES {
                return Err(AuthError::RateLimited(
                    "Too many failed login attempts. Please wait 5 minutes before retrying."
                        .to_string(),
                ));
            }
        }

        if guard.users.is_empty() {
            return Err(AuthError::BadRequest(
                "Administrator setup is required before logging in".to_string(),
            ));
        }

        let user_idx = guard
            .users
            .iter()
            .position(|u| u.username.eq_ignore_ascii_case(username.trim()));
        let idx = match user_idx {
            Some(i) => i,
            None => {
                guard
                    .failed_logins
                    .entry(peer_ip.to_string())
                    .or_default()
                    .push(now);
                return Err(AuthError::Unauthorized(
                    "Invalid username or password".to_string(),
                ));
            }
        };

        let mut acct = guard.users[idx].clone();
        if !acct.enabled || !verify_password(password, &acct.password_hash) {
            guard
                .failed_logins
                .entry(peer_ip.to_string())
                .or_default()
                .push(now);
            return Err(AuthError::Unauthorized(if !acct.enabled {
                "Account is disabled by administrator".to_string()
            } else {
                "Invalid username or password".to_string()
            }));
        }

        let mut used_recovery_code = false;
        if acct.totp_enabled {
            let raw_code = totp_code.map(str::trim).unwrap_or("");
            if raw_code.is_empty() {
                return Ok(LoginOutcome::TotpRequired);
            }
            let digits_only: String = raw_code.chars().filter(|c| !c.is_whitespace()).collect();
            let env = acct.totp_secret_enc.as_ref().ok_or_else(|| {
                AuthError::Internal("TOTP enabled but secret missing".to_string())
            })?;
            let secret_bytes = guard
                .master_key
                .open_bytes(TOTP_AAD, env)
                .map_err(AuthError::Internal)?;

            let mut step = guard.last_totp_step.get(&acct.username).copied();
            let mut code_ok = verify_totp_no_replay(&secret_bytes, &digits_only, &mut step)?;
            if code_ok {
                if let Some(s) = step {
                    guard.last_totp_step.insert(acct.username.clone(), s);
                }
            }

            if !code_ok {
                let norm = normalize_recovery_code(raw_code);
                if norm.len() == 8 {
                    if let Some(ridx) = acct
                        .recovery_code_hashes
                        .iter()
                        .position(|h| verify_recovery_code(&norm, h))
                    {
                        acct.recovery_code_hashes.remove(ridx);
                        acct.updated_at = now_epoch_secs();
                        guard.users[idx] = acct.clone();
                        save_auth_file(&guard.auth_path, &guard.users)?;
                        code_ok = true;
                        used_recovery_code = true;
                    }
                }
            }

            if !code_ok {
                guard
                    .failed_logins
                    .entry(peer_ip.to_string())
                    .or_default()
                    .push(now);
                return Err(AuthError::Unauthorized(
                    "Invalid or already-used 2FA / recovery code".to_string(),
                ));
            }
        }

        guard.failed_logins.remove(peer_ip);
        prune_expired_sessions(&mut guard.sessions, 0);
        let token = insert_session(&mut guard.sessions, &acct.username, peer_ip, user_agent)?;
        Ok(LoginOutcome::Authenticated {
            token,
            username: acct.username,
            role: acct.role,
            used_recovery_code,
        })
    }

    pub fn logout(&self, token: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(removed) = guard.sessions.remove(token) {
                let _ = removed.revoked_tx.send(true);
            }
        }
    }

    pub fn list_users(&self) -> Vec<UserPublicView> {
        self.inner
            .lock()
            .map(|g| g.users.iter().map(user_to_public).collect())
            .unwrap_or_default()
    }

    pub fn create_user(
        &self,
        username: &str,
        password: &str,
        role: Role,
        all_groups: bool,
        allowed_group_ids: Vec<String>,
    ) -> Result<UserPublicView, AuthError> {
        let clean_user = validate_username(username)?;
        validate_password(password)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        if guard
            .users
            .iter()
            .any(|u| u.username.eq_ignore_ascii_case(&clean_user))
        {
            return Err(AuthError::Conflict(format!(
                "Username '{}' already exists",
                clean_user
            )));
        }

        let now = now_epoch_secs();
        let eff_all_groups = role.is_admin() || all_groups;
        let rec = UserRecord {
            id: random_user_id()?,
            username: clean_user,
            role,
            all_groups: eff_all_groups,
            allowed_group_ids: if eff_all_groups {
                Vec::new()
            } else {
                sanitize_group_ids(allowed_group_ids)
            },
            enabled: true,
            password_hash: hash_password(password)?,
            totp_enabled: false,
            totp_secret_enc: None,
            recovery_code_hashes: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        let view = user_to_public(&rec);
        guard.users.push(rec);
        save_auth_file(&guard.auth_path, &guard.users)?;
        Ok(view)
    }

    pub fn update_user(
        &self,
        user_id: &str,
        role: Option<Role>,
        all_groups: Option<bool>,
        allowed_group_ids: Option<Vec<String>>,
        enabled: Option<bool>,
        new_password: Option<&str>,
    ) -> Result<UserPublicView, AuthError> {
        if let Some(p) = new_password {
            validate_password(p)?;
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let idx = guard
            .users
            .iter()
            .position(|u| u.id == user_id || u.username.eq_ignore_ascii_case(user_id))
            .ok_or_else(|| AuthError::BadRequest(format!("User '{}' not found", user_id)))?;

        let was_active_admin = guard.users[idx].enabled && guard.users[idx].role.is_admin();
        let next_role = role.unwrap_or(guard.users[idx].role);
        let next_enabled = enabled.unwrap_or(guard.users[idx].enabled);
        let will_be_active_admin = next_enabled && next_role.is_admin();

        if was_active_admin && !will_be_active_admin && count_active_admins(&guard.users) <= 1 {
            return Err(AuthError::BadRequest(
                "Cannot demote or disable the last active administrator".to_string(),
            ));
        }

        let mut force_logout = false;
        let username = guard.users[idx].username.clone();
        guard.users[idx].role = next_role;
        if next_role.is_admin() {
            guard.users[idx].all_groups = true;
            guard.users[idx].allowed_group_ids.clear();
        } else {
            if let Some(ag) = all_groups {
                guard.users[idx].all_groups = ag;
                if ag {
                    guard.users[idx].allowed_group_ids.clear();
                }
            }
            if let Some(gids) = allowed_group_ids {
                if !guard.users[idx].all_groups {
                    guard.users[idx].allowed_group_ids = sanitize_group_ids(gids);
                }
            }
        }
        if let Some(en) = enabled {
            if !en {
                force_logout = true;
            }
            guard.users[idx].enabled = en;
        }
        if let Some(pw) = new_password {
            guard.users[idx].password_hash = hash_password(pw)?;
            force_logout = true;
        }
        guard.users[idx].updated_at = now_epoch_secs();
        let view = user_to_public(&guard.users[idx]);
        save_auth_file(&guard.auth_path, &guard.users)?;

        if force_logout {
            revoke_user_sessions(&mut guard.sessions, &username, None);
        }
        Ok(view)
    }

    pub fn delete_user(&self, user_id: &str) -> Result<String, AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let idx = guard
            .users
            .iter()
            .position(|u| u.id == user_id || u.username.eq_ignore_ascii_case(user_id))
            .ok_or_else(|| AuthError::BadRequest(format!("User '{}' not found", user_id)))?;

        if guard.users[idx].enabled
            && guard.users[idx].role.is_admin()
            && count_active_admins(&guard.users) <= 1
        {
            return Err(AuthError::BadRequest(
                "Cannot delete the last active administrator".to_string(),
            ));
        }

        let removed = guard.users.remove(idx);
        save_auth_file(&guard.auth_path, &guard.users)?;
        revoke_user_sessions(&mut guard.sessions, &removed.username, None);
        guard.pending_totp.remove(&removed.username);
        guard.last_totp_step.remove(&removed.username);
        Ok(removed.username)
    }

    pub fn change_password(
        &self,
        username: &str,
        current_password: &str,
        new_password: &str,
        keep_token: Option<&str>,
    ) -> Result<(), AuthError> {
        validate_password(new_password)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let idx = guard
            .users
            .iter()
            .position(|u| u.username.eq_ignore_ascii_case(username))
            .ok_or_else(|| AuthError::BadRequest("Account not found".to_string()))?;

        if !verify_password(current_password, &guard.users[idx].password_hash) {
            return Err(AuthError::Unauthorized(
                "Current password is incorrect".to_string(),
            ));
        }

        guard.users[idx].password_hash = hash_password(new_password)?;
        guard.users[idx].updated_at = now_epoch_secs();
        save_auth_file(&guard.auth_path, &guard.users)?;
        revoke_user_sessions(&mut guard.sessions, username, keep_token);
        Ok(())
    }

    pub fn begin_totp_setup(&self, username: &str) -> Result<TotpEnrollment, AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let acct = guard
            .users
            .iter()
            .find(|u| u.username.eq_ignore_ascii_case(username))
            .ok_or_else(|| AuthError::BadRequest("Account not found".to_string()))?
            .clone();

        let secret = Secret::generate();
        let secret_bytes = secret.as_bytes().to_vec();
        let secret_base32 = secret.to_base32();
        let _ = build_totp(secret_bytes.clone())?;
        let otpauth_url = build_otpauth_url(&acct.username, &secret_base32);

        let qr = QrCode::new(otpauth_url.as_bytes())
            .map_err(|e| AuthError::Internal(format!("QR generation failed: {}", e)))?;
        let qr_svg = qr
            .render::<svg::Color>()
            .min_dimensions(200, 200)
            .dark_color(svg::Color("#0f172a"))
            .light_color(svg::Color("#ffffff"))
            .build();

        guard.pending_totp.insert(
            acct.username,
            PendingTotp {
                secret_bytes,
                created_at: Instant::now(),
            },
        );

        Ok(TotpEnrollment {
            secret_base32,
            otpauth_url,
            qr_svg,
        })
    }

    pub fn confirm_totp_setup(&self, username: &str, code: &str) -> Result<Vec<String>, AuthError> {
        let clean = code.trim().replace(' ', "");
        if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AuthError::BadRequest(
                "Enter the 6-digit code from your authenticator app".to_string(),
            ));
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let idx = guard
            .users
            .iter()
            .position(|u| u.username.eq_ignore_ascii_case(username))
            .ok_or_else(|| AuthError::BadRequest("Account not found".to_string()))?;
        let canonical_name = guard.users[idx].username.clone();

        let pending = guard
            .pending_totp
            .get(&canonical_name)
            .cloned()
            .ok_or_else(|| {
                AuthError::BadRequest("No pending 2FA setup. Click 'Set Up 2FA' first.".to_string())
            })?;
        if pending.created_at.elapsed() > Duration::from_secs(600) {
            guard.pending_totp.remove(&canonical_name);
            return Err(AuthError::BadRequest(
                "2FA setup session expired. Please click 'Set Up 2FA' again.".to_string(),
            ));
        }

        let mut step_marker = None;
        if !verify_totp_no_replay(&pending.secret_bytes, &clean, &mut step_marker)? {
            return Err(AuthError::Unauthorized(
                "2FA code did not match. Check your device clock and try again.".to_string(),
            ));
        }

        let (plain_codes, hashed_codes) = generate_recovery_codes()?;
        let enc = guard
            .master_key
            .seal_bytes(TOTP_AAD, &pending.secret_bytes)
            .map_err(AuthError::Internal)?;
        guard.users[idx].totp_secret_enc = Some(enc);
        guard.users[idx].totp_enabled = true;
        guard.users[idx].recovery_code_hashes = hashed_codes;
        guard.users[idx].updated_at = now_epoch_secs();
        save_auth_file(&guard.auth_path, &guard.users)?;
        guard.pending_totp.remove(&canonical_name);
        if let Some(s) = step_marker {
            guard.last_totp_step.insert(canonical_name, s);
        }
        Ok(plain_codes)
    }

    pub fn regenerate_recovery_codes(
        &self,
        username: &str,
        current_password: &str,
    ) -> Result<Vec<String>, AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let idx = guard
            .users
            .iter()
            .position(|u| u.username.eq_ignore_ascii_case(username))
            .ok_or_else(|| AuthError::BadRequest("Account not found".to_string()))?;

        if !guard.users[idx].totp_enabled {
            return Err(AuthError::BadRequest(
                "Enable 2FA before generating recovery codes".to_string(),
            ));
        }
        if !verify_password(current_password, &guard.users[idx].password_hash) {
            return Err(AuthError::Unauthorized(
                "Current password is incorrect".to_string(),
            ));
        }

        let (plain_codes, hashed_codes) = generate_recovery_codes()?;
        guard.users[idx].recovery_code_hashes = hashed_codes;
        guard.users[idx].updated_at = now_epoch_secs();
        save_auth_file(&guard.auth_path, &guard.users)?;
        Ok(plain_codes)
    }

    pub fn disable_totp(&self, username: &str, current_password: &str) -> Result<(), AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let idx = guard
            .users
            .iter()
            .position(|u| u.username.eq_ignore_ascii_case(username))
            .ok_or_else(|| AuthError::BadRequest("Account not found".to_string()))?;

        if !verify_password(current_password, &guard.users[idx].password_hash) {
            return Err(AuthError::Unauthorized(
                "Current password is incorrect".to_string(),
            ));
        }

        let canonical_name = guard.users[idx].username.clone();
        guard.users[idx].totp_enabled = false;
        guard.users[idx].totp_secret_enc = None;
        guard.users[idx].recovery_code_hashes.clear();
        guard.users[idx].updated_at = now_epoch_secs();
        save_auth_file(&guard.auth_path, &guard.users)?;
        guard.pending_totp.remove(&canonical_name);
        guard.last_totp_step.remove(&canonical_name);
        Ok(())
    }

    /// Local CLI emergency recovery: reset password for a user (or primary admin if omitted).
    pub fn cli_reset_password(
        &self,
        target_user: Option<&str>,
        new_password: &str,
    ) -> Result<String, AuthError> {
        validate_password(new_password)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let idx = match target_user {
            Some(name) => guard
                .users
                .iter()
                .position(|u| u.username.eq_ignore_ascii_case(name)),
            None => guard.users.iter().position(|u| u.role.is_admin()),
        }
        .ok_or_else(|| {
            AuthError::BadRequest(
                "Target account not found — open /login.html to run first-time setup".to_string(),
            )
        })?;

        let username = guard.users[idx].username.clone();
        guard.users[idx].password_hash = hash_password(new_password)?;
        guard.users[idx].enabled = true;
        guard.users[idx].updated_at = now_epoch_secs();
        save_auth_file(&guard.auth_path, &guard.users)?;
        revoke_user_sessions(&mut guard.sessions, &username, None);
        Ok(username)
    }

    /// Local CLI emergency recovery: disable TOTP 2FA for a user (or primary admin if omitted).
    pub fn cli_disable_totp(&self, target_user: Option<&str>) -> Result<String, AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Internal("Auth lock poisoned".to_string()))?;

        let idx = match target_user {
            Some(name) => guard
                .users
                .iter()
                .position(|u| u.username.eq_ignore_ascii_case(name)),
            None => guard.users.iter().position(|u| u.role.is_admin()),
        }
        .ok_or_else(|| AuthError::BadRequest("Target account not found".to_string()))?;

        let username = guard.users[idx].username.clone();
        guard.users[idx].totp_enabled = false;
        guard.users[idx].totp_secret_enc = None;
        guard.users[idx].recovery_code_hashes.clear();
        guard.users[idx].updated_at = now_epoch_secs();
        save_auth_file(&guard.auth_path, &guard.users)?;
        guard.last_totp_step.remove(&username);
        Ok(username)
    }
}

fn save_auth_file(path: &Path, users: &[UserRecord]) -> Result<(), AuthError> {
    let file = AuthStoreFileV2 {
        version: 2,
        users: users.to_vec(),
    };
    let json = serde_json::to_string_pretty(&file)
        .map_err(|e| AuthError::Internal(format!("Serialize auth store failed: {}", e)))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json.as_bytes())
        .map_err(|e| AuthError::Internal(format!("Write auth temp failed: {}", e)))?;
    set_private_file_permissions(&tmp);
    fs::rename(&tmp, path)
        .map_err(|e| AuthError::Internal(format!("Commit auth store failed: {}", e)))?;
    set_private_file_permissions(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_auth_migrates_to_v2_and_rbac_enforces_last_admin_guard() {
        let dir = std::env::temp_dir().join(format!(
            "tether_rbac_test_{}_{}",
            std::process::id(),
            now_epoch_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mk = Arc::new(MasterKey::load_or_create(&dir).unwrap());
        let hash = hash_password("LegacyAdminPass123!").unwrap();
        let v1_json = serde_json::json!({
            "version": 1,
            "username": "rootadmin",
            "password_hash": hash,
            "totp_enabled": false,
            "totp_secret_enc": null,
            "recovery_code_hashes": [],
            "created_at": 100,
            "updated_at": 100
        });
        fs::write(dir.join("auth.json"), v1_json.to_string()).unwrap();

        let auth = AuthManager::load_or_create(&dir, Arc::clone(&mk)).unwrap();
        assert!(!auth.is_setup_required());
        let users = auth.list_users();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].username, "rootadmin");
        assert_eq!(users[0].role, Role::Admin);

        // Cannot delete or demote last active admin
        assert!(auth.delete_user(&users[0].id).is_err());
        assert!(auth
            .update_user(&users[0].id, Some(Role::Viewer), None, None, None, None)
            .is_err());

        // Fail-closed: empty allowed_group_ids with all_groups=false grants ZERO access
        let empty_op = auth
            .create_user("empty_op", "EmptyOpPass123!", Role::Operator, false, vec![])
            .unwrap();
        assert!(!empty_op.all_groups);
        assert!(empty_op.allowed_group_ids.is_empty());
        if let LoginOutcome::Authenticated { token, .. } = auth
            .login("127.0.0.1", Some("Test"), "empty_op", "EmptyOpPass123!", None)
            .unwrap()
        {
            let (u, _) = auth.validate_session_with_watch(&token, 60).unwrap();
            assert!(!u.can_access_group("grp_alpha"));
            assert!(!u.can_access_group("grp_beta"));
        } else {
            panic!("Expected empty_op login");
        }

        // Explicit all_groups=true grants all groups
        let wide_viewer = auth
            .create_user("wide_v", "WideViewPass123!", Role::Viewer, true, vec![])
            .unwrap();
        assert!(wide_viewer.all_groups);
        if let LoginOutcome::Authenticated { token, .. } = auth
            .login("127.0.0.1", Some("Test"), "wide_v", "WideViewPass123!", None)
            .unwrap()
        {
            let (u, _) = auth.validate_session_with_watch(&token, 60).unwrap();
            assert!(u.can_access_group("grp_alpha"));
            assert!(u.can_access_group("grp_beta"));
        } else {
            panic!("Expected wide_v login");
        }

        // Create scoped operator & viewer
        let op = auth
            .create_user(
                "tech1",
                "OperatorPass123!",
                Role::Operator,
                false,
                vec!["grp_alpha".to_string()],
            )
            .unwrap();
        assert_eq!(op.role, Role::Operator);
        assert_eq!(op.allowed_group_ids, vec!["grp_alpha"]);

        match auth
            .login("127.0.0.1", Some("Test"), "tech1", "OperatorPass123!", None)
            .unwrap()
        {
            LoginOutcome::Authenticated { token, role, .. } => {
                assert_eq!(role, Role::Operator);
                let (u, _) = auth.validate_session_with_watch(&token, 60).unwrap();
                assert!(u.can_operate());
                assert!(!u.is_admin());
                assert!(u.can_access_group("grp_alpha"));
                assert!(!u.can_access_group("grp_beta"));
            }
            _ => panic!("Expected authenticated"),
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
