use crate::error::ServerError;
use crate::storage::{ParentRecord, ServerStore, SessionRecord};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::HeaderMap;
use guard_policy::{OfflineTotpConfig, OfflineTotpVerifier};
use qrcode::render::svg;
use qrcode::QrCode;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tether_core::sha256_hex;

pub const SESSION_COOKIE_NAME: &str = "tetherguard_session";
const LOGIN_LIMITER_MAX_ENTRIES: usize = 4096;

/// Ordered parent RBAC role (`Viewer < Operator < Admin`).
/// Unknown stored roles always fail closed (`None`) and never elevate privileges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentRole {
    Viewer,
    Operator,
    Admin,
}

impl ParentRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn parse_strict(raw: &str) -> Result<Self, ServerError> {
        Self::from_stored(raw).ok_or_else(|| {
            ServerError::BadRequest(format!(
                "Invalid role '{}'; expected 'admin', 'operator', or 'viewer'",
                raw.trim()
            ))
        })
    }

    pub fn from_stored(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "viewer" => Some(Self::Viewer),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Sliding-window rate limiter for authentication & pairing endpoints.
/// Bounds tracked keys to prevent unbounded memory growth under key-flooding.
#[derive(Debug)]
pub struct LoginRateLimiter {
    max_failures: usize,
    window: Duration,
    audit_cooldown: Duration,
    failures: HashMap<String, Vec<Instant>>,
    last_audit: HashMap<String, Instant>,
    max_entries: usize,
}

impl LoginRateLimiter {
    pub fn new(max_failures: usize, window: Duration, audit_cooldown: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window: window.max(Duration::from_secs(1)),
            audit_cooldown,
            failures: HashMap::new(),
            last_audit: HashMap::new(),
            max_entries: LOGIN_LIMITER_MAX_ENTRIES,
        }
    }

    pub fn check_retry_after(&mut self, keys: &[String]) -> Option<u64> {
        self.check_retry_after_at(keys, Instant::now())
    }

    pub fn check_retry_after_at(&mut self, keys: &[String], now: Instant) -> Option<u64> {
        let mut max_retry: Option<u64> = None;
        for key in keys {
            if key.is_empty() {
                continue;
            }
            let remove_empty = if let Some(list) = self.failures.get_mut(key) {
                list.retain(|t| now.saturating_duration_since(*t) < self.window);
                if list.len() >= self.max_failures {
                    if let Some(oldest) = list.first().copied() {
                        let elapsed = now.saturating_duration_since(oldest);
                        let rem = self.window.saturating_sub(elapsed);
                        let secs = rem.as_secs().saturating_add(u64::from(rem.subsec_nanos() > 0)).max(1);
                        max_retry = Some(max_retry.map_or(secs, |prev| prev.max(secs)));
                    }
                }
                list.is_empty()
            } else {
                false
            };
            if remove_empty {
                self.failures.remove(key);
            }
        }
        max_retry
    }

    pub fn record_failure(&mut self, keys: &[String]) -> (bool, bool) {
        self.record_failure_at(keys, Instant::now())
    }

    pub fn record_failure_at(&mut self, keys: &[String], now: Instant) -> (bool, bool) {
        if self.failures.len() >= self.max_entries {
            self.prune_at(now);
        }

        let mut any_limited = false;
        let mut should_audit = false;
        for key in keys {
            if key.is_empty() {
                continue;
            }
            let list = self.failures.entry(key.clone()).or_default();
            list.retain(|t| now.saturating_duration_since(*t) < self.window);
            list.push(now);
            let limited = list.len() >= self.max_failures;
            if limited {
                any_limited = true;
                let audit_ok = match self.last_audit.get(key) {
                    Some(prev) if now.saturating_duration_since(*prev) < self.audit_cooldown => {
                        false
                    }
                    _ => {
                        self.last_audit.insert(key.clone(), now);
                        true
                    }
                };
                should_audit |= audit_ok;
            }
        }
        (any_limited, should_audit)
    }

    pub fn clear(&mut self, keys: &[String]) {
        for key in keys {
            self.failures.remove(key);
            self.last_audit.remove(key);
        }
    }

    fn prune_at(&mut self, now: Instant) {
        let window = self.window;
        self.failures.retain(|_, list| {
            list.retain(|t| now.saturating_duration_since(*t) < window);
            !list.is_empty()
        });
        let audit_window = self.audit_cooldown.max(window);
        self.last_audit
            .retain(|_, ts| now.saturating_duration_since(*ts) < audit_window);

        while self.failures.len() >= self.max_entries {
            let oldest_key = self
                .failures
                .iter()
                .filter_map(|(k, v)| v.last().copied().map(|t| (k.clone(), t)))
                .min_by_key(|(_, t)| *t)
                .map(|(k, _)| k);
            let Some(k) = oldest_key else {
                break;
            };
            self.failures.remove(&k);
            self.last_audit.remove(&k);
        }
    }
}

/// Authenticated parent principal extracted from either an `HttpOnly` cookie or `Authorization: Bearer`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthenticatedParent {
    pub id: String,
    pub display_name: String,
    pub role: String,
    pub session_token_sha256: String,
    pub via_cookie: bool,
}

impl AuthenticatedParent {
    pub fn parsed_role(&self) -> Option<ParentRole> {
        ParentRole::from_stored(&self.role)
    }

    pub fn has_role(&self, required: ParentRole) -> bool {
        self.parsed_role().is_some_and(|r| r >= required)
    }
}

pub fn now_unix_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn generate_random_token_hex(byte_len: usize) -> Result<String, ServerError> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; byte_len];
    rng.fill(&mut buf)
        .map_err(|_| ServerError::Crypto("CSPRNG failure".to_string()))?;
    Ok(hex::encode(buf))
}

pub fn hash_password(password: &str) -> Result<String, ServerError> {
    if password.len() < 8 {
        return Err(ServerError::BadRequest(
            "Password must be at least 8 characters long".to_string(),
        ));
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| ServerError::Internal(format!("Password hashing failed: {}", e)))
}

pub fn verify_password(password: &str, phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Render an SVG QR code for `data` (used for TOTP `otpauth://` and mobile pairing URIs).
pub fn render_qr_svg(data: &str) -> Result<String, ServerError> {
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| ServerError::Internal(format!("QR generation failed: {}", e)))?;
    let svg_str = code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(svg_str)
}

/// Create the initial parent account during first-run setup (returns secret & `otpauth://` URI when MFA is enabled).
pub fn setup_initial_parent(
    store: &ServerStore,
    id: &str,
    display_name: &str,
    password: &str,
    enable_mfa: bool,
) -> Result<(ParentRecord, Option<String>, Option<String>), ServerError> {
    if store.count_parents()? > 0 {
        return Err(ServerError::Conflict(
            "Initial setup has already been completed".to_string(),
        ));
    }
    let clean_id = sanitize_parent_id(id)?;
    let clean_name = display_name.trim();
    if clean_name.is_empty() {
        return Err(ServerError::BadRequest(
            "display_name cannot be empty".to_string(),
        ));
    }
    let password_hash = hash_password(password)?;
    let (totp_secret, otpauth_uri, qr_svg) = if enable_mfa {
        let secret = OfflineTotpVerifier::generate_secret_base32()?;
        let verifier =
            OfflineTotpVerifier::from_base32_secret(&secret, OfflineTotpConfig::default())?;
        let uri = verifier.otpauth_uri("TetherGuard", &clean_id);
        let qr = render_qr_svg(&uri)?;
        (Some(secret), Some(uri), Some(qr))
    } else {
        (None, None, None)
    };

    let rec = ParentRecord {
        id: clean_id,
        display_name: clean_name.to_string(),
        role: "admin".to_string(),
        password_hash,
        totp_secret_base32: totp_secret,
        totp_last_step: None,
        created_at: now_unix_epoch(),
    };
    if !store.create_initial_parent(&rec)? {
        return Err(ServerError::Conflict(
            "Initial setup has already been completed".to_string(),
        ));
    }
    Ok((rec, otpauth_uri, qr_svg))
}

/// Verify parent credentials (+ TOTP MFA when configured) and mint a new opaque session token.
pub fn authenticate_parent(
    store: &ServerStore,
    parent_id: &str,
    password: &str,
    totp_code: Option<&str>,
    device_label: &str,
    session_ttl_hours: u64,
    require_mfa_if_configured: bool,
) -> Result<(ParentRecord, String, u64), ServerError> {
    let parent = store
        .get_parent(parent_id.trim())?
        .ok_or_else(|| ServerError::Unauthorized("Invalid credentials".to_string()))?;

    if !verify_password(password, &parent.password_hash) {
        return Err(ServerError::Unauthorized("Invalid credentials".to_string()));
    }

    let now = now_unix_epoch();
    if let Some(ref secret) = parent.totp_secret_base32 {
        if require_mfa_if_configured {
            let code = totp_code
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .ok_or_else(|| ServerError::Unauthorized("TOTP MFA code required".to_string()))?;
            let mut verifier =
                OfflineTotpVerifier::from_base32_secret(secret, OfflineTotpConfig::default())?;
            verifier.set_last_used_step(parent.totp_last_step);
            if !verifier.verify_at(code, now)? {
                return Err(ServerError::Unauthorized(
                    "Invalid or already-used TOTP code".to_string(),
                ));
            }
            if let Some(step) = verifier.last_used_step() {
                store.update_parent_totp_step(&parent.id, step)?;
            }
        }
    }

    let (raw_token, expires_at) =
        mint_session_for_parent(store, &parent.id, device_label, session_ttl_hours, now)?;
    Ok((parent, raw_token, expires_at))
}

/// Mint a new persisted session token for `parent_id` (used by both password login and QR pairing).
pub fn mint_session_for_parent(
    store: &ServerStore,
    parent_id: &str,
    device_label: &str,
    session_ttl_hours: u64,
    now_epoch: u64,
) -> Result<(String, u64), ServerError> {
    let raw_token = generate_random_token_hex(32)?;
    let token_sha256 = sha256_hex(raw_token.as_bytes());
    let expires_at = now_epoch.saturating_add(session_ttl_hours.max(1).saturating_mul(3600));
    store.insert_session(&SessionRecord {
        token_sha256,
        parent_id: parent_id.to_string(),
        device_label: device_label.trim().to_string(),
        created_at: now_epoch,
        expires_at,
        revoked: false,
    })?;
    Ok((raw_token, expires_at))
}

/// Mint a single-use short-lived QR mobile pairing token and return `(raw_token, pairing_uri, qr_svg, expires_at)`.
pub fn start_mobile_pairing(
    store: &ServerStore,
    parent_id: &str,
    public_url: &str,
    ttl_secs: u64,
) -> Result<(String, String, String, u64), ServerError> {
    let now = now_unix_epoch();
    let raw_token = generate_random_token_hex(24)?;
    let token_hash = sha256_hex(raw_token.as_bytes());
    let expires_at = now.saturating_add(ttl_secs.max(30));
    store.insert_pairing_token(&token_hash, parent_id, now, expires_at)?;

    let clean_url = public_url.trim().trim_end_matches('/');
    let pairing_uri = format!(
        "tetherguard://pair?server={}&token={}",
        url_encode_simple(clean_url),
        raw_token
    );
    let qr_svg = render_qr_svg(&pairing_uri)?;
    Ok((raw_token, pairing_uri, qr_svg, expires_at))
}

/// Redeem a single-use mobile pairing token in exchange for a long-lived Bearer session token.
pub fn redeem_mobile_pairing(
    store: &ServerStore,
    raw_token: &str,
    device_label: &str,
    session_ttl_hours: u64,
) -> Result<(ParentRecord, String, u64), ServerError> {
    let now = now_unix_epoch();
    let token_hash = sha256_hex(raw_token.trim().as_bytes());
    let parent_id = store
        .consume_pairing_token(&token_hash, now)?
        .ok_or_else(|| {
            ServerError::Unauthorized("Invalid, expired, or already-used pairing token".to_string())
        })?;
    let parent = store
        .get_parent(&parent_id)?
        .ok_or_else(|| ServerError::Unauthorized("Parent account not found".to_string()))?;
    let (session_token, expires_at) =
        mint_session_for_parent(store, &parent.id, device_label, session_ttl_hours, now)?;
    Ok((parent, session_token, expires_at))
}

/// Extract and validate an authenticated parent from `Authorization: Bearer <tok>` or `Cookie: tetherguard_session=<tok>`.
pub fn authenticate_headers(
    store: &ServerStore,
    headers: &HeaderMap,
) -> Result<AuthenticatedParent, ServerError> {
    let (raw_token, via_cookie) = if let Some(auth_val) = headers.get(AUTHORIZATION) {
        let s = auth_val
            .to_str()
            .map_err(|_| ServerError::Unauthorized("Invalid Authorization header".to_string()))?;
        let tok = s
            .strip_prefix("Bearer ")
            .or_else(|| s.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                ServerError::Unauthorized("Expected Bearer authorization token".to_string())
            })?;
        (tok.to_string(), false)
    } else if let Some(cookie_val) = headers.get(COOKIE) {
        let s = cookie_val
            .to_str()
            .map_err(|_| ServerError::Unauthorized("Invalid Cookie header".to_string()))?;
        let tok = extract_cookie(s, SESSION_COOKIE_NAME)
            .ok_or_else(|| ServerError::Unauthorized("Authentication required".to_string()))?;
        (tok, true)
    } else {
        return Err(ServerError::Unauthorized(
            "Authentication required".to_string(),
        ));
    };

    let token_hash = sha256_hex(raw_token.as_bytes());
    let now = now_unix_epoch();
    let sess = store
        .lookup_active_session(&token_hash, now)?
        .ok_or_else(|| ServerError::Unauthorized("Session expired or revoked".to_string()))?;
    let parent = store
        .get_parent(&sess.parent_id)?
        .ok_or_else(|| ServerError::Unauthorized("Parent account not found".to_string()))?;

    Ok(AuthenticatedParent {
        id: parent.id,
        display_name: parent.display_name,
        role: parent.role,
        session_token_sha256: token_hash,
        via_cookie,
    })
}

pub fn build_session_cookie_header(raw_token: &str, ttl_secs: u64, secure: bool) -> String {
    let mut c = format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        SESSION_COOKIE_NAME, raw_token, ttl_secs
    );
    if secure {
        c.push_str("; Secure");
    }
    c
}

pub fn build_clear_cookie_header() -> String {
    format!(
        "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
        SESSION_COOKIE_NAME
    )
}

fn extract_cookie(header: &str, name: &str) -> Option<String> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn sanitize_parent_id(raw: &str) -> Result<String, ServerError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 64
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(ServerError::BadRequest(
            "parent id must be 1..64 alphanumeric, '_', '-', or '.' characters".to_string(),
        ));
    }
    Ok(clean.to_string())
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_role_ordering_and_fail_closed_parsing() {
        assert!(ParentRole::Admin > ParentRole::Operator);
        assert!(ParentRole::Operator > ParentRole::Viewer);

        assert_eq!(ParentRole::parse_strict("ADMIN").unwrap(), ParentRole::Admin);
        assert_eq!(
            ParentRole::parse_strict(" operator ").unwrap(),
            ParentRole::Operator
        );
        assert_eq!(
            ParentRole::parse_strict("viewer").unwrap(),
            ParentRole::Viewer
        );
        assert!(ParentRole::parse_strict("superadmin").is_err());
        assert!(ParentRole::parse_strict("").is_err());

        let unknown = AuthenticatedParent {
            id: "u1".to_string(),
            display_name: "Unknown".to_string(),
            role: "custom_unknown".to_string(),
            session_token_sha256: "abc".to_string(),
            via_cookie: false,
        };
        assert_eq!(unknown.parsed_role(), None);
        assert!(!unknown.has_role(ParentRole::Viewer));
        assert!(!unknown.has_role(ParentRole::Operator));
        assert!(!unknown.has_role(ParentRole::Admin));

        let op = AuthenticatedParent {
            role: "operator".to_string(),
            ..unknown.clone()
        };
        assert!(op.has_role(ParentRole::Viewer));
        assert!(op.has_role(ParentRole::Operator));
        assert!(!op.has_role(ParentRole::Admin));
    }

    #[test]
    fn login_rate_limiter_sliding_window_expiry_clear_and_cap() {
        let mut lim =
            LoginRateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(30));
        let keys = vec!["ip:127.0.0.1".to_string(), "acct:mom".to_string()];
        let t0 = Instant::now();

        assert_eq!(lim.check_retry_after_at(&keys, t0), None);
        assert_eq!(lim.record_failure_at(&keys, t0), (false, false));
        assert_eq!(
            lim.record_failure_at(&keys, t0 + Duration::from_secs(5)),
            (false, false)
        );
        assert_eq!(
            lim.record_failure_at(&keys, t0 + Duration::from_secs(10)),
            (true, true)
        );
        // Immediate second limited failure suppresses duplicate audit during cooldown.
        assert_eq!(
            lim.record_failure_at(&keys, t0 + Duration::from_secs(11)),
            (true, false)
        );
        let retry = lim
            .check_retry_after_at(&keys, t0 + Duration::from_secs(12))
            .expect("should be limited");
        assert!(retry >= 48 && retry <= 60, "unexpected retry_after={}", retry);

        // Once the oldest failure ages past 60s, the limiter admits again.
        assert_eq!(
            lim.check_retry_after_at(&keys, t0 + Duration::from_secs(66)),
            None
        );

        // Successful login clears history.
        lim.clear(&keys);
        assert_eq!(
            lim.check_retry_after_at(&keys, t0 + Duration::from_secs(12)),
            None
        );

        // Entry cap bounds memory under flooding.
        lim.max_entries = 4;
        for i in 0..10 {
            let k = vec![format!("ip:10.0.0.{}", i)];
            lim.record_failure_at(&k, t0 + Duration::from_secs(i));
        }
        assert!(lim.failures.len() <= 4);
    }
}
