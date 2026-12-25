use crate::error::PolicyError;
use base32::Alphabet;
use constant_time_eq::constant_time_eq;
use ring::rand::{SecureRandom, SystemRandom};
use totp_rs::{Algorithm, Builder as TotpBuilder, Secret, Totp};

/// Configuration parameters for offline RFC 6238 parent-unlock TOTP verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfflineTotpConfig {
    pub digits: usize,
    pub step_secs: u64,
    pub allowed_skew_steps: u64,
}

impl Default for OfflineTotpConfig {
    fn default() -> Self {
        Self {
            digits: 6,
            step_secs: 30,
            allowed_skew_steps: 1,
        }
    }
}

/// Offline RFC 6238 TOTP generator & verifier with constant-time comparison and anti-replay protection.
#[derive(Clone, Debug)]
pub struct OfflineTotpVerifier {
    secret_bytes: Vec<u8>,
    secret_base32: String,
    config: OfflineTotpConfig,
    last_used_step: Option<u64>,
}

impl OfflineTotpVerifier {
    /// Generate a fresh 160-bit cryptographically random RFC 4648 Base32 secret (no padding).
    pub fn generate_secret_base32() -> Result<String, PolicyError> {
        let mut raw = [0u8; 20];
        let rng = SystemRandom::new();
        rng.fill(&mut raw)
            .map_err(|_| PolicyError::Totp("OS CSPRNG failed to generate TOTP secret".to_string()))?;
        Ok(base32::encode(Alphabet::Rfc4648 { padding: false }, &raw))
    }

    /// Construct a verifier from a Base32-encoded shared secret.
    pub fn from_base32_secret(
        secret_base32: &str,
        config: OfflineTotpConfig,
    ) -> Result<Self, PolicyError> {
        if !(6..=8).contains(&config.digits) {
            return Err(PolicyError::Totp(format!(
                "digits must be 6..=8, got {}",
                config.digits
            )));
        }
        if config.step_secs == 0 {
            return Err(PolicyError::Totp("step_secs must be > 0".to_string()));
        }

        let cleaned: String = secret_base32
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '=')
            .map(|c| c.to_ascii_uppercase())
            .collect();

        let secret_bytes =
            base32::decode(Alphabet::Rfc4648 { padding: false }, &cleaned).ok_or_else(|| {
                PolicyError::Totp("invalid Base32 TOTP secret".to_string())
            })?;

        if secret_bytes.len() < 10 {
            return Err(PolicyError::Totp(format!(
                "TOTP secret too short ({} bytes; minimum 10 bytes)",
                secret_bytes.len()
            )));
        }

        let verifier = Self {
            secret_bytes,
            secret_base32: cleaned,
            config,
            last_used_step: None,
        };
        // Validate builder parameters immediately.
        let _ = verifier.build_totp()?;
        Ok(verifier)
    }

    pub fn secret_base32(&self) -> &str {
        &self.secret_base32
    }

    pub fn config(&self) -> OfflineTotpConfig {
        self.config
    }

    pub fn last_used_step(&self) -> Option<u64> {
        self.last_used_step
    }

    /// Restore persisted monotonic anti-replay step state (e.g., from local SQLite on agent restart).
    pub fn set_last_used_step(&mut self, step: Option<u64>) {
        self.last_used_step = step;
    }

    fn build_totp(&self) -> Result<Totp, PolicyError> {
        let digits = u8::try_from(self.config.digits)
            .map_err(|_| PolicyError::Totp(format!("digits out of range: {}", self.config.digits)))?;
        let skew = u16::try_from(self.config.allowed_skew_steps).unwrap_or(u16::MAX);
        TotpBuilder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(digits)
            .with_skew(skew)
            .with_step_duration(self.config.step_secs)
            .with_secret(Secret::new(self.secret_bytes.clone().into_boxed_slice()))
            .build()
            .map_err(|e| PolicyError::Totp(format!("failed to build TOTP engine: {}", e)))
    }

    /// Generate the zero-padded TOTP code for `unix_epoch_secs`.
    pub fn generate_at(&self, unix_epoch_secs: u64) -> Result<String, PolicyError> {
        let totp = self.build_totp()?;
        let code = totp.generate(unix_epoch_secs).to_string();
        if code.len() < self.config.digits {
            Ok(format!("{:0>width$}", code, width = self.config.digits))
        } else {
            Ok(code)
        }
    }

    /// Verify a parent-entered TOTP code at `unix_epoch_secs` with constant-time comparison and
    /// monotonic anti-replay protection (rejects re-use of the same or an older time step).
    pub fn verify_at(&mut self, code: &str, unix_epoch_secs: u64) -> Result<bool, PolicyError> {
        let clean: String = code
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .collect();
        if clean.len() != self.config.digits || !clean.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(false);
        }

        let totp = self.build_totp()?;
        let current_step = unix_epoch_secs / self.config.step_secs;
        let min_step = current_step.saturating_sub(self.config.allowed_skew_steps);
        let max_step = current_step.saturating_add(self.config.allowed_skew_steps);

        for step in min_step..=max_step {
            let expected_raw = totp
                .generate(step.saturating_mul(self.config.step_secs))
                .to_string();
            let expected = if expected_raw.len() < self.config.digits {
                format!("{:0>width$}", expected_raw, width = self.config.digits)
            } else {
                expected_raw
            };
            if constant_time_eq(expected.as_bytes(), clean.as_bytes()) {
                if let Some(prev) = self.last_used_step {
                    if step <= prev {
                        return Ok(false);
                    }
                }
                self.last_used_step = Some(step);
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Build a standard `otpauth://totp/...` enrollment URI for authenticator apps.
    pub fn otpauth_uri(&self, issuer: &str, account_label: &str) -> String {
        let enc_issuer = percent_encode_uri(issuer);
        let enc_label = percent_encode_uri(account_label);
        format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
            enc_issuer,
            enc_label,
            self.secret_base32,
            enc_issuer,
            self.config.digits,
            self.config.step_secs
        )
    }
}

fn percent_encode_uri(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_verifies_handles_skew_and_blocks_replay() {
        let secret = OfflineTotpVerifier::generate_secret_base32().unwrap();
        let mut verifier =
            OfflineTotpVerifier::from_base32_secret(&secret, OfflineTotpConfig::default()).unwrap();

        let t0 = 1_760_000_010u64; // step N
        let code_t0 = verifier.generate_at(t0).unwrap();
        assert_eq!(code_t0.len(), 6);

        // Wrong code fails.
        assert!(!verifier.verify_at("000000", t0).unwrap() || code_t0 == "000000");

        // Valid code passes within +/-1 step skew (tested at t0 + 30s).
        assert!(verifier.verify_at(&code_t0, t0 + 30).unwrap());

        // Immediate replay of same code is rejected.
        assert!(!verifier.verify_at(&code_t0, t0 + 30).unwrap());

        // Older step code is also rejected once a newer step has been accepted.
        let older_code = verifier.generate_at(t0 - 30).unwrap();
        assert!(!verifier.verify_at(&older_code, t0).unwrap());

        // Next step code succeeds.
        let code_next = verifier.generate_at(t0 + 30).unwrap();
        assert!(verifier.verify_at(&code_next, t0 + 30).unwrap());

        // Beyond skew window (+/- 2 steps) fails.
        let future_code = verifier.generate_at(t0 + 120).unwrap();
        assert!(!verifier.verify_at(&future_code, t0 + 30).unwrap());

        let uri = verifier.otpauth_uri("TetherGuard", "Parent Unlock");
        assert!(uri.starts_with("otpauth://totp/TetherGuard:Parent%20Unlock?secret="));
        assert!(uri.contains(&format!("secret={}", secret)));
    }
}
