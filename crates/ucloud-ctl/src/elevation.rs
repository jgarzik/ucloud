//! Pluggable server-verified step-up authentication for `clu sudo` elevation.
//!
//! Ships with two audited standard verifiers:
//! - [`Argon2PassphraseVerifier`] (RFC 9106 Argon2id, 64 MiB / t=3 / p=1)
//! - [`TotpVerifier`] (RFC 6238 / RFC 4226 6-digit HMAC-SHA1 TOTP with ±1 step
//!   clock-skew tolerance and single-use step replay protection)
//!
//! Additional mechanisms (e.g. FIDO2/WebAuthn or OIDC) implement
//! [`ElevationVerifier`] and register into [`ElevationAuthRegistry`].

use std::fmt;
use std::sync::LazyLock;

use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::hmac;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use ucloud_api::{ELEVATION_LOCKOUT_SECS, ELEVATION_MAX_FAILED_ATTEMPTS};
use ucloud_core::ElevationFactorKind;
use zeroize::{Zeroize, Zeroizing};

/// Bounds concurrent Argon2id derivations (each allocates 64 MiB) so request
/// bursts cannot stall Tokio worker threads or trigger OOM.
static ARGON2_PERMITS: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(4));

/// Minimum length for an elevation passphrase.
pub const MIN_ELEVATION_PASSPHRASE_LEN: usize = 12;

/// Argon2id parameters matching RFC 9106 / OWASP strong interactive profile.
const ARGON2_M_COST_KIB: u32 = 64 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;

/// TOTP time step in seconds (RFC 6238 default).
pub const TOTP_PERIOD_SECS: i64 = 30;
/// Number of TOTP digits (RFC 6238 standard).
pub const TOTP_DIGITS: u32 = 6;
/// Clock-skew tolerance in time steps (±1 step = ±30s).
const TOTP_SKEW_STEPS: i64 = 1;

/// Stored per-principal step-up authentication material in `ucloud-etcd`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct StoredElevationAuth {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<StoredArgon2Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<StoredTotpSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_totp_secret_b32: Option<String>,
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default)]
    pub lockout_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for StoredElevationAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredElevationAuth")
            .field("passphrase_set", &self.passphrase.is_some())
            .field("totp_set", &self.totp.is_some())
            .field("pending_totp_set", &self.pending_totp_secret_b32.is_some())
            .field("failed_attempts", &self.failed_attempts)
            .field("lockout_count", &self.lockout_count)
            .field("locked_until", &self.locked_until)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl Drop for StoredElevationAuth {
    fn drop(&mut self) {
        if let Some(pending) = &mut self.pending_totp_secret_b32 {
            pending.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredArgon2Hash {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
    pub hash_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredTotpSecret {
    pub secret_b32: String,
    /// Last accepted 30-second step index to prevent code replay within the
    /// same window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_step: Option<i64>,
}

impl fmt::Debug for StoredTotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredTotpSecret")
            .field("secret_b32", &"<redacted>")
            .field("last_used_step", &self.last_used_step)
            .finish()
    }
}

impl StoredElevationAuth {
    pub fn enrolled_factors(&self) -> Vec<ElevationFactorKind> {
        let mut out = Vec::new();
        if self.passphrase.is_some() {
            out.push(ElevationFactorKind::Passphrase);
        }
        if self.totp.is_some() {
            out.push(ElevationFactorKind::Totp);
        }
        out
    }

    pub fn is_enrolled(&self) -> bool {
        self.passphrase.is_some() || self.totp.is_some()
    }

    pub fn active_lockout(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.locked_until.filter(|until| *until > now)
    }

    /// Records a failed verification attempt and triggers exponential cooldown
    /// lockout after `ELEVATION_MAX_FAILED_ATTEMPTS` consecutive failures.
    pub fn record_failure(&mut self, now: DateTime<Utc>) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= ELEVATION_MAX_FAILED_ATTEMPTS {
            let shift = self.lockout_count.min(4);
            let multiplier = 1u64 << shift;
            let cooldown_secs =
                ELEVATION_LOCKOUT_SECS.saturating_mul(multiplier);
            let secs = i64::try_from(cooldown_secs).unwrap_or(14_400);
            self.locked_until = Some(now + Duration::seconds(secs));
            self.lockout_count = self.lockout_count.saturating_add(1);
            self.failed_attempts = 0;
        }
        self.updated_at = Some(now);
    }

    /// Clears failure counters and lockout state after a valid verification.
    pub fn record_success(&mut self, now: DateTime<Utc>) {
        self.failed_attempts = 0;
        self.lockout_count = 0;
        self.locked_until = None;
        self.updated_at = Some(now);
    }
}

/// Result of a step-up verification attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Verification succeeded (optional matched TOTP step to persist for replay
    /// prevention).
    Verified { matched_totp_step: Option<i64> },
    /// Factor is not enrolled for this principal.
    NotEnrolled,
    /// Credential was invalid or replayed.
    Invalid(String),
}

/// Pluggable server-side step-up authentication verifier interface.
pub trait ElevationVerifier: Send + Sync {
    fn kind(&self) -> ElevationFactorKind;
    fn verify(
        &self,
        record: &StoredElevationAuth,
        credential: &str,
        now: DateTime<Utc>,
    ) -> VerifyOutcome;
}

/// Registry dispatching verification across all compiled step-up auth plugins.
pub struct ElevationAuthRegistry {
    verifiers: Vec<Box<dyn ElevationVerifier>>,
}

impl Default for ElevationAuthRegistry {
    fn default() -> Self {
        Self {
            verifiers: vec![
                Box::new(Argon2PassphraseVerifier),
                Box::new(TotpVerifier),
            ],
        }
    }
}

impl ElevationAuthRegistry {
    pub fn verify(
        &self,
        factor: ElevationFactorKind,
        record: &StoredElevationAuth,
        credential: &str,
        now: DateTime<Utc>,
    ) -> VerifyOutcome {
        let Some(verifier) =
            self.verifiers.iter().find(|v| v.kind() == factor)
        else {
            return VerifyOutcome::Invalid(format!(
                "unsupported elevation factor `{factor}`"
            ));
        };
        verifier.verify(record, credential, now)
    }
}

/// RFC 9106 Argon2id passphrase verifier.
pub struct Argon2PassphraseVerifier;

impl ElevationVerifier for Argon2PassphraseVerifier {
    fn kind(&self) -> ElevationFactorKind {
        ElevationFactorKind::Passphrase
    }

    fn verify(
        &self,
        record: &StoredElevationAuth,
        credential: &str,
        _now: DateTime<Utc>,
    ) -> VerifyOutcome {
        let Some(stored) = &record.passphrase else {
            return VerifyOutcome::NotEnrolled;
        };
        let Ok(salt) = B64.decode(&stored.salt_b64) else {
            return VerifyOutcome::Invalid(
                "corrupted stored passphrase salt".into(),
            );
        };
        let Ok(expected) = B64.decode(&stored.hash_b64) else {
            return VerifyOutcome::Invalid(
                "corrupted stored passphrase hash".into(),
            );
        };
        let Ok(derived) = derive_argon2id_hash(
            credential.as_bytes(),
            &salt,
            stored.m_cost_kib,
            stored.t_cost,
            stored.p_cost,
        ) else {
            return VerifyOutcome::Invalid(
                "Argon2id verification error".into(),
            );
        };
        if derived.as_slice().ct_eq(expected.as_slice()).into() {
            VerifyOutcome::Verified {
                matched_totp_step: None,
            }
        } else {
            VerifyOutcome::Invalid("invalid elevation passphrase".into())
        }
    }
}

/// RFC 6238 / RFC 4226 6-digit HMAC-SHA1 TOTP verifier with replay protection.
pub struct TotpVerifier;

impl ElevationVerifier for TotpVerifier {
    fn kind(&self) -> ElevationFactorKind {
        ElevationFactorKind::Totp
    }

    fn verify(
        &self,
        record: &StoredElevationAuth,
        credential: &str,
        now: DateTime<Utc>,
    ) -> VerifyOutcome {
        let Some(stored) = &record.totp else {
            return VerifyOutcome::NotEnrolled;
        };
        let Some(secret) = decode_base32(&stored.secret_b32) else {
            return VerifyOutcome::Invalid(
                "corrupted stored TOTP secret".into(),
            );
        };
        let cleaned: String = credential
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if cleaned.len() != TOTP_DIGITS as usize
            || !cleaned.bytes().all(|b| b.is_ascii_digit())
        {
            return VerifyOutcome::Invalid(
                "TOTP code must be 6 numeric digits".into(),
            );
        }
        match verify_totp_secret(
            &secret,
            &cleaned,
            now.timestamp(),
            stored.last_used_step,
        ) {
            Some(step) => VerifyOutcome::Verified {
                matched_totp_step: Some(step),
            },
            None => VerifyOutcome::Invalid(
                "invalid or already-used TOTP code".into(),
            ),
        }
    }
}

/// Runs Argon2id passphrase hashing on a bounded blocking thread pool.
pub async fn hash_elevation_passphrase_async(
    passphrase: String,
) -> Result<StoredArgon2Hash, String> {
    let pass = Zeroizing::new(passphrase);
    let _permit = ARGON2_PERMITS
        .acquire()
        .await
        .map_err(|_| "Argon2 concurrency limiter closed".to_string())?;
    tokio::task::spawn_blocking(move || hash_elevation_passphrase(&pass))
        .await
        .map_err(|e| format!("Argon2 task join error: {e}"))?
}

/// Runs step-up verification off the Tokio async reactor (with bounded
/// concurrency for memory-hard Argon2id derivations).
pub async fn verify_elevation_async(
    factor: ElevationFactorKind,
    record: StoredElevationAuth,
    credential: String,
    now: DateTime<Utc>,
) -> VerifyOutcome {
    let cred = Zeroizing::new(credential);
    if factor == ElevationFactorKind::Passphrase {
        let Ok(_permit) = ARGON2_PERMITS.acquire().await else {
            return VerifyOutcome::Invalid(
                "Argon2 concurrency limiter closed".into(),
            );
        };
        return tokio::task::spawn_blocking(move || {
            ElevationAuthRegistry::default()
                .verify(factor, &record, &cred, now)
        })
        .await
        .unwrap_or_else(|_| {
            VerifyOutcome::Invalid("Argon2 verification task failed".into())
        });
    }
    ElevationAuthRegistry::default().verify(factor, &record, &cred, now)
}

/// Hashes a new elevation passphrase using Argon2id with a fresh 16-byte salt.
pub fn hash_elevation_passphrase(
    passphrase: &str,
) -> Result<StoredArgon2Hash, String> {
    if passphrase.len() < MIN_ELEVATION_PASSPHRASE_LEN {
        return Err(format!(
            "elevation passphrase must be at least \
             {MIN_ELEVATION_PASSPHRASE_LEN} characters"
        ));
    }
    let salt: [u8; 16] = rand::rng().random();
    let hash = derive_argon2id_hash(
        passphrase.as_bytes(),
        &salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;
    Ok(StoredArgon2Hash {
        m_cost_kib: ARGON2_M_COST_KIB,
        t_cost: ARGON2_T_COST,
        p_cost: ARGON2_P_COST,
        salt_b64: B64.encode(salt),
        hash_b64: B64.encode(hash.as_slice()),
    })
}

/// Generates a fresh 160-bit RFC 6238 TOTP secret (Base32) and `otpauth://`
/// provisioning URI compatible with authenticator apps (1Password, Bitwarden,
/// Aegis, Google Authenticator, Yubico Authenticator).
pub fn generate_totp_enrollment(
    org_name: &str,
    username: &str,
) -> (String, String) {
    let mut raw = Zeroizing::new([0u8; 20]);
    rand::rng().fill(raw.as_mut());
    let secret_b32 = encode_base32(raw.as_slice());
    let issuer = format!("ucloud-{org_name}");
    let uri = format!(
        "otpauth://totp/{issuer}:{username}?secret={secret_b32}&issuer={issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    );
    (secret_b32, uri)
}

/// Verifies a 6-digit TOTP code against `secret_b32` for initial enrollment
/// confirmation, returning the matched step index on success.
pub fn verify_totp_b32_code(
    secret_b32: &str,
    code: &str,
    now_unix: i64,
) -> Option<i64> {
    let secret = decode_base32(secret_b32)?;
    let cleaned: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if cleaned.len() != TOTP_DIGITS as usize
        || !cleaned.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    verify_totp_secret(&secret, &cleaned, now_unix, None)
}

/// Computes a 6-digit RFC 6238 / RFC 4226 HMAC-SHA1 TOTP code at `unix_secs`.
pub fn compute_totp_sha1(secret: &[u8], unix_secs: i64) -> String {
    let step = unix_secs.div_euclid(TOTP_PERIOD_SECS);
    compute_hotp_sha1(secret, u64::try_from(step).unwrap_or(0))
}

fn verify_totp_secret(
    secret: &[u8],
    cleaned_code: &str,
    now_unix: i64,
    last_used_step: Option<i64>,
) -> Option<i64> {
    let current_step = now_unix.div_euclid(TOTP_PERIOD_SECS);
    for offset in -TOTP_SKEW_STEPS..=TOTP_SKEW_STEPS {
        let step = current_step + offset;
        if step < 0 {
            continue;
        }
        if last_used_step.is_some_and(|used| step <= used) {
            continue;
        }
        let expected =
            compute_hotp_sha1(secret, u64::try_from(step).unwrap_or(0));
        if expected.as_bytes().ct_eq(cleaned_code.as_bytes()).into() {
            return Some(step);
        }
    }
    None
}

fn compute_hotp_sha1(secret: &[u8], counter: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let digest = tag.as_ref();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let otp = binary % 10u32.pow(TOTP_DIGITS);
    format!("{otp:0>width$}", width = TOTP_DIGITS as usize)
}

fn derive_argon2id_hash(
    password: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| format!("invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| format!("Argon2id error: {e}"))?;
    Ok(out)
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encodes bytes as unpadded RFC 4648 Base32 (uppercase).
pub fn encode_base32(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(char::from(BASE32_ALPHABET[idx]));
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(char::from(BASE32_ALPHABET[idx]));
    }
    out
}

/// Decodes RFC 4648 Base32 (case-insensitive, ignoring padding/whitespace).
pub fn decode_base32(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '=' || ch == '-' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            #[allow(clippy::cast_possible_truncation)]
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    let res = Zeroizing::new(out);
    if res.is_empty() {
        None
    } else {
        Some(res)
    }
}

impl Drop for StoredTotpSecret {
    fn drop(&mut self) {
        self.secret_b32.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_totp_sha1_test_vectors_and_replay_protection() {
        // Official RFC 6238 Appendix B SHA-1 test secret ("12345678901234567890").
        let secret = b"12345678901234567890";
        // RFC 6238 Appendix B 8-digit vectors truncated to last 6 digits:
        // t=59 -> 94287082 -> 287082
        // t=1111111109 -> 07081804 -> 081804
        // t=1234567890 -> 89005924 -> 005924
        assert_eq!(compute_totp_sha1(secret, 59), "287082");
        assert_eq!(compute_totp_sha1(secret, 1_111_111_109), "081804");
        assert_eq!(compute_totp_sha1(secret, 1_234_567_890), "005924");

        let b32 = encode_base32(secret);
        let decoded = decode_base32(&b32).unwrap();
        assert_eq!(decoded.as_slice(), secret);

        let registry = ElevationAuthRegistry::default();
        let mut stored = StoredElevationAuth::default();
        stored.totp = Some(StoredTotpSecret {
            secret_b32: b32,
            last_used_step: None,
        });
        let ts = DateTime::from_timestamp(1_234_567_890, 0).unwrap();
        let step = match registry.verify(
            ElevationFactorKind::Totp,
            &stored,
            "005924",
            ts,
        ) {
            VerifyOutcome::Verified {
                matched_totp_step: Some(s),
            } => s,
            other => panic!("expected verified TOTP, got {other:?}"),
        };
        stored.totp.as_mut().unwrap().last_used_step = Some(step);

        // Replaying the exact same 6-digit code in the same window MUST fail!
        assert!(matches!(
            registry.verify(ElevationFactorKind::Totp, &stored, "005924", ts),
            VerifyOutcome::Invalid(_)
        ));
    }

    #[test]
    fn argon2_passphrase_verifier_and_bruteforce_lockout() {
        assert!(hash_elevation_passphrase("too-short").is_err());
        let hash =
            hash_elevation_passphrase("correct-horse-battery-staple").unwrap();
        let mut stored = StoredElevationAuth::default();
        stored.passphrase = Some(hash);
        let registry = ElevationAuthRegistry::default();
        let now = Utc::now();

        assert!(matches!(
            registry.verify(
                ElevationFactorKind::Passphrase,
                &stored,
                "correct-horse-battery-staple",
                now
            ),
            VerifyOutcome::Verified { .. }
        ));
        assert!(matches!(
            registry.verify(
                ElevationFactorKind::Passphrase,
                &stored,
                "wrong-passphrase-1234",
                now
            ),
            VerifyOutcome::Invalid(_)
        ));

        for _ in 0..ELEVATION_MAX_FAILED_ATTEMPTS {
            stored.record_failure(now);
        }
        assert!(stored.active_lockout(now).is_some());
        stored.record_success(now);
        assert!(stored.active_lockout(now).is_none());
    }
}
