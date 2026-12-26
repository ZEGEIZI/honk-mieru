use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use parking_lot::RwLock;
use rand::RngExt;
use sha2::{Digest, Sha256};

use super::BlockCipher;
use crate::error::{MieruError, Result};

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_NONCE_SIZE: usize = 24;
pub const DEFAULT_OVERHEAD: usize = 16;
pub const DEFAULT_KEY_LEN: usize = 32;
pub const NONCE_PREFIX_LEN_FOR_USER_HINT: usize = 16;
pub const NONCE_SUFFIX_LEN_FOR_USER_HINT: usize = 4;
pub const MAX_USER_NAME_LEN: usize = 64;

/// Mieru v3 PBKDF2 iteration count (protocol constant).
pub const KEY_ITER: u32 = 64;

/// Mieru v3 time-salt rounding interval (protocol constant).
pub const KEY_REFRESH_INTERVAL: Duration = Duration::from_secs(120);

const CACHE_VALID_INTERVAL: Duration = Duration::from_secs(30);
const CACHE_VALID_MAX_JITTER_MS: u64 = 5000;
const MAX_CACHE_ENTRIES: usize = 512;

/// Derive `SHA-256(raw_password || 0x00 || username)`.
pub fn hash_password(raw_password: &[u8], username: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw_password);
    hasher.update([0x00]);
    hasher.update(username);
    hasher.finalize().into()
}

/// RFC 2898 PBKDF2-HMAC-SHA256 producing a 32-byte key (single block for `dkLen == 32`).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    assert!(iterations > 0);
    let mut mac = HmacSha256::new_from_slice(password).expect("HMAC accepts any key length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;

    for _ in 1..iterations {
        let mut mac = HmacSha256::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(&u);
        u = mac.finalize().into_bytes().into();
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    out
}

/// Round Unix nanoseconds to the nearest multiple of `KEY_REFRESH_INTERVAL`,
/// matching Go's `time.Time.Round(2 * time.Minute)` (half away from zero).
pub(crate) fn rounded_epoch_secs(unix_nanos: u128) -> u64 {
    const INTERVAL_NS: u128 = 120 * 1_000_000_000;
    const HALF_NS: u128 = INTERVAL_NS / 2;
    let rem = unix_nanos % INTERVAL_NS;
    let base = unix_nanos - rem;
    let rounded_ns = if rem >= HALF_NS {
        base + INTERVAL_NS
    } else {
        base
    };
    (rounded_ns / 1_000_000_000) as u64
}

/// Produce the three 32-byte time salts `[rounded - 120s, rounded, rounded + 120s]`.
pub fn salt_from_unix_nanos(unix_nanos: u128) -> [[u8; 32]; 3] {
    let mid = rounded_epoch_secs(unix_nanos);
    let times = [mid.saturating_sub(120), mid, mid.saturating_add(120)];
    times.map(|sec| Sha256::digest(sec.to_be_bytes()).into())
}

pub fn check_user_from_hint(username: &[u8], nonce: &[u8]) -> bool {
    if username.is_empty()
        || username.len() > MAX_USER_NAME_LEN
        || nonce.len() < NONCE_PREFIX_LEN_FOR_USER_HINT + NONCE_SUFFIX_LEN_FOR_USER_HINT
    {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(username);
    hasher.update(&nonce[..NONCE_PREFIX_LEN_FOR_USER_HINT]);
    let digest = hasher.finalize();
    digest[..NONCE_SUFFIX_LEN_FOR_USER_HINT]
        == nonce[nonce.len() - NONCE_SUFFIX_LEN_FOR_USER_HINT..]
}

#[derive(Clone)]
struct CachedKeys {
    keys: [[u8; DEFAULT_KEY_LEN]; 3],
    created_at: Instant,
    epoch: u64,
}

fn current_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn cached_keys_at(password: &[u8], unix_nanos: u128) -> Result<[[u8; DEFAULT_KEY_LEN]; 3]> {
    if password.is_empty() {
        return Err(MieruError::Crypto("password is empty".into()));
    }
    let epoch = rounded_epoch_secs(unix_nanos);
    static CACHE: OnceLock<RwLock<HashMap<Vec<u8>, CachedKeys>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let now = Instant::now();

    if let Some(entry) = cache.read().get(password) {
        let jitter = Duration::from_millis(rand::rng().random_range(0..CACHE_VALID_MAX_JITTER_MS));
        if entry.epoch == epoch
            && now.duration_since(entry.created_at) < CACHE_VALID_INTERVAL - jitter
        {
            return Ok(entry.keys);
        }
    }

    let salts = salt_from_unix_nanos(unix_nanos);
    let keys = salts.map(|salt| pbkdf2_hmac_sha256(password, &salt, KEY_ITER));
    let mut guard = cache.write();
    if guard.len() >= MAX_CACHE_ENTRIES {
        guard.clear();
    }
    guard.insert(
        password.to_vec(),
        CachedKeys {
            keys,
            created_at: now,
            epoch,
        },
    );
    Ok(keys)
}

/// Create a block cipher for the current 2-minute epoch (index 1 of the 3-epoch window).
pub fn block_cipher_from_password(password: &[u8], stateless: bool) -> Result<BlockCipher> {
    let keys = cached_keys_at(password, current_unix_nanos())?;
    let mut block = BlockCipher::new(keys[1]);
    if !stateless {
        block.set_implicit_nonce_mode(true);
    }
    Ok(block)
}

/// Create all three block ciphers `[prev, current, next]` for the 2-minute epoch window.
pub fn block_cipher_list_from_password(
    password: &[u8],
    stateless: bool,
) -> Result<[BlockCipher; 3]> {
    let keys = cached_keys_at(password, current_unix_nanos())?;
    Ok(keys.map(|key| {
        let mut block = BlockCipher::new(key);
        if !stateless {
            block.set_implicit_nonce_mode(true);
        }
        block
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_matches_go_time_round_2m() {
        let sec = |s: u128| s * 1_000_000_000;
        assert_eq!(rounded_epoch_secs(sec(0)), 0);
        assert_eq!(rounded_epoch_secs(sec(59)), 0);
        assert_eq!(rounded_epoch_secs(sec(60)), 120);
        assert_eq!(rounded_epoch_secs(sec(120)), 120);
        assert_eq!(rounded_epoch_secs(sec(179)), 120);
        assert_eq!(rounded_epoch_secs(sec(180)), 240);
    }

    #[test]
    fn pbkdf2_matches_rfc6070_sha256_vector() {
        // Test vector: PBKDF2-HMAC-SHA256("password", "salt", 1, 32)
        let key = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            key,
            [
                0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
                0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
                0xb7, 0x0b, 0xe1, 0x7b,
            ]
        );
    }

    #[test]
    fn hash_password_includes_zero_separator() {
        let h1 = hash_password(b"pass", b"user");
        let h2 = hash_password(b"pas", b"suser");
        assert_ne!(h1, h2);
    }
}
