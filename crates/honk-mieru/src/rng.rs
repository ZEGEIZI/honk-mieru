//! Randomness, deterministic host/version hints, ASCII/entropy helpers
//! mirroring `enfein/mieru/v3/pkg/rng` and `pkg/common/{ascii,entropy}.go`.

use std::collections::HashMap;
use std::sync::OnceLock;

use parking_lot::RwLock;
use rand::RngExt;
use sha2::{Digest, Sha256};

use crate::UPSTREAM_PROTOCOL_VERSION;

pub const PRINTABLE_CHAR_SUB: u8 = 0x20;
pub const PRINTABLE_CHAR_SUP: u8 = 0x7e;
const PRINTABLE_CHAR_LEN: u16 = (PRINTABLE_CHAR_SUP - PRINTABLE_CHAR_SUB + 1) as u16;
const PRINTABLE_U16_LIMIT: u16 =
    (u16::MAX - ((u16::MAX as u32 + 1) % PRINTABLE_CHAR_LEN as u32) as u16).wrapping_add(1);

/// 64 selected common ASCII characters matching `enfein/mieru v3.41.0`.
const COMMON64_SET: &[u8; 64] = b"WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0";

/// Bit distribution statistics for entropy-adjusting padding.
#[derive(Debug, Clone, Copy)]
pub struct BitDistribution {
    pub bit0: f64,
    pub bit1: f64,
    pub bit0_count: usize,
    pub bit1_count: usize,
}

pub fn bit_distribution(arr: &[u8]) -> BitDistribution {
    if arr.is_empty() {
        return BitDistribution {
            bit0: 0.5,
            bit1: 0.5,
            bit0_count: 0,
            bit1_count: 0,
        };
    }
    let bit1_count: usize = arr.iter().map(|b| b.count_ones() as usize).sum();
    let total_bits = arr.len() * 8;
    let bit0_count = total_bits - bit1_count;
    BitDistribution {
        bit0: bit0_count as f64 / total_bits as f64,
        bit1: bit1_count as f64 / total_bits as f64,
        bit0_count,
        bit1_count,
    }
}

/// Rewrite `buf[begin..end]` with printable ASCII characters (`0x20..=0x7E`).
pub fn to_printable_char(buf: &mut [u8], begin: usize, end: usize) {
    assert!(begin <= end && end <= buf.len());
    let mut rng = rand::rng();
    for byte in &mut buf[begin..end] {
        if *byte < PRINTABLE_CHAR_SUB || *byte > PRINTABLE_CHAR_SUP {
            if (*byte & 0x80) != 0 {
                let low = *byte & 0x7f;
                if (PRINTABLE_CHAR_SUB..=PRINTABLE_CHAR_SUP).contains(&low) {
                    *byte = low;
                    continue;
                }
            }
            loop {
                let r: u16 = rng.random();
                if r < PRINTABLE_U16_LIMIT || PRINTABLE_U16_LIMIT == 0 {
                    *byte = (r % PRINTABLE_CHAR_LEN) as u8 + PRINTABLE_CHAR_SUB;
                    break;
                }
            }
        }
    }
}

/// Rewrite `buf[begin..end]` using `COMMON64_SET`.
pub fn to_common64_set(buf: &mut [u8], begin: usize, end: usize) {
    assert!(begin <= end && end <= buf.len());
    for byte in &mut buf[begin..end] {
        *byte = COMMON64_SET[(*byte & 0x3f) as usize];
    }
}

fn scale_down() -> f64 {
    let base: f64 = rand::rng().random();
    (base * base * base).sqrt()
}

/// Random integer in `[0, n)` biased toward smaller values (matches `rng.Intn`).
pub fn scale_down_intn(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let v = rand::rng().random_range(0..=n) as f64 * scale_down();
    (v as usize).min(n - 1)
}

/// Random `u32` with exactly `ones` bits set to 1.
pub fn u32_with_bits(ones: usize) -> u32 {
    assert!(ones <= 32);
    let mut positions: [u32; 32] = std::array::from_fn(|i| i as u32);
    let mut rng = rand::rng();
    let mut result = 0u32;
    for i in 0..ones {
        let j = rng.random_range(i..32);
        positions.swap(i, j);
        result |= 1u32 << positions[i];
    }
    result
}

fn sha256_i31(seed: &str) -> u32 {
    let digest = Sha256::digest(seed.as_bytes());
    let b0 = digest[0] & 0x7f;
    u32::from_be_bytes([b0, digest[1], digest[2], digest[3]])
}

/// Deterministic integer in `[0, n)` keyed by `hint`.
pub fn fixed_int(n: usize, hint: &str) -> usize {
    if n == 0 {
        return 0;
    }
    static CACHE: OnceLock<RwLock<HashMap<String, u32>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(&v) = cache.read().get(hint) {
        return (v as usize) % n;
    }
    let v = sha256_i31(hint);
    let mut guard = cache.write();
    if guard.len() < 4096 {
        guard.insert(hint.to_owned(), v);
    }
    (v as usize) % n
}

/// Deterministic integer in `[0, n)` keyed by `hint` and protocol version.
pub fn fixed_int_v(n: usize, hint: &str) -> usize {
    if n == 0 {
        return 0;
    }
    let seed = format!("{hint} {UPSTREAM_PROTOCOL_VERSION}");
    (sha256_i31(&seed) as usize) % n
}

fn host_id() -> &'static str {
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(|| {
        std::env::var("HOSTNAME")
            .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_owned()))
            .unwrap_or_else(|_| "honk".to_owned())
    })
}

/// Deterministic integer in `[0, n)` stable on one host and protocol version.
pub fn fixed_int_vh(n: usize) -> usize {
    fixed_int_v(n, host_id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_and_common64_stay_in_alphabet() {
        let mut buf = (0u8..=255).collect::<Vec<_>>();
        to_printable_char(&mut buf, 0, 256);
        assert!(
            buf.iter()
                .all(|&b| (PRINTABLE_CHAR_SUB..=PRINTABLE_CHAR_SUP).contains(&b))
        );

        let mut buf2 = (0u8..=255).collect::<Vec<_>>();
        to_common64_set(&mut buf2, 0, 256);
        assert!(buf2.iter().all(|b| COMMON64_SET.contains(b)));
    }

    #[test]
    fn u32_with_bits_has_exact_popcount() {
        for ones in [0, 1, 16, 20, 24, 28, 32] {
            let v = u32_with_bits(ones);
            assert_eq!(v.count_ones() as usize, ones);
        }
    }

    #[test]
    fn bit_distribution_counts_correctly() {
        let bd = bit_distribution(&[0x00, 0xff]);
        assert_eq!(bd.bit0_count, 8);
        assert_eq!(bd.bit1_count, 8);
        assert!((bd.bit0 - 0.5).abs() < 1e-9);
    }
}
