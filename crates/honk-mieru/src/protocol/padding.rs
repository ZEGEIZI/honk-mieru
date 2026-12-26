//! Padding generator mirroring `enfein/mieru/v3/pkg/protocol/padding.go`.

use std::sync::OnceLock;

use rand::RngExt;

use super::TransportKind;
use super::underlay_packet::PACKET_OVERHEAD;
use crate::rng::{bit_distribution, fixed_int_v, fixed_int_vh, scale_down_intn, to_printable_char};
use crate::traffic_pattern::TrafficPattern;

const RECOMMENDED_TARGET_PROBABILITY: f64 = 0.325;

fn recommended_consecutive_ascii_len() -> usize {
    static LEN: OnceLock<usize> = OnceLock::new();
    *LEN.get_or_init(|| 24 + fixed_int_vh(17))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingPosition {
    Middle,
    End,
}

pub fn max_padding_size_with_pattern(
    mtu: usize,
    transport: TransportKind,
    fragment_size: usize,
    existing_padding_size: usize,
    traffic_pattern: Option<&TrafficPattern>,
    position: PaddingPosition,
) -> usize {
    let base = max_padding_size(mtu, transport, fragment_size, existing_padding_size);
    let Some(pad) = traffic_pattern.and_then(|tp| tp.padding.as_ref()) else {
        return base;
    };
    let configured = match position {
        PaddingPosition::Middle => pad.max_middle_padding_len,
        PaddingPosition::End => pad.max_end_padding_len,
    };
    match configured {
        None => base,
        Some(v) if v <= 0 => 0,
        Some(v) => base.min(v as usize),
    }
}

fn max_padding_size(
    mtu: usize,
    transport: TransportKind,
    fragment_size: usize,
    existing_padding_size: usize,
) -> usize {
    if transport == TransportKind::Stream {
        return 255;
    }
    let avail = mtu.saturating_sub(fragment_size + PACKET_OVERHEAD);
    avail.saturating_sub(existing_padding_size).min(255)
}

/// Generate ASCII-biased random padding in `[min_consecutive_ascii, max_len]`.
pub fn new_ascii_padding(max_len: usize, min_consecutive_ascii: usize) -> Vec<u8> {
    let min_ascii = min_consecutive_ascii.min(max_len);
    if max_len == 0 {
        return Vec::new();
    }
    let length = scale_down_intn(max_len - min_ascii + 1) + min_ascii;
    let mut p = vec![0u8; length];
    let mut rng = rand::rng();
    rng.fill(&mut p[..]);
    if min_ascii > 0 {
        let begin = if length > min_ascii {
            rng.random_range(0..(length - min_ascii))
        } else {
            0
        };
        to_printable_char(&mut p, begin, begin + min_ascii);
    }
    p
}

/// Generate session-control padding using the upstream host/user strategy
/// (either printable ASCII run or bit-entropy balancing).
pub fn new_recommended_session_padding(
    max_len: usize,
    random_data_len: usize,
    strategy_source: &str,
) -> Vec<u8> {
    if max_len == 0 {
        return Vec::new();
    }
    if fixed_int_v(2, strategy_source) == 0 {
        let min_ascii = max_len.min(recommended_consecutive_ascii_len());
        new_ascii_padding(max_len, min_ascii)
    } else {
        let mut rng = rand::rng();
        let mut existing = vec![0u8; random_data_len];
        rng.fill(&mut existing[..]);
        new_entropy_padding(max_len, &existing, RECOMMENDED_TARGET_PROBABILITY)
    }
}

fn new_entropy_padding(max_len: usize, existing_data: &[u8], target_prob: f64) -> Vec<u8> {
    let dist = bit_distribution(existing_data);
    let (lower_bit, lower_count) = if dist.bit1 < dist.bit0 {
        (1u8, dist.bit1_count)
    } else {
        (0u8, dist.bit0_count)
    };
    let min_bits =
        ((lower_count as f64) / target_prob - (existing_data.len() * 8) as f64).max(0.0) as usize;
    let min_bytes = min_bits.div_ceil(8);
    let length = if min_bytes >= max_len {
        max_len
    } else {
        scale_down_intn(max_len - min_bytes + 1) + min_bytes
    };
    if length == 0 {
        return Vec::new();
    }
    let flip = (((existing_data.len() + length) * 8) as f64 * target_prob)
        .sub_floor(lower_count)
        .min(length * 8);

    let mut rng = rand::rng();
    let mut p = if lower_bit == 0 {
        vec![0xffu8; length]
    } else {
        vec![0x00u8; length]
    };
    for _ in 0..flip {
        let j = rng.random_range(0..(length * 8));
        if lower_bit == 0 {
            p[j / 8] &= !(1 << (j % 8));
        } else {
            p[j / 8] |= 1 << (j % 8);
        }
    }
    p
}

trait SubFloor {
    fn sub_floor(self, rhs: usize) -> usize;
}

impl SubFloor for f64 {
    fn sub_floor(self, rhs: usize) -> usize {
        if self <= rhs as f64 {
            0
        } else {
            (self as usize).saturating_sub(rhs)
        }
    }
}
