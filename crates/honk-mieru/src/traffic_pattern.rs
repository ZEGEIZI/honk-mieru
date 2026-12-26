//! Traffic pattern model, minimal proto3 wire codec, validation, and implicit
//! pattern generator mirroring `enfein/mieru/v3/apis/trafficpattern/config.go`
//! and `pkg/appctl/proto/base.proto`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::cipher::decode_hex;
use crate::error::{MieruError, Result};
use crate::rng::{fixed_int, fixed_int_vh};

pub const MAX_PADDING_LEN: i32 = 255;
pub const MAX_NONCE_PATTERN_LEN: i32 = 12;
pub const MAX_TCP_FRAGMENT_SLEEP_MS: i32 = 100;
pub const MAX_TCP_FRAGMENT_LEN: i32 = 1024;
const IMPLICIT_MAX_TCP_FRAG_LEN: usize = 64;
pub const MAX_TCP_FRAGMENTS: i32 = 16;
const IMPLICIT_MAX_TCP_FRAGMENTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpFragmentTarget {
    Session = 0,
    FirstWrite = 1,
}

impl TcpFragmentTarget {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Session),
            1 => Some(Self::FirstWrite),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NonceType {
    Random = 0,
    Printable = 1,
    PrintableSubset = 2,
    Fixed = 3,
}

impl NonceType {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Random),
            1 => Some(Self::Printable),
            2 => Some(Self::PrintableSubset),
            3 => Some(Self::Fixed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LowEntropyMode {
    Off = 0,
    Mode32 = 1,
    Mode40 = 2,
    Mode48 = 3,
    Mode56 = 4,
}

impl LowEntropyMode {
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::Mode32),
            2 => Some(Self::Mode40),
            3 => Some(Self::Mode48),
            4 => Some(Self::Mode56),
            _ => None,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        Self::from_i32(v as i32)
    }
}

/// Valid low-entropy mask rotation values: 0, 1..=15 (right), or 16..=240 step 16 (left).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowEntropyMaskRotation(pub u8);

impl LowEntropyMaskRotation {
    pub const NO_ROTATION: Self = Self(0);

    pub fn from_u8(v: u8) -> Option<Self> {
        if v <= 15 || ((16..=240).contains(&v) && v.is_multiple_of(16)) {
            Some(Self(v))
        } else {
            None
        }
    }

    pub fn from_i32(v: i32) -> Option<Self> {
        u8::try_from(v).ok().and_then(Self::from_u8)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpFragment {
    pub enable: Option<bool>,
    pub max_sleep_ms: Option<i32>,
    pub target: Option<TcpFragmentTarget>,
    pub min_len: Option<i32>,
    pub max_len: Option<i32>,
    pub max_fragments: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoncePattern {
    pub nonce_type: Option<NonceType>,
    pub apply_to_all_udp_packet: Option<bool>,
    pub min_len: Option<i32>,
    pub max_len: Option<i32>,
    pub custom_hex_strings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PaddingPattern {
    pub max_middle_padding_len: Option<i32>,
    pub max_end_padding_len: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LowEntropyPattern {
    pub mode: Option<LowEntropyMode>,
    pub mask_rotation: Option<LowEntropyMaskRotation>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrafficPattern {
    pub seed: Option<i32>,
    pub unlock_all: Option<bool>,
    pub tcp_fragment: Option<TcpFragment>,
    pub nonce: Option<NoncePattern>,
    pub padding: Option<PaddingPattern>,
    pub low_entropy: Option<LowEntropyPattern>,
}

/// Resolved traffic pattern holding both user-provided and implicit effective rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficPatternConfig {
    original: TrafficPattern,
    effective: TrafficPattern,
}

impl TrafficPatternConfig {
    pub fn new(original: Option<TrafficPattern>) -> Result<Self> {
        let original = original.unwrap_or_default();
        validate_traffic_pattern(&original)?;
        let effective = generate_implicit(&original);
        Ok(Self {
            original,
            effective,
        })
    }

    pub fn from_base64(encoded: &str) -> Result<Self> {
        let pattern = decode_base64(encoded)?;
        Self::new(Some(pattern))
    }

    pub fn original(&self) -> &TrafficPattern {
        &self.original
    }

    pub fn effective(&self) -> &TrafficPattern {
        &self.effective
    }
}

pub fn decode_base64(encoded: &str) -> Result<TrafficPattern> {
    let raw = STANDARD
        .decode(encoded.trim())
        .map_err(|e| MieruError::InvalidConfig(format!("invalid traffic-pattern base64: {e}")))?;
    decode_proto(&raw)
}

pub fn encode_base64(pattern: &TrafficPattern) -> String {
    STANDARD.encode(encode_proto(pattern))
}

pub fn validate_traffic_pattern(pattern: &TrafficPattern) -> Result<()> {
    if let Some(f) = &pattern.tcp_fragment {
        if let Some(v) = f.max_sleep_ms
            && !(0..=MAX_TCP_FRAGMENT_SLEEP_MS).contains(&v)
        {
            return Err(MieruError::InvalidConfig(format!(
                "TCPFragment maxSleepMs {v} out of range 0..={MAX_TCP_FRAGMENT_SLEEP_MS}"
            )));
        }
        if let Some(v) = f.min_len
            && !(0..=MAX_TCP_FRAGMENT_LEN).contains(&v)
        {
            return Err(MieruError::InvalidConfig(format!(
                "TCPFragment minLen {v} out of range 0..={MAX_TCP_FRAGMENT_LEN}"
            )));
        }
        if let Some(v) = f.max_len
            && !(0..=MAX_TCP_FRAGMENT_LEN).contains(&v)
        {
            return Err(MieruError::InvalidConfig(format!(
                "TCPFragment maxLen {v} out of range 0..={MAX_TCP_FRAGMENT_LEN}"
            )));
        }
        let min_l = f.min_len.unwrap_or(0);
        let max_l = f.max_len.unwrap_or(0);
        if min_l > 0 && max_l > 0 && min_l > max_l {
            return Err(MieruError::InvalidConfig(format!(
                "TCPFragment minLen {min_l} > maxLen {max_l}"
            )));
        }
        if let Some(v) = f.max_fragments
            && (v < 0 || v == 1 || v > MAX_TCP_FRAGMENTS)
        {
            return Err(MieruError::InvalidConfig(format!(
                "TCPFragment maxFragments {v} must be 0 or 2..={MAX_TCP_FRAGMENTS}"
            )));
        }
    }

    if let Some(n) = &pattern.nonce {
        if let Some(v) = n.min_len
            && !(0..=MAX_NONCE_PATTERN_LEN).contains(&v)
        {
            return Err(MieruError::InvalidConfig(format!(
                "NoncePattern minLen {v} out of range 0..={MAX_NONCE_PATTERN_LEN}"
            )));
        }
        if let Some(v) = n.max_len
            && !(0..=MAX_NONCE_PATTERN_LEN).contains(&v)
        {
            return Err(MieruError::InvalidConfig(format!(
                "NoncePattern maxLen {v} out of range 0..={MAX_NONCE_PATTERN_LEN}"
            )));
        }
        if let (Some(min_l), Some(max_l)) = (n.min_len, n.max_len)
            && min_l > max_l
        {
            return Err(MieruError::InvalidConfig(format!(
                "NoncePattern minLen {min_l} > maxLen {max_l}"
            )));
        }
        for (idx, hex_str) in n.custom_hex_strings.iter().enumerate() {
            let decoded = decode_hex(hex_str).map_err(|msg| {
                MieruError::InvalidConfig(format!("NoncePattern customHexStrings[{idx}]: {msg}"))
            })?;
            if decoded.len() > MAX_NONCE_PATTERN_LEN as usize {
                return Err(MieruError::InvalidConfig(format!(
                    "NoncePattern customHexStrings[{idx}] decoded length {} exceeds {MAX_NONCE_PATTERN_LEN}",
                    decoded.len()
                )));
            }
        }
    }

    if let Some(p) = &pattern.padding {
        if let Some(v) = p.max_middle_padding_len
            && !(0..=MAX_PADDING_LEN).contains(&v)
        {
            return Err(MieruError::InvalidConfig(format!(
                "PaddingPattern maxMiddlePaddingLen {v} out of range 0..={MAX_PADDING_LEN}"
            )));
        }
        if let Some(v) = p.max_end_padding_len
            && !(0..=MAX_PADDING_LEN).contains(&v)
        {
            return Err(MieruError::InvalidConfig(format!(
                "PaddingPattern maxEndPaddingLen {v} out of range 0..={MAX_PADDING_LEN}"
            )));
        }
    }

    Ok(())
}

fn generate_implicit(original: &TrafficPattern) -> TrafficPattern {
    let seed = original
        .seed
        .unwrap_or_else(|| fixed_int_vh(i32::MAX as usize) as i32);
    let unlock_all = original.unlock_all.unwrap_or(false);

    let mut effective = original.clone();

    // TCP fragment
    let orig_tf = original.tcp_fragment.as_ref();
    let tf = effective
        .tcp_fragment
        .get_or_insert_with(TcpFragment::default);
    if orig_tf.and_then(|f| f.enable).is_none() {
        tf.enable = Some(unlock_all && fixed_int(2, &format!("{seed}:tcpFragment.enable")) == 1);
    }
    if orig_tf.and_then(|f| f.max_sleep_ms).is_none() {
        tf.max_sleep_ms = Some(if unlock_all {
            fixed_int(
                MAX_TCP_FRAGMENT_SLEEP_MS as usize,
                &format!("{seed}:tcpFragment.maxSleepMs"),
            ) as i32
                + 1
        } else {
            0
        });
    }
    if orig_tf.and_then(|f| f.target).is_none() {
        tf.target =
            TcpFragmentTarget::from_i32(fixed_int(2, &format!("{seed}:tcpFragment.target")) as i32);
    }
    if orig_tf.and_then(|f| f.min_len).is_none() {
        tf.min_len = Some(if unlock_all {
            let mut upper = IMPLICIT_MAX_TCP_FRAG_LEN;
            if let Some(orig_max) = orig_tf.and_then(|f| f.max_len)
                && orig_max > 0
                && (orig_max as usize) < upper
            {
                upper = orig_max as usize;
            }
            fixed_int(upper + 1, &format!("{seed}:tcpFragment.minLen")) as i32
        } else {
            0
        });
    }
    if orig_tf.and_then(|f| f.max_len).is_none() {
        tf.max_len = Some(if unlock_all {
            let min_len = tf.min_len.unwrap_or(0).max(0) as usize;
            let upper = IMPLICIT_MAX_TCP_FRAG_LEN
                .max(min_len * 2)
                .min(MAX_TCP_FRAGMENT_LEN as usize);
            (min_len + fixed_int(upper - min_len + 1, &format!("{seed}:tcpFragment.maxLen"))) as i32
        } else {
            0
        });
    }
    if orig_tf.and_then(|f| f.max_fragments).is_none() {
        tf.max_fragments = Some(if unlock_all {
            let mut v = fixed_int(
                IMPLICIT_MAX_TCP_FRAGMENTS,
                &format!("{seed}:tcpFragment.maxFragments"),
            );
            if v >= 1 {
                v += 1;
            }
            v as i32
        } else {
            0
        });
    }

    // Nonce pattern
    let orig_n = original.nonce.as_ref();
    let n = effective.nonce.get_or_insert_with(NoncePattern::default);
    if orig_n.and_then(|x| x.nonce_type).is_none() {
        let idx = if unlock_all {
            fixed_int(3, &format!("{seed}:nonce.type")) as i32
        } else {
            fixed_int(2, &format!("{seed}:nonce.type")) as i32 + 1
        };
        n.nonce_type = NonceType::from_i32(idx);
    }
    if orig_n.and_then(|x| x.apply_to_all_udp_packet).is_none() {
        n.apply_to_all_udp_packet =
            Some(fixed_int(2, &format!("{seed}:nonce.applyToAllUDPPacket")) == 1);
    }
    if orig_n.and_then(|x| x.min_len).is_none() {
        let v = if unlock_all {
            fixed_int(
                MAX_NONCE_PATTERN_LEN as usize + 1,
                &format!("{seed}:nonce.minLen"),
            )
        } else {
            fixed_int(
                MAX_NONCE_PATTERN_LEN as usize + 1 - 6,
                &format!("{seed}:nonce.minLen"),
            ) + 6
        };
        n.min_len = Some(v as i32);
    }
    if orig_n.and_then(|x| x.max_len).is_none() {
        let min_len = n.min_len.unwrap_or(0).max(0) as usize;
        let span = (MAX_NONCE_PATTERN_LEN as usize + 1).saturating_sub(min_len);
        n.max_len =
            Some((min_len + fixed_int(span.max(1), &format!("{seed}:nonce.maxLen"))) as i32);
    }

    // Padding pattern
    let orig_p = original.padding.as_ref();
    let p = effective
        .padding
        .get_or_insert_with(PaddingPattern::default);
    if orig_p.and_then(|x| x.max_middle_padding_len).is_none() {
        let raw = fixed_int(
            MAX_PADDING_LEN as usize + 1,
            &format!("{seed}:padding.maxMiddlePaddingLen"),
        ) as i32
            - 128;
        p.max_middle_padding_len = Some(raw.max(0));
    }
    if orig_p.and_then(|x| x.max_end_padding_len).is_none() {
        p.max_end_padding_len = Some(if unlock_all {
            fixed_int(
                MAX_PADDING_LEN as usize + 1,
                &format!("{seed}:padding.maxEndPaddingLen"),
            ) as i32
        } else {
            MAX_PADDING_LEN
        });
    }

    // Low entropy pattern
    let orig_le = original.low_entropy.as_ref();
    let le = effective
        .low_entropy
        .get_or_insert_with(LowEntropyPattern::default);
    if orig_le.and_then(|x| x.mode).is_none() {
        le.mode = if unlock_all {
            LowEntropyMode::from_i32(fixed_int(5, &format!("{seed}:lowEntropy.mode")) as i32)
        } else {
            Some(LowEntropyMode::Off)
        };
    }
    if orig_le.and_then(|x| x.mask_rotation).is_none() {
        // 31 enum entries: 0, 1..=15, then (16..=30 -> (idx - 15) * 16)
        let rot_idx = fixed_int(31, &format!("{seed}:lowEntropy.maskRotation"));
        let raw = if rot_idx <= 15 {
            rot_idx as u8
        } else {
            ((rot_idx - 15) * 16) as u8
        };
        le.mask_rotation = Some(LowEntropyMaskRotation(raw));
    }

    effective
}

// ── Minimal deterministic proto3 wire codec ──────────────────────────────

struct ProtoReader<'a>(&'a [u8]);

impl<'a> ProtoReader<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let (&b, rest) = self
                .0
                .split_first()
                .ok_or_else(|| MieruError::InvalidConfig("truncated proto3 varint".into()))?;
            self.0 = rest;
            out |= ((b & 0x7f) as u64)
                .checked_shl(shift)
                .ok_or_else(|| MieruError::InvalidConfig("proto3 varint overflow".into()))?;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(MieruError::InvalidConfig("proto3 varint too long".into()))
    }

    fn read_tag(&mut self) -> Result<(u32, u8)> {
        let tag = self.read_varint()?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        if field == 0 {
            return Err(MieruError::InvalidConfig("proto3 field number 0".into()));
        }
        Ok((field, wire))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_varint()? as usize;
        if len > self.0.len() {
            return Err(MieruError::InvalidConfig(
                "truncated proto3 length-delimited field".into(),
            ));
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn skip(&mut self, wire: u8) -> Result<()> {
        match wire {
            0 => {
                let _ = self.read_varint()?;
            }
            1 => {
                if self.0.len() < 8 {
                    return Err(MieruError::InvalidConfig("truncated proto3 64-bit".into()));
                }
                self.0 = &self.0[8..];
            }
            2 => {
                let _ = self.read_bytes()?;
            }
            5 => {
                if self.0.len() < 4 {
                    return Err(MieruError::InvalidConfig("truncated proto3 32-bit".into()));
                }
                self.0 = &self.0[4..];
            }
            _ => {
                return Err(MieruError::InvalidConfig(format!(
                    "unsupported proto3 wire type {wire}"
                )));
            }
        }
        Ok(())
    }
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn write_tag(out: &mut Vec<u8>, field: u32, wire: u8) {
    write_varint(out, ((field as u64) << 3) | (wire as u64));
}

fn write_i32(out: &mut Vec<u8>, field: u32, val: i32) {
    write_tag(out, field, 0);
    // Protobuf int32/enum sign-extends negative values to 64-bit two's complement.
    write_varint(out, val as i64 as u64);
}

fn write_bool(out: &mut Vec<u8>, field: u32, val: bool) {
    write_tag(out, field, 0);
    write_varint(out, u64::from(val));
}

fn write_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    write_tag(out, field, 2);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

pub fn decode_proto(data: &[u8]) -> Result<TrafficPattern> {
    let mut r = ProtoReader(data);
    let mut p = TrafficPattern::default();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => p.seed = Some(r.read_varint()? as i32),
            (2, 0) => p.unlock_all = Some(r.read_varint()? != 0),
            (3, 2) => {
                let sub = r.read_bytes()?;
                p.tcp_fragment = Some(decode_tcp_fragment(sub)?);
            }
            (4, 2) => {
                let sub = r.read_bytes()?;
                p.nonce = Some(decode_nonce_pattern(sub)?);
            }
            (5, 2) => {
                let sub = r.read_bytes()?;
                p.padding = Some(decode_padding_pattern(sub)?);
            }
            (6, 2) => {
                let sub = r.read_bytes()?;
                p.low_entropy = Some(decode_low_entropy_pattern(sub)?);
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(p)
}

fn decode_tcp_fragment(data: &[u8]) -> Result<TcpFragment> {
    let mut r = ProtoReader(data);
    let mut f = TcpFragment::default();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => f.enable = Some(r.read_varint()? != 0),
            (2, 0) => f.max_sleep_ms = Some(r.read_varint()? as i32),
            (3, 0) => {
                let raw = r.read_varint()? as i32;
                f.target = Some(TcpFragmentTarget::from_i32(raw).ok_or_else(|| {
                    MieruError::InvalidConfig(format!("invalid TCPFragmentTarget {raw}"))
                })?);
            }
            (4, 0) => f.min_len = Some(r.read_varint()? as i32),
            (5, 0) => f.max_len = Some(r.read_varint()? as i32),
            (6, 0) => f.max_fragments = Some(r.read_varint()? as i32),
            _ => r.skip(wire)?,
        }
    }
    Ok(f)
}

fn decode_nonce_pattern(data: &[u8]) -> Result<NoncePattern> {
    let mut r = ProtoReader(data);
    let mut n = NoncePattern::default();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => {
                let raw = r.read_varint()? as i32;
                n.nonce_type = Some(NonceType::from_i32(raw).ok_or_else(|| {
                    MieruError::InvalidConfig(format!("invalid NonceType {raw}"))
                })?);
            }
            (2, 0) => n.apply_to_all_udp_packet = Some(r.read_varint()? != 0),
            (3, 0) => n.min_len = Some(r.read_varint()? as i32),
            (4, 0) => n.max_len = Some(r.read_varint()? as i32),
            (5, 2) => {
                let s = std::str::from_utf8(r.read_bytes()?)
                    .map_err(|_| MieruError::InvalidConfig("non-UTF8 customHexStrings".into()))?;
                n.custom_hex_strings.push(s.to_owned());
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(n)
}

fn decode_padding_pattern(data: &[u8]) -> Result<PaddingPattern> {
    let mut r = ProtoReader(data);
    let mut p = PaddingPattern::default();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => p.max_middle_padding_len = Some(r.read_varint()? as i32),
            (2, 0) => p.max_end_padding_len = Some(r.read_varint()? as i32),
            _ => r.skip(wire)?,
        }
    }
    Ok(p)
}

fn decode_low_entropy_pattern(data: &[u8]) -> Result<LowEntropyPattern> {
    let mut r = ProtoReader(data);
    let mut le = LowEntropyPattern::default();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => {
                let raw = r.read_varint()? as i32;
                le.mode = Some(LowEntropyMode::from_i32(raw).ok_or_else(|| {
                    MieruError::InvalidConfig(format!("invalid LowEntropyMode {raw}"))
                })?);
            }
            (2, 0) => {
                let raw = r.read_varint()? as i32;
                le.mask_rotation =
                    Some(LowEntropyMaskRotation::from_i32(raw).ok_or_else(|| {
                        MieruError::InvalidConfig(format!("invalid LowEntropyMaskRotation {raw}"))
                    })?);
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(le)
}

pub fn encode_proto(p: &TrafficPattern) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(v) = p.seed {
        write_i32(&mut out, 1, v);
    }
    if let Some(v) = p.unlock_all {
        write_bool(&mut out, 2, v);
    }
    if let Some(f) = &p.tcp_fragment {
        let mut sub = Vec::new();
        if let Some(v) = f.enable {
            write_bool(&mut sub, 1, v);
        }
        if let Some(v) = f.max_sleep_ms {
            write_i32(&mut sub, 2, v);
        }
        if let Some(v) = f.target {
            write_i32(&mut sub, 3, v as i32);
        }
        if let Some(v) = f.min_len {
            write_i32(&mut sub, 4, v);
        }
        if let Some(v) = f.max_len {
            write_i32(&mut sub, 5, v);
        }
        if let Some(v) = f.max_fragments {
            write_i32(&mut sub, 6, v);
        }
        write_bytes(&mut out, 3, &sub);
    }
    if let Some(n) = &p.nonce {
        let mut sub = Vec::new();
        if let Some(v) = n.nonce_type {
            write_i32(&mut sub, 1, v as i32);
        }
        if let Some(v) = n.apply_to_all_udp_packet {
            write_bool(&mut sub, 2, v);
        }
        if let Some(v) = n.min_len {
            write_i32(&mut sub, 3, v);
        }
        if let Some(v) = n.max_len {
            write_i32(&mut sub, 4, v);
        }
        for hex in &n.custom_hex_strings {
            write_bytes(&mut sub, 5, hex.as_bytes());
        }
        write_bytes(&mut out, 4, &sub);
    }
    if let Some(pad) = &p.padding {
        let mut sub = Vec::new();
        if let Some(v) = pad.max_middle_padding_len {
            write_i32(&mut sub, 1, v);
        }
        if let Some(v) = pad.max_end_padding_len {
            write_i32(&mut sub, 2, v);
        }
        write_bytes(&mut out, 5, &sub);
    }
    if let Some(le) = &p.low_entropy {
        let mut sub = Vec::new();
        if let Some(v) = le.mode {
            write_i32(&mut sub, 1, v as i32);
        }
        if let Some(v) = le.mask_rotation {
            write_i32(&mut sub, 2, v.0 as i32);
        }
        write_bytes(&mut out, 6, &sub);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_roundtrip_and_validation() {
        let tp = TrafficPattern {
            seed: Some(42),
            unlock_all: Some(true),
            tcp_fragment: Some(TcpFragment {
                enable: Some(true),
                max_sleep_ms: Some(10),
                target: Some(TcpFragmentTarget::FirstWrite),
                min_len: Some(8),
                max_len: Some(32),
                max_fragments: Some(4),
            }),
            nonce: Some(NoncePattern {
                nonce_type: Some(NonceType::Fixed),
                apply_to_all_udp_packet: Some(true),
                min_len: Some(4),
                max_len: Some(8),
                custom_hex_strings: vec!["00010203".into(), "04050607".into()],
            }),
            padding: Some(PaddingPattern {
                max_middle_padding_len: Some(32),
                max_end_padding_len: Some(64),
            }),
            low_entropy: Some(LowEntropyPattern {
                mode: Some(LowEntropyMode::Mode40),
                mask_rotation: Some(LowEntropyMaskRotation(32)),
            }),
        };
        let encoded = encode_base64(&tp);
        let decoded = decode_base64(&encoded).unwrap();
        assert_eq!(decoded, tp);
        let cfg = TrafficPatternConfig::new(Some(decoded)).unwrap();
        assert_eq!(cfg.effective().seed, Some(42));
    }

    #[test]
    fn rejects_out_of_bounds_values() {
        let bad = TrafficPattern {
            tcp_fragment: Some(TcpFragment {
                max_fragments: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_traffic_pattern(&bad).is_err());

        let bad_hex = TrafficPattern {
            nonce: Some(NoncePattern {
                custom_hex_strings: vec!["zz".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(validate_traffic_pattern(&bad_hex).is_err());
    }
}
