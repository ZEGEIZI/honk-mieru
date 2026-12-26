//! Minimal pure-Rust proto3 decoders for Mieru v3.41.0 `TrafficPattern` validation
//! and `mieru://<base64>` `ClientConfig` share-link decoding.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::{
    MIERU_DEFAULT_MTU, MieruHandshakeMode, MieruMultiplexing, MieruPortBinding, MieruTransport,
    parse_mieru_port_spec,
};

const MAX_PADDING_LEN: i32 = 255;
const MAX_NONCE_PATTERN_LEN: i32 = 12;
const MAX_TCP_FRAGMENT_SLEEP_MS: i32 = 100;
const MAX_TCP_FRAGMENT_LEN: i32 = 1024;
const MAX_TCP_FRAGMENTS: i32 = 16;

struct ProtoReader<'a>(&'a [u8]);

impl<'a> ProtoReader<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn read_varint(&mut self) -> Result<u64, &'static str> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let (&b, rest) = self.0.split_first().ok_or("truncated proto3 varint")?;
            self.0 = rest;
            out |= ((b & 0x7f) as u64)
                .checked_shl(shift)
                .ok_or("proto3 varint overflow")?;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err("proto3 varint too long")
    }

    fn read_tag(&mut self) -> Result<(u32, u8), &'static str> {
        let tag = self.read_varint()?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        if field == 0 {
            return Err("invalid proto3 field number 0");
        }
        Ok((field, wire))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], &'static str> {
        let len = self.read_varint()? as usize;
        if len > self.0.len() {
            return Err("truncated proto3 length-delimited field");
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn read_string(&mut self) -> Result<String, &'static str> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "non-UTF8 proto3 string")
    }

    fn skip(&mut self, wire: u8) -> Result<(), &'static str> {
        match wire {
            0 => {
                let _ = self.read_varint()?;
            }
            1 => {
                if self.0.len() < 8 {
                    return Err("truncated proto3 64-bit value");
                }
                self.0 = &self.0[8..];
            }
            2 => {
                let _ = self.read_bytes()?;
            }
            5 => {
                if self.0.len() < 4 {
                    return Err("truncated proto3 32-bit value");
                }
                self.0 = &self.0[4..];
            }
            _ => return Err("unsupported proto3 wire type"),
        }
        Ok(())
    }
}

pub fn validate_traffic_pattern_base64(encoded: &str) -> Result<(), &'static str> {
    let raw = crate::options::base64_decode_flexible(encoded.trim())
        .ok_or("Mieru traffic pattern must be valid base64")?;
    validate_traffic_pattern_bytes(&raw)
}

pub fn validate_traffic_pattern_bytes(data: &[u8]) -> Result<(), &'static str> {
    let mut r = ProtoReader(data);
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) | (2, 0) => {
                let _ = r.read_varint()?;
            }
            (3, 2) => validate_tcp_fragment(r.read_bytes()?)?,
            (4, 2) => validate_nonce_pattern(r.read_bytes()?)?,
            (5, 2) => validate_padding_pattern(r.read_bytes()?)?,
            (6, 2) => validate_low_entropy_pattern(r.read_bytes()?)?,
            _ => r.skip(wire)?,
        }
    }
    Ok(())
}

fn validate_tcp_fragment(data: &[u8]) -> Result<(), &'static str> {
    let mut r = ProtoReader(data);
    let mut min_len = 0i32;
    let mut max_len = 0i32;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => {
                let _ = r.read_varint()?;
            }
            (2, 0) => {
                let v = r.read_varint()? as i32;
                if !(0..=MAX_TCP_FRAGMENT_SLEEP_MS).contains(&v) {
                    return Err("Mieru TCPFragment maxSleepMs must be 0..=100");
                }
            }
            (3, 0) => {
                let v = r.read_varint()? as i32;
                if !(0..=1).contains(&v) {
                    return Err("Mieru TCPFragment target is invalid");
                }
            }
            (4, 0) => {
                min_len = r.read_varint()? as i32;
                if !(0..=MAX_TCP_FRAGMENT_LEN).contains(&min_len) {
                    return Err("Mieru TCPFragment minLen must be 0..=1024");
                }
            }
            (5, 0) => {
                max_len = r.read_varint()? as i32;
                if !(0..=MAX_TCP_FRAGMENT_LEN).contains(&max_len) {
                    return Err("Mieru TCPFragment maxLen must be 0..=1024");
                }
            }
            (6, 0) => {
                let v = r.read_varint()? as i32;
                if v < 0 || v == 1 || v > MAX_TCP_FRAGMENTS {
                    return Err("Mieru TCPFragment maxFragments must be 0 or 2..=16");
                }
            }
            _ => r.skip(wire)?,
        }
    }
    if min_len > 0 && max_len > 0 && min_len > max_len {
        return Err("Mieru TCPFragment minLen must not exceed maxLen");
    }
    Ok(())
}

fn validate_nonce_pattern(data: &[u8]) -> Result<(), &'static str> {
    let mut r = ProtoReader(data);
    let mut min_len: Option<i32> = None;
    let mut max_len: Option<i32> = None;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => {
                let v = r.read_varint()? as i32;
                if !(0..=3).contains(&v) {
                    return Err("Mieru NoncePattern type is invalid");
                }
            }
            (2, 0) => {
                let _ = r.read_varint()?;
            }
            (3, 0) => {
                let v = r.read_varint()? as i32;
                if !(0..=MAX_NONCE_PATTERN_LEN).contains(&v) {
                    return Err("Mieru NoncePattern minLen must be 0..=12");
                }
                min_len = Some(v);
            }
            (4, 0) => {
                let v = r.read_varint()? as i32;
                if !(0..=MAX_NONCE_PATTERN_LEN).contains(&v) {
                    return Err("Mieru NoncePattern maxLen must be 0..=12");
                }
                max_len = Some(v);
            }
            (5, 2) => {
                let hex = r.read_string()?;
                if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("Mieru NoncePattern customHexStrings must be valid hex");
                }
                if hex.len() / 2 > MAX_NONCE_PATTERN_LEN as usize {
                    return Err("Mieru NoncePattern customHexStrings entry exceeds 12 bytes");
                }
            }
            _ => r.skip(wire)?,
        }
    }
    if let (Some(lo), Some(hi)) = (min_len, max_len)
        && lo > hi
    {
        return Err("Mieru NoncePattern minLen must not exceed maxLen");
    }
    Ok(())
}

fn validate_padding_pattern(data: &[u8]) -> Result<(), &'static str> {
    let mut r = ProtoReader(data);
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) | (2, 0) => {
                let v = r.read_varint()? as i32;
                if !(0..=MAX_PADDING_LEN).contains(&v) {
                    return Err("Mieru PaddingPattern length must be 0..=255");
                }
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(())
}

fn validate_low_entropy_pattern(data: &[u8]) -> Result<(), &'static str> {
    let mut r = ProtoReader(data);
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => {
                let v = r.read_varint()? as i32;
                if !(0..=4).contains(&v) {
                    return Err("Mieru LowEntropyPattern mode is invalid");
                }
            }
            (2, 0) => {
                let v = r.read_varint()? as i32;
                let valid = u8::try_from(v)
                    .is_ok_and(|b| b <= 15 || ((16..=240).contains(&b) && b.is_multiple_of(16)));
                if !valid {
                    return Err("Mieru LowEntropyPattern maskRotation is invalid");
                }
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(())
}

/// Decoded single-server profile extracted from a `mieru://<base64>` `ClientConfig`.
pub struct DecodedClientProfile {
    pub profile_name: String,
    pub username: String,
    pub password: String,
    pub host: String,
    pub port_bindings: Vec<MieruPortBinding>,
    pub mtu: u16,
    pub multiplexing: MieruMultiplexing,
    pub handshake_mode: MieruHandshakeMode,
    pub traffic_pattern: Option<String>,
}

pub fn decode_client_config_base64(payload: &str) -> Result<DecodedClientProfile, &'static str> {
    let raw = crate::options::base64_decode_flexible(payload.trim())
        .ok_or("invalid mieru:// base64 payload")?;
    let mut r = ProtoReader(&raw);
    let mut profiles = Vec::new();
    let mut active_profile = None::<String>;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => profiles.push(r.read_bytes()?),
            (2, 2) => active_profile = Some(r.read_string()?),
            _ => r.skip(wire)?,
        }
    }
    if profiles.is_empty() {
        return Err("mieru:// configuration has no client profiles");
    }
    let Some(active) = active_profile.filter(|s| !s.is_empty()) else {
        return match profiles.as_slice() {
            [only] => decode_profile(only),
            _ => Err("mieru:// configuration has multiple profiles without activeProfile"),
        };
    };
    // Unsupported options in an inactive profile do not affect the selected endpoint.
    let mut selected = None;
    for profile in profiles {
        if profile_name(profile)? == active && selected.replace(profile).is_some() {
            return Err("mieru:// activeProfile matches multiple profiles");
        }
    }
    decode_profile(selected.ok_or("mieru:// activeProfile does not match any profile")?)
}

fn profile_name(data: &[u8]) -> Result<&str, &'static str> {
    let mut r = ProtoReader(data);
    let mut name = "";
    while !r.is_empty() {
        match r.read_tag()? {
            (1, 2) => {
                name = std::str::from_utf8(r.read_bytes()?).map_err(|_| "non-UTF8 proto3 string")?
            }
            (_, wire) => r.skip(wire)?,
        }
    }
    Ok(name)
}

fn decode_profile(data: &[u8]) -> Result<DecodedClientProfile, &'static str> {
    let mut r = ProtoReader(data);
    let mut profile_name = String::new();
    let mut username = String::new();
    let mut password = String::new();
    let mut servers = Vec::new();
    let mut mtu = MIERU_DEFAULT_MTU;
    let mut multiplexing = MieruMultiplexing::Low;
    let mut handshake_mode = MieruHandshakeMode::Standard;
    let mut traffic_pattern = None;

    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => profile_name = r.read_string()?,
            (2, 2) => {
                let (u, p) = decode_user(r.read_bytes()?)?;
                username = u;
                password = p;
            }
            (3, 2) => servers.push(decode_server(r.read_bytes()?)?),
            (4, 0) => {
                let raw = r.read_varint()? as i32;
                if raw != 0 {
                    mtu = u16::try_from(raw).map_err(|_| "Mieru MTU must be in 1280..=1500")?;
                }
            }
            (5, 2) => multiplexing = decode_multiplexing(r.read_bytes()?)?,
            (6, 0) => {
                let raw = r.read_varint()? as i32;
                handshake_mode = match raw {
                    0 | 1 => MieruHandshakeMode::Standard,
                    2 => MieruHandshakeMode::NoWait,
                    _ => return Err("Mieru handshake mode is invalid"),
                };
            }
            (7, 2) => {
                let bytes = r.read_bytes()?;
                validate_traffic_pattern_bytes(bytes)?;
                if !bytes.is_empty() {
                    traffic_pattern = Some(STANDARD.encode(bytes));
                }
            }
            (8, 2) => {
                let _ = r.read_bytes()?;
                return Err("Mieru profile dialer is unsupported; use honk proxy chains instead");
            }
            _ => r.skip(wire)?,
        }
    }

    if servers.len() != 1 {
        return Err("mieru:// profile must declare exactly one server endpoint");
    }
    let (host, port_bindings) = servers.remove(0);
    Ok(DecodedClientProfile {
        profile_name,
        username,
        password,
        host,
        port_bindings,
        mtu,
        multiplexing,
        handshake_mode,
        traffic_pattern,
    })
}

fn decode_user(data: &[u8]) -> Result<(String, String), &'static str> {
    let mut r = ProtoReader(data);
    let mut name = String::new();
    let mut password = String::new();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => name = r.read_string()?,
            (2, 2) => password = r.read_string()?,
            _ => r.skip(wire)?,
        }
    }
    Ok((name, password))
}

fn decode_server(data: &[u8]) -> Result<(String, Vec<MieruPortBinding>), &'static str> {
    let mut r = ProtoReader(data);
    let mut ip_address = String::new();
    let mut domain_name = String::new();
    let mut bindings = Vec::new();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => ip_address = r.read_string()?,
            (2, 2) => domain_name = r.read_string()?,
            (3, 2) => bindings.push(decode_port_binding(r.read_bytes()?)?),
            _ => r.skip(wire)?,
        }
    }
    let host = if !domain_name.is_empty() {
        domain_name
    } else if !ip_address.is_empty() {
        if ip_address.parse::<std::net::IpAddr>().is_err() {
            return Err("Mieru server ipAddress is invalid");
        }
        ip_address
    } else {
        return Err("Mieru server requires domainName or ipAddress");
    };
    Ok((host, bindings))
}

fn decode_port_binding(data: &[u8]) -> Result<MieruPortBinding, &'static str> {
    let mut r = ProtoReader(data);
    let mut port = None::<i32>;
    let mut protocol = None::<MieruTransport>;
    let mut port_range = None::<String>;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => port = Some(r.read_varint()? as i32),
            (2, 0) => {
                protocol = Some(match r.read_varint()? as i32 {
                    1 => MieruTransport::Udp,
                    2 => MieruTransport::Tcp,
                    _ => return Err("Mieru port binding protocol must be TCP or UDP"),
                });
            }
            (3, 2) => port_range = Some(r.read_string()?),
            _ => r.skip(wire)?,
        }
    }
    let transport = protocol.ok_or("Mieru port binding protocol is missing")?;
    let (start, end) = match (
        port.filter(|&p| p != 0),
        port_range.filter(|s| !s.is_empty()),
    ) {
        (Some(_), Some(_)) => return Err("Mieru port binding cannot set both port and portRange"),
        (Some(p), None) => {
            let p = u16::try_from(p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or("Mieru port must be 1..=65535")?;
            (p, p)
        }
        (None, Some(range)) => parse_mieru_port_spec(&range)?,
        (None, None) => return Err("Mieru port binding requires port or portRange"),
    };
    Ok(MieruPortBinding {
        start,
        end,
        transport,
    })
}

fn decode_multiplexing(data: &[u8]) -> Result<MieruMultiplexing, &'static str> {
    let mut r = ProtoReader(data);
    let mut level = MieruMultiplexing::Low;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => {
                level = match r.read_varint()? as i32 {
                    0 | 2 => MieruMultiplexing::Low,
                    1 => MieruMultiplexing::Off,
                    3 => MieruMultiplexing::Middle,
                    4 => MieruMultiplexing::High,
                    _ => return Err("Mieru multiplexing level is invalid"),
                };
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(level)
}
