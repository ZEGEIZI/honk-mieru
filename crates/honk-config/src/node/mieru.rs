use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub mod proto;

pub const MIERU_DEFAULT_MTU: u16 = 1400;
pub const MIERU_MIN_MTU: u16 = 1280;
pub const MIERU_MAX_MTU: u16 = 1500;
pub const MIERU_MAX_CREDENTIAL_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MieruTransport {
    Tcp,
    Udp,
}

impl MieruTransport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

impl fmt::Display for MieruTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MieruTransport {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "TCP" => Ok(Self::Tcp),
            "UDP" => Ok(Self::Udp),
            _ => Err("Mieru transport must be TCP or UDP"),
        }
    }
}

impl Serialize for MieruTransport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MieruTransport {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MieruPortBinding {
    pub start: u16,
    pub end: u16,
    pub transport: MieruTransport,
}

impl MieruPortBinding {
    pub fn single(port: u16, transport: MieruTransport) -> Self {
        Self {
            start: port,
            end: port,
            transport,
        }
    }

    pub fn format_port_spec(self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }
}

/// Parse a Mieru port or inclusive port range (`"8964"` or `"2012-2022"`).
pub fn parse_mieru_port_spec(spec: &str) -> Result<(u16, u16), &'static str> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("Mieru port specification must not be empty");
    }
    if let Some((lo, hi)) = trimmed.split_once('-') {
        let start = lo
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or("Mieru port range start must be 1..=65535")?;
        let end = hi
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or("Mieru port range end must be 1..=65535")?;
        if start > end {
            return Err("Mieru port range start must not exceed end");
        }
        Ok((start, end))
    } else {
        let port = trimmed
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or("Mieru port must be 1..=65535")?;
        Ok((port, port))
    }
}

/// Sort and merge overlapping or adjacent port ranges per transport.
pub fn canonicalize_mieru_port_bindings(bindings: &mut Vec<MieruPortBinding>) {
    // Preserve malformed ranges for check(), even when a valid range contains them.
    if bindings.iter().any(|b| b.start == 0 || b.start > b.end) {
        return;
    }
    bindings.sort_unstable_by_key(|b| (b.transport, b.start, b.end));
    let mut merged: Vec<MieruPortBinding> = Vec::with_capacity(bindings.len());
    for b in bindings.drain(..) {
        if let Some(last) = merged.last_mut()
            && last.transport == b.transport
            && b.start <= last.end.saturating_add(1)
        {
            last.end = last.end.max(b.end);
            continue;
        }
        merged.push(b);
    }
    *bindings = merged;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MieruMultiplexing {
    Off,
    #[default]
    Low,
    Middle,
    High,
}

impl MieruMultiplexing {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "MULTIPLEXING_OFF",
            Self::Low => "MULTIPLEXING_LOW",
            Self::Middle => "MULTIPLEXING_MIDDLE",
            Self::High => "MULTIPLEXING_HIGH",
        }
    }
}

impl fmt::Display for MieruMultiplexing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MieruMultiplexing {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "MULTIPLEXING_OFF" | "OFF" => Ok(Self::Off),
            "MULTIPLEXING_DEFAULT" | "MULTIPLEXING_LOW" | "LOW" => Ok(Self::Low),
            "MULTIPLEXING_MIDDLE" | "MIDDLE" | "MEDIUM" => Ok(Self::Middle),
            "MULTIPLEXING_HIGH" | "HIGH" => Ok(Self::High),
            _ => Err("Mieru multiplexing must be MULTIPLEXING_OFF, LOW, MIDDLE, or HIGH"),
        }
    }
}

impl Serialize for MieruMultiplexing {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MieruMultiplexing {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MieruHandshakeMode {
    #[default]
    Standard,
    NoWait,
}

impl MieruHandshakeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "HANDSHAKE_STANDARD",
            Self::NoWait => "HANDSHAKE_NO_WAIT",
        }
    }
}

impl fmt::Display for MieruHandshakeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MieruHandshakeMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "HANDSHAKE_DEFAULT" | "HANDSHAKE_STANDARD" | "STANDARD" => Ok(Self::Standard),
            "HANDSHAKE_NO_WAIT" | "NO_WAIT" | "NO-WAIT" => Ok(Self::NoWait),
            _ => Err("Mieru handshake mode must be HANDSHAKE_STANDARD or HANDSHAKE_NO_WAIT"),
        }
    }
}

impl Serialize for MieruHandshakeMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MieruHandshakeMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Canonical Mieru v3 outbound configuration. Endpoint host/primary port live on `Node`.
#[derive(Clone, PartialEq, Eq)]
pub struct MieruConfig {
    pub username: Option<String>,
    pub password: Option<String>,
    pub port_bindings: Vec<MieruPortBinding>,
    pub mtu: u16,
    pub multiplexing: MieruMultiplexing,
    pub handshake_mode: MieruHandshakeMode,
    /// Base64-encoded proto3 `TrafficPattern` message.
    pub traffic_pattern: Option<String>,
    /// Optional packet capability gate (`None` allows UDP; `Some("tcp")` disables UDP).
    pub network: Option<String>,
}

impl fmt::Debug for MieruConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MieruConfig")
            .field("username", &self.username.as_ref().map(|_| "[redacted]"))
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("port_bindings", &self.port_bindings)
            .field("mtu", &self.mtu)
            .field("multiplexing", &self.multiplexing)
            .field("handshake_mode", &self.handshake_mode)
            .field("has_traffic_pattern", &self.traffic_pattern.is_some())
            .field("network", &self.network)
            .finish()
    }
}

impl Default for MieruConfig {
    fn default() -> Self {
        Self {
            username: None,
            password: None,
            port_bindings: Vec::new(),
            mtu: MIERU_DEFAULT_MTU,
            multiplexing: MieruMultiplexing::Low,
            handshake_mode: MieruHandshakeMode::Standard,
            traffic_pattern: None,
            network: None,
        }
    }
}

impl MieruConfig {
    /// Normalize port bindings, network gate, and traffic-pattern base64 before admission & `derive_id`.
    pub fn normalize(&mut self, primary_port: u16) {
        if self.port_bindings.is_empty() && primary_port != 0 {
            self.port_bindings
                .push(MieruPortBinding::single(primary_port, MieruTransport::Tcp));
        }
        canonicalize_mieru_port_bindings(&mut self.port_bindings);
        if let Some(network) = self.network.as_deref()
            && let Ok(udp) = crate::options::vocab::packet_network(network)
        {
            self.network = (udp == Some(false)).then(|| "tcp".into());
        }
        if let Some(tp) = self.traffic_pattern.take() {
            let trimmed = tp.trim();
            if !trimmed.is_empty() {
                if let Some(raw) = crate::options::base64_decode_flexible(trimmed) {
                    self.traffic_pattern = Some(STANDARD.encode(raw));
                } else {
                    self.traffic_pattern = Some(trimmed.to_owned());
                }
            }
        }
    }

    pub fn primary_port(&self) -> Option<u16> {
        self.port_bindings.first().map(|b| b.start)
    }

    /// True when the node dials a single TCP port and can therefore run over a
    /// preceding chain hop's supplied TCP stream (`dial_over`).
    pub fn is_single_tcp_port(&self) -> bool {
        if self.port_bindings.is_empty() {
            // Default/unpopulated config before endpoint assignment is single-port TCP.
            return true;
        }
        self.port_bindings.len() == 1
            && self.port_bindings[0].transport == MieruTransport::Tcp
            && self.port_bindings[0].start == self.port_bindings[0].end
    }

    pub fn udp_enabled(&self) -> bool {
        self.network.as_deref().is_none_or(|network| {
            matches!(
                crate::options::vocab::packet_network(network),
                Ok(Some(true))
            )
        })
    }

    pub fn check(&self) -> Result<(), (&'static str, &'static str)> {
        let user = self
            .username
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(("username", "Mieru requires a non-empty username"))?;
        if user.len() > MIERU_MAX_CREDENTIAL_BYTES {
            return Err(("username", "Mieru username must not exceed 64 bytes"));
        }
        let pass = self
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(("password", "Mieru requires a non-empty password"))?;
        if pass.len() > MIERU_MAX_CREDENTIAL_BYTES {
            return Err(("password", "Mieru password must not exceed 64 bytes"));
        }
        if self.port_bindings.is_empty() {
            return Err((
                "mieru_port_bindings",
                "Mieru requires at least one port binding",
            ));
        }
        for b in &self.port_bindings {
            if b.start == 0 || b.end == 0 || b.start > b.end {
                return Err((
                    "mieru_port_bindings",
                    "Mieru port bindings must have 1 <= start <= end <= 65535",
                ));
            }
        }
        if self.port_bindings.windows(2).any(|pair| {
            pair[0].transport > pair[1].transport
                || (pair[0].transport == pair[1].transport
                    && pair[1].start <= pair[0].end.saturating_add(1))
        }) {
            return Err((
                "mieru_port_bindings",
                "Mieru port bindings must be sorted and non-overlapping",
            ));
        }
        if !(MIERU_MIN_MTU..=MIERU_MAX_MTU).contains(&self.mtu) {
            return Err(("mieru_mtu", "Mieru MTU must be in 1280..=1500"));
        }
        if self.network.as_deref().is_some_and(|network| {
            !matches!(crate::options::vocab::packet_network(network), Ok(Some(_)))
        }) {
            return Err((
                "network",
                "Mieru packet network must contain only tcp or udp tokens",
            ));
        }
        if let Some(tp) = self.traffic_pattern.as_deref() {
            proto::validate_traffic_pattern_base64(tp)
                .map_err(|msg| ("mieru_traffic_pattern", msg))?;
        }
        Ok(())
    }

    pub(crate) fn identity_fingerprint(&self) -> String {
        // MTU tunes underlay packet size without altering the logical dial identity
        // (matching WireGuard/QUIC); changing MTU still replaces the runtime via `semantic_eq`.
        serde_json::to_string(&(
            &self.port_bindings,
            self.multiplexing.as_str(),
            self.handshake_mode.as_str(),
            self.traffic_pattern.as_deref(),
            self.udp_enabled(),
        ))
        .expect("Mieru identity serializes")
    }
}
