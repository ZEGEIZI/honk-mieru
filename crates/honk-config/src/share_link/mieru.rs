//! Mieru share-link parsers (`mierus://` simple and `mieru://<base64>` full)
//! and canonical `mierus://` encoder mirroring `enfein/mieru/v3/pkg/appctl/url.go`.

use std::str::FromStr;

use crate::ConfigError;
use crate::diagnostic::SourceRef;
use crate::error::DetailedConfigError;
use crate::node::mieru::proto::decode_client_config_base64;
use crate::node::{
    MIERU_DEFAULT_MTU, MieruConfig, MieruHandshakeMode, MieruMultiplexing, MieruPortBinding,
    MieruTransport, Node, OutboundConfig, parse_mieru_port_spec,
};

use super::options::query_error;

/// Parse an official `mierus://user:pass@host?profile=...&port=...&protocol=...[#remark]` link.
pub(super) fn parse_simple(
    url: &url::Url,
    source: &SourceRef,
) -> Result<Node, DetailedConfigError> {
    let invalid = |field, message| query_error(source, &[field], "invalid-config-value", message);

    let raw_username = (!url.username().is_empty()).then(|| url.username());
    let username = super::percent_decode_credential(raw_username, source)?
        .ok_or_else(|| invalid("username", "Mieru link requires a username"))?;
    let password = super::percent_decode_credential(url.password(), source)?
        .filter(|p| !p.is_empty())
        .ok_or_else(|| invalid("password", "Mieru link requires a password"))?;
    let host = url
        .host_str()
        .map(crate::node::unbracket_ipv6)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| invalid("host", "Mieru link requires a server host"))?
        .to_owned();

    let mut profile_name = None::<String>;
    let mut ports = Vec::<String>::new();
    let mut protocols = Vec::<String>::new();
    let mut mtu = MIERU_DEFAULT_MTU;
    let mut mtu_seen = false;
    let mut multiplexing = MieruMultiplexing::Low;
    let mut mux_seen = false;
    let mut handshake_mode = MieruHandshakeMode::Standard;
    let mut hs_seen = false;
    let mut traffic_pattern = None::<String>;

    for segment in url
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
    {
        let (raw_key, raw_val) = segment.split_once('=').unwrap_or((segment, ""));
        let key = String::from_utf8(super::decode_uri_bytes(raw_key, true))
            .map_err(|_| invalid("protocol", "Mieru query key must be valid UTF-8"))?;
        let decode_form = || {
            String::from_utf8(super::decode_uri_bytes(raw_val, true))
                .map_err(|_| invalid("protocol", "Mieru query value must be valid UTF-8"))
        };
        match key.as_str() {
            "profile" => {
                let value = decode_form()?;
                if profile_name.is_some() {
                    return Err(invalid(
                        "name",
                        "Mieru link profile must appear at most once",
                    ));
                }
                if value.trim().is_empty() {
                    return Err(invalid("name", "Mieru link profile must not be empty"));
                }
                profile_name = Some(value);
            }
            "port" => ports.push(decode_form()?),
            "protocol" => protocols.push(decode_form()?),
            "mtu" => {
                if mtu_seen {
                    return Err(invalid("mieru_mtu", "duplicate Mieru mtu parameter"));
                }
                mtu_seen = true;
                let value = decode_form()?;
                mtu = value
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| invalid("mieru_mtu", "Mieru MTU must be an unsigned integer"))?;
            }
            "multiplexing" => {
                if mux_seen {
                    return Err(invalid(
                        "mieru_multiplexing",
                        "duplicate Mieru multiplexing parameter",
                    ));
                }
                mux_seen = true;
                let value = decode_form()?;
                multiplexing = MieruMultiplexing::from_str(&value)
                    .map_err(|msg| invalid("mieru_multiplexing", msg))?;
            }
            "handshake-mode" | "handshake_mode" => {
                if hs_seen {
                    return Err(invalid(
                        "mieru_handshake_mode",
                        "duplicate Mieru handshake-mode parameter",
                    ));
                }
                hs_seen = true;
                let value = decode_form()?;
                handshake_mode = MieruHandshakeMode::from_str(&value)
                    .map_err(|msg| invalid("mieru_handshake_mode", msg))?;
            }
            "traffic-pattern" | "traffic_pattern" => {
                if traffic_pattern.is_some() {
                    return Err(invalid(
                        "mieru_traffic_pattern",
                        "duplicate Mieru traffic-pattern parameter",
                    ));
                }
                // Preserve literal '+' inside base64 payloads.
                let value =
                    String::from_utf8(super::percent_decode_bytes(raw_val)).map_err(|_| {
                        invalid(
                            "mieru_traffic_pattern",
                            "Mieru traffic-pattern must be UTF-8",
                        )
                    })?;
                if !value.trim().is_empty() {
                    traffic_pattern = Some(value);
                }
            }
            "remark" => {
                if profile_name.is_none() {
                    let value = decode_form()?;
                    if !value.is_empty() {
                        profile_name = Some(value);
                    }
                }
            }
            _ => {
                return Err(invalid(
                    "protocol",
                    "unsupported query parameter in Mieru share link",
                ));
            }
        }
    }

    if ports.len() != protocols.len() {
        return Err(invalid(
            "mieru_port_bindings",
            "Mieru link must have an equal number of port and protocol parameters",
        ));
    }
    let mut port_bindings = Vec::with_capacity(ports.len());
    for (port_str, proto_str) in ports.iter().zip(protocols.iter()) {
        let (start, end) =
            parse_mieru_port_spec(port_str).map_err(|msg| invalid("mieru_port_bindings", msg))?;
        let transport =
            MieruTransport::from_str(proto_str).map_err(|msg| invalid("mieru_transport", msg))?;
        port_bindings.push(MieruPortBinding {
            start,
            end,
            transport,
        });
    }
    if port_bindings.is_empty()
        && let Some(authority_port) = url.port().filter(|&p| p != 0)
    {
        port_bindings.push(MieruPortBinding::single(
            authority_port,
            MieruTransport::Tcp,
        ));
    }
    if port_bindings.is_empty() {
        return Err(invalid(
            "mieru_port_bindings",
            "Mieru link requires at least one port and protocol binding",
        ));
    }

    let mut config = MieruConfig {
        username: Some(username),
        password: Some(password),
        port_bindings,
        mtu,
        multiplexing,
        handshake_mode,
        traffic_pattern,
        network: None,
    };
    config.normalize(0);
    let primary_port = config.primary_port().unwrap_or(0);
    let name = url
        .fragment()
        .map(super::percent_decode_str)
        .filter(|n| !n.is_empty())
        .or(profile_name)
        .unwrap_or_else(|| format!("mierus-{host}"));
    let address = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{primary_port}")
    } else {
        format!("{host}:{primary_port}")
    };

    Ok(Node {
        name,
        address,
        host,
        port: primary_port,
        outbound: OutboundConfig::Mieru(config),
        ..Default::default()
    })
}

/// Parse an official `mieru://<base64-protobuf>[#remark]` full configuration link.
pub(super) fn parse_full(payload: &str, source: &SourceRef) -> Result<Node, DetailedConfigError> {
    let invalid = |field, message| query_error(source, &[field], "invalid-config-value", message);
    let (body, fragment) = match payload.split_once('#') {
        Some((b, f)) => (
            b,
            Some(super::percent_decode_str(f)).filter(|s| !s.is_empty()),
        ),
        None => (payload, None),
    };
    let decoded = decode_client_config_base64(body).map_err(|msg| invalid("protocol", msg))?;
    let mut config = MieruConfig {
        username: (!decoded.username.is_empty()).then_some(decoded.username),
        password: (!decoded.password.is_empty()).then_some(decoded.password),
        port_bindings: decoded.port_bindings,
        mtu: decoded.mtu,
        multiplexing: decoded.multiplexing,
        handshake_mode: decoded.handshake_mode,
        traffic_pattern: decoded.traffic_pattern,
        network: None,
    };
    config.normalize(0);
    let primary_port = config.primary_port().unwrap_or(0);
    let host = decoded.host;
    let name = fragment
        .or_else(|| (!decoded.profile_name.is_empty()).then_some(decoded.profile_name))
        .unwrap_or_else(|| format!("mieru-{host}"));
    let address = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{primary_port}")
    } else {
        format!("{host}:{primary_port}")
    };

    Ok(Node {
        name,
        address,
        host,
        port: primary_port,
        outbound: OutboundConfig::Mieru(config),
        ..Default::default()
    })
}

/// Encode a canonical `mierus://` share link for `Node::to_share_link`.
pub(super) fn encode(node: &Node, config: &MieruConfig) -> Result<String, ConfigError> {
    let unsupported =
        || ConfigError::Serialization("node cannot be represented by a share link".into());
    if !config.udp_enabled() {
        // `mierus://` has no parameter to express UDP-disabled; refuse lossy export.
        return Err(unsupported());
    }
    let username = config
        .username
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(unsupported)?;
    let password = config
        .password
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(unsupported)?;
    if config.port_bindings.is_empty() {
        return Err(unsupported());
    }

    let mut out = String::from("mierus://");
    encode_component(&mut out, username);
    out.push(':');
    encode_component(&mut out, password);
    out.push('@');
    let host = crate::node::unbracket_ipv6(node.host());
    if host.contains(':') {
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| unsupported())?;
        out.push('[');
        out.push_str(host);
        out.push(']');
    } else {
        if host.is_empty()
            || host.contains(['/', '?', '#', '@', '\\', '[', ']'])
            || host.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(unsupported());
        }
        out.push_str(host);
    }

    let profile = if node.name.trim().is_empty() {
        "default"
    } else {
        node.name.as_str()
    };
    out.push_str("?profile=");
    encode_component(&mut out, profile);
    if config.mtu != MIERU_DEFAULT_MTU {
        out.push_str("&mtu=");
        out.push_str(&config.mtu.to_string());
    }
    out.push_str("&multiplexing=");
    out.push_str(config.multiplexing.as_str());
    out.push_str("&handshake-mode=");
    out.push_str(config.handshake_mode.as_str());
    if let Some(tp) = config.traffic_pattern.as_deref() {
        out.push_str("&traffic-pattern=");
        encode_component(&mut out, tp);
    }
    for b in &config.port_bindings {
        out.push_str("&port=");
        out.push_str(&b.format_port_spec());
        out.push_str("&protocol=");
        out.push_str(b.transport.as_str());
    }
    if !node.name.is_empty() {
        out.push('#');
        encode_component(&mut out, &node.name);
    }
    Ok(out)
}

fn encode_component(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
}
