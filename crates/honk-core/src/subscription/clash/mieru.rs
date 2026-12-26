//! Mihomo / Clash Meta `type: mieru` proxy entry parser.

use std::str::FromStr;

use honk_config::node::{
    MIERU_DEFAULT_MTU, MieruConfig, MieruHandshakeMode, MieruMultiplexing, MieruPortBinding,
    MieruTransport, NodeDraft, OutboundConfig, parse_mieru_port_spec,
};
use honk_config::options::vocab::{coalesce_equal, packet_network};
use serde_yaml::{Mapping, Value};

use super::super::yaml_value;
use super::fields;

pub(in crate::subscription) fn parse_port_bindings_array(
    value: &Value,
) -> Result<Vec<MieruPortBinding>, &'static str> {
    let Value::Sequence(items) = value else {
        return Err("Mieru port bindings must be an array");
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(map) = item.as_mapping() else {
            return Err("Mieru port binding entry must be an object");
        };
        let port = fields::u64_alias(map, &["port"])?
            .map(|p| {
                u16::try_from(p)
                    .ok()
                    .filter(|&v| v != 0)
                    .ok_or("Mieru port must be 1..=65535")
            })
            .transpose()?;
        let range = fields::text_alias(map, &["port-range", "port_range", "portRange"])?
            .filter(|s| !s.trim().is_empty());
        let proto_text = fields::text_alias(map, &["protocol", "transport"])?
            .ok_or("Mieru port binding requires protocol or transport")?;
        let transport = MieruTransport::from_str(&proto_text)?;
        let (start, end) = match (port, range) {
            (Some(_), Some(_)) => {
                return Err("Mieru port binding cannot set both port and port-range");
            }
            (Some(p), None) => (p, p),
            (None, Some(r)) => parse_mieru_port_spec(&r)?,
            (None, None) => return Err("Mieru port binding requires port or port-range"),
        };
        out.push(MieruPortBinding {
            start,
            end,
            transport,
        });
    }
    honk_config::node::canonicalize_mieru_port_bindings(&mut out);
    Ok(out)
}

pub(super) fn parse(mapping: &Mapping) -> Result<NodeDraft, &'static str> {
    if super::has_active_for_key(mapping, &["ech-opts", "reality-opts"])
        || super::has_active(mapping, super::QUIC_DISABLE_MTU_KEYS)
    {
        return Err("Mieru does not support TLS, ECH, REALITY, or QUIC settings");
    }
    super::reject_active_unless(
        mapping,
        &[
            "dialer-proxy",
            "dialer_proxy",
            "plugin",
            "plugin-opts",
            "plugin_opts",
            "tls",
            "servername",
            "server-name",
            "sni",
            "alpn",
            "skip-cert-verify",
            "skip_cert_verify",
            "insecure",
            "pin-sha256",
            "pin_sha256",
            "fingerprint",
            "ws-opts",
            "ws-path",
            "ws-host",
            "ws-headers",
            "grpc-opts",
            "grpc-service",
            "xhttp-opts",
            "mux",
            "smux",
            "multiplex",
            "udp-over-tcp",
            "udp_over_tcp",
        ],
        false,
        "Mieru does not support TLS, stream wrappers, plugins, or chaining",
    )?;

    let server = fields::text_alias(mapping, &["server"])?
        .filter(|s| !s.trim().is_empty())
        .ok_or("Mieru server is missing")?;
    let username = fields::text_alias(mapping, &["username"])?
        .filter(|s| !s.is_empty())
        .ok_or("Mieru username is missing")?;
    let password = fields::text_alias(mapping, &["password"])?
        .filter(|s| !s.is_empty())
        .ok_or("Mieru password is missing")?;

    let explicit_bindings = coalesce_equal(
        ["port-bindings", "port_bindings"].into_iter().map(|key| {
            yaml_value(mapping, key)
                .filter(|v| !matches!(v, Value::Null))
                .map(parse_port_bindings_array)
                .transpose()
        }),
        "conflicting Mieru port bindings",
    )?;

    let single_port = fields::u64_alias(mapping, &["port"])?
        .map(|p| {
            u16::try_from(p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or("Mieru port must be 1..=65535")
        })
        .transpose()?;
    let port_range = fields::text_alias(mapping, &["port-range", "port_range"])?
        .filter(|s| !s.trim().is_empty());
    let transport_text = fields::text_alias(mapping, &["transport", "protocol"])?;

    let port_bindings = if let Some(bindings) = explicit_bindings {
        if single_port.is_some() || port_range.is_some() {
            return Err("Mieru cannot combine port-bindings with port or port-range");
        }
        bindings
    } else {
        let transport = match transport_text.as_deref() {
            Some(text) => MieruTransport::from_str(text)?,
            None => MieruTransport::Tcp,
        };
        let (start, end) = match (single_port, port_range) {
            (Some(_), Some(_)) => return Err("Mieru cannot set both port and port-range"),
            (Some(p), None) => (p, p),
            (None, Some(r)) => parse_mieru_port_spec(&r)?,
            (None, None) => return Err("Mieru requires port, port-range, or port-bindings"),
        };
        vec![MieruPortBinding {
            start,
            end,
            transport,
        }]
    };

    let mtu = fields::u64_alias(mapping, &["mtu"])?
        .map(|m| u16::try_from(m).map_err(|_| "Mieru MTU must fit in 16 bits"))
        .transpose()?
        .unwrap_or(MIERU_DEFAULT_MTU);

    let multiplexing = match fields::text_alias(mapping, &["multiplexing"])?.as_deref() {
        Some(text) => MieruMultiplexing::from_str(text)?,
        None => MieruMultiplexing::Low,
    };
    let handshake_mode =
        match fields::text_alias(mapping, &["handshake-mode", "handshake_mode"])?.as_deref() {
            Some(text) => MieruHandshakeMode::from_str(text)?,
            None => MieruHandshakeMode::Standard,
        };
    let traffic_pattern = fields::text_alias(mapping, &["traffic-pattern", "traffic_pattern"])?
        .filter(|s| !s.trim().is_empty());

    let network = fields::text_alias(mapping, &["network"])?;
    let network_udp = network
        .as_deref()
        .map(packet_network)
        .transpose()?
        .flatten();
    let udp = coalesce_equal(
        [Ok(network_udp), fields::bool_alias(mapping, &["udp"])],
        "Mieru network conflicts with udp",
    )?;

    let primary_port = port_bindings
        .first()
        .map(|b| b.start)
        .ok_or("Mieru requires at least one port binding")?;

    let mut config = MieruConfig {
        username: Some(username),
        password: Some(password),
        port_bindings,
        mtu,
        multiplexing,
        handshake_mode,
        traffic_pattern,
        network: (udp == Some(false)).then(|| "tcp".into()),
    };
    config.normalize(primary_port);

    let name = fields::optional_text_alias(mapping, &["name"])
        .or_else(|reason| {
            config.check().map_err(|(_, why)| why)?;
            Err(reason)
        })?
        .unwrap_or_default();

    Ok(super::super::physical_draft(
        name,
        server,
        primary_port,
        OutboundConfig::Mieru(config),
    ))
}
