//! sing-box / `enfein/mbox` `"type": "mieru"` outbound entry parser.

use std::str::FromStr;

use honk_config::node::{
    MIERU_DEFAULT_MTU, MieruConfig, MieruHandshakeMode, MieruMultiplexing, MieruPortBinding,
    MieruTransport, OutboundConfig, parse_mieru_port_spec,
};
use serde_yaml::{Mapping, Value};

use super::{
    EntryIssue, NodeResult, coalesce_equal, read_network, reject_active_key, reject_enabled,
    take_optional_credential, take_optional_string, take_text,
};
use crate::subscription::clash::{fields, mieru as clash_mieru};
use crate::subscription::physical_draft;

pub(super) fn parse(
    mut s: Mapping,
    name: String,
    server: Option<String>,
    server_port: Option<u16>,
) -> NodeResult {
    reject_enabled(&mut s, "tls", "sing-box Mieru TLS is unsupported")?;
    reject_enabled(
        &mut s,
        "multiplex",
        "sing-box Mieru multiplex object is unsupported; use multiplexing string",
    )?;
    reject_enabled(
        &mut s,
        "udp_over_tcp",
        "sing-box Mieru udp_over_tcp is unsupported",
    )?;
    for (key, why) in [
        (
            "transport_opts",
            "sing-box Mieru transport_opts is unsupported",
        ),
        ("plugin", "sing-box Mieru plugins are unsupported"),
        ("plugin_opts", "sing-box Mieru plugins are unsupported"),
    ] {
        reject_active_key(&mut s, key, why)?;
    }

    let parse = || -> Result<_, &'static str> {
        let server = server
            .filter(|v| !v.trim().is_empty())
            .ok_or("sing-box Mieru server is missing")?;
        let username = take_optional_credential(&mut s, "username")?
            .filter(|v| !v.is_empty())
            .ok_or("sing-box Mieru username is missing")?;
        let password = take_optional_credential(&mut s, "password")?
            .filter(|v| !v.is_empty())
            .ok_or("sing-box Mieru password is missing")?;

        let explicit_bindings = s
            .remove("port_bindings")
            .filter(|v| !matches!(v, Value::Null))
            .map(|v| clash_mieru::parse_port_bindings_array(&v))
            .transpose()?;

        let port_range = coalesce_equal(
            ["server_port_range", "port_range"].into_iter().map(|key| {
                take_optional_string(&mut s, key)?
                    .filter(|v| !v.trim().is_empty())
                    .as_deref()
                    .map(parse_mieru_port_spec)
                    .transpose()
            }),
            "conflicting Mieru port ranges",
        )?;
        let transport_text = take_text(&mut s, "transport")?;

        let port_bindings = if let Some(bindings) = explicit_bindings {
            if server_port.is_some() || port_range.is_some() {
                return Err(
                    "sing-box Mieru cannot combine port_bindings with server_port or server_port_range",
                );
            }
            bindings
        } else {
            let transport = match transport_text.as_deref() {
                Some(text) => MieruTransport::from_str(text)?,
                None => MieruTransport::Tcp,
            };
            let (start, end) = match (server_port, port_range) {
                (Some(_), Some(_)) => {
                    return Err("sing-box Mieru cannot set both server_port and server_port_range");
                }
                (Some(p), None) => (p, p),
                (None, Some(range)) => range,
                (None, None) => {
                    return Err(
                        "sing-box Mieru requires server_port, server_port_range, or port_bindings",
                    );
                }
            };
            vec![MieruPortBinding {
                start,
                end,
                transport,
            }]
        };

        let mtu = s
            .remove("mtu")
            .filter(|v| !matches!(v, Value::Null))
            .map(|v| fields::u64_value(&v))
            .transpose()?
            .map(|n| u16::try_from(n).map_err(|_| "Mieru MTU must fit in 16 bits"))
            .transpose()?
            .unwrap_or(MIERU_DEFAULT_MTU);

        let multiplexing = match take_text(&mut s, "multiplexing")?.as_deref() {
            Some(text) => MieruMultiplexing::from_str(text)?,
            None => MieruMultiplexing::Low,
        };
        let handshake_mode = match take_text(&mut s, "handshake_mode")?.as_deref() {
            Some(text) => MieruHandshakeMode::from_str(text)?,
            None => MieruHandshakeMode::Standard,
        };
        let traffic_pattern =
            take_optional_string(&mut s, "traffic_pattern")?.filter(|v| !v.trim().is_empty());
        let network = read_network(&mut s)?;

        let primary_port = port_bindings
            .first()
            .map(|b| b.start)
            .ok_or("sing-box Mieru requires at least one port binding")?;

        let mut config = MieruConfig {
            username: Some(username),
            password: Some(password),
            port_bindings,
            mtu,
            multiplexing,
            handshake_mode,
            traffic_pattern,
            network: (network == Some(false)).then(|| "tcp".into()),
        };
        config.normalize(primary_port);
        Ok(physical_draft(
            name,
            server,
            primary_port,
            OutboundConfig::Mieru(config),
        ))
    };

    parse().map_err(EntryIssue::Admission)
}
