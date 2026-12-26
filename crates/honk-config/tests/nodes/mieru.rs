use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use honk_config::node::{
    MieruHandshakeMode, MieruMultiplexing, MieruPortBinding, MieruTransport, Node,
};
use honk_config::parser::parse_dae_config;
use honk_config::types::NodeProtocol;
use serde_json::json;

fn push_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_len_field(buf: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    push_varint(buf, ((field as u64) << 3) | 2);
    push_varint(buf, bytes.len() as u64);
    buf.extend_from_slice(bytes);
}

fn push_varint_field(buf: &mut Vec<u8>, field: u32, val: u64) {
    push_varint(buf, (field as u64) << 3);
    push_varint(buf, val);
}

/// Build a proto3 TrafficPattern with `seed=42`, `nonce.type=PRINTABLE_SUBSET`,
/// `padding.minLen=16,maxLen=64`, and `lowEntropy.mode=LOW_ENTROPY_MODE_32`
/// whose base64 contains `+` or `/` when encoded (verified in test).
fn sample_traffic_pattern_bytes() -> Vec<u8> {
    let mut nonce = Vec::new();
    push_varint_field(&mut nonce, 1, 2); // NONCE_TYPE_PRINTABLE_SUBSET
    push_varint_field(&mut nonce, 2, 1); // applyToAllUDPPacket = true
    push_varint_field(&mut nonce, 3, 4); // minLen = 4
    push_varint_field(&mut nonce, 4, 12); // maxLen = 12

    let mut padding = Vec::new();
    push_varint_field(&mut padding, 1, 1); // enable = true
    push_varint_field(&mut padding, 2, 16); // minLen = 16
    push_varint_field(&mut padding, 3, 64); // maxLen = 64
    push_varint_field(&mut padding, 4, 255); // probability = 255

    let mut low_entropy = Vec::new();
    push_varint_field(&mut low_entropy, 1, 1); // LOW_ENTROPY_MODE_32
    push_varint_field(&mut low_entropy, 2, 16); // maskRotation = 16 (left 1)

    let mut tp = Vec::new();
    push_varint_field(&mut tp, 1, 0x3f_fb); // seed chosen so base64 includes '+' / '/'
    push_len_field(&mut tp, 4, &nonce);
    push_len_field(&mut tp, 5, &padding);
    push_len_field(&mut tp, 6, &low_entropy);
    tp
}

#[allow(clippy::too_many_arguments)]
fn encode_pb_profile(
    name: &str,
    user: &str,
    pass: &str,
    host: &str,
    bindings: &[(Option<u16>, Option<&str>, u64)],
    mtu: Option<u64>,
    mux: Option<u64>,
    handshake: Option<u64>,
    traffic_pattern: Option<&[u8]>,
    extra_server: bool,
    with_dialer: bool,
) -> Vec<u8> {
    let mut user_msg = Vec::new();
    if !user.is_empty() {
        push_len_field(&mut user_msg, 1, user.as_bytes());
    }
    if !pass.is_empty() {
        push_len_field(&mut user_msg, 2, pass.as_bytes());
    }

    let mut server_msg = Vec::new();
    if host.parse::<std::net::IpAddr>().is_ok() {
        push_len_field(&mut server_msg, 1, host.as_bytes());
    } else if !host.is_empty() {
        push_len_field(&mut server_msg, 2, host.as_bytes());
    }
    for &(port, range, proto) in bindings {
        let mut pb = Vec::new();
        if let Some(p) = port {
            push_varint_field(&mut pb, 1, p as u64);
        }
        push_varint_field(&mut pb, 2, proto);
        if let Some(r) = range {
            push_len_field(&mut pb, 3, r.as_bytes());
        }
        push_len_field(&mut server_msg, 3, &pb);
    }

    let mut profile = Vec::new();
    if !name.is_empty() {
        push_len_field(&mut profile, 1, name.as_bytes());
    }
    push_len_field(&mut profile, 2, &user_msg);
    push_len_field(&mut profile, 3, &server_msg);
    if extra_server {
        push_len_field(&mut profile, 3, &server_msg);
    }
    if let Some(m) = mtu {
        push_varint_field(&mut profile, 4, m);
    }
    if let Some(level) = mux {
        let mut mux_msg = Vec::new();
        push_varint_field(&mut mux_msg, 1, level);
        push_len_field(&mut profile, 5, &mux_msg);
    }
    if let Some(hs) = handshake {
        push_varint_field(&mut profile, 6, hs);
    }
    if let Some(tp) = traffic_pattern {
        push_len_field(&mut profile, 7, tp);
    }
    if with_dialer {
        let mut dialer = Vec::new();
        push_len_field(&mut dialer, 1, b"127.0.0.1:1080");
        push_len_field(&mut profile, 8, &dialer);
    }
    profile
}

#[test]
fn mierus_simple_link_parses_single_range_multi_ipv6_and_roundtrips() {
    let tp_raw = sample_traffic_pattern_bytes();
    let tp_b64 = STANDARD.encode(&tp_raw);
    assert!(
        tp_b64.contains('+') || tp_b64.contains('/'),
        "test fixture should exercise literal '+'/'/' in query: {tp_b64}"
    );

    let link = format!(
        "mierus://alice%3A1:p%40ss%2Bword@[2001:db8::1]?profile=edge&mtu=1360\
         &multiplexing=MULTIPLEXING_HIGH&handshake-mode=HANDSHAKE_NO_WAIT\
         &traffic-pattern={tp_b64}\
         &port=9010-9020&protocol=UDP&port=8443&protocol=TCP&port=9000-9012&protocol=UDP#edge-v6"
    );
    let node = Node::from_share_link(&link).unwrap();
    assert_eq!(node.protocol(), NodeProtocol::Mieru);
    assert_eq!(node.name, "edge-v6");
    assert_eq!(node.host, "2001:db8::1");
    assert_eq!(node.port, 8443);
    assert_eq!(node.address, "[2001:db8::1]:8443");

    let cfg = node.mieru().unwrap();
    assert_eq!(cfg.username.as_deref(), Some("alice:1"));
    assert_eq!(cfg.password.as_deref(), Some("p@ss+word"));
    assert_eq!(cfg.mtu, 1360);
    assert_eq!(cfg.multiplexing, MieruMultiplexing::High);
    assert_eq!(cfg.handshake_mode, MieruHandshakeMode::NoWait);
    assert_eq!(cfg.traffic_pattern.as_deref(), Some(tp_b64.as_str()));
    // Sorted & merged: TCP 8443, then UDP 9000-9020.
    assert_eq!(
        cfg.port_bindings,
        vec![
            MieruPortBinding::single(8443, MieruTransport::Tcp),
            MieruPortBinding {
                start: 9000,
                end: 9020,
                transport: MieruTransport::Udp,
            },
        ]
    );

    // Canonical export round-trip preserves exact fields & identity.
    let exported = node.to_share_link().unwrap();
    assert!(exported.starts_with("mierus://"));
    let reparsed = Node::from_share_link(&exported).unwrap();
    assert_eq!(reparsed.id, node.id);
    assert_eq!(reparsed.name, node.name);
    assert_eq!(reparsed.outbound, node.outbound);
}

#[test]
fn mierus_rejects_malformed_links() {
    let long_cred = "a".repeat(65);
    let cases = [
        // Missing password
        "mierus://alice@example.com?port=8964&protocol=TCP".to_string(),
        // Missing username
        "mierus://:secret@example.com?port=8964&protocol=TCP".to_string(),
        // Mismatched port/protocol counts
        "mierus://alice:secret@example.com?port=8964&port=8965&protocol=TCP".to_string(),
        // Missing port bindings
        "mierus://alice:secret@example.com?profile=no-ports".to_string(),
        // Reversed range
        "mierus://alice:secret@example.com?port=2022-2012&protocol=UDP".to_string(),
        // Zero port
        "mierus://alice:secret@example.com?port=0&protocol=TCP".to_string(),
        // Invalid transport
        "mierus://alice:secret@example.com?port=8964&protocol=QUIC".to_string(),
        // MTU out of range
        "mierus://alice:secret@example.com?port=8964&protocol=TCP&mtu=1279".to_string(),
        "mierus://alice:secret@example.com?port=8964&protocol=TCP&mtu=1501".to_string(),
        // Unknown multiplexing / handshake
        "mierus://alice:secret@example.com?port=8964&protocol=TCP&multiplexing=ULTRA".to_string(),
        "mierus://alice:secret@example.com?port=8964&protocol=TCP&handshake-mode=FAST".to_string(),
        // Invalid traffic-pattern base64
        "mierus://alice:secret@example.com?port=8964&protocol=TCP&traffic-pattern=***not-b64***"
            .to_string(),
        // Unknown query parameter
        "mierus://alice:secret@example.com?port=8964&protocol=TCP&foo=bar".to_string(),
        // Credential exceeding 64 bytes
        format!("mierus://{long_cred}:secret@example.com?port=8964&protocol=TCP"),
        format!("mierus://alice:{long_cred}@example.com?port=8964&protocol=TCP"),
    ];
    for link in cases {
        assert!(
            Node::from_share_link(&link).is_err(),
            "expected malformed link to fail: {link}"
        );
    }
}

#[test]
fn mieru_full_protobuf_link_decodes_active_profile_and_rejects_unsupported() {
    let tp_raw = sample_traffic_pattern_bytes();
    let p_other = encode_pb_profile(
        "backup",
        "bob",
        "other",
        "backup.example.com",
        &[(Some(443), None, 2)], // 2 = TCP
        None,
        None,
        None,
        None,
        false,
        false,
    );
    let p_active = encode_pb_profile(
        "primary",
        "alice",
        "secret",
        "edge.example.com",
        &[(Some(8964), None, 2), (None, Some("2012-2022"), 1)], // 2 = TCP, 1 = UDP
        Some(1380),
        Some(3), // MULTIPLEXING_MIDDLE
        Some(2), // HANDSHAKE_NO_WAIT
        Some(&tp_raw),
        false,
        false,
    );

    let mut cfg = Vec::new();
    push_len_field(&mut cfg, 1, &p_other);
    push_len_field(&mut cfg, 1, &p_active);
    push_len_field(&mut cfg, 2, b"primary");

    let link = format!("mieru://{}", URL_SAFE_NO_PAD.encode(&cfg));
    let node = Node::from_share_link(&link).unwrap();
    assert_eq!(node.protocol(), NodeProtocol::Mieru);
    assert_eq!(node.name, "primary");
    assert_eq!(node.host, "edge.example.com");
    assert_eq!(node.port, 8964);
    let m = node.mieru().unwrap();
    assert_eq!(m.username.as_deref(), Some("alice"));
    assert_eq!(m.password.as_deref(), Some("secret"));
    assert_eq!(m.mtu, 1380);
    assert_eq!(m.multiplexing, MieruMultiplexing::Middle);
    assert_eq!(m.handshake_mode, MieruHandshakeMode::NoWait);
    assert_eq!(
        m.traffic_pattern.as_deref(),
        Some(STANDARD.encode(&tp_raw).as_str())
    );
    assert_eq!(
        m.port_bindings,
        vec![
            MieruPortBinding::single(8964, MieruTransport::Tcp),
            MieruPortBinding {
                start: 2012,
                end: 2022,
                transport: MieruTransport::Udp,
            },
        ]
    );

    // Same configuration via mierus:// yields the exact same identity!
    let simple = format!(
        "mierus://alice:secret@edge.example.com?profile=other-name&mtu=1400\
         &multiplexing=MULTIPLEXING_MIDDLE&handshake-mode=HANDSHAKE_NO_WAIT\
         &traffic-pattern={}&port=2012-2022&protocol=UDP&port=8964&protocol=TCP",
        STANDARD.encode(&tp_raw)
    );
    let from_simple = Node::from_share_link(&simple).unwrap();
    assert_eq!(from_simple.id, node.id);

    // Multi-server profile is rejected.
    let multi_srv = encode_pb_profile(
        "multi",
        "alice",
        "secret",
        "edge.example.com",
        &[(Some(8964), None, 1)],
        None,
        None,
        None,
        None,
        true,
        false,
    );
    let mut cfg_multi = Vec::new();
    push_len_field(&mut cfg_multi, 1, &multi_srv);
    assert!(Node::from_share_link(&format!("mieru://{}", STANDARD.encode(&cfg_multi))).is_err());

    // Dialer/detour in profile is rejected.
    let with_dialer = encode_pb_profile(
        "chained",
        "alice",
        "secret",
        "edge.example.com",
        &[(Some(8964), None, 1)],
        None,
        None,
        None,
        None,
        false,
        true,
    );
    let mut cfg_dialer = Vec::new();
    push_len_field(&mut cfg_dialer, 1, &with_dialer);
    assert!(Node::from_share_link(&format!("mieru://{}", STANDARD.encode(&cfg_dialer))).is_err());
}

#[test]
fn flat_json_yaml_toml_and_dae_share_one_canonical_model() {
    let from_link = Node::from_share_link(
        "mierus://alice:secret@node.example.com?profile=m1&mtu=1360&multiplexing=MULTIPLEXING_MIDDLE&handshake-mode=HANDSHAKE_NO_WAIT&port=2012-2022&protocol=UDP#m1",
    )
    .unwrap();

    // Shorthand flat JSON (`mieru_port_range` + `mieru_transport`)
    let json_val = json!({
        "name": "m1",
        "protocol": "mieru",
        "host": "node.example.com",
        "address": "node.example.com:2012",
        "port": 2012,
        "username": "alice",
        "password": "secret",
        "mieru_transport": "UDP",
        "mieru_port_range": "2012-2022",
        "mieru_mtu": 1360,
        "mieru_multiplexing": "MULTIPLEXING_MIDDLE",
        "mieru_handshake_mode": "HANDSHAKE_NO_WAIT",
    });
    let from_json: Node = serde_json::from_value(json_val).unwrap();
    assert_eq!(from_json.outbound, from_link.outbound);
    assert_eq!(from_json.derive_id(), from_link.id);

    // JSON -> YAML -> TOML round-trips preserve outbound & identity.
    let serialized_json = serde_json::to_string(&from_link).unwrap();
    let round_json: Node = serde_json::from_str(&serialized_json).unwrap();
    assert_eq!(round_json.outbound, from_link.outbound);
    assert_eq!(round_json.derive_id(), from_link.id);

    let serialized_yaml = serde_yaml::to_string(&from_link).unwrap();
    let round_yaml: Node = serde_yaml::from_str(&serialized_yaml).unwrap();
    assert_eq!(round_yaml.outbound, from_link.outbound);
    assert_eq!(round_yaml.derive_id(), from_link.id);

    let serialized_toml = toml::to_string(&from_link).unwrap();
    let round_toml: Node = toml::from_str(&serialized_toml).unwrap();
    assert_eq!(round_toml.outbound, from_link.outbound);
    assert_eq!(round_toml.derive_id(), from_link.id);

    // dae config syntax with `mierus://` link in `node { ... }`.
    let dae_src = r#"
node {
    m1: 'mierus://alice:secret@node.example.com?profile=m1&port=2012-2022&protocol=UDP'
}
group {
    proxy {
        filter: name(m1)
        policy: min_moving_avg
    }
}
routing {
    fallback: proxy
}
"#;
    let config = parse_dae_config(dae_src).unwrap();
    let parsed_node = config.nodes.iter().find(|n| n.name == "m1").unwrap();
    assert_eq!(parsed_node.protocol(), NodeProtocol::Mieru);
    assert_eq!(
        parsed_node.mieru().unwrap().port_bindings,
        vec![MieruPortBinding {
            start: 2012,
            end: 2022,
            transport: MieruTransport::Udp,
        }]
    );
}

#[test]
fn derive_id_excludes_mtu_and_distinguishes_semantic_fields() {
    let base = Node::from_share_link(
        "mierus://alice:secret@node.example.com?port=8964&protocol=TCP&mtu=1400#base",
    )
    .unwrap();
    let diff_mtu = Node::from_share_link(
        "mierus://alice:secret@node.example.com?port=8964&protocol=TCP&mtu=1280#diff-mtu",
    )
    .unwrap();
    assert_eq!(base.id, diff_mtu.id, "MTU must not change node identity");

    let diff_user =
        Node::from_share_link("mierus://bob:secret@node.example.com?port=8964&protocol=TCP#u")
            .unwrap();
    let diff_pass =
        Node::from_share_link("mierus://alice:other@node.example.com?port=8964&protocol=TCP#p")
            .unwrap();
    let diff_transport =
        Node::from_share_link("mierus://alice:secret@node.example.com?port=8964&protocol=UDP#t")
            .unwrap();
    let diff_mux = Node::from_share_link(
        "mierus://alice:secret@node.example.com?port=8964&protocol=TCP&multiplexing=MULTIPLEXING_HIGH#m",
    )
    .unwrap();
    let diff_hs = Node::from_share_link(
        "mierus://alice:secret@node.example.com?port=8964&protocol=TCP&handshake-mode=HANDSHAKE_NO_WAIT#h",
    )
    .unwrap();
    let diff_tp = Node::from_share_link(&format!(
        "mierus://alice:secret@node.example.com?port=8964&protocol=TCP&traffic-pattern={}#tp",
        STANDARD.encode(sample_traffic_pattern_bytes())
    ))
    .unwrap();

    for other in [
        diff_user,
        diff_pass,
        diff_transport,
        diff_mux,
        diff_hs,
        diff_tp,
    ] {
        assert_ne!(base.id, other.id, "expected distinct ID for {}", other.name);
    }

    // Disabling UDP via `network = "tcp"` changes identity and refuses lossy share-link export.
    let mut tcp_only = base.clone();
    tcp_only.mieru_mut().unwrap().network = Some("tcp".into());
    tcp_only.id = tcp_only.derive_id();
    assert_ne!(base.id, tcp_only.id);
    assert!(!tcp_only.mieru().unwrap().udp_enabled());
    assert!(tcp_only.to_share_link().is_err());
}

#[test]
fn mieru_chain_entry_and_exit_eligibility() {
    let socks = Node::from_share_link("socks5://127.0.0.1:1080#socks").unwrap();
    let mieru_tcp =
        Node::from_share_link("mierus://alice:secret@198.51.100.1?port=8964&protocol=TCP#m-tcp")
            .unwrap();
    let mieru_udp =
        Node::from_share_link("mierus://alice:secret@198.51.100.1?port=8964&protocol=UDP#m-udp")
            .unwrap();
    let mieru_range = Node::from_share_link(
        "mierus://alice:secret@198.51.100.1?port=2012-2022&protocol=TCP#m-range",
    )
    .unwrap();
    let mieru_multi = Node::from_share_link(
        "mierus://alice:secret@198.51.100.1?port=8964&protocol=TCP&port=8965&protocol=TCP#m-multi",
    )
    .unwrap();

    // Any Mieru node can serve as a chain entry.
    for entry in [&mieru_tcp, &mieru_udp, &mieru_range, &mieru_multi] {
        Node::chain_from_nodes("entry-chain", &[entry, &socks]).unwrap();
    }

    // Single-TCP-port Mieru can consume a preceding stream carrier (exit or intermediate).
    Node::chain_from_nodes("exit-tcp", &[&socks, &mieru_tcp]).unwrap();
    Node::chain_from_nodes("mid-tcp", &[&socks, &mieru_tcp, &socks]).unwrap();

    // UDP, port-range, and multi-binding Mieru cannot consume a single TCP carrier.
    for non_tunneled in [&mieru_udp, &mieru_range, &mieru_multi] {
        let err = Node::chain_from_nodes("bad-exit", &[&socks, non_tunneled]).unwrap_err();
        assert_eq!(err.diagnostic.code, "unsupported-chain-hop");
    }
}

#[test]
fn mieru_reversed_binding_cannot_hide_inside_a_valid_range() {
    let mut value = json!({
        "name":"ranges","protocol":"mieru","host":"edge.example","port":100,
        "address":"edge.example:100","username":"user","password":"pass",
        "mieru_port_bindings":[
            {"start":100,"end":200,"transport":"TCP"},
            {"start":150,"end":180,"transport":"TCP"}
        ]
    });
    let valid: Node = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(valid.mieru().unwrap().port_bindings.len(), 1);
    value["mieru_port_bindings"][1]["end"] = json!(110);
    assert!(serde_json::from_value::<Node>(value).is_err());
}

#[test]
fn mierus_profile_takes_precedence_over_remark_in_either_order() {
    let base = "mierus://user:pass@edge.example?port=443&protocol=TCP";
    for (suffix, expected) in [
        ("remark=fallback&profile=chosen", "chosen"),
        ("profile=chosen&remark=fallback", "chosen"),
        ("remark=fallback", "fallback"),
        ("remark=fallback&profile=chosen#label", "label"),
    ] {
        assert_eq!(
            Node::from_share_link(&format!("{base}&{suffix}"))
                .unwrap()
                .name,
            expected
        );
    }
    assert!(Node::from_share_link(&format!("{base}&profile=a&profile=b")).is_err());
}

#[test]
fn mieru_full_link_validates_only_the_unique_selected_profile() {
    let profile = |name, dialer| {
        encode_pb_profile(
            name,
            "user",
            "pass",
            "edge.example",
            &[(Some(443), None, 2)],
            None,
            None,
            None,
            None,
            false,
            dialer,
        )
    };
    let selected = profile("primary", false);
    let backup = profile("other", true);
    let link = |profiles: &[&[u8]], name: &str| {
        let mut cfg = Vec::new();
        push_len_field(&mut cfg, 2, name.as_bytes());
        for p in profiles {
            push_len_field(&mut cfg, 1, p);
        }
        Node::from_share_link(&format!("mieru://{}", STANDARD.encode(cfg)))
    };
    let node = link(&[&selected], "primary").unwrap();
    assert_eq!(link(&[&backup, &selected], "primary").unwrap().id, node.id);
    assert!(link(&[&selected, &backup], "other").is_err());
    assert!(link(&[&selected, &backup], "missing").is_err());
    assert!(link(&[&selected, &selected], "primary").is_err());
    assert!(link(&[&selected, &backup], "").is_err());
}
