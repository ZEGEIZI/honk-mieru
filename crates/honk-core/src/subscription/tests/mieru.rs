use honk_config::node::{
    MieruHandshakeMode, MieruMultiplexing, MieruPortBinding, MieruTransport, Node,
};
use honk_config::subscription::Subscription;
use honk_config::types::{NodeProtocol, SubscriptionType};

use super::super::parse_subscription_content;

#[test]
fn clash_mihomo_mieru_subscription_parses_salvages_and_matches_share_link_identity() {
    let sub = Subscription {
        sub_type: SubscriptionType::Clash,
        ..Default::default()
    };
    let nodes = parse_subscription_content(
        &sub,
        r#"
proxies:
  - name: m-tcp
    type: mieru
    server: edge.example.com
    port: 8964
    transport: TCP
    username: alice
    password: secret
    multiplexing: MULTIPLEXING_MIDDLE
    handshake-mode: HANDSHAKE_NO_WAIT
    mtu: 1380
  - name: m-udp-range
    type: mieru
    server: udp.example.com
    port-range: "2012-2022"
    transport: UDP
    username: bob
    password: pw
    udp: false
  - name: m-multi
    type: mieru
    server: multi.example.com
    username: carol
    password: pw3
    port-bindings:
      - port: 8443
        protocol: TCP
      - port-range: "9000-9010"
        protocol: UDP
  - name: m-bad-tls
    type: mieru
    server: bad.example.com
    port: 443
    transport: TCP
    username: alice
    password: secret
    tls: true
  - name: m-bad-both-port
    type: mieru
    server: bad2.example.com
    port: 8964
    port-range: "8964-8965"
    transport: TCP
    username: alice
    password: secret
"#,
    )
    .unwrap();

    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0].name, "m-tcp");
    assert_eq!(nodes[0].protocol(), NodeProtocol::Mieru);
    let c0 = nodes[0].mieru().unwrap();
    assert_eq!(c0.multiplexing, MieruMultiplexing::Middle);
    assert_eq!(c0.handshake_mode, MieruHandshakeMode::NoWait);
    assert_eq!(c0.mtu, 1380);
    assert!(c0.udp_enabled());

    // Matches equivalent mierus:// share link identity.
    let link = Node::from_share_link(
        "mierus://alice:secret@edge.example.com?port=8964&protocol=TCP&multiplexing=MULTIPLEXING_MIDDLE&handshake-mode=HANDSHAKE_NO_WAIT#m-tcp",
    )
    .unwrap();
    assert_eq!(nodes[0].id, link.id);

    assert_eq!(nodes[1].name, "m-udp-range");
    let c1 = nodes[1].mieru().unwrap();
    assert!(!c1.udp_enabled());
    assert_eq!(
        c1.port_bindings,
        vec![MieruPortBinding {
            start: 2012,
            end: 2022,
            transport: MieruTransport::Udp,
        }]
    );

    assert_eq!(nodes[2].name, "m-multi");
    assert_eq!(
        nodes[2].mieru().unwrap().port_bindings,
        vec![
            MieruPortBinding::single(8443, MieruTransport::Tcp),
            MieruPortBinding {
                start: 9000,
                end: 9010,
                transport: MieruTransport::Udp,
            },
        ]
    );
}

#[test]
fn sing_box_mieru_subscription_parses_and_rejects_incompatible_fields() {
    let sub = Subscription::default();
    let nodes = parse_subscription_content(
        &sub,
        r#"{
  "outbounds": [
    {
      "type": "mieru",
      "tag": "sb-tcp",
      "server": "edge.example.com",
      "server_port": 8964,
      "transport": "TCP",
      "username": "alice",
      "password": "secret",
      "multiplexing": "MULTIPLEXING_MIDDLE",
      "handshake_mode": "HANDSHAKE_NO_WAIT",
      "mtu": 1380
    },
    {
      "type": "mieru",
      "tag": "sb-udp-range",
      "server": "udp.example.com",
      "server_port_range": "2012-2022",
      "transport": "UDP",
      "username": "bob",
      "password": "pw",
      "network": "tcp"
    },
    {
      "type": "mieru",
      "tag": "sb-bad-tls",
      "server": "bad.example.com",
      "server_port": 443,
      "transport": "TCP",
      "username": "alice",
      "password": "secret",
      "tls": { "enabled": true }
    },
    {
      "type": "mieru",
      "tag": "sb-bad-detour",
      "server": "bad2.example.com",
      "server_port": 8964,
      "transport": "TCP",
      "username": "alice",
      "password": "secret",
      "detour": "upstream"
    }
  ]
}"#,
    )
    .unwrap();

    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].name, "sb-tcp");
    assert_eq!(nodes[0].protocol(), NodeProtocol::Mieru);
    let link = Node::from_share_link(
        "mierus://alice:secret@edge.example.com?port=8964&protocol=TCP&multiplexing=MULTIPLEXING_MIDDLE&handshake-mode=HANDSHAKE_NO_WAIT#sb-tcp",
    )
    .unwrap();
    assert_eq!(nodes[0].id, link.id);

    assert_eq!(nodes[1].name, "sb-udp-range");
    assert!(!nodes[1].mieru().unwrap().udp_enabled());
    assert_eq!(
        nodes[1].mieru().unwrap().port_bindings,
        vec![MieruPortBinding {
            start: 2012,
            end: 2022,
            transport: MieruTransport::Udp,
        }]
    );
}

#[test]
fn clash_mieru_binding_aliases_agree_after_normalization() {
    let sub = Subscription {
        sub_type: SubscriptionType::Clash,
        ..Default::default()
    };
    let nodes = parse_subscription_content(&sub, r#"
proxies:
  - {name: good, type: mieru, server: a.example, username: u, password: p, port-bindings: [{port: 80, protocol: TCP}, {port: 81, protocol: TCP}], port_bindings: [{port_range: '80-81', transport: tcp}]}
  - {name: missing, type: mieru, server: b.example, username: u, password: p, port-bindings: null, port_bindings: [{port: 82, protocol: UDP}]}
  - {name: conflict, type: mieru, server: c.example, username: u, password: p, port-bindings: [{port: 83, protocol: TCP}], port_bindings: [{port: 84, protocol: TCP}]}
"#).unwrap();
    assert_eq!(nodes.iter().map(|n| n.port).collect::<Vec<_>>(), [80, 82]);
}

#[test]
fn sing_box_mieru_range_aliases_agree_after_parsing() {
    let nodes = parse_subscription_content(&Subscription::default(), r#"{
      "outbounds": [
        {"type":"mieru","tag":"good","server":"a.example","username":"u","password":"p","server_port_range":"80","port_range":"80-80"},
        {"type":"mieru","tag":"empty","server":"b.example","username":"u","password":"p","server_port_range":"","port_range":"82-83"},
        {"type":"mieru","tag":"conflict","server":"c.example","username":"u","password":"p","server_port_range":"84-85","port_range":"86-87"}
      ]
    }"#).unwrap();
    assert_eq!(nodes.iter().map(|n| n.port).collect::<Vec<_>>(), [80, 82]);
}
