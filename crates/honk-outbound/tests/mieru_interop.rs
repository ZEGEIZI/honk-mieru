#![cfg(feature = "mieru")]

//! Loopback wire-interop tests against the pinned official Go `enfein/mieru` v3.41.0
//! server stack (`tools/mieru-peer`, wrapping `pkg/protocol.Mux` + `pkg/socks5.Server`).
//!
//! Run via `just mieru-interop` or `ci/run-mieru-interop.sh`.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use honk_config::node::{
    MieruConfig, MieruHandshakeMode, MieruMultiplexing, MieruPortBinding, MieruTransport, Node,
    OutboundConfig,
};
use honk_mieru::traffic_pattern::encode_base64 as encode_tp_base64;
use honk_mieru::{
    LowEntropyMaskRotation, LowEntropyMode, LowEntropyPattern, NoncePattern, NonceType,
    PaddingPattern, TcpFragment, TcpFragmentTarget, TrafficPattern,
};
use honk_outbound::ProxyRegistry;
use honk_outbound::proxy::{DialRef, SharedSourceContext, node_failure, target_failure};
use honk_outbound::runtime::OutboundRuntimeRegistry;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

fn peer_binary() -> String {
    std::env::var("HONK_MIERU_PEER_BIN").expect(
        "HONK_MIERU_PEER_BIN must point to the built tools/mieru-peer binary (run via ci/run-mieru-interop.sh)",
    )
}

fn free_tcp_port() -> u16 {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn free_udp_port() -> u16 {
    let s = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

/// Find `count` consecutive free UDP ports on loopback for testing `portRange`.
fn free_udp_port_range(count: u16) -> (u16, u16) {
    for base in (24000u16..58000).step_by(usize::from(count) + 3) {
        let mut sockets = Vec::with_capacity(usize::from(count));
        let mut ok = true;
        for offset in 0..count {
            match StdUdpSocket::bind(("127.0.0.1", base + offset)) {
                Ok(s) => sockets.push(s),
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            drop(sockets);
            return (base, base + count - 1);
        }
    }
    panic!("failed to allocate {count} consecutive free UDP ports");
}

struct MieruPeerProcess {
    child: Child,
    config_path: PathBuf,
}

impl MieruPeerProcess {
    fn start(server_config_json: Value) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let config_path =
            std::env::temp_dir().join(format!("honk-mieru-peer-{}-{id}.json", std::process::id()));
        std::fs::write(&config_path, server_config_json.to_string()).unwrap();

        let mut child = Command::new(peer_binary())
            .arg("--config")
            .arg(&config_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn mieru-peer");

        let stdout = child.stdout.take().expect("piped stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("read READY line from mieru-peer");
        assert_eq!(
            line.trim(),
            "READY",
            "mieru-peer failed to start cleanly; got: {line:?}"
        );

        Self { child, config_path }
    }
}

impl Drop for MieruPeerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config_path);
    }
}

#[allow(clippy::too_many_arguments)]
fn make_mieru_node(
    name: &str,
    bindings: Vec<MieruPortBinding>,
    username: &str,
    password: &str,
    mtu: u16,
    multiplexing: MieruMultiplexing,
    handshake_mode: MieruHandshakeMode,
    traffic_pattern: Option<String>,
) -> Node {
    let mut cfg = MieruConfig {
        username: Some(username.into()),
        password: Some(password.into()),
        port_bindings: bindings,
        mtu,
        multiplexing,
        handshake_mode,
        traffic_pattern,
        network: None,
    };
    cfg.normalize(0);
    let primary_port = cfg.primary_port().unwrap();
    let mut node = Node {
        name: name.into(),
        host: "127.0.0.1".into(),
        address: format!("127.0.0.1:{primary_port}"),
        port: primary_port,
        outbound: OutboundConfig::Mieru(cfg),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

async fn spawn_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut rd, mut wr) = conn.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
            });
        }
    });
    addr
}

async fn spawn_tcp_banner_server(banner: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = conn.write_all(banner).await;
                let _ = conn.flush().await;
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server(prefix: &'static [u8]) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if n == 0 && prefix.is_empty() {
                let _ = sock.send_to(&[], peer).await;
            } else {
                let mut reply = Vec::with_capacity(prefix.len() + n);
                reply.extend_from_slice(prefix);
                reply.extend_from_slice(&buf[..n]);
                let _ = sock.send_to(&reply, peer).await;
            }
        }
    });
    addr
}

/// Minimal loopback SOCKS5 server (no-auth CONNECT + UDP ASSOCIATE) for Proxy Chain interop.
async fn spawn_socks5_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if conn.read_exact(&mut hdr).await.is_err() || hdr[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if conn.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if conn.write_all(&[5, 0]).await.is_err() {
                    return;
                }

                let mut req = [0u8; 4];
                if conn.read_exact(&mut req).await.is_err() || req[0] != 5 {
                    return;
                }
                let target = match req[3] {
                    1 => {
                        let mut b = [0u8; 6];
                        if conn.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        let ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        let port = u16::from_be_bytes([b[4], b[5]]);
                        SocketAddr::new(ip.into(), port)
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        if conn.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut d = vec![0u8; len[0] as usize + 2];
                        if conn.read_exact(&mut d).await.is_err() {
                            return;
                        }
                        let host = String::from_utf8_lossy(&d[..len[0] as usize]);
                        let port = u16::from_be_bytes([d[len[0] as usize], d[len[0] as usize + 1]]);
                        let Ok(mut addrs) = tokio::net::lookup_host(format!("{host}:{port}")).await
                        else {
                            let _ = conn.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                            return;
                        };
                        let Some(a) = addrs.next() else {
                            return;
                        };
                        a
                    }
                    4 => {
                        let mut b = [0u8; 18];
                        if conn.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).unwrap());
                        let port = u16::from_be_bytes([b[16], b[17]]);
                        SocketAddr::new(ip.into(), port)
                    }
                    _ => return,
                };

                match req[1] {
                    1 => {
                        let Ok(mut upstream) = TcpStream::connect(target).await else {
                            let _ = conn.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                            return;
                        };
                        let _ = conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                        let _ = tokio::io::copy_bidirectional(&mut conn, &mut upstream).await;
                    }
                    3 => {
                        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        let relay_addr = relay.local_addr().unwrap();
                        let mut rep = vec![5, 0, 0, 1];
                        let SocketAddr::V4(v4) = relay_addr else {
                            return;
                        };
                        rep.extend_from_slice(&v4.ip().octets());
                        rep.extend_from_slice(&v4.port().to_be_bytes());
                        if conn.write_all(&rep).await.is_err() {
                            return;
                        }
                        let relay = Arc::new(relay);
                        let relay_rx = Arc::clone(&relay);
                        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 1];
                            let _ = conn.read(&mut buf).await;
                            let _ = stop_tx.send(());
                        });
                        let mut client_peer: Option<SocketAddr> = None;
                        let mut pkt = vec![0u8; 65_535];
                        loop {
                            tokio::select! {
                                _ = &mut stop_rx => break,
                                res = relay_rx.recv_from(&mut pkt) => {
                                    let Ok((n, from)) = res else { break; };
                                    if client_peer.is_none() || client_peer == Some(from) {
                                        if n < 10 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 1 {
                                            continue;
                                        }
                                        client_peer = Some(from);
                                        let dst = SocketAddr::new(
                                            std::net::Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]).into(),
                                            u16::from_be_bytes([pkt[8], pkt[9]]),
                                        );
                                        let _ = relay_rx.send_to(&pkt[10..n], dst).await;
                                    } else if let Some(cp) = client_peer
                                        && let SocketAddr::V4(v4) = from
                                    {
                                        let mut out = Vec::with_capacity(10 + n);
                                        out.extend_from_slice(&[0, 0, 0, 1]);
                                        out.extend_from_slice(&v4.ip().octets());
                                        out.extend_from_slice(&v4.port().to_be_bytes());
                                        out.extend_from_slice(&pkt[..n]);
                                        let _ = relay_rx.send_to(&out, cp).await;
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            });
        }
    });
    addr
}

#[tokio::test]
#[ignore = "requires HONK_MIERU_PEER_BIN (run via ci/run-mieru-interop.sh)"]
async fn official_tcp_standard_bulk_and_concurrent_mux_levels() {
    let echo_addr = spawn_tcp_echo_server().await;
    let port = free_tcp_port();
    let _peer = MieruPeerProcess::start(json!({
        "listenIPAddress": "127.0.0.1",
        "portBindings": [{ "port": port, "protocol": "TCP" }],
        "users": [{
            "name": "alice",
            "password": "interop-password-123",
            "allowLoopbackIP": true,
            "allowPrivateIP": true
        }]
    }));

    let timeout = Duration::from_secs(10);

    for mux in [
        MieruMultiplexing::Off,
        MieruMultiplexing::Low,
        MieruMultiplexing::High,
    ] {
        let node = make_mieru_node(
            &format!("tcp-{mux:?}"),
            vec![MieruPortBinding::single(port, MieruTransport::Tcp)],
            "alice",
            "interop-password-123",
            1400,
            mux,
            MieruHandshakeMode::Standard,
            None,
        );
        let generation =
            Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap());

        // 8 concurrent streams * 64 KiB = 512 KiB per mux level.
        let mut tasks = tokio::task::JoinSet::new();
        for idx in 0u8..8 {
            let reg = ProxyRegistry::default_resolver().unwrap();
            let generation = Arc::clone(&generation);
            let id = node.id;
            tasks.spawn(async move {
                let mut stream = reg
                    .dial_runtime(generation, id, echo_addr, None, timeout)
                    .await
                    .expect("dial TCP through official mita");
                let payload: Vec<u8> = (0..(64 * 1024))
                    .map(|i| ((i as u8).wrapping_mul(31)).wrapping_add(idx))
                    .collect();
                let mut got = vec![0u8; payload.len()];
                let io = stream.io_mut();
                let (mut rd, mut wr) = tokio::io::split(io);
                let send = async {
                    wr.write_all(&payload).await?;
                    wr.flush().await
                };
                let recv = rd.read_exact(&mut got);
                let (s_res, r_res) = tokio::join!(send, recv);
                s_res.expect("write bulk");
                r_res.expect("read bulk");
                assert_eq!(got, payload);
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
        generation.shutdown().await;
    }
}

#[tokio::test]
#[ignore = "requires HONK_MIERU_PEER_BIN (run via ci/run-mieru-interop.sh)"]
async fn official_tcp_no_wait_0rtt_and_failure_attribution() {
    let echo_addr = spawn_tcp_echo_server().await;
    let banner_addr = spawn_tcp_banner_server(b"SSH-2.0-HONK-BANNER\r\n").await;
    let closed_port = free_tcp_port();
    let closed_addr: SocketAddr = format!("127.0.0.1:{closed_port}").parse().unwrap();

    let port = free_tcp_port();
    let _peer = MieruPeerProcess::start(json!({
        "listenIPAddress": "127.0.0.1",
        "portBindings": [{ "port": port, "protocol": "TCP" }],
        "users": [{
            "name": "alice",
            "password": "right-password",
            "allowLoopbackIP": true,
            "allowPrivateIP": true
        }]
    }));

    let registry = ProxyRegistry::default_resolver().unwrap();
    let timeout = Duration::from_secs(10);

    // 1. 0-RTT client-speaks-first & server-speaks-first
    let node_0rtt = make_mieru_node(
        "tcp-0rtt",
        vec![MieruPortBinding::single(port, MieruTransport::Tcp)],
        "alice",
        "right-password",
        1400,
        MieruMultiplexing::Low,
        MieruHandshakeMode::NoWait,
        None,
    );
    let generation =
        Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node_0rtt)).unwrap());

    let mut s = registry
        .dial_runtime(
            Arc::clone(&generation),
            node_0rtt.id,
            echo_addr,
            None,
            timeout,
        )
        .await
        .unwrap();
    s.io_mut().write_all(b"0rtt-client-first").await.unwrap();
    s.io_mut().flush().await.unwrap();
    let mut got = [0u8; 17];
    s.io_mut().read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"0rtt-client-first");

    let mut s_banner = registry
        .dial_runtime(
            Arc::clone(&generation),
            node_0rtt.id,
            banner_addr,
            None,
            timeout,
        )
        .await
        .unwrap();
    let mut banner = [0u8; 21];
    s_banner.io_mut().read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0-HONK-BANNER\r\n");
    generation.shutdown().await;

    // 2. Refused target port -> TargetFailure (NOT NodeFailure)
    let node_std = make_mieru_node(
        "tcp-std",
        vec![MieruPortBinding::single(port, MieruTransport::Tcp)],
        "alice",
        "right-password",
        1400,
        MieruMultiplexing::Low,
        MieruHandshakeMode::Standard,
        None,
    );
    let err = registry
        .dial(&node_std, closed_addr, None, timeout)
        .await
        .unwrap_err();
    assert!(
        target_failure(&err),
        "closed target must be TargetFailure, got: {err:#}"
    );
    assert!(!node_failure(&err));

    // 3. Wrong password -> NodeFailure (NOT TargetFailure)
    let node_bad_pw = make_mieru_node(
        "tcp-bad-pw",
        vec![MieruPortBinding::single(port, MieruTransport::Tcp)],
        "alice",
        "wrong-password",
        1400,
        MieruMultiplexing::Off,
        MieruHandshakeMode::Standard,
        None,
    );
    let err = registry
        .dial(&node_bad_pw, echo_addr, None, Duration::from_secs(3))
        .await
        .unwrap_err();
    assert!(
        node_failure(&err),
        "bad password must be NodeFailure, got: {err:#}"
    );
    assert!(!target_failure(&err));
}

#[tokio::test]
#[ignore = "requires HONK_MIERU_PEER_BIN (run via ci/run-mieru-interop.sh)"]
async fn official_tcp_traffic_pattern_fragment_nonce_padding_and_all_low_entropy_modes() {
    let echo_addr = spawn_tcp_echo_server().await;
    let registry = ProxyRegistry::default_resolver().unwrap();
    let timeout = Duration::from_secs(10);

    let cases = [
        (
            "LOW_ENTROPY_MODE_32",
            "LOW_ENTROPY_MASK_NO_ROTATION",
            LowEntropyMode::Mode32,
            0u8,
        ),
        (
            "LOW_ENTROPY_MODE_40",
            "LOW_ENTROPY_MASK_ROTATE_RIGHT_3",
            LowEntropyMode::Mode40,
            3u8,
        ),
        (
            "LOW_ENTROPY_MODE_48",
            "LOW_ENTROPY_MASK_ROTATE_LEFT_1",
            LowEntropyMode::Mode48,
            16u8,
        ),
        (
            "LOW_ENTROPY_MODE_56",
            "LOW_ENTROPY_MASK_ROTATE_LEFT_2",
            LowEntropyMode::Mode56,
            32u8,
        ),
    ];

    for (proto_mode_name, proto_rot_name, rust_mode, rot) in cases {
        let port = free_tcp_port();
        let _peer = MieruPeerProcess::start(json!({
            "listenIPAddress": "127.0.0.1",
            "portBindings": [{ "port": port, "protocol": "TCP" }],
            "users": [{
                "name": "alice",
                "password": "tp-password",
                "allowLoopbackIP": true,
                "allowPrivateIP": true
            }],
            "trafficPattern": {
                "seed": 12345,
                "tcpFragment": {
                    "enable": true,
                    "maxSleepMs": 2,
                    "target": "TCP_FRAGMENT_TARGET_FIRST_WRITE",
                    "minLen": 4,
                    "maxLen": 32,
                    "maxFragments": 4
                },
                "nonce": {
                    "type": "NONCE_TYPE_PRINTABLE_SUBSET",
                    "minLen": 4,
                    "maxLen": 12
                },
                "padding": {
                    "maxMiddlePaddingLen": 16,
                    "maxEndPaddingLen": 48
                },
                "lowEntropy": {
                    "mode": proto_mode_name,
                    "maskRotation": proto_rot_name
                }
            }
        }));

        let tp = TrafficPattern {
            seed: Some(12345),
            unlock_all: None,
            tcp_fragment: Some(TcpFragment {
                enable: Some(true),
                max_sleep_ms: Some(2),
                target: Some(TcpFragmentTarget::FirstWrite),
                min_len: Some(4),
                max_len: Some(32),
                max_fragments: Some(4),
            }),
            nonce: Some(NoncePattern {
                nonce_type: Some(NonceType::PrintableSubset),
                apply_to_all_udp_packet: None,
                min_len: Some(4),
                max_len: Some(12),
                custom_hex_strings: Vec::new(),
            }),
            padding: Some(PaddingPattern {
                max_middle_padding_len: Some(16),
                max_end_padding_len: Some(48),
            }),
            low_entropy: Some(LowEntropyPattern {
                mode: Some(rust_mode),
                mask_rotation: Some(LowEntropyMaskRotation::from_u8(rot).unwrap()),
            }),
        };
        let tp_b64 = encode_tp_base64(&tp);

        let node = make_mieru_node(
            proto_mode_name,
            vec![MieruPortBinding::single(port, MieruTransport::Tcp)],
            "alice",
            "tp-password",
            1400,
            MieruMultiplexing::Low,
            MieruHandshakeMode::Standard,
            Some(tp_b64),
        );

        let mut stream = registry
            .dial(&node, echo_addr, None, timeout)
            .await
            .unwrap_or_else(|e| panic!("{proto_mode_name} dial failed: {e:#}"));
        let payload: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 7) as u8) ^ 0x5a).collect();
        let mut got = vec![0u8; payload.len()];
        let (mut rd, mut wr) = tokio::io::split(stream.io_mut());
        let (s_res, r_res) = tokio::join!(
            async {
                wr.write_all(&payload).await?;
                wr.flush().await
            },
            rd.read_exact(&mut got)
        );
        s_res.unwrap();
        r_res.unwrap();
        assert_eq!(got, payload, "bulk mismatch under {proto_mode_name}");
    }
}

#[tokio::test]
#[ignore = "requires HONK_MIERU_PEER_BIN (run via ci/run-mieru-interop.sh)"]
async fn official_udp_underlay_mtu_and_low_entropy() {
    let echo_addr = spawn_tcp_echo_server().await;
    let registry = ProxyRegistry::default_resolver().unwrap();
    let timeout = Duration::from_secs(15);

    for mtu in [1400u16, 1280u16] {
        let port = free_udp_port();
        let _peer = MieruPeerProcess::start(json!({
            "listenIPAddress": "127.0.0.1",
            "portBindings": [{ "port": port, "protocol": "UDP" }],
            "mtu": mtu,
            "users": [{
                "name": "alice",
                "password": "udp-password",
                "allowLoopbackIP": true,
                "allowPrivateIP": true
            }],
            "trafficPattern": {
                "nonce": {
                    "type": "NONCE_TYPE_PRINTABLE",
                    "applyToAllUDPPacket": true,
                    "minLen": 4,
                    "maxLen": 8
                },
                "lowEntropy": {
                    "mode": "LOW_ENTROPY_MODE_32",
                    "maskRotation": "LOW_ENTROPY_MASK_NO_ROTATION"
                }
            }
        }));

        let tp = TrafficPattern {
            seed: None,
            unlock_all: None,
            tcp_fragment: None,
            nonce: Some(NoncePattern {
                nonce_type: Some(NonceType::Printable),
                apply_to_all_udp_packet: Some(true),
                min_len: Some(4),
                max_len: Some(8),
                custom_hex_strings: Vec::new(),
            }),
            padding: None,
            low_entropy: Some(LowEntropyPattern {
                mode: Some(LowEntropyMode::Mode32),
                mask_rotation: Some(LowEntropyMaskRotation::NO_ROTATION),
            }),
        };
        let tp_b64 = encode_tp_base64(&tp);

        let node = make_mieru_node(
            &format!("udp-{mtu}"),
            vec![MieruPortBinding::single(port, MieruTransport::Udp)],
            "alice",
            "udp-password",
            mtu,
            MieruMultiplexing::Low,
            MieruHandshakeMode::Standard,
            Some(tp_b64),
        );

        let mut stream = registry
            .dial(&node, echo_addr, None, timeout)
            .await
            .unwrap_or_else(|e| panic!("UDP underlay mtu={mtu} dial failed: {e:#}"));
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut got = vec![0u8; payload.len()];
        let (mut rd, mut wr) = tokio::io::split(stream.io_mut());
        let (s_res, r_res) = tokio::join!(
            async {
                wr.write_all(&payload).await?;
                wr.flush().await
            },
            rd.read_exact(&mut got)
        );
        s_res.unwrap();
        r_res.unwrap();
        assert_eq!(got, payload);
    }
}

#[tokio::test]
#[ignore = "requires HONK_MIERU_PEER_BIN (run via ci/run-mieru-interop.sh)"]
async fn official_port_range_and_mixed_tcp_udp_bindings() {
    let echo_addr = spawn_tcp_echo_server().await;
    let tcp_port = free_tcp_port();
    let (udp_start, udp_end) = free_udp_port_range(3);
    let _peer = MieruPeerProcess::start(json!({
        "listenIPAddress": "127.0.0.1",
        "portBindings": [
            { "port": tcp_port, "protocol": "TCP" },
            { "portRange": format!("{udp_start}-{udp_end}"), "protocol": "UDP" }
        ],
        "users": [{
            "name": "alice",
            "password": "multi-password",
            "allowLoopbackIP": true,
            "allowPrivateIP": true
        }]
    }));

    let node = make_mieru_node(
        "mixed-bindings",
        vec![
            MieruPortBinding::single(tcp_port, MieruTransport::Tcp),
            MieruPortBinding {
                start: udp_start,
                end: udp_end,
                transport: MieruTransport::Udp,
            },
        ],
        "alice",
        "multi-password",
        1400,
        MieruMultiplexing::Off, // Off forces fresh endpoint selection on every dial
        MieruHandshakeMode::Standard,
        None,
    );
    let generation = Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap());
    let registry = ProxyRegistry::default_resolver().unwrap();
    let timeout = Duration::from_secs(10);

    for i in 0..8 {
        let mut s = registry
            .dial_runtime(Arc::clone(&generation), node.id, echo_addr, None, timeout)
            .await
            .unwrap();
        let msg = format!("mixed-msg-{i}");
        s.io_mut().write_all(msg.as_bytes()).await.unwrap();
        s.io_mut().flush().await.unwrap();
        let mut got = vec![0u8; msg.len()];
        s.io_mut().read_exact(&mut got).await.unwrap();
        assert_eq!(got, msg.as_bytes());
    }
    generation.shutdown().await;
}

#[tokio::test]
#[ignore = "requires HONK_MIERU_PEER_BIN (run via ci/run-mieru-interop.sh)"]
async fn official_full_cone_udp_associate_shared_source_speculative_and_empty_datagram() {
    let udp_a = spawn_udp_echo_server(b"A:").await;
    let udp_b = spawn_udp_echo_server(b"B:").await;
    let udp_empty = spawn_udp_echo_server(b"").await;

    let port = free_tcp_port();
    let _peer = MieruPeerProcess::start(json!({
        "listenIPAddress": "127.0.0.1",
        "portBindings": [{ "port": port, "protocol": "TCP" }],
        "users": [{
            "name": "alice",
            "password": "udp-assoc-password",
            "allowLoopbackIP": true,
            "allowPrivateIP": true
        }]
    }));

    let node = make_mieru_node(
        "udp-assoc",
        vec![MieruPortBinding::single(port, MieruTransport::Tcp)],
        "alice",
        "udp-assoc-password",
        1400,
        MieruMultiplexing::Low,
        MieruHandshakeMode::Standard,
        None,
    );
    let generation = Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap());
    let runtime = generation.get(&node.id).unwrap();
    let registry = ProxyRegistry::default_resolver().unwrap();
    let timeout = Duration::from_secs(10);
    let ctx = SharedSourceContext {
        domain_id: 1,
        client: "127.0.0.1:40000".parse().unwrap(),
        reply_destination: None,
        packet_source: None,
    };

    // 1. Speculative loser dropped before commit MUST NOT publish into MieruRuntime.
    {
        let loser = registry
            .prepare_shared_source(Arc::clone(&runtime), udp_a, None, timeout, true, ctx)
            .await
            .unwrap();
        drop(loser);
    }
    assert_eq!(runtime.warm_counts().sessions, 0);

    // 2. Speculative winner committed publishes into MieruRuntime and serves multiple targets.
    let prepared = registry
        .prepare_shared_source(Arc::clone(&runtime), udp_a, None, timeout, true, ctx)
        .await
        .unwrap();
    let transport = prepared.commit().await.unwrap();
    assert!(runtime.warm_counts().sessions >= 1);

    let mut buf = [0u8; 256];

    // Send to target A
    transport
        .send_to(udp_a, None, b"hello-a", true, None)
        .await
        .unwrap();
    let (n, peer) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"A:hello-a");
    assert_eq!(peer, udp_a);

    // Send to target B over the exact same Full-Cone association
    transport
        .send_to(udp_b, None, b"hello-b", false, None)
        .await
        .unwrap();
    let (n, peer) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"B:hello-b");
    assert_eq!(peer, udp_b);

    // Send & receive valid zero-length UDP datagram
    transport
        .send_to(udp_empty, None, b"", false, None)
        .await
        .unwrap();
    let (n, peer) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(peer, udp_empty);

    drop(transport);
    generation.shutdown().await;
}

#[tokio::test]
#[ignore = "requires HONK_MIERU_PEER_BIN (run via ci/run-mieru-interop.sh)"]
async fn official_proxy_chains_entry_and_single_tcp_exit() {
    let tcp_echo = spawn_tcp_echo_server().await;
    let udp_echo = spawn_udp_echo_server(b"U:").await;
    let socks_addr = spawn_socks5_server().await;

    let mieru_port = free_tcp_port();
    let _peer = MieruPeerProcess::start(json!({
        "listenIPAddress": "127.0.0.1",
        "portBindings": [{ "port": mieru_port, "protocol": "TCP" }],
        "users": [{
            "name": "alice",
            "password": "chain-password",
            "allowLoopbackIP": true,
            "allowPrivateIP": true
        }]
    }));

    let socks = Node::from_share_link(&format!("socks5://{socks_addr}#socks")).unwrap();
    let mieru = make_mieru_node(
        "mieru",
        vec![MieruPortBinding::single(mieru_port, MieruTransport::Tcp)],
        "alice",
        "chain-password",
        1400,
        MieruMultiplexing::Low,
        MieruHandshakeMode::Standard,
        None,
    );
    let chain_entry = Node::chain_from_nodes("mieru-to-socks", &[&mieru, &socks]).unwrap();
    let chain_exit = Node::chain_from_nodes("socks-to-mieru", &[&socks, &mieru]).unwrap();

    let generation = Arc::new(
        OutboundRuntimeRegistry::build(&[
            socks.clone(),
            mieru.clone(),
            chain_entry.clone(),
            chain_exit.clone(),
        ])
        .unwrap(),
    );
    let registry = ProxyRegistry::default_resolver().unwrap();
    let timeout = Duration::from_secs(10);

    // 1. Mieru as entry (`Mieru -> Socks5`) TCP
    let mut s1 = registry
        .dial_ref(
            Arc::clone(&generation),
            DialRef::Node(chain_entry.id),
            tcp_echo,
            None,
            timeout,
        )
        .await
        .unwrap();
    s1.io_mut().write_all(b"chain-entry-tcp").await.unwrap();
    s1.io_mut().flush().await.unwrap();
    let mut got = [0u8; 15];
    s1.io_mut().read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"chain-entry-tcp");

    // 2. Mieru as exit (`Socks5 -> Mieru(TCP)`) TCP via `dial_over`
    let mut s2 = registry
        .dial_ref(
            Arc::clone(&generation),
            DialRef::Node(chain_exit.id),
            tcp_echo,
            None,
            timeout,
        )
        .await
        .unwrap();
    s2.io_mut().write_all(b"chain-exit-tcp!").await.unwrap();
    s2.io_mut().flush().await.unwrap();
    let mut got = [0u8; 15];
    s2.io_mut().read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"chain-exit-tcp!");

    // 3. Mieru as exit (`Socks5 -> Mieru(TCP)`) UDP via `dial_udp_over` / `prepare_shared_source_over`
    let udp_t = registry
        .dial_udp_transport_runtime(
            Arc::clone(&generation),
            chain_exit.id,
            udp_echo,
            None,
            timeout,
        )
        .await
        .unwrap();
    udp_t.send_packet(b"chain-exit-udp").await.unwrap();
    let mut ubuf = [0u8; 64];
    let (n, from) = udp_t.recv_packet(&mut ubuf).await.unwrap();
    assert_eq!(&ubuf[..n], b"U:chain-exit-udp");
    assert_eq!(from, udp_echo);
    drop(udp_t);

    generation.shutdown().await;
}
