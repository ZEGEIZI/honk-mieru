use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use honk_config::node::Node;
use honk_config::types::NodeProtocol;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::stream::{classify_mieru_error, classify_stream_io_error};
use super::udp::MieruUdpTransport;
use super::*;
use crate::descriptor::{UdpPath, carries_udp, descriptor};
use crate::proxy::{
    MultiTargetTransport, PacketRejection, PacketTransport, ProxyRegistry, TunnelDialOptions,
    is_frame_interrupted, node_failure, packet_rejection, target_failure, tunnel_unsupported,
};
use crate::runtime::{NodeRuntime, OutboundRuntimeRegistry, ProtocolRuntime};

#[test]
fn mieru_descriptor_and_registry_consistency() {
    let desc = descriptor(NodeProtocol::Mieru);
    let node =
        Node::from_share_link("mierus://alice:secret@edge.example:8964?port=8964&protocol=TCP#m1")
            .unwrap();
    assert!((desc.supports_udp)(&node));
    assert!(!(desc.pool_bare_tcp)(&node));
    assert!(!(desc.pool_ready_streams)(&node));
    assert!(desc.supports_warm(&node, WarmRequirement::Session));
    assert!(desc.supports_warm(&node, WarmRequirement::Udp));
    assert!(carries_udp(UdpPath::Own(&node)));
    assert!(carries_udp(UdpPath::Tunneled { exit: &node }));

    let mut tcp_only = node.clone();
    tcp_only.mieru_mut().unwrap().network = Some("tcp".into());
    assert!(!(desc.supports_udp)(&tcp_only));
    assert!(desc.supports_warm(&tcp_only, WarmRequirement::Session));
    assert!(!desc.supports_warm(&tcp_only, WarmRequirement::Udp));

    let udp_node = Node::from_share_link(
        "mierus://alice:secret@edge.example?port=2012-2022&protocol=UDP#m-udp",
    )
    .unwrap();
    assert!(carries_udp(UdpPath::Own(&udp_node)));
    assert!(!carries_udp(UdpPath::Tunneled { exit: &udp_node }));

    let registry = ProxyRegistry::default_resolver().unwrap();
    let entry = registry.find(NodeProtocol::Mieru).unwrap();
    assert!(entry.has_packet());
    assert!(entry.has_shared());
    assert!(entry.has_probeable());
    assert!(entry.has_warmable());
    assert!(entry.has_tunneled_tcp());
    assert!(entry.has_tunneled_packet());
    assert!(entry.has_tunneled_shared());
}

#[test]
fn mieru_error_taxonomy_separates_target_node_and_local_refusal() {
    // RFC 1928 target refusal codes (0x02..=0x06) map to TargetFailure.
    for code in [0x02u8, 0x03, 0x04, 0x05, 0x06] {
        let err = classify_mieru_error(honk_mieru::MieruError::Socks5Reply(code));
        assert!(
            target_failure(&err),
            "code 0x{code:02x} must be TargetFailure"
        );
        assert!(!node_failure(&err));
    }
    // Proxy/command errors and crypto/protocol/timeout errors map to NodeFailure.
    for err in [
        honk_mieru::MieruError::Socks5Reply(0x01),
        honk_mieru::MieruError::Socks5Reply(0x07),
        honk_mieru::MieruError::Crypto("bad tag".into()),
        honk_mieru::MieruError::Protocol("bad header".into()),
        honk_mieru::MieruError::Timeout,
    ] {
        let mapped = classify_mieru_error(err);
        assert!(node_failure(&mapped));
        assert!(!target_failure(&mapped));
    }
    // Stream IO errors wrapping MieruError::Socks5Reply(0x05) map to TargetFailure.
    let io_target =
        classify_stream_io_error(honk_mieru::MieruError::Socks5Reply(0x05).into_io_error());
    assert!(crate::proxy::io_target_failure(&io_target));
}

#[tokio::test]
async fn mieru_udp_transport_framing_full_cone_domain_projection_and_empty_datagram() {
    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let target: SocketAddr = "93.184.216.34:53".parse().unwrap();
    let other_target: SocketAddr = "1.1.1.1:5353".parse().unwrap();
    let transport = MieruUdpTransport::new(Box::new(client_io), target, Some("dns.example"), None);
    assert!(transport.allows_full_cone_replies());
    assert!(transport.size_rejection_is_packet_local());

    // 1. Oversized datagram is rejected locally with PacketRejection::InvalidSize without tearing.
    let huge = vec![0xab; 65_530];
    let err = transport.send_packet(&huge).await.unwrap_err();
    assert_eq!(
        packet_rejection(&err.into()),
        Some(PacketRejection::InvalidSize)
    );
    assert!(!transport.frame_stream_torn());

    // 2. Send dialed domain (goes as ATYP_DOMAIN), a second numeric target (goes numeric,
    //    even if a different domain was passed), and a zero-length datagram.
    let admitted = AtomicBool::new(false);
    transport
        .send_to(target, Some("dns.example"), b"q1", true, Some(&admitted))
        .await
        .unwrap();
    assert!(admitted.load(Ordering::Acquire));

    transport
        .send_to(other_target, Some("other.example"), b"", false, None)
        .await
        .unwrap();

    // Server reads both frames and verifies wire framing + dialed_name rule.
    let mut wire = vec![0u8; 256];
    let n = server_io.read(&mut wire).await.unwrap();
    let (peer1, p1, c1) = honk_mieru::try_decode_udp_associate_frame(&wire[..n])
        .unwrap()
        .unwrap();
    assert_eq!(
        peer1,
        honk_mieru::TargetAddr::Domain("dns.example".into(), 53)
    );
    assert_eq!(p1, b"q1");
    let (peer2, p2, c2) = honk_mieru::try_decode_udp_associate_frame(&wire[c1..n])
        .unwrap()
        .unwrap();
    assert_eq!(peer2, honk_mieru::TargetAddr::Socket(other_target));
    assert!(p2.is_empty());
    assert_eq!(c1 + c2, n);

    // 3. Server sends back:
    //    (a) unprojectable foreign domain (must be dropped whole without DNS)
    //    (b) echoed dialed domain with folded case (projects to `target`)
    //    (c) IPv4-mapped IPv6 address (must canonicalize to IPv4)
    //    (d) empty datagram from real peer
    let foreign = honk_mieru::encode_udp_associate_frame(
        &honk_mieru::TargetAddr::Domain("evil.example".into(), 53),
        b"drop-me",
    )
    .unwrap();
    let echoed = honk_mieru::encode_udp_associate_frame(
        &honk_mieru::TargetAddr::Domain("DNS.EXAMPLE".into(), 53),
        b"ans1",
    )
    .unwrap();
    let mapped_v6: SocketAddr = "[::ffff:8.8.8.8]:53".parse().unwrap();
    let mapped =
        honk_mieru::encode_udp_associate_frame(&honk_mieru::TargetAddr::Socket(mapped_v6), b"ans2")
            .unwrap();
    let empty_reply =
        honk_mieru::encode_udp_associate_frame(&honk_mieru::TargetAddr::Socket(other_target), b"")
            .unwrap();
    server_io.write_all(&foreign).await.unwrap();
    server_io.write_all(&echoed).await.unwrap();
    server_io.write_all(&mapped).await.unwrap();
    server_io.write_all(&empty_reply).await.unwrap();
    server_io.flush().await.unwrap();

    let mut buf = [0u8; 64];
    let (n1, from1) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!(&buf[..n1], b"ans1");
    assert_eq!(from1, target);

    let (n2, from2) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!(&buf[..n2], b"ans2");
    assert_eq!(from2, "8.8.8.8:53".parse::<SocketAddr>().unwrap());

    let (n3, from3) = transport.recv_packet(&mut buf).await.unwrap();
    assert_eq!(n3, 0);
    assert_eq!(from3, other_target);
}

#[tokio::test]
async fn mieru_udp_transport_poisons_stream_on_mid_frame_cancellation() {
    // Tiny duplex capacity forces a large frame write to suspend partway through.
    let (client_io, _server_io) = tokio::io::duplex(32);
    let target: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let transport = MieruUdpTransport::new(Box::new(client_io), target, None, None);

    let payload = vec![0x42u8; 1024];
    let admitted = AtomicBool::new(false);
    {
        let mut send_fut =
            std::pin::pin!(transport.send_to(target, None, &payload, true, Some(&admitted)));
        assert!(futures_util::poll!(send_fut.as_mut()).is_pending());
        // Drop send_fut mid-frame!
    }
    assert!(admitted.load(Ordering::Acquire));
    assert!(transport.frame_stream_torn());

    let next_err = transport.send_packet(b"after-tear").await.unwrap_err();
    assert!(is_frame_interrupted(&next_err));
}

#[tokio::test]
async fn mieru_dial_over_rejects_non_single_tcp_nodes_with_tunnel_unsupported() {
    let handler = MieruHandler::new();
    let target: SocketAddr = "127.0.0.1:80".parse().unwrap();
    let opts = TunnelDialOptions::new(Duration::from_secs(2));

    for link in [
        "mierus://alice:secret@127.0.0.1?port=8964&protocol=UDP#udp",
        "mierus://alice:secret@127.0.0.1?port=2012-2022&protocol=TCP#range",
        "mierus://alice:secret@127.0.0.1?port=8964&protocol=TCP&port=8965&protocol=TCP#multi",
    ] {
        let node = Node::from_share_link(link).unwrap();
        let mut guard = NodeRuntime::try_ephemeral_guarded(&node).unwrap();
        let (c1, _s1) = tokio::io::duplex(1024);
        let err = handler
            .dial_over(guard.runtime(), Box::new(c1), target, None, opts)
            .await
            .unwrap_err();
        assert!(tunnel_unsupported(&err), "TCP dial_over must reject {link}");

        let (c2, _s2) = tokio::io::duplex(1024);
        let err = handler
            .dial_udp_over(guard.runtime(), Box::new(c2), target, None, opts)
            .await
            .unwrap_err();
        assert!(tunnel_unsupported(&err), "UDP dial_over must reject {link}");
        guard.close().await.unwrap();
    }
}

#[tokio::test]
async fn mieru_runtime_is_lazy_reused_across_reload_and_cleanly_shutdown() {
    let node = Node::from_share_link("mierus://alice:secret@127.0.0.1?port=8964&protocol=TCP#lazy")
        .unwrap();
    let gen1 = Arc::new(OutboundRuntimeRegistry::build(std::slice::from_ref(&node)).unwrap());
    let rt1 = gen1.get(&node.id).unwrap();
    assert!(matches!(rt1.runtime, ProtocolRuntime::Mieru(_)));
    // Lazy: zero live underlays until traffic or warm-up.
    assert_eq!(rt1.warm_counts().sessions, 0);

    // Reload with identical semantic config reuses the exact NodeRuntime Arc.
    let (gen2, reused) = OutboundRuntimeRegistry::build_reusing(
        std::slice::from_ref(&node),
        16,
        Some(gen1.as_ref()),
    )
    .unwrap();
    assert!(reused.contains(&node.id));
    assert!(Arc::ptr_eq(&rt1, &gen2.get(&node.id).unwrap()));
    gen1.mark_moved_out(reused);

    // Retiring gen1 leaves the moved-out runtime untouched; shutting down gen2 closes it cleanly.
    gen1.retire_reusable_state().await;
    gen1.shutdown().await;
    gen2.shutdown().await;
    assert!(!gen2.tasks_failed());
}
