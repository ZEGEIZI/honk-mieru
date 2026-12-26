//! Independent wire-level loopback tests for `honk-mieru`:
//! exercises TCP `StreamUnderlay`, UDP `PacketUnderlay` (with simulated drop &
//! reordering), `HANDSHAKE_STANDARD`, `HANDSHAKE_NO_WAIT` (0-RTT), `tcpFragment`,
//! `LowEntropyMode`, SOCKS5 `UDP ASSOCIATE` (`PacketOverStream`), `Socks5Reply`
//! target refusal, and single-session `dial_over_stream`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use honk_mieru::cipher::{
    BlockCipher, DEFAULT_NONCE_SIZE, DEFAULT_OVERHEAD, block_cipher_list_from_password,
    check_user_from_hint, hash_password,
};
use honk_mieru::protocol::low_entropy::{
    decode_low_entropy_encrypted_payload, encode_low_entropy_encrypted_payload,
    prepare_low_entropy_for_send,
};
use honk_mieru::protocol::metadata::{
    DataAckMetadata, METADATA_LENGTH, Metadata, ProtocolType, SessionMetadata, StatusCode,
};
use honk_mieru::protocol::underlay_packet::PACKET_NON_HEADER_POS;
use honk_mieru::{
    Client, ClientConfig, ConnectedPacketSocket, DEFAULT_MTU, HandshakeMode,
    LowEntropyMaskRotation, LowEntropyMode, LowEntropyPattern, MieruError, MultiplexingLevel,
    NoncePattern, NonceType, PacketSocket, PaddingPattern, PortBinding, SOCKS5_CMD_CONNECT,
    SOCKS5_CMD_UDP_ASSOCIATE, TargetAddr, TcpFragment, TcpFragmentTarget, TokioTaskSpawner,
    TrafficPattern, TrafficPatternConfig, TransportKind, UnderlayConnector, UnderlayStream,
    dial_over_stream, encode_udp_associate_frame, try_decode_udp_associate_frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const USER: &str = "test-user";
const PASS: &str = "super-secret-password";

/// Minimal independent TCP wire peer speaking Mieru v3 + SOCKS5 echo/refusal.
async fn spawn_mock_tcp_server(
    refuse_port: Option<u16>,
    reply_low_entropy: Option<(LowEntropyMode, LowEntropyMaskRotation)>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hashed = hash_password(PASS.as_bytes(), USER.as_bytes());

    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut enc_meta =
                    vec![0u8; DEFAULT_NONCE_SIZE + METADATA_LENGTH + DEFAULT_OVERHEAD];
                if conn.read_exact(&mut enc_meta).await.is_err() {
                    return;
                }
                assert!(
                    check_user_from_hint(USER.as_bytes(), &enc_meta[..DEFAULT_NONCE_SIZE]),
                    "client must always embed user hint in nonce"
                );
                let mut candidates = block_cipher_list_from_password(&hashed, false).unwrap();
                let mut matched = None;
                let mut first_plain = Vec::new();
                for c in &mut candidates {
                    if let Ok(plain) = c.decrypt(&enc_meta) {
                        first_plain = plain;
                        matched = Some(c.clone());
                        break;
                    }
                }
                let mut recv_c = matched.expect("server decrypts client first segment");
                let mut send_c = recv_c.clone_fresh();

                let mut first_meta = Some(Metadata::unmarshal(&first_plain).unwrap());
                let mut session_bufs: std::collections::HashMap<u32, Vec<u8>> =
                    std::collections::HashMap::new();
                let mut session_udp: std::collections::HashMap<u32, bool> =
                    std::collections::HashMap::new();
                let mut session_seq: std::collections::HashMap<u32, u32> =
                    std::collections::HashMap::new();

                loop {
                    let meta = if let Some(m) = first_meta.take() {
                        m
                    } else {
                        let mut em = vec![0u8; METADATA_LENGTH + DEFAULT_OVERHEAD];
                        if conn.read_exact(&mut em).await.is_err() {
                            break;
                        }
                        let pm = recv_c.decrypt(&em).unwrap();
                        Metadata::unmarshal(&pm).unwrap()
                    };

                    let (sid, payload) = match meta {
                        Metadata::Session(ss) => {
                            let payload = if ss.payload_len > 0 {
                                let mut ep = vec![0u8; ss.payload_len as usize + DEFAULT_OVERHEAD];
                                conn.read_exact(&mut ep).await.unwrap();
                                recv_c.decrypt(&ep).unwrap()
                            } else {
                                Vec::new()
                            };
                            if ss.suffix_len > 0 {
                                let mut pad = vec![0u8; ss.suffix_len as usize];
                                conn.read_exact(&mut pad).await.unwrap();
                            }
                            if ss.protocol == ProtocolType::OpenSessionRequest {
                                // Send OpenSessionResponse (seq = 0)
                                let mut resp = SessionMetadata {
                                    protocol: ProtocolType::OpenSessionResponse,
                                    timestamp_min: 0,
                                    session_id: ss.session_id,
                                    seq: 0,
                                    status_code: StatusCode::Ok as u8,
                                    payload_len: 0,
                                    suffix_len: 0,
                                };
                                let mut wire = Vec::new();
                                send_c.encrypt_into(&mut wire, &resp.marshal()).unwrap();
                                conn.write_all(&wire).await.unwrap();
                                session_seq.insert(ss.session_id, 1);
                            } else if ss.protocol == ProtocolType::CloseSessionRequest {
                                let next_s = *session_seq.get(&ss.session_id).unwrap_or(&1);
                                let mut resp = SessionMetadata {
                                    protocol: ProtocolType::CloseSessionResponse,
                                    timestamp_min: 0,
                                    session_id: ss.session_id,
                                    seq: next_s,
                                    status_code: StatusCode::Ok as u8,
                                    payload_len: 0,
                                    suffix_len: 0,
                                };
                                let mut wire = Vec::new();
                                send_c.encrypt_into(&mut wire, &resp.marshal()).unwrap();
                                let _ = conn.write_all(&wire).await;
                                continue;
                            }
                            (ss.session_id, payload)
                        }
                        Metadata::DataAck(das) => {
                            if das.prefix_len > 0 {
                                let mut pad = vec![0u8; das.prefix_len as usize];
                                conn.read_exact(&mut pad).await.unwrap();
                            }
                            let payload = if das.payload_len > 0 {
                                let mut ep = vec![0u8; das.payload_len as usize + DEFAULT_OVERHEAD];
                                conn.read_exact(&mut ep).await.unwrap();
                                let to_dec = if das.protocol.is_low_entropy() {
                                    decode_low_entropy_encrypted_payload(&ep, &das).unwrap()
                                } else {
                                    ep
                                };
                                recv_c.decrypt(&to_dec).unwrap()
                            } else {
                                Vec::new()
                            };
                            if das.suffix_len > 0 {
                                let mut pad = vec![0u8; das.suffix_len as usize];
                                conn.read_exact(&mut pad).await.unwrap();
                            }
                            (das.session_id, payload)
                        }
                    };

                    if payload.is_empty() {
                        continue;
                    }
                    let buf = session_bufs.entry(sid).or_default();
                    buf.extend_from_slice(&payload);

                    // Parse SOCKS5 request once per session
                    if let std::collections::hash_map::Entry::Vacant(e) = session_udp.entry(sid) {
                        if buf.len() < 4 {
                            continue;
                        }
                        assert_eq!(buf[0], 5);
                        let cmd = buf[1];
                        let Ok((dst, addr_len)) = TargetAddr::decode_socks5_addr(&buf[3..]) else {
                            continue;
                        };
                        buf.drain(..3 + addr_len);
                        let dst_port = match dst {
                            TargetAddr::Socket(s) => s.port(),
                            TargetAddr::Domain(_, p) => p,
                        };
                        let reply = if refuse_port == Some(dst_port) {
                            0x05
                        } else {
                            0x00
                        };
                        let s5_resp = [5, reply, 0, 1, 127, 0, 0, 1, 0, 80];
                        let seq = session_seq.entry(sid).or_insert(1);
                        send_tcp_data(
                            &mut conn,
                            &mut send_c,
                            sid,
                            *seq,
                            &s5_resp,
                            reply_low_entropy,
                        )
                        .await;
                        *seq += 1;
                        e.insert(cmd == SOCKS5_CMD_UDP_ASSOCIATE);
                        if reply != 0 {
                            continue;
                        }
                    }

                    // Echo remaining bytes (or UDP associate frames with swapped peer port)
                    let is_udp = *session_udp.get(&sid).unwrap_or(&false);
                    if is_udp {
                        while let Some((peer, dgram, consumed)) =
                            try_decode_udp_associate_frame(buf).unwrap()
                        {
                            buf.drain(..consumed);
                            let wire = encode_udp_associate_frame(&peer, &dgram).unwrap();
                            let seq = session_seq.entry(sid).or_insert(1);
                            send_tcp_data(
                                &mut conn,
                                &mut send_c,
                                sid,
                                *seq,
                                &wire,
                                reply_low_entropy,
                            )
                            .await;
                            *seq += 1;
                        }
                    } else if !buf.is_empty() {
                        let echo = std::mem::take(buf);
                        for chunk in echo.chunks(16384) {
                            let seq = session_seq.entry(sid).or_insert(1);
                            send_tcp_data(
                                &mut conn,
                                &mut send_c,
                                sid,
                                *seq,
                                chunk,
                                reply_low_entropy,
                            )
                            .await;
                            *seq += 1;
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn send_tcp_data(
    conn: &mut TcpStream,
    send_c: &mut BlockCipher,
    sid: u32,
    seq: u32,
    payload: &[u8],
    le: Option<(LowEntropyMode, LowEntropyMaskRotation)>,
) {
    let mut das = if let Some((mode, rot)) = le {
        let encoded_len =
            honk_mieru::protocol::low_entropy::low_entropy_encoded_payload_len(payload.len(), mode)
                .unwrap();
        let mut d = DataAckMetadata {
            protocol: ProtocolType::DataServerToClientLowEntropy,
            low_entropy_mode: mode as u8,
            timestamp_min: 0,
            session_id: sid,
            seq,
            unack_seq: 0,
            window_size: 4096,
            fragment: 0,
            prefix_len: 0,
            payload_len: encoded_len,
            suffix_len: 0,
            low_entropy_mask: 0,
            extracted_payload_len: payload.len() as u16,
            low_entropy_mask_rotation: rot.0,
        };
        prepare_low_entropy_for_send(&mut d, payload.len()).unwrap();
        d
    } else {
        DataAckMetadata {
            protocol: ProtocolType::DataServerToClient,
            low_entropy_mode: 0,
            timestamp_min: 0,
            session_id: sid,
            seq,
            unack_seq: 0,
            window_size: 4096,
            fragment: 0,
            prefix_len: 0,
            payload_len: payload.len() as u16,
            suffix_len: 0,
            low_entropy_mask: 0,
            extracted_payload_len: 0,
            low_entropy_mask_rotation: 0,
        }
    };

    let mut wire = Vec::new();
    send_c.encrypt_into(&mut wire, &das.marshal()).unwrap();
    if le.is_some() {
        let mut enc = Vec::new();
        send_c.encrypt_into(&mut enc, payload).unwrap();
        let le_wire = encode_low_entropy_encrypted_payload(&enc, &das).unwrap();
        wire.extend_from_slice(&le_wire);
    } else {
        send_c.encrypt_into(&mut wire, payload).unwrap();
    }
    conn.write_all(&wire).await.unwrap();
}

/// Wrapper UDP socket that drops every Nth outbound packet to prove ARQ retransmission works!
struct LossySocket {
    inner: UdpSocket,
    drop_every: usize,
    sent: AtomicUsize,
}

#[async_trait]
impl PacketSocket for LossySocket {
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        let idx = self.sent.fetch_add(1, Ordering::Relaxed) + 1;
        if self.drop_every > 0 && idx.is_multiple_of(self.drop_every) {
            return Ok(buf.len());
        }
        self.inner.send_to(buf, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

struct LossyConnector {
    drop_every: usize,
}

#[async_trait]
impl UnderlayConnector for LossyConnector {
    async fn connect_tcp(
        &self,
        _host: &str,
        _port: u16,
        _t: Duration,
    ) -> io::Result<UnderlayStream> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "udp only"))
    }

    async fn connect_udp(
        &self,
        host: &str,
        port: u16,
        _timeout: Duration,
    ) -> io::Result<ConnectedPacketSocket> {
        let remote_addr: SocketAddr = format!("{host}:{port}").parse().unwrap();
        let inner = UdpSocket::bind("127.0.0.1:0").await?;
        Ok(ConnectedPacketSocket {
            socket: Arc::new(LossySocket {
                inner,
                drop_every: self.drop_every,
                sent: AtomicUsize::new(0),
            }),
            remote_addr,
        })
    }
}

/// Minimal independent UDP wire peer supporting ARQ open/data/ack/close echo.
async fn spawn_mock_udp_server() -> SocketAddr {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let hashed = hash_password(PASS.as_bytes(), USER.as_bytes());

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let mut sessions: std::collections::HashMap<u32, (u32, u32, bool, Vec<u8>)> =
            std::collections::HashMap::new();
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if n < PACKET_NON_HEADER_POS {
                continue;
            }
            let pkt = &buf[..n];
            let nonce: [u8; DEFAULT_NONCE_SIZE] = pkt[..DEFAULT_NONCE_SIZE].try_into().unwrap();
            assert!(check_user_from_hint(USER.as_bytes(), &nonce));
            let mut candidates = block_cipher_list_from_password(&hashed, true).unwrap();
            let mut matched = None;
            let mut plain_meta = Vec::new();
            for c in &mut candidates {
                if let Ok(p) = c.decrypt(&pkt[..PACKET_NON_HEADER_POS]) {
                    plain_meta = p;
                    matched = Some(c.clone());
                    break;
                }
            }
            let Some(mut cipher) = matched else {
                continue;
            };
            let meta = Metadata::unmarshal(&plain_meta).unwrap();
            let rem = &pkt[PACKET_NON_HEADER_POS..];

            match meta {
                Metadata::Session(ss) => {
                    let payload = if ss.payload_len > 0 {
                        let wl = ss.payload_len as usize + DEFAULT_OVERHEAD;
                        cipher.decrypt_with_nonce(&rem[..wl], &nonce).unwrap()
                    } else {
                        Vec::new()
                    };
                    if ss.protocol == ProtocolType::OpenSessionRequest {
                        let entry = sessions
                            .entry(ss.session_id)
                            .or_insert_with(|| (0, 1, false, Vec::new()));
                        if entry.0 == 0 {
                            entry.0 = 1;
                            entry.3.extend_from_slice(&payload);
                        }
                        // Send OpenSessionResponse (seq 0)
                        let mut resp = SessionMetadata {
                            protocol: ProtocolType::OpenSessionResponse,
                            timestamp_min: 0,
                            session_id: ss.session_id,
                            seq: 0,
                            status_code: 0,
                            payload_len: 0,
                            suffix_len: 0,
                        };
                        let mut out = Vec::new();
                        cipher.encrypt_into(&mut out, &resp.marshal()).unwrap();
                        let _ = sock.send_to(&out, peer).await;

                        // Also process piggybacked SOCKS5 request if present
                        if !entry.2
                            && entry.3.len() >= 4
                            && let Ok((_, alen)) = TargetAddr::decode_socks5_addr(&entry.3[3..])
                        {
                            entry.3.drain(..3 + alen);
                            entry.2 = true;
                            send_udp_data(
                                &sock,
                                peer,
                                &mut cipher,
                                ss.session_id,
                                entry.1,
                                entry.0,
                                &[5, 0, 0, 1, 127, 0, 0, 1, 0, 80],
                            )
                            .await;
                            entry.1 += 1;
                            if !entry.3.is_empty() {
                                let echo = std::mem::take(&mut entry.3);
                                send_udp_data(
                                    &sock,
                                    peer,
                                    &mut cipher,
                                    ss.session_id,
                                    entry.1,
                                    entry.0,
                                    &echo,
                                )
                                .await;
                                entry.1 += 1;
                            }
                        }
                    } else if ss.protocol == ProtocolType::CloseSessionRequest {
                        let mut resp = SessionMetadata {
                            protocol: ProtocolType::CloseSessionResponse,
                            timestamp_min: 0,
                            session_id: ss.session_id,
                            seq: 999,
                            status_code: 0,
                            payload_len: 0,
                            suffix_len: 0,
                        };
                        let mut out = Vec::new();
                        cipher.encrypt_into(&mut out, &resp.marshal()).unwrap();
                        let _ = sock.send_to(&out, peer).await;
                    }
                }
                Metadata::DataAck(das) => {
                    let Some(entry) = sessions.get_mut(&das.session_id) else {
                        continue;
                    };
                    if das.protocol.is_ack() {
                        continue;
                    }
                    let rem = &rem[das.prefix_len as usize..];
                    let payload = if das.payload_len > 0 {
                        let wl = das.payload_len as usize + DEFAULT_OVERHEAD;
                        let enc = &rem[..wl];
                        if das.protocol.is_low_entropy() {
                            let dec = decode_low_entropy_encrypted_payload(enc, &das).unwrap();
                            cipher.decrypt_with_nonce(&dec, &nonce).unwrap()
                        } else {
                            cipher.decrypt_with_nonce(enc, &nonce).unwrap()
                        }
                    } else {
                        Vec::new()
                    };
                    if das.seq == entry.0 {
                        entry.0 += 1;
                        entry.3.extend_from_slice(&payload);
                    }
                    // Acknowledge client progress
                    let mut ack = DataAckMetadata {
                        protocol: ProtocolType::AckServerToClient,
                        low_entropy_mode: 0,
                        timestamp_min: 0,
                        session_id: das.session_id,
                        seq: entry.1.saturating_sub(1),
                        unack_seq: entry.0,
                        window_size: 4096,
                        fragment: 0,
                        prefix_len: 0,
                        payload_len: 0,
                        suffix_len: 0,
                        low_entropy_mask: 0,
                        extracted_payload_len: 0,
                        low_entropy_mask_rotation: 0,
                    };
                    let mut out = Vec::new();
                    cipher.encrypt_into(&mut out, &ack.marshal()).unwrap();
                    let _ = sock.send_to(&out, peer).await;

                    if !entry.2
                        && entry.3.len() >= 4
                        && let Ok((_, alen)) = TargetAddr::decode_socks5_addr(&entry.3[3..])
                    {
                        entry.3.drain(..3 + alen);
                        entry.2 = true;
                        send_udp_data(
                            &sock,
                            peer,
                            &mut cipher,
                            das.session_id,
                            entry.1,
                            entry.0,
                            &[5, 0, 0, 1, 127, 0, 0, 1, 0, 80],
                        )
                        .await;
                        entry.1 += 1;
                    }
                    if entry.2 && !entry.3.is_empty() {
                        let echo = std::mem::take(&mut entry.3);
                        for ch in echo.chunks(800) {
                            send_udp_data(
                                &sock,
                                peer,
                                &mut cipher,
                                das.session_id,
                                entry.1,
                                entry.0,
                                ch,
                            )
                            .await;
                            entry.1 += 1;
                        }
                    }
                }
            }
        }
    });
    addr
}

async fn send_udp_data(
    sock: &UdpSocket,
    peer: SocketAddr,
    cipher: &mut BlockCipher,
    sid: u32,
    seq: u32,
    unack: u32,
    payload: &[u8],
) {
    let mut das = DataAckMetadata {
        protocol: ProtocolType::DataServerToClient,
        low_entropy_mode: 0,
        timestamp_min: 0,
        session_id: sid,
        seq,
        unack_seq: unack,
        window_size: 4096,
        fragment: 0,
        prefix_len: 0,
        payload_len: payload.len() as u16,
        suffix_len: 0,
        low_entropy_mask: 0,
        extracted_payload_len: 0,
        low_entropy_mask_rotation: 0,
    };
    let mut out = Vec::new();
    cipher.encrypt_into(&mut out, &das.marshal()).unwrap();
    let nonce: [u8; DEFAULT_NONCE_SIZE] = out[..DEFAULT_NONCE_SIZE].try_into().unwrap();
    cipher
        .encrypt_with_nonce_into(&mut out, &nonce, payload)
        .unwrap();
    let _ = sock.send_to(&out, peer).await;
}

#[tokio::test]
async fn tcp_multiplexed_bulk_low_entropy_and_fragment_roundtrip() {
    let server_addr = spawn_mock_tcp_server(
        Some(9999),
        Some((LowEntropyMode::Mode40, LowEntropyMaskRotation(32))),
    )
    .await;

    let tp = TrafficPatternConfig::new(Some(TrafficPattern {
        seed: Some(7),
        tcp_fragment: Some(TcpFragment {
            enable: Some(true),
            max_sleep_ms: Some(1),
            target: Some(TcpFragmentTarget::FirstWrite),
            min_len: Some(4),
            max_len: Some(16),
            max_fragments: Some(4),
        }),
        nonce: Some(NoncePattern {
            nonce_type: Some(NonceType::Printable),
            min_len: Some(6),
            max_len: Some(10),
            ..Default::default()
        }),
        padding: Some(PaddingPattern {
            max_middle_padding_len: Some(16),
            max_end_padding_len: Some(32),
        }),
        low_entropy: Some(LowEntropyPattern {
            mode: Some(LowEntropyMode::Mode32),
            mask_rotation: Some(LowEntropyMaskRotation(5)),
        }),
        ..Default::default()
    }))
    .unwrap();

    let client = Client::start_default(ClientConfig {
        username: USER.into(),
        password: PASS.into(),
        host: "127.0.0.1".into(),
        port_bindings: vec![PortBinding {
            start: server_addr.port(),
            end: server_addr.port(),
            transport: TransportKind::Stream,
        }],
        mtu: DEFAULT_MTU,
        multiplexing: MultiplexingLevel::High,
        handshake_mode: HandshakeMode::Standard,
        traffic_pattern: tp,
    })
    .unwrap();

    client.warm(Duration::from_secs(3)).await.unwrap();
    assert!(client.has_usable_underlay());

    // 4 concurrent streams each transferring 64 KiB (multi-segment in MODE_32)
    let mut handles = Vec::new();
    for id in 0u8..4 {
        let c = Arc::clone(&client);
        handles.push(tokio::spawn(async move {
            let target = TargetAddr::Domain("echo.example".into(), 443);
            let mut stream = c.dial_tcp(&target, Duration::from_secs(5)).await.unwrap();
            let payload: Vec<u8> = (0..65_536).map(|i| (i as u8).wrapping_add(id)).collect();
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
            let mut got = vec![0u8; payload.len()];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Target refusal must surface as typed Socks5Reply(0x05), not underlay failure.
    let err = match client
        .dial_tcp(
            &TargetAddr::Socket("127.0.0.1:9999".parse().unwrap()),
            Duration::from_secs(3),
        )
        .await
    {
        Ok(_) => panic!("expected socks5 refusal"),
        Err(err) => err,
    };
    assert!(matches!(err, MieruError::Socks5Reply(0x05)), "got {err:?}");

    // UDP ASSOCIATE framing over the same client
    let mut udp_stream = client
        .dial_udp_associate(
            &TargetAddr::Socket("8.8.8.8:53".parse().unwrap()),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    let frame = encode_udp_associate_frame(
        &TargetAddr::Socket("1.1.1.1:53".parse().unwrap()),
        b"hello-udp-assoc",
    )
    .unwrap();
    udp_stream.write_all(&frame).await.unwrap();
    udp_stream.flush().await.unwrap();
    let mut rx_buf = vec![0u8; frame.len()];
    udp_stream.read_exact(&mut rx_buf).await.unwrap();
    let (peer, body, consumed) = try_decode_udp_associate_frame(&rx_buf).unwrap().unwrap();
    assert_eq!(consumed, frame.len());
    assert_eq!(peer, TargetAddr::Socket("1.1.1.1:53".parse().unwrap()));
    assert_eq!(body, b"hello-udp-assoc");

    client.close();
}

#[tokio::test]
async fn tcp_no_wait_0rtt_and_dial_over_stream() {
    let server_addr = spawn_mock_tcp_server(None, None).await;
    let cfg = ClientConfig {
        username: USER.into(),
        password: PASS.into(),
        host: "127.0.0.1".into(),
        port_bindings: vec![PortBinding {
            start: server_addr.port(),
            end: server_addr.port(),
            transport: TransportKind::Stream,
        }],
        mtu: DEFAULT_MTU,
        multiplexing: MultiplexingLevel::Low,
        handshake_mode: HandshakeMode::NoWait,
        traffic_pattern: TrafficPatternConfig::new(None).unwrap(),
    };

    // 0-RTT via ClientMux
    let client = Client::start_default(cfg.clone()).unwrap();
    let mut stream = client
        .dial_tcp(
            &TargetAddr::Socket("93.184.216.34:80".parse().unwrap()),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    stream.write_all(b"0rtt-payload").await.unwrap();
    stream.flush().await.unwrap();
    let mut out = [0u8; 12];
    stream.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"0rtt-payload");
    assert!(stream.is_target_confirmed());
    client.close();

    // Tunneled dial_over_stream (proxy chain path)
    let carrier = TcpStream::connect(server_addr).await.unwrap();
    let mut tunneled = dial_over_stream(
        &cfg,
        Box::new(carrier),
        SOCKS5_CMD_CONNECT,
        &TargetAddr::Domain("chain.example".into(), 443),
        Duration::from_secs(3),
        true,
        Arc::new(TokioTaskSpawner),
    )
    .await
    .unwrap();
    tunneled.write_all(b"chained-hello").await.unwrap();
    tunneled.flush().await.unwrap();
    let mut out2 = [0u8; 13];
    tunneled.read_exact(&mut out2).await.unwrap();
    assert_eq!(&out2, b"chained-hello");
}

#[tokio::test]
async fn udp_underlay_arq_recovers_from_packet_loss() {
    let server_addr = spawn_mock_udp_server().await;
    let client = Client::start(
        ClientConfig {
            username: USER.into(),
            password: PASS.into(),
            host: "127.0.0.1".into(),
            port_bindings: vec![PortBinding {
                start: server_addr.port(),
                end: server_addr.port(),
                transport: TransportKind::Packet,
            }],
            mtu: 1400,
            multiplexing: MultiplexingLevel::Low,
            handshake_mode: HandshakeMode::Standard,
            traffic_pattern: TrafficPatternConfig::new(None).unwrap(),
        },
        Arc::new(LossyConnector { drop_every: 3 }),
        Arc::new(TokioTaskSpawner),
    )
    .unwrap();

    let mut stream = client
        .dial_tcp(
            &TargetAddr::Socket("1.2.3.4:443".parse().unwrap()),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    client.close();
}

fn stream_config() -> ClientConfig {
    ClientConfig {
        username: USER.into(),
        password: PASS.into(),
        host: "127.0.0.1".into(),
        port_bindings: vec![PortBinding {
            start: 8964,
            end: 8964,
            transport: TransportKind::Stream,
        }],
        mtu: DEFAULT_MTU,
        multiplexing: MultiplexingLevel::Low,
        handshake_mode: HandshakeMode::NoWait,
        traffic_pattern: TrafficPatternConfig::new(None).unwrap(),
    }
}

async fn tunnel(
    carrier: tokio::io::DuplexStream,
    standard: bool,
) -> honk_mieru::TunneledClientStream {
    dial_over_stream(
        &stream_config(),
        Box::new(carrier),
        SOCKS5_CMD_CONNECT,
        &TargetAddr::Domain("chain.example".into(), 443),
        Duration::from_secs(12),
        standard,
        Arc::new(TokioTaskSpawner),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn stream_reply_survives_cleanup_between_fragments() {
    let addr = spawn_mock_tcp_server(None, None).await;
    let mut peer = TcpStream::connect(addr).await.unwrap();
    let (carrier, mut relay) = tokio::io::duplex(8192);
    let bridge = tokio::spawn(async move {
        let (mut from_client, mut to_client) = tokio::io::split(&mut relay);
        let (mut from_server, mut to_server) = peer.split();
        let upload = tokio::io::copy(&mut from_client, &mut to_server);
        let download = async {
            let first = from_server.read_u8().await.unwrap();
            to_client.write_u8(first).await.unwrap();
            // A cleanup tick occurs every five seconds while the frame is incomplete.
            tokio::time::sleep(Duration::from_millis(5200)).await;
            tokio::io::copy(&mut from_server, &mut to_client).await
        };
        tokio::select! { _ = upload => (), _ = download => () }
    });
    let stream = tunnel(carrier, true).await;
    assert!(stream.is_target_confirmed());
    bridge.abort();
}

#[tokio::test]
async fn cancelled_chain_handshake_releases_carrier() {
    let (carrier, mut peer) = tokio::io::duplex(8192);
    {
        let dial = tunnel(carrier, true);
        tokio::pin!(dial);
        tokio::select! {
            _ = &mut dial => panic!("silent peer did not answer"),
            first = peer.read_u8() => { first.unwrap(); }
        }
    }
    tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut Vec::new()))
        .await
        .expect("cancelled dial retained its private carrier")
        .unwrap();
}

#[tokio::test]
async fn dropped_no_wait_tunnel_before_first_poll_releases_carrier() {
    let (carrier, mut peer) = tokio::io::duplex(8192);
    drop(tunnel(carrier, false).await);
    tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut Vec::new()))
        .await
        .expect("unpolled session retained its private carrier")
        .unwrap();
}

#[tokio::test]
async fn dropping_last_client_releases_idle_mux() {
    let connector = Arc::new(honk_mieru::TokioConnector);
    let weak = Arc::downgrade(&connector);
    let client = Client::start(stream_config(), connector, Arc::new(TokioTaskSpawner)).unwrap();
    tokio::task::yield_now().await;
    drop(client);
    tokio::time::timeout(Duration::from_secs(1), async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cleaner retained abandoned mux");
}

#[tokio::test]
async fn cancelled_chain_stops_a_blocked_private_writer() {
    let (carrier, mut peer) = tokio::io::duplex(1);
    {
        let dial = tunnel(carrier, true);
        tokio::pin!(dial);
        tokio::select! {
            _ = &mut dial => panic!("silent peer did not answer"),
            first = peer.read_u8() => { first.unwrap(); }
        }
        tokio::task::yield_now().await;
    }
    let mut unread = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut unread))
        .await
        .unwrap()
        .unwrap();
    assert!(unread.len() <= 1, "writer finished a cancelled request");
}

#[tokio::test]
async fn dropping_the_client_keeps_an_active_stream_usable() {
    let addr = spawn_mock_tcp_server(None, None).await;
    let mut cfg = stream_config();
    cfg.port_bindings[0].start = addr.port();
    cfg.port_bindings[0].end = addr.port();
    cfg.handshake_mode = HandshakeMode::Standard;
    let client = Client::start_default(cfg).unwrap();
    let mut stream = client
        .dial_tcp(
            &TargetAddr::Domain("example.org".into(), 80),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    drop(client);
    stream.write_all(b"live").await.unwrap();
    let mut reply = [0; 4];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"live");
}
