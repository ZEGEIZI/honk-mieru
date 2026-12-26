//! UDP packet underlay mirroring `enfein/mieru/v3/pkg/protocol/underlay_packet.go`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex as SyncMutex;
use tokio::sync::Notify;
use tracing::{debug, trace};

use super::TransportKind;
use super::low_entropy::{
    decode_low_entropy_encrypted_payload, encode_low_entropy_encrypted_payload,
    prepare_low_entropy_for_send,
};
use super::metadata::{
    DataAckMetadata, METADATA_LENGTH, Metadata, ProtocolType, SessionMetadata, StatusCode,
};
use super::padding::{
    PaddingPosition, max_padding_size_with_pattern, new_ascii_padding,
    new_recommended_session_padding,
};
use super::scheduler::ScheduleController;
use super::segment::Segment;
use super::session::{SessionCore, UnderlayTx, now_unix_micros};
use crate::cipher::{BlockCipher, DEFAULT_NONCE_SIZE, DEFAULT_OVERHEAD, KEY_REFRESH_INTERVAL};
use crate::connector::{ConnectedPacketSocket, PacketSocket, TaskSpawner};
use crate::error::{MieruError, Result};
use crate::traffic_pattern::TrafficPattern;

pub const PACKET_OVERHEAD: usize = DEFAULT_NONCE_SIZE + METADATA_LENGTH + DEFAULT_OVERHEAD * 2;
pub const PACKET_NON_HEADER_POS: usize = DEFAULT_NONCE_SIZE + METADATA_LENGTH + DEFAULT_OVERHEAD;
const SESSION_CLEAN_INTERVAL: Duration = Duration::from_secs(5);
const IDLE_SESSION_TIMEOUT_US: i64 = 60_000_000;

pub struct PacketUnderlayWriter {
    socket: Arc<dyn PacketSocket>,
    remote_addr: SocketAddr,
    cipher: SyncMutex<BlockCipher>,
    mtu: usize,
    traffic_pattern: Option<TrafficPattern>,
    out_bytes: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
}

impl PacketUnderlayWriter {
    pub async fn write_segment(&self, mut seg: Segment) -> Result<()> {
        if self.done.load(Ordering::Acquire) {
            return Err(MieruError::UnderlayClosed);
        }

        let data_to_send = {
            let mut cipher = self.cipher.lock();
            let user_name = cipher.block_context().user_name.clone();
            match &mut seg.metadata {
                Metadata::Session(ss) => {
                    let max_pad = max_padding_size_with_pattern(
                        self.mtu,
                        TransportKind::Packet,
                        ss.payload_len as usize,
                        0,
                        self.traffic_pattern.as_ref(),
                        PaddingPosition::End,
                    );
                    let padding = new_recommended_session_padding(
                        max_pad,
                        PACKET_OVERHEAD + ss.payload_len as usize,
                        &user_name,
                    );
                    ss.suffix_len = padding.len() as u8;
                    let plain_meta = ss.marshal();
                    let mut buf = Vec::with_capacity(
                        PACKET_NON_HEADER_POS
                            + seg.payload.len()
                            + DEFAULT_OVERHEAD
                            + padding.len(),
                    );
                    cipher.encrypt_into(&mut buf, &plain_meta)?;
                    let nonce: [u8; DEFAULT_NONCE_SIZE] =
                        buf[..DEFAULT_NONCE_SIZE].try_into().expect("nonce written");
                    if !seg.payload.is_empty() {
                        cipher.encrypt_with_nonce_into(&mut buf, &nonce, &seg.payload)?;
                    }
                    buf.extend_from_slice(&padding);
                    buf
                }
                Metadata::DataAck(das) => {
                    let low_entropy = das.protocol.is_low_entropy();
                    if low_entropy {
                        prepare_low_entropy_for_send(das, seg.payload.len())?;
                    }
                    let pad1 = new_ascii_padding(
                        max_padding_size_with_pattern(
                            self.mtu,
                            TransportKind::Packet,
                            das.payload_len as usize,
                            0,
                            self.traffic_pattern.as_ref(),
                            PaddingPosition::Middle,
                        ),
                        0,
                    );
                    let pad2 = new_ascii_padding(
                        max_padding_size_with_pattern(
                            self.mtu,
                            TransportKind::Packet,
                            das.payload_len as usize,
                            pad1.len(),
                            self.traffic_pattern.as_ref(),
                            PaddingPosition::End,
                        ),
                        0,
                    );
                    das.prefix_len = pad1.len() as u8;
                    das.suffix_len = pad2.len() as u8;
                    let plain_meta = das.marshal();
                    let mut buf = Vec::with_capacity(
                        PACKET_NON_HEADER_POS
                            + pad1.len()
                            + das.payload_len as usize
                            + DEFAULT_OVERHEAD
                            + pad2.len(),
                    );
                    cipher.encrypt_into(&mut buf, &plain_meta)?;
                    let nonce: [u8; DEFAULT_NONCE_SIZE] =
                        buf[..DEFAULT_NONCE_SIZE].try_into().expect("nonce written");
                    buf.extend_from_slice(&pad1);
                    if !seg.payload.is_empty() {
                        if low_entropy {
                            let mut enc = Vec::with_capacity(seg.payload.len() + DEFAULT_OVERHEAD);
                            cipher.encrypt_with_nonce_into(&mut enc, &nonce, &seg.payload)?;
                            let wire = encode_low_entropy_encrypted_payload(&enc, das)?;
                            buf.extend_from_slice(&wire);
                        } else {
                            cipher.encrypt_with_nonce_into(&mut buf, &nonce, &seg.payload)?;
                        }
                    }
                    buf.extend_from_slice(&pad2);
                    if low_entropy && buf.len() > self.mtu {
                        return Err(MieruError::Protocol(format!(
                            "low entropy datagram {} exceeds MTU {}",
                            buf.len(),
                            self.mtu
                        )));
                    }
                    buf
                }
            }
        };

        self.socket
            .send_to(&data_to_send, self.remote_addr)
            .await
            .map_err(MieruError::Io)?;
        self.out_bytes
            .fetch_add(data_to_send.len() as u64, Ordering::Relaxed);
        Ok(())
    }
}

/// Client UDP underlay managing reliable ARQ sessions over one UDP socket.
pub struct PacketUnderlay {
    writer: Arc<PacketUnderlayWriter>,
    socket: Arc<dyn PacketSocket>,
    remote_addr: SocketAddr,
    sessions: Arc<SyncMutex<HashMap<u32, Arc<SessionCore>>>>,
    scheduler: Arc<ScheduleController>,
    in_bytes: Arc<AtomicU64>,
    out_bytes: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
    done_notify: Arc<Notify>,
    mtu: usize,
    traffic_pattern: Option<TrafficPattern>,
}

impl PacketUnderlay {
    pub fn start(
        connected: ConnectedPacketSocket,
        mtu: usize,
        block: BlockCipher,
        traffic_pattern: Option<TrafficPattern>,
        spawner: &Arc<dyn TaskSpawner>,
    ) -> Result<Arc<Self>> {
        if !block.is_stateless() {
            return Err(MieruError::Crypto(
                "packet underlay requires stateless block cipher".into(),
            ));
        }
        let in_bytes = Arc::new(AtomicU64::new(0));
        let out_bytes = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let done_notify = Arc::new(Notify::new());
        let sessions: Arc<SyncMutex<HashMap<u32, Arc<SessionCore>>>> =
            Arc::new(SyncMutex::new(HashMap::new()));
        let scheduler = Arc::new(ScheduleController::new());
        // The stateless cipher expires after half the key refresh interval (60 s).
        scheduler.set_remaining_time(KEY_REFRESH_INTERVAL / 2);

        let writer = Arc::new(PacketUnderlayWriter {
            socket: Arc::clone(&connected.socket),
            remote_addr: connected.remote_addr,
            cipher: SyncMutex::new(block.clone_fresh()),
            mtu,
            traffic_pattern: traffic_pattern.clone(),
            out_bytes: Arc::clone(&out_bytes),
            done: Arc::clone(&done),
        });

        let underlay = Arc::new(Self {
            writer,
            socket: connected.socket,
            remote_addr: connected.remote_addr,
            sessions,
            scheduler,
            in_bytes,
            out_bytes,
            done,
            done_notify,
            mtu,
            traffic_pattern,
        });

        let loop_underlay = Arc::clone(&underlay);
        let recv_cipher = block.clone_fresh();
        spawner.spawn(Box::pin(async move {
            loop_underlay.run_event_loop(recv_cipher).await;
        }));

        Ok(underlay)
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn traffic_pattern(&self) -> Option<&TrafficPattern> {
        self.traffic_pattern.as_ref()
    }

    pub fn scheduler(&self) -> &ScheduleController {
        &self.scheduler
    }

    pub fn in_bytes(&self) -> u64 {
        self.in_bytes.load(Ordering::Relaxed)
    }

    pub fn out_bytes(&self) -> u64 {
        self.out_bytes.load(Ordering::Relaxed)
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().len()
    }

    pub fn attach_session(
        &self,
        session: Arc<SessionCore>,
        spawner: &Arc<dyn TaskSpawner>,
    ) -> Result<()> {
        if self.is_done() {
            return Err(MieruError::UnderlayClosed);
        }
        let id = session.id();
        if id == 0 {
            return Err(MieruError::Protocol("session ID cannot be 0".into()));
        }
        {
            let mut map = self.sessions.lock();
            if self.is_done() {
                return Err(MieruError::UnderlayClosed);
            }
            if map.contains_key(&id) {
                return Err(MieruError::Protocol(format!("session {id} already exists")));
            }
            map.insert(id, Arc::clone(&session));
        }
        session.attach(
            UnderlayTx::Packet(Arc::clone(&self.writer)),
            TransportKind::Packet,
            spawner,
        );
        Ok(())
    }

    pub fn close(&self) {
        if !self.done.swap(true, Ordering::AcqRel) {
            self.done_notify.notify_waiters();
            let sessions: Vec<_> = self.sessions.lock().drain().map(|(_, s)| s).collect();
            for s in sessions {
                s.abort_with_error(MieruError::UnderlayClosed, true);
            }
        }
    }

    async fn run_event_loop(self: Arc<Self>, mut recv_cipher: BlockCipher) {
        let mut buf = vec![0u8; 2048];
        let mut clean_tick = tokio::time::interval(SESSION_CLEAN_INTERVAL);
        clean_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let err_opt: Option<MieruError> = loop {
            if self.is_done() {
                break None;
            }
            tokio::select! {
                biased;
                _ = self.done_notify.notified() => break None,
                _ = clean_tick.tick() => {
                    self.clean_sessions();
                    continue;
                }
                res = self.socket.recv_from(&mut buf) => match res {
                    Ok((n, peer)) => {
                        if !same_peer(peer, self.remote_addr) {
                            trace!(%peer, expected = %self.remote_addr, "dropped unsolicited UDP packet");
                            continue;
                        }
                        if n < PACKET_NON_HEADER_POS {
                            continue;
                        }
                        self.in_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        match parse_packet_segment(&buf[..n], &mut recv_cipher) {
                            Ok(seg) => self.dispatch_segment(seg).await,
                            Err(e) => {
                                trace!(error = %e, "dropped malformed or undecryptable UDP packet");
                            }
                        }
                    }
                    Err(e) => break Some(MieruError::Io(e)),
                }
            }
        };

        if let Some(err) = err_opt {
            if !self.is_done() {
                debug!(error = %err, "mieru packet underlay loop ended");
            }
            self.done.store(true, Ordering::Release);
            self.done_notify.notify_waiters();
            let sessions: Vec<_> = self.sessions.lock().drain().map(|(_, s)| s).collect();
            for s in sessions {
                let propagated = match &err {
                    MieruError::Io(e) => MieruError::Io(io::Error::new(e.kind(), e.to_string())),
                    _ => MieruError::UnderlayClosed,
                };
                s.abort_with_error(propagated, false);
            }
        } else {
            self.close();
        }
    }

    fn clean_sessions(&self) {
        let now = now_unix_micros();
        let mut to_abort = Vec::new();
        self.sessions.lock().retain(|_, s| {
            if s.is_closed() {
                return false;
            }
            if now.saturating_sub(s.last_rx_time_us()) > IDLE_SESSION_TIMEOUT_US {
                to_abort.push(Arc::clone(s));
                return false;
            }
            true
        });
        for s in to_abort {
            s.abort_with_error(MieruError::Timeout, true);
        }
    }

    async fn dispatch_segment(&self, seg: Segment) {
        let proto = seg.protocol();
        let sid = seg.session_id();
        trace!(
            session_id = sid,
            ?proto,
            payload_len = seg.payload.len(),
            "packet received segment"
        );

        if proto.is_session() {
            match proto {
                ProtocolType::OpenSessionResponse => {
                    let session = self.sessions.lock().get(&sid).cloned();
                    if let Some(session) = session {
                        session.deliver_inbound(seg).await;
                    }
                }
                ProtocolType::CloseSessionRequest | ProtocolType::CloseSessionResponse => {
                    let session = self.sessions.lock().get(&sid).cloned();
                    if let Some(session) = session {
                        if !session.deliver_inbound(seg).await
                            && proto == ProtocolType::CloseSessionRequest
                        {
                            self.reply_close_response(sid, session.next_send_seq())
                                .await;
                        }
                    } else if proto == ProtocolType::CloseSessionRequest {
                        self.reply_close_response(sid, 0).await;
                    }
                }
                _ => {}
            }
        } else if proto.is_data_ack() {
            let session = self.sessions.lock().get(&sid).cloned();
            if let Some(session) = session {
                session.deliver_inbound(seg).await;
            } else if let Metadata::DataAck(das) = seg.metadata {
                let close_req = Segment {
                    metadata: Metadata::Session(SessionMetadata {
                        protocol: ProtocolType::CloseSessionRequest,
                        timestamp_min: 0,
                        session_id: sid,
                        seq: das.unack_seq,
                        status_code: 0,
                        payload_len: 0,
                        suffix_len: 0,
                    }),
                    payload: Vec::new(),
                    transport: TransportKind::Packet,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                };
                let _ = self.writer.write_segment(close_req).await;
            }
        }
    }

    async fn reply_close_response(&self, session_id: u32, seq: u32) {
        let resp = Segment {
            metadata: Metadata::Session(SessionMetadata {
                protocol: ProtocolType::CloseSessionResponse,
                timestamp_min: 0,
                session_id,
                seq,
                status_code: StatusCode::Ok as u8,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
            transport: TransportKind::Packet,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
        };
        let _ = self.writer.write_segment(resp).await;
    }
}

fn same_peer(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    canonical_ip(a.ip()) == canonical_ip(b.ip())
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn parse_packet_segment(packet: &[u8], cipher: &mut BlockCipher) -> Result<Segment> {
    let enc_meta = &packet[..PACKET_NON_HEADER_POS];
    let nonce: [u8; DEFAULT_NONCE_SIZE] = enc_meta[..DEFAULT_NONCE_SIZE]
        .try_into()
        .expect("packet length checked");
    let plain_meta = cipher.decrypt(enc_meta)?;
    let meta = Metadata::unmarshal(&plain_meta)?;
    let remaining = &packet[PACKET_NON_HEADER_POS..];

    match meta {
        Metadata::Session(ss) => {
            let payload = if ss.payload_len > 0 {
                let wire_len = ss.payload_len as usize + DEFAULT_OVERHEAD;
                if remaining.len() != wire_len + ss.suffix_len as usize {
                    return Err(MieruError::Protocol("session packet size mismatch".into()));
                }
                cipher.decrypt_with_nonce(&remaining[..wire_len], &nonce)?
            } else {
                if remaining.len() != ss.suffix_len as usize {
                    return Err(MieruError::Protocol("session padding size mismatch".into()));
                }
                Vec::new()
            };
            Ok(Segment {
                metadata: Metadata::Session(ss),
                payload,
                transport: TransportKind::Packet,
                ack_count: 0,
                tx_count: 0,
                tx_time_us: 0,
                tx_timeout: Duration::ZERO,
            })
        }
        Metadata::DataAck(das) => parse_packet_data_ack(das, &nonce, remaining, cipher),
    }
}

fn parse_packet_data_ack(
    das: DataAckMetadata,
    nonce: &[u8; DEFAULT_NONCE_SIZE],
    mut remaining: &[u8],
    cipher: &BlockCipher,
) -> Result<Segment> {
    if das.prefix_len > 0 {
        let prefix = das.prefix_len as usize;
        if prefix > remaining.len() {
            return Err(MieruError::Protocol("prefix exceeds packet".into()));
        }
        remaining = &remaining[prefix..];
    }
    let payload = if das.payload_len > 0 {
        let wire_len = das.payload_len as usize + DEFAULT_OVERHEAD;
        if remaining.len() != wire_len + das.suffix_len as usize {
            return Err(MieruError::Protocol("data packet size mismatch".into()));
        }
        let enc = &remaining[..wire_len];
        if das.protocol.is_low_entropy() {
            let decoded = decode_low_entropy_encrypted_payload(enc, &das)?;
            cipher.decrypt_with_nonce(&decoded, nonce)?
        } else {
            cipher.decrypt_with_nonce(enc, nonce)?
        }
    } else {
        if remaining.len() != das.suffix_len as usize {
            return Err(MieruError::Protocol("ack padding size mismatch".into()));
        }
        Vec::new()
    };
    Ok(Segment {
        metadata: Metadata::DataAck(das),
        payload,
        transport: TransportKind::Packet,
        ack_count: 0,
        tx_count: 0,
        tx_time_us: 0,
        tx_timeout: Duration::ZERO,
    })
}
