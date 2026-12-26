//! TCP stream underlay mirroring `enfein/mieru/v3/pkg/protocol/underlay_stream.go`.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex as SyncMutex;
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tracing::{debug, trace};

use super::TransportKind;
use super::low_entropy::{
    decode_low_entropy_encrypted_payload, encode_low_entropy_encrypted_payload,
    prepare_low_entropy_for_send,
};
use super::metadata::{DataAckMetadata, METADATA_LENGTH, Metadata, ProtocolType, SessionMetadata};
use super::padding::{
    PaddingPosition, max_padding_size_with_pattern, new_ascii_padding,
    new_recommended_session_padding,
};
use super::scheduler::ScheduleController;
use super::segment::Segment;
use super::session::{SessionCore, UnderlayTx};
use crate::cipher::{BlockCipher, DEFAULT_NONCE_SIZE, DEFAULT_OVERHEAD};
use crate::connector::{TaskSpawner, UnderlayStream};
use crate::error::{MieruError, Result};
use crate::traffic_pattern::{MAX_TCP_FRAGMENT_SLEEP_MS, TcpFragmentTarget, TrafficPattern};

const STREAM_OVERHEAD: usize = METADATA_LENGTH + DEFAULT_OVERHEAD * 2;
const DEFAULT_MAX_TCP_FRAGMENTS: usize = 16;
const SESSION_CLEAN_INTERVAL: Duration = Duration::from_secs(5);

struct WriterState {
    writer: WriteHalf<UnderlayStream>,
    send_cipher: Option<BlockCipher>,
    template_block: BlockCipher,
}

pub struct StreamUnderlayWriter {
    state: AsyncMutex<WriterState>,
    mtu: usize,
    traffic_pattern: Option<TrafficPattern>,
    out_bytes: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
    done_notify: Arc<Notify>,
}

impl StreamUnderlayWriter {
    pub async fn write_segment(&self, mut seg: Segment) -> Result<()> {
        if self.done.load(Ordering::Acquire) {
            return Err(MieruError::UnderlayClosed);
        }
        let mut st = self.state.lock().await;
        let closed = self.done_notify.notified();
        if self.done.load(Ordering::Acquire) {
            return Err(MieruError::UnderlayClosed);
        }

        let first_write = st.send_cipher.is_none();
        if st.send_cipher.is_none() {
            st.send_cipher = Some(st.template_block.clone_fresh());
        }
        let cipher = st.send_cipher.as_mut().expect("send cipher initialized");
        let user_name = cipher.block_context().user_name.clone();

        let (proto, data_to_send) = match &mut seg.metadata {
            Metadata::Session(ss) => {
                let max_pad = max_padding_size_with_pattern(
                    self.mtu,
                    TransportKind::Stream,
                    ss.payload_len as usize,
                    0,
                    self.traffic_pattern.as_ref(),
                    PaddingPosition::End,
                );
                let padding = new_recommended_session_padding(
                    max_pad,
                    STREAM_OVERHEAD + ss.payload_len as usize,
                    &user_name,
                );
                ss.suffix_len = padding.len() as u8;
                let plain_meta = ss.marshal();
                let mut buf = Vec::with_capacity(
                    DEFAULT_NONCE_SIZE
                        + METADATA_LENGTH
                        + DEFAULT_OVERHEAD
                        + seg.payload.len()
                        + DEFAULT_OVERHEAD
                        + padding.len(),
                );
                cipher.encrypt_into(&mut buf, &plain_meta)?;
                if !seg.payload.is_empty() {
                    cipher.encrypt_into(&mut buf, &seg.payload)?;
                }
                buf.extend_from_slice(&padding);
                (ss.protocol, buf)
            }
            Metadata::DataAck(das) => {
                let low_entropy = das.protocol.is_low_entropy();
                if low_entropy {
                    prepare_low_entropy_for_send(das, seg.payload.len())?;
                }
                let pad1 = new_ascii_padding(
                    max_padding_size_with_pattern(
                        self.mtu,
                        TransportKind::Stream,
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
                        TransportKind::Stream,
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
                    DEFAULT_NONCE_SIZE
                        + METADATA_LENGTH
                        + DEFAULT_OVERHEAD
                        + pad1.len()
                        + das.payload_len as usize
                        + DEFAULT_OVERHEAD
                        + pad2.len(),
                );
                cipher.encrypt_into(&mut buf, &plain_meta)?;
                buf.extend_from_slice(&pad1);
                if !seg.payload.is_empty() {
                    if low_entropy {
                        let mut enc = Vec::with_capacity(seg.payload.len() + DEFAULT_OVERHEAD);
                        cipher.encrypt_into(&mut enc, &seg.payload)?;
                        let wire = encode_low_entropy_encrypted_payload(&enc, das)?;
                        buf.extend_from_slice(&wire);
                    } else {
                        cipher.encrypt_into(&mut buf, &seg.payload)?;
                    }
                }
                buf.extend_from_slice(&pad2);
                (das.protocol, buf)
            }
        };

        // Only closing the entire carrier may interrupt a partial frame.
        tokio::select! {
            biased;
            _ = closed => return Err(MieruError::UnderlayClosed),
            result = self.write_with_possible_fragment(&mut st.writer, &data_to_send, proto, first_write) => result?,
        }
        self.out_bytes
            .fetch_add(data_to_send.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    async fn write_with_possible_fragment<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        data: &[u8],
        proto: ProtocolType,
        first_write: bool,
    ) -> Result<()> {
        if !self.should_fragment(proto, first_write) || data.len() <= 1 {
            writer.write_all(data).await.map_err(MieruError::Io)?;
            writer.flush().await.map_err(MieruError::Io)?;
            return Ok(());
        }
        let cfg = self
            .traffic_pattern
            .as_ref()
            .and_then(|tp| tp.tcp_fragment.as_ref())
            .expect("should_fragment verified tcp_fragment");
        let raw_max_frags = cfg.max_fragments.unwrap_or(0);
        if raw_max_frags == 1 {
            writer.write_all(data).await.map_err(MieruError::Io)?;
            writer.flush().await.map_err(MieruError::Io)?;
            return Ok(());
        }
        let max_fragments =
            if raw_max_frags <= 0 || raw_max_frags as usize > DEFAULT_MAX_TCP_FRAGMENTS {
                DEFAULT_MAX_TCP_FRAGMENTS
            } else {
                raw_max_frags as usize
            };

        let (min_len, max_len) = tcp_fragment_bounds(
            data.len(),
            cfg.min_len.unwrap_or(0),
            cfg.max_len.unwrap_or(0),
        );
        let max_sleep_ms = cfg
            .max_sleep_ms
            .unwrap_or(0)
            .clamp(0, MAX_TCP_FRAGMENT_SLEEP_MS) as u64;

        let mut remaining = data;
        let mut frag_idx = 0usize;
        while !remaining.is_empty() {
            let chunk_len = if frag_idx + 1 >= max_fragments {
                remaining.len()
            } else {
                let picked = rand::rng().random_range(min_len..=max_len);
                picked.min(remaining.len())
            };
            writer
                .write_all(&remaining[..chunk_len])
                .await
                .map_err(MieruError::Io)?;
            writer.flush().await.map_err(MieruError::Io)?;
            remaining = &remaining[chunk_len..];
            frag_idx += 1;
            if !remaining.is_empty() && max_sleep_ms > 0 {
                let sleep_ms = rand::rng().random_range(1..=max_sleep_ms);
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
            }
        }
        Ok(())
    }

    fn should_fragment(&self, proto: ProtocolType, first_write: bool) -> bool {
        let Some(cfg) = self
            .traffic_pattern
            .as_ref()
            .and_then(|tp| tp.tcp_fragment.as_ref())
        else {
            return false;
        };
        if !cfg.enable.unwrap_or(false) {
            return false;
        }
        match cfg.target.unwrap_or(TcpFragmentTarget::Session) {
            TcpFragmentTarget::Session => proto.is_session(),
            TcpFragmentTarget::FirstWrite => first_write,
        }
    }
}

fn tcp_fragment_bounds(total_len: usize, cfg_min: i32, cfg_max: i32) -> (usize, usize) {
    let auto_min = (total_len as f64).sqrt() as usize + 1;
    let half = (total_len / 2).max(1);
    match (cfg_min <= 0, cfg_max <= 0) {
        (true, true) => (auto_min, auto_min.max(half)),
        (true, false) => {
            let max_l = cfg_max as usize;
            let min_l = auto_min.min((max_l / 2).max(1));
            (min_l, max_l)
        }
        (false, true) => {
            let min_l = cfg_min as usize;
            (min_l, min_l.max(half))
        }
        (false, false) => {
            let min_l = cfg_min as usize;
            let max_l = min_l.max(cfg_max as usize);
            (min_l, max_l)
        }
    }
}

/// Client TCP underlay managing encrypted multiplexed sessions over one stream.
pub struct StreamUnderlay {
    writer: Arc<StreamUnderlayWriter>,
    sessions: Arc<SyncMutex<HashMap<u32, Arc<SessionCore>>>>,
    scheduler: Arc<ScheduleController>,
    in_bytes: Arc<AtomicU64>,
    out_bytes: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
    done_notify: Arc<Notify>,
    mtu: usize,
    traffic_pattern: Option<TrafficPattern>,
}

impl StreamUnderlay {
    /// Wrap an already-connected stream (physical TCP or tunneled chain carrier)
    /// and spawn its background demux loop on `spawner`.
    pub fn start(
        stream: UnderlayStream,
        mtu: usize,
        block: BlockCipher,
        traffic_pattern: Option<TrafficPattern>,
        spawner: &Arc<dyn TaskSpawner>,
    ) -> Result<Arc<Self>> {
        if block.is_stateless() {
            return Err(MieruError::Crypto(
                "stream underlay requires stateful block cipher".into(),
            ));
        }
        let (reader, write_half) = tokio::io::split(stream);
        let in_bytes = Arc::new(AtomicU64::new(0));
        let out_bytes = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let done_notify = Arc::new(Notify::new());
        let sessions: Arc<SyncMutex<HashMap<u32, Arc<SessionCore>>>> =
            Arc::new(SyncMutex::new(HashMap::new()));

        let writer = Arc::new(StreamUnderlayWriter {
            state: AsyncMutex::new(WriterState {
                writer: write_half,
                send_cipher: None,
                template_block: block.clone_fresh(),
            }),
            mtu,
            traffic_pattern: traffic_pattern.clone(),
            out_bytes: Arc::clone(&out_bytes),
            done: Arc::clone(&done),
            done_notify: Arc::clone(&done_notify),
        });

        let underlay = Arc::new(Self {
            writer: Arc::clone(&writer),
            sessions: Arc::clone(&sessions),
            scheduler: Arc::new(ScheduleController::new()),
            in_bytes: Arc::clone(&in_bytes),
            out_bytes,
            done: Arc::clone(&done),
            done_notify: Arc::clone(&done_notify),
            mtu,
            traffic_pattern,
        });

        let loop_underlay = Arc::clone(&underlay);
        let template_recv = block.clone_fresh();
        spawner.spawn(Box::pin(async move {
            loop_underlay.run_event_loop(reader, template_recv).await;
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
            UnderlayTx::Stream(Arc::clone(&self.writer)),
            TransportKind::Stream,
            spawner,
        );
        Ok(())
    }

    pub fn close(&self) {
        if !self.done.swap(true, Ordering::AcqRel) {
            self.done_notify.notify_waiters();
            let sessions: Vec<_> = self.sessions.lock().drain().map(|(_, s)| s).collect();
            for s in sessions {
                s.abort_with_error(MieruError::UnderlayClosed, false);
            }
        }
    }

    async fn run_event_loop(
        self: Arc<Self>,
        mut reader: ReadHalf<UnderlayStream>,
        template_recv: BlockCipher,
    ) {
        let mut recv_cipher: Option<BlockCipher> = None;
        let mut clean_tick = tokio::time::interval(SESSION_CLEAN_INTERVAL);
        clean_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let err_opt = 'frames: loop {
            let closed = self.done_notify.notified();
            if self.is_done() {
                break None;
            }
            // read_exact may have consumed part of a frame when cleanup fires.
            let read = read_one_stream_segment(
                &mut reader,
                &mut recv_cipher,
                &template_recv,
                &self.in_bytes,
            );
            tokio::pin!(read, closed);
            let segment = loop {
                tokio::select! {
                    biased;
                    _ = &mut closed => break 'frames None,
                    _ = clean_tick.tick() => self.clean_closed_sessions(),
                    result = &mut read => break result,
                }
            };
            match segment {
                Ok(seg) => {
                    if let Err(e) = self.dispatch_segment(seg).await {
                        break Some(e);
                    }
                }
                Err(e) => break Some(e),
            }
        };

        if let Some(err) = err_opt {
            if !self.is_done() {
                debug!(error = %err, "mieru stream underlay loop ended");
            }
            self.done.store(true, Ordering::Release);
            self.done_notify.notify_waiters();
            let sessions: Vec<_> = self.sessions.lock().drain().map(|(_, s)| s).collect();
            for s in sessions {
                // Propagate the actual underlay error class without writing back to a dead socket.
                let propagated = match &err {
                    MieruError::Crypto(m) => MieruError::Crypto(m.clone()),
                    MieruError::Protocol(m) => MieruError::Protocol(m.clone()),
                    MieruError::Io(e) => MieruError::Io(io::Error::new(e.kind(), e.to_string())),
                    _ => MieruError::UnderlayClosed,
                };
                s.abort_with_error(propagated, false);
            }
        } else {
            self.close();
        }
    }

    fn clean_closed_sessions(&self) {
        self.sessions.lock().retain(|_, s| !s.is_closed());
    }

    async fn dispatch_segment(&self, seg: Segment) -> Result<()> {
        let proto = seg.protocol();
        let sid = seg.session_id();
        trace!(
            session_id = sid,
            ?proto,
            payload_len = seg.payload.len(),
            "stream received segment"
        );

        if proto.is_session() {
            match proto {
                ProtocolType::OpenSessionResponse => {
                    let session = self.sessions.lock().get(&sid).cloned();
                    let Some(session) = session else {
                        return Err(MieruError::Protocol(format!(
                            "openSessionResponse for unknown session {sid}"
                        )));
                    };
                    session.deliver_inbound(seg).await;
                }
                ProtocolType::CloseSessionRequest | ProtocolType::CloseSessionResponse => {
                    let session = self.sessions.lock().get(&sid).cloned();
                    if let Some(session) = session {
                        session.deliver_inbound(seg).await;
                    }
                }
                _ => {
                    return Err(MieruError::Protocol(format!(
                        "unexpected server->client session protocol {:?}",
                        proto
                    )));
                }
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
                    transport: TransportKind::Stream,
                    ack_count: 0,
                    tx_count: 0,
                    tx_time_us: 0,
                    tx_timeout: Duration::ZERO,
                };
                self.writer.write_segment(close_req).await?;
            }
        }
        Ok(())
    }
}

async fn read_one_stream_segment<R: AsyncRead + Unpin>(
    reader: &mut R,
    recv_cipher: &mut Option<BlockCipher>,
    template_recv: &BlockCipher,
    in_bytes: &AtomicU64,
) -> Result<Segment> {
    let first_read = recv_cipher.is_none();
    let meta_wire_len =
        METADATA_LENGTH + DEFAULT_OVERHEAD + if first_read { DEFAULT_NONCE_SIZE } else { 0 };
    let mut enc_meta = vec![0u8; meta_wire_len];
    reader
        .read_exact(&mut enc_meta)
        .await
        .map_err(MieruError::Io)?;
    in_bytes.fetch_add(enc_meta.len() as u64, Ordering::Relaxed);

    if recv_cipher.is_none() {
        *recv_cipher = Some(template_recv.clone_fresh());
    }
    let cipher = recv_cipher.as_mut().expect("recv cipher initialized");
    let plain_meta = cipher.decrypt(&enc_meta)?;
    let meta = Metadata::unmarshal(&plain_meta)?;

    match meta {
        Metadata::Session(ss) => {
            let payload = if ss.payload_len > 0 {
                let mut enc = vec![0u8; ss.payload_len as usize + DEFAULT_OVERHEAD];
                reader.read_exact(&mut enc).await.map_err(MieruError::Io)?;
                in_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
                cipher.decrypt(&enc)?
            } else {
                Vec::new()
            };
            if ss.suffix_len > 0 {
                let mut pad = vec![0u8; ss.suffix_len as usize];
                reader.read_exact(&mut pad).await.map_err(MieruError::Io)?;
                in_bytes.fetch_add(pad.len() as u64, Ordering::Relaxed);
            }
            Ok(Segment {
                metadata: Metadata::Session(ss),
                payload,
                transport: TransportKind::Stream,
                ack_count: 0,
                tx_count: 0,
                tx_time_us: 0,
                tx_timeout: Duration::ZERO,
            })
        }
        Metadata::DataAck(das) => read_stream_data_ack(reader, cipher, das, in_bytes).await,
    }
}

async fn read_stream_data_ack<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: &mut BlockCipher,
    das: DataAckMetadata,
    in_bytes: &AtomicU64,
) -> Result<Segment> {
    if das.prefix_len > 0 {
        let mut pad1 = vec![0u8; das.prefix_len as usize];
        reader.read_exact(&mut pad1).await.map_err(MieruError::Io)?;
        in_bytes.fetch_add(pad1.len() as u64, Ordering::Relaxed);
    }
    let payload = if das.payload_len > 0 {
        let wire_len = das.payload_len as usize + DEFAULT_OVERHEAD;
        let mut enc = vec![0u8; wire_len];
        reader.read_exact(&mut enc).await.map_err(MieruError::Io)?;
        in_bytes.fetch_add(enc.len() as u64, Ordering::Relaxed);
        let to_decrypt = if das.protocol.is_low_entropy() {
            decode_low_entropy_encrypted_payload(&enc, &das)?
        } else {
            enc
        };
        cipher.decrypt(&to_decrypt)?
    } else {
        Vec::new()
    };
    if das.suffix_len > 0 {
        let mut pad2 = vec![0u8; das.suffix_len as usize];
        reader.read_exact(&mut pad2).await.map_err(MieruError::Io)?;
        in_bytes.fetch_add(pad2.len() as u64, Ordering::Relaxed);
    }
    Ok(Segment {
        metadata: Metadata::DataAck(das),
        payload,
        transport: TransportKind::Stream,
        ack_count: 0,
        tx_count: 0,
        tx_time_us: 0,
        tx_timeout: Duration::ZERO,
    })
}
