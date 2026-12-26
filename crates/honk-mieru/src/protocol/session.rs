//! Mieru v3 client session implementing `tokio::io::AsyncRead + AsyncWrite`
//! over both TCP stream underlays and UDP reliable-packet underlays, mirroring
//! `enfein/mieru/v3/pkg/protocol/session.go`.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex as SyncMutex;
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tracing::{debug, trace};

use super::TransportKind;
use super::low_entropy::{extract_low_entropy_config, low_entropy_encoded_payload_len};
use super::metadata::{
    DataAckMetadata, MAX_SESSION_OPEN_PAYLOAD, Metadata, ProtocolType, SessionMetadata, StatusCode,
};
use super::segment::{MAX_PDU, Segment, SegmentQueue, TX_COUNT_LIMIT, max_fragment_size};
use super::underlay_packet::PacketUnderlayWriter;
use super::underlay_stream::StreamUnderlayWriter;
use crate::congestion::{CubicSendAlgorithm, RttStats};
use crate::connector::TaskSpawner;
use crate::error::{MieruError, Result};
use crate::traffic_pattern::{LowEntropyMaskRotation, LowEntropyMode, TrafficPattern};

const SEGMENT_CHAN_CAP: usize = 256;
const SEGMENT_TREE_CAP: usize = 4096;
const SEGMENT_SEND_QUEUE_CAP: usize = 1024;

const MIN_WINDOW_SIZE: u32 = 16;
const MAX_WINDOW_SIZE: u32 = SEGMENT_TREE_CAP as u32;

const SESSION_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const SESSION_HEARTBEAT_JITTER_MS: i64 = 1000;
const MIN_OUTPUT_INTERVAL: Duration = Duration::from_millis(1);
const PACKET_ACK_DELAY: Duration = Duration::from_millis(1);

const EARLY_RETRANSMISSION: u8 = 3;
const EARLY_RETRANSMISSION_LIMIT: u8 = 1;
const TX_TIMEOUT_BACKOFF: f64 = 1.5;
const MAX_BACKOFF_DURATION: Duration = Duration::from_secs(5);

const CLOSE_REQUEST_TX_LIMIT: u8 = 3;
const CLOSE_DATA_TX_LIMIT: u8 = 3;
const CLOSE_DRAIN_STALL_TIMEOUT_US: i64 = 3_000_000;

const MIN_REMOTE_CLOSE_GRACE_US: i64 = 100_000;
const DEFAULT_REMOTE_CLOSE_GRACE_US: i64 = 500_000;
const MAX_REMOTE_CLOSE_GRACE_US: i64 = 1_000_000;

const STATE_INIT: u8 = 0;
const STATE_ATTACHED: u8 = 1;
const STATE_ESTABLISHED: u8 = 2;
const STATE_CLOSED: u8 = 3;

const REMOTE_CLOSE_NONE: u8 = 0;
const REMOTE_CLOSE_PENDING: u8 = 1;
const REMOTE_CLOSE_DONE: u8 = 2;

#[derive(Clone)]
pub enum UnderlayTx {
    Stream(Arc<StreamUnderlayWriter>),
    Packet(Arc<PacketUnderlayWriter>),
}

impl UnderlayTx {
    async fn write_segment(&self, seg: Segment) -> Result<()> {
        match self {
            Self::Stream(w) => w.write_segment(seg).await,
            Self::Packet(w) => w.write_segment(seg).await,
        }
    }
}

struct RecvState {
    recv_buf: SegmentQueue,
    recv_queue: SegmentQueue,
    unread: VecDeque<u8>,
    input_err: Option<MieruError>,
    closing: bool,
    closed: bool,
    reader_waker: Option<Waker>,
}

struct SendState {
    send_queue: SegmentQueue,
    send_buf: SegmentQueue,
    next_send: u32,
    open_sent: bool,
    has_close_req_seq: bool,
    close_req_seq: u32,
    close_req_sent: bool,
    closing: bool,
    closed: bool,
    output_err: Option<MieruError>,
    writer_waker: Option<Waker>,
    rtt: RttStats,
    cubic: CubicSendAlgorithm,
    remote_window: u32,
    next_retransmit_us: i64,
    ack_pending: bool,
    ack_deadline_us: i64,
    last_tx_us: i64,
    heartbeat_jitter_us: i64,
    last_close_progress_us: i64,
    remote_close_seq: u32,
    remote_close_status: u8,
    remote_close_deadline_us: i64,
}

impl SendState {
    fn send_window_size(&self) -> usize {
        let cwnd = self.cubic.congestion_window_size() as usize;
        let avail_cwnd = cwnd.saturating_sub(self.send_buf.len());
        avail_cwnd.min(self.remote_window as usize)
    }

    fn note_close_progress(&mut self, now: i64) {
        if self.closing {
            self.last_close_progress_us = now;
        }
    }

    fn is_close_drain_stalled(&self, now: i64) -> bool {
        self.closing
            && now.saturating_sub(self.last_close_progress_us) >= CLOSE_DRAIN_STALL_TIMEOUT_US
    }

    fn reserve_close_req_segment(&mut self, session_id: u32, transport: TransportKind) -> Segment {
        if !self.has_close_req_seq {
            self.has_close_req_seq = true;
            self.close_req_seq = self.next_send;
            self.next_send = self.next_send.wrapping_add(1);
        }
        Segment {
            metadata: Metadata::Session(SessionMetadata {
                protocol: ProtocolType::CloseSessionRequest,
                timestamp_min: 0,
                session_id,
                seq: self.close_req_seq,
                status_code: StatusCode::Ok as u8,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
            transport,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
        }
    }

    fn remote_close_grace_us(&self) -> i64 {
        if self.rtt.smoothed_rtt().is_zero() {
            DEFAULT_REMOTE_CLOSE_GRACE_US
        } else {
            let two_rto = (self.rtt.rto() * 2).as_micros() as i64;
            two_rto.clamp(MIN_REMOTE_CLOSE_GRACE_US, MAX_REMOTE_CLOSE_GRACE_US)
        }
    }
}

pub struct SessionCore {
    id: u32,
    mtu: usize,
    traffic_pattern: Option<TrafficPattern>,
    state: AtomicU8,
    remote_close_state: AtomicU8,
    next_recv: AtomicU32,
    last_rx_us: AtomicI64,
    abort_requested: AtomicBool,
    transport: SyncMutex<Option<(UnderlayTx, TransportKind)>>,
    recv: SyncMutex<RecvState>,
    send: SyncMutex<SendState>,
    recv_space_notify: Arc<Notify>,
    output_notify: Arc<Notify>,
    closed_notify: Arc<Notify>,
    inbound_tx: mpsc::Sender<Segment>,
    inbound_rx: SyncMutex<Option<mpsc::Receiver<Segment>>>,
}

impl SessionCore {
    pub fn new(id: u32, mtu: usize, traffic_pattern: Option<TrafficPattern>) -> Arc<Self> {
        let now = now_unix_micros();
        let mut rtt = RttStats::new();
        rtt.set_max_ack_delay(PACKET_ACK_DELAY);
        let (inbound_tx, inbound_rx) = mpsc::channel(SEGMENT_CHAN_CAP);
        Arc::new(Self {
            id,
            mtu,
            traffic_pattern,
            state: AtomicU8::new(STATE_INIT),
            remote_close_state: AtomicU8::new(REMOTE_CLOSE_NONE),
            next_recv: AtomicU32::new(0),
            last_rx_us: AtomicI64::new(now),
            abort_requested: AtomicBool::new(false),
            transport: SyncMutex::new(None),
            recv: SyncMutex::new(RecvState {
                recv_buf: SegmentQueue::new(SEGMENT_TREE_CAP),
                recv_queue: SegmentQueue::new(SEGMENT_TREE_CAP),
                unread: VecDeque::new(),
                input_err: None,
                closing: false,
                closed: false,
                reader_waker: None,
            }),
            send: SyncMutex::new(SendState {
                send_queue: SegmentQueue::new(SEGMENT_SEND_QUEUE_CAP),
                send_buf: SegmentQueue::new(SEGMENT_TREE_CAP),
                next_send: 0,
                open_sent: false,
                has_close_req_seq: false,
                close_req_seq: 0,
                close_req_sent: false,
                closing: false,
                closed: false,
                output_err: None,
                writer_waker: None,
                rtt,
                cubic: CubicSendAlgorithm::new(MIN_WINDOW_SIZE, MAX_WINDOW_SIZE),
                remote_window: MIN_WINDOW_SIZE,
                next_retransmit_us: i64::MAX,
                ack_pending: false,
                ack_deadline_us: i64::MAX,
                last_tx_us: now,
                heartbeat_jitter_us: random_heartbeat_jitter_us(),
                last_close_progress_us: now,
                remote_close_seq: 0,
                remote_close_status: StatusCode::Ok as u8,
                remote_close_deadline_us: i64::MAX,
            }),
            recv_space_notify: Arc::new(Notify::new()),
            output_notify: Arc::new(Notify::new()),
            closed_notify: Arc::new(Notify::new()),
            inbound_tx,
            inbound_rx: SyncMutex::new(Some(inbound_rx)),
        })
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn last_rx_time_us(&self) -> i64 {
        self.last_rx_us.load(Ordering::Relaxed)
    }

    pub fn next_send_seq(&self) -> u32 {
        self.send.lock().next_send
    }

    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_CLOSED
    }

    async fn wait_closed(&self) {
        // notify_waiters does not retain permits for tasks first polled after close.
        let closed = self.closed_notify.notified();
        if !self.is_closed() {
            closed.await;
        }
    }

    fn forward_state(&self, target: u8) {
        let mut cur = self.state.load(Ordering::Acquire);
        while cur < target {
            match self
                .state
                .compare_exchange(cur, target, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    fn is_client_packet_opening(&self, transport: TransportKind) -> bool {
        transport == TransportKind::Packet && self.state.load(Ordering::Acquire) == STATE_ATTACHED
    }

    fn low_entropy_send_config(&self) -> Option<(LowEntropyMode, LowEntropyMaskRotation)> {
        extract_low_entropy_config(self.traffic_pattern.as_ref())
    }

    fn receive_window_size(&self) -> u16 {
        let recv = self.recv.lock();
        SEGMENT_TREE_CAP
            .saturating_sub(recv.recv_buf.len() + recv.recv_queue.len())
            .min(u16::MAX as usize) as u16
    }

    pub fn attach(
        self: &Arc<Self>,
        tx: UnderlayTx,
        kind: TransportKind,
        spawner: &Arc<dyn TaskSpawner>,
    ) {
        *self.transport.lock() = Some((tx.clone(), kind));
        self.forward_state(STATE_ATTACHED);

        let rx = self
            .inbound_rx
            .lock()
            .take()
            .expect("session attached once");

        let core_in = Arc::clone(self);
        let tx_in = tx.clone();
        spawner.spawn(Box::pin(async move {
            core_in.run_input_loop(rx, tx_in, kind).await;
        }));

        let core_out = Arc::clone(self);
        spawner.spawn(Box::pin(async move {
            core_out.run_output_loop(tx, kind).await;
        }));
    }

    pub async fn deliver_inbound(&self, seg: Segment) -> bool {
        if self.is_closed() {
            return false;
        }
        tokio::select! {
            biased;
            _ = self.wait_closed() => false,
            res = self.inbound_tx.send(seg) => res.is_ok(),
        }
    }

    pub fn graceful_close(&self) {
        let now = now_unix_micros();
        {
            let mut r = self.recv.lock();
            r.closing = true;
            if let Some(w) = r.reader_waker.take() {
                w.wake();
            }
        }
        self.recv_space_notify.notify_waiters();

        let transport_kind = self.transport.lock().as_ref().map(|(_, k)| *k);
        let mut should_finalize = false;
        {
            let mut s = self.send.lock();
            if s.closing || s.closed {
                return;
            }
            s.closing = true;
            s.last_close_progress_us = now;
            if let Some(w) = s.writer_waker.take() {
                w.wake();
            }
            let st = self.state.load(Ordering::Acquire);
            if let Some(kind) = transport_kind
                && (st == STATE_ATTACHED || st == STATE_ESTABLISHED)
                && s.open_sent
            {
                let seg = s.reserve_close_req_segment(self.id, kind);
                if !s.send_queue.insert(seg) {
                    should_finalize = true;
                }
            } else {
                should_finalize = true;
            }
        }
        if should_finalize {
            self.finalize_close();
        } else {
            self.output_notify.notify_one();
        }
    }

    pub fn abort_with_error(&self, err: MieruError, notify_peer: bool) {
        if self.is_closed() {
            return;
        }
        let now = now_unix_micros();
        {
            let mut r = self.recv.lock();
            r.closing = true;
            if r.input_err.is_none() {
                r.input_err = Some(clone_error(&err));
            }
            if let Some(w) = r.reader_waker.take() {
                w.wake();
            }
        }
        self.recv_space_notify.notify_waiters();

        let best_effort = {
            let mut s = self.send.lock();
            s.closing = true;
            s.last_close_progress_us = now;
            if s.output_err.is_none() {
                s.output_err = Some(err);
            }
            if let Some(w) = s.writer_waker.take() {
                w.wake();
            }
            if notify_peer
                && !self.abort_requested.swap(true, Ordering::AcqRel)
                && !s.close_req_sent
                && s.open_sent
            {
                self.transport.lock().as_ref().map(|(tx, kind)| {
                    s.close_req_sent = true;
                    let seg = s.reserve_close_req_segment(self.id, *kind);
                    (tx.clone(), seg)
                })
            } else {
                None
            }
        };

        if let Some((tx, seg)) = best_effort
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = tx.write_segment(seg).await;
            });
        }
        self.finalize_close();
    }

    fn finalize_close(&self) {
        self.forward_state(STATE_CLOSED);
        {
            let mut r = self.recv.lock();
            r.closing = true;
            r.closed = true;
            if let Some(w) = r.reader_waker.take() {
                w.wake();
            }
        }
        {
            let mut s = self.send.lock();
            s.closing = true;
            s.closed = true;
            s.send_queue.clear();
            s.send_buf.clear();
            if let Some(w) = s.writer_waker.take() {
                w.wake();
            }
        }
        self.recv_space_notify.notify_waiters();
        self.output_notify.notify_waiters();
        self.closed_notify.notify_waiters();
    }

    // ── Input loop ────────────────────────────────────────────────────────

    async fn run_input_loop(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<Segment>,
        tx: UnderlayTx,
        kind: TransportKind,
    ) {
        loop {
            let seg = tokio::select! {
                biased;
                _ = self.wait_closed() => return,
                maybe = rx.recv() => match maybe {
                    Some(seg) => seg,
                    None => return,
                }
            };
            if let Err(err) = self.handle_inbound(seg, &tx, kind).await {
                debug!(session_id = self.id, error = %err, "mieru session input failed");
                self.abort_with_error(err, kind == TransportKind::Packet);
                return;
            }
        }
    }

    async fn handle_inbound(
        &self,
        seg: Segment,
        tx: &UnderlayTx,
        kind: TransportKind,
    ) -> Result<()> {
        let proto = seg.protocol();
        if !matches!(
            proto,
            ProtocolType::OpenSessionResponse
                | ProtocolType::DataServerToClient
                | ProtocolType::DataServerToClientLowEntropy
                | ProtocolType::AckServerToClient
                | ProtocolType::CloseSessionRequest
                | ProtocolType::CloseSessionResponse
        ) {
            return Err(MieruError::Protocol(format!(
                "invalid server->client protocol {:?}",
                proto
            )));
        }

        self.last_rx_us.store(now_unix_micros(), Ordering::Relaxed);

        if proto == ProtocolType::OpenSessionResponse || proto.is_data() {
            self.input_data(seg, tx, kind).await?;
            if self.state.load(Ordering::Acquire) == STATE_ATTACHED {
                if kind == TransportKind::Packet {
                    self.send.lock().note_close_progress(now_unix_micros());
                }
                self.forward_state(STATE_ESTABLISHED);
                if kind == TransportKind::Packet {
                    self.output_notify.notify_one();
                }
            }
        } else if proto.is_ack() {
            self.input_ack(seg, kind);
        } else if matches!(
            proto,
            ProtocolType::CloseSessionRequest | ProtocolType::CloseSessionResponse
        ) {
            self.input_close(seg, tx, kind).await?;
        }
        Ok(())
    }

    async fn wait_for_recv_queue_space(&self) -> bool {
        loop {
            if self.is_closed() {
                return false;
            }
            {
                let r = self.recv.lock();
                if r.recv_queue.remaining() > 0 {
                    return true;
                }
                if r.closing || r.closed {
                    return false;
                }
            }
            tokio::select! {
                biased;
                _ = self.wait_closed() => return false,
                _ = self.recv_space_notify.notified() => {}
            }
        }
    }

    async fn input_data(&self, seg: Segment, tx: &UnderlayTx, kind: TransportKind) -> Result<()> {
        match kind {
            TransportKind::Stream => {
                if self.wait_for_recv_queue_space().await {
                    let mut r = self.recv.lock();
                    if !r.recv_queue.insert(seg) {
                        return Err(MieruError::Protocol("recv queue overflow".into()));
                    }
                    if let Some(w) = r.reader_waker.take() {
                        w.wake();
                    }
                }
            }
            TransportKind::Packet => {
                let seg_seq = seg.seq();
                if let Metadata::DataAck(das) = seg.metadata {
                    self.ack_send_buf(&das);
                }
                if !self.send.lock().send_queue.is_empty() {
                    self.output_notify.notify_one();
                }
                self.request_packet_ack();

                if self.receive_window_size() == 0 {
                    trace!(
                        session_id = self.id,
                        seq = seg_seq,
                        "dropped packet: recv window 0"
                    );
                    return Ok(());
                }
                {
                    let mut r = self.recv.lock();
                    if !r.recv_buf.insert(seg) {
                        return Ok(());
                    }
                }

                let prev_next_recv = self.next_recv.load(Ordering::Acquire);
                if self.wait_for_recv_queue_space().await {
                    self.move_recv_buf_to_queue();
                }
                self.request_packet_ack();
                self.advance_remote_close_on_data(seg_seq, prev_next_recv, tx, kind)
                    .await;
            }
        }
        Ok(())
    }

    fn move_recv_buf_to_queue(&self) {
        let mut remote_win_update = None;
        {
            let mut r = self.recv.lock();
            let mut pushed = false;
            while r.recv_queue.remaining() > 0 {
                let expected = self.next_recv.load(Ordering::Acquire);
                let Some(seg) = r.recv_buf.pop_min_if(|s| s.seq() <= expected) else {
                    break;
                };
                let seq = seg.seq();
                if seq < expected {
                    continue;
                }
                if let Metadata::DataAck(das) = seg.metadata {
                    remote_win_update = Some(das.window_size as u32);
                }
                if !r.recv_queue.insert(seg) {
                    break;
                }
                self.next_recv
                    .store(expected.wrapping_add(1), Ordering::Release);
                pushed = true;
            }
            if pushed && let Some(w) = r.reader_waker.take() {
                w.wake();
            }
        }
        if let Some(win) = remote_win_update {
            self.send.lock().remote_window = win;
        }
    }

    fn ack_send_buf(&self, das: &DataAckMetadata) {
        let now = now_unix_micros();
        let mut s = self.send.lock();
        let unack = das.unack_seq;
        let mut progress = false;
        while let Some(acked) = s.send_buf.pop_min_if(|seg| {
            seg.protocol() != ProtocolType::CloseSessionRequest && seg.seq() < unack
        }) {
            progress = true;
            if acked.tx_count == 1 && now > acked.tx_time_us {
                s.rtt
                    .update_rtt(Duration::from_micros((now - acked.tx_time_us) as u64));
            }
            s.cubic.on_ack();
        }
        let prev_win = s.remote_window;
        s.remote_window = das.window_size as u32;
        if progress || (prev_win == 0 && das.window_size > 0) {
            s.note_close_progress(now);
        }
    }

    fn input_ack(&self, seg: Segment, kind: TransportKind) {
        if kind != TransportKind::Packet {
            return;
        }
        let Metadata::DataAck(das) = seg.metadata else {
            return;
        };
        self.ack_send_buf(&das);
        let mut wake = false;
        {
            let mut s = self.send.lock();
            let mut early_ready = false;
            for (&seq, item) in s.send_buf.iter_mut() {
                if seq > das.unack_seq {
                    break;
                }
                if seq == das.unack_seq {
                    item.ack_count = item.ack_count.saturating_add(1);
                    if item.ack_count >= EARLY_RETRANSMISSION
                        && item.tx_count <= EARLY_RETRANSMISSION_LIMIT
                    {
                        early_ready = true;
                    }
                }
            }
            if early_ready {
                s.next_retransmit_us = 0;
                wake = true;
            } else if !s.send_queue.is_empty() {
                wake = true;
            }
        }
        if wake {
            self.output_notify.notify_one();
        }
    }

    async fn input_close(&self, seg: Segment, tx: &UnderlayTx, kind: TransportKind) -> Result<()> {
        let Metadata::Session(ss) = seg.metadata else {
            return Ok(());
        };
        match ss.protocol {
            ProtocolType::CloseSessionRequest => {
                if kind == TransportKind::Packet {
                    self.on_packet_close_request(ss, tx, kind).await;
                    return Ok(());
                }
                let _ = self.send_close_response(tx, kind).await;
                self.finalize_close();
            }
            ProtocolType::CloseSessionResponse => {
                let should_finalize =
                    kind == TransportKind::Stream || self.send.lock().close_req_sent;
                if should_finalize {
                    self.finalize_close();
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn on_packet_close_request(
        &self,
        ss: SessionMetadata,
        tx: &UnderlayTx,
        kind: TransportKind,
    ) {
        let state = self.remote_close_state.load(Ordering::Acquire);
        if state == REMOTE_CLOSE_DONE {
            return;
        }
        self.move_recv_buf_to_queue();
        let next_recv = self.next_recv.load(Ordering::Acquire);
        let max_buf_next = self
            .recv
            .lock()
            .recv_buf
            .max_seq()
            .map(|s| s.saturating_add(1))
            .unwrap_or(0);
        let now = now_unix_micros();
        let (target_seq, status, finish_now) = {
            let mut s = self.send.lock();
            let mut target = ss.seq.max(max_buf_next);
            if state != REMOTE_CLOSE_NONE {
                target = target.max(s.remote_close_seq);
            }
            let status = if state != REMOTE_CLOSE_NONE
                && ss.status_code != StatusCode::QuotaExhausted as u8
            {
                s.remote_close_status
            } else {
                ss.status_code
            };
            s.remote_close_seq = target;
            s.remote_close_status = status;
            if target <= next_recv || status == StatusCode::QuotaExhausted as u8 {
                (target, status, true)
            } else {
                if state == REMOTE_CLOSE_NONE {
                    s.remote_close_deadline_us = now + s.remote_close_grace_us();
                }
                (target, status, false)
            }
        };
        if finish_now {
            self.finish_remote_close(StatusCode::from_u8(status), false, tx, kind)
                .await;
            return;
        }
        let _ = self.remote_close_state.compare_exchange(
            REMOTE_CLOSE_NONE,
            REMOTE_CLOSE_PENDING,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if target_seq > next_recv {
            self.request_packet_ack();
        }
        self.output_notify.notify_one();
    }

    async fn advance_remote_close_on_data(
        &self,
        seg_seq: u32,
        prev_next_recv: u32,
        tx: &UnderlayTx,
        kind: TransportKind,
    ) {
        if self.remote_close_state.load(Ordering::Acquire) != REMOTE_CLOSE_PENDING {
            return;
        }
        let max_buf_next = self
            .recv
            .lock()
            .recv_buf
            .max_seq()
            .map(|s| s.saturating_add(1))
            .unwrap_or(0);
        let cur_next_recv = self.next_recv.load(Ordering::Acquire);
        let now = now_unix_micros();
        let (done_status, extended) = {
            let mut s = self.send.lock();
            let target = s
                .remote_close_seq
                .max(max_buf_next)
                .max(seg_seq.saturating_add(1));
            s.remote_close_seq = target;
            if cur_next_recv >= target {
                (Some(s.remote_close_status), false)
            } else if cur_next_recv > prev_next_recv {
                s.remote_close_deadline_us = now + s.remote_close_grace_us();
                (None, true)
            } else {
                (None, false)
            }
        };
        if let Some(status) = done_status {
            self.finish_remote_close(StatusCode::from_u8(status), false, tx, kind)
                .await;
        } else if extended {
            self.output_notify.notify_one();
        }
    }

    async fn finish_remote_close(
        &self,
        _status: StatusCode,
        truncated: bool,
        tx: &UnderlayTx,
        kind: TransportKind,
    ) {
        if self
            .remote_close_state
            .swap(REMOTE_CLOSE_DONE, Ordering::AcqRel)
            == REMOTE_CLOSE_DONE
        {
            return;
        }
        if truncated {
            let mut r = self.recv.lock();
            if r.input_err.is_none() {
                r.input_err = Some(MieruError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "packet remote close timed out with missing segments",
                )));
            }
        }
        let _ = self.send_close_response(tx, kind).await;
        self.finalize_close();
    }

    async fn send_close_response(&self, tx: &UnderlayTx, kind: TransportKind) -> Result<()> {
        let seq = {
            let mut s = self.send.lock();
            let seq = s.next_send;
            s.next_send = s.next_send.wrapping_add(1);
            seq
        };
        let resp = Segment {
            metadata: Metadata::Session(SessionMetadata {
                protocol: ProtocolType::CloseSessionResponse,
                timestamp_min: 0,
                session_id: self.id,
                seq,
                status_code: StatusCode::Ok as u8,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
            transport: kind,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
        };
        tx.write_segment(resp).await
    }

    fn request_packet_ack(&self) {
        let mut s = self.send.lock();
        if s.ack_pending {
            return;
        }
        s.ack_deadline_us = now_unix_micros() + PACKET_ACK_DELAY.as_micros() as i64;
        s.ack_pending = true;
        drop(s);
        self.output_notify.notify_one();
    }

    // ── Output loop ───────────────────────────────────────────────────────

    async fn run_output_loop(self: Arc<Self>, tx: UnderlayTx, kind: TransportKind) {
        match kind {
            TransportKind::Stream => self.run_stream_output_loop(tx).await,
            TransportKind::Packet => self.run_packet_output_loop(tx).await,
        }
    }

    async fn run_stream_output_loop(&self, tx: UnderlayTx) {
        loop {
            let next_seg = {
                let mut s = self.send.lock();
                if s.closed {
                    return;
                }
                let seg = s.send_queue.pop_min();
                if seg.is_some() {
                    if let Some(w) = s.writer_waker.take() {
                        w.wake();
                    }
                    if let Some(ref seg_ref) = seg
                        && seg_ref.protocol() == ProtocolType::CloseSessionRequest
                    {
                        s.close_req_sent = true;
                    }
                }
                seg
            };

            let Some(seg) = next_seg else {
                tokio::select! {
                    biased;
                    _ = self.wait_closed() => return,
                    _ = self.output_notify.notified() => continue,
                }
            };

            let is_close = seg.protocol() == ProtocolType::CloseSessionRequest;
            if let Err(err) = tx.write_segment(seg).await {
                debug!(session_id = self.id, error = %err, "mieru stream output failed");
                self.abort_with_error(err, false);
                return;
            }
            self.send.lock().last_tx_us = now_unix_micros();
            if is_close {
                self.finalize_close();
                return;
            }
        }
    }

    async fn run_packet_output_loop(&self, tx: UnderlayTx) {
        loop {
            if self.is_closed() {
                return;
            }
            if !self.run_packet_output_once(&tx).await {
                return;
            }
            let delay = self.next_packet_output_delay();
            tokio::select! {
                biased;
                _ = self.wait_closed() => return,
                _ = self.output_notify.notified() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    async fn run_packet_output_once(&self, tx: &UnderlayTx) -> bool {
        let now = now_unix_micros();

        // Check remote close grace expiry.
        if self.remote_close_state.load(Ordering::Acquire) == REMOTE_CLOSE_PENDING
            && self.recv.lock().recv_queue.remaining() > 0
        {
            let expired = {
                let s = self.send.lock();
                if now >= s.remote_close_deadline_us {
                    Some((
                        s.remote_close_status,
                        self.next_recv.load(Ordering::Acquire) < s.remote_close_seq,
                    ))
                } else {
                    None
                }
            };
            if let Some((status, truncated)) = expired {
                self.finish_remote_close(
                    StatusCode::from_u8(status),
                    truncated,
                    tx,
                    TransportKind::Packet,
                )
                .await;
                return false;
            }
        }

        // 1. Retransmit due segments in send_buf (uncapped by cwnd).
        let (retransmits, finalize_close_retry, abort_err, had_timeout, had_loss) = {
            let mut s = self.send.lock();
            let mut out = Vec::new();
            let mut finalize_retry = false;
            let mut abort = None;
            let mut timeout_flag = false;
            let mut loss_flag = false;

            if !s.send_buf.is_empty() && now >= s.next_retransmit_us {
                let rto = s.rtt.rto();
                let stalled = s.is_close_drain_stalled(now);
                let next_recv = self.next_recv.load(Ordering::Acquire);
                let mut next_tx = i64::MAX;

                for (_, item) in s.send_buf.iter_mut() {
                    if item.protocol() == ProtocolType::CloseSessionRequest {
                        if now.saturating_sub(item.tx_time_us) >= item.tx_timeout.as_micros() as i64
                        {
                            if item.tx_count >= CLOSE_REQUEST_TX_LIMIT {
                                finalize_retry = true;
                                break;
                            }
                            prepare_packet_tx(item, now, rto, next_recv);
                            out.push(item.clone());
                        }
                        next_tx = next_tx.min(item.tx_time_us + item.tx_timeout.as_micros() as i64);
                        continue;
                    }

                    if item.tx_count >= TX_COUNT_LIMIT {
                        abort = Some(MieruError::Timeout);
                        break;
                    }

                    let early = item.ack_count >= EARLY_RETRANSMISSION
                        && item.tx_count <= EARLY_RETRANSMISSION_LIMIT;
                    let timed_out =
                        now.saturating_sub(item.tx_time_us) >= item.tx_timeout.as_micros() as i64;
                    if early || timed_out {
                        if item.tx_count >= CLOSE_DATA_TX_LIMIT && stalled {
                            abort = Some(MieruError::Timeout);
                            break;
                        }
                        if early {
                            loss_flag = true;
                        } else {
                            timeout_flag = true;
                        }
                        prepare_packet_tx(item, now, rto, next_recv);
                        out.push(item.clone());
                    }
                    next_tx = next_tx.min(item.tx_time_us + item.tx_timeout.as_micros() as i64);
                }
                if next_tx != i64::MAX {
                    s.next_retransmit_us = next_tx;
                }
            }
            (out, finalize_retry, abort, timeout_flag, loss_flag)
        };

        let mut tx_count = 0usize;
        for seg in retransmits {
            if let Err(err) = tx.write_segment(seg).await {
                self.abort_with_error(err, false);
                return false;
            }
            self.send.lock().last_tx_us = now_unix_micros();
            tx_count += 1;
        }
        if finalize_close_retry {
            self.finalize_close();
            return false;
        }
        if let Some(err) = abort_err {
            self.abort_with_error(err, true);
            return false;
        }
        if had_timeout {
            self.send.lock().cubic.on_timeout();
        } else if had_loss {
            self.send.lock().cubic.on_loss();
        }

        // 2. Move eligible segments from send_queue -> send_buf and transmit.
        let new_segs = {
            let mut s = self.send.lock();
            let opening = self.is_client_packet_opening(TransportKind::Packet);
            let rto = s.rtt.rto();
            let next_recv = self.next_recv.load(Ordering::Acquire);
            let now_tx = now_unix_micros();
            let mut out = Vec::new();
            while s.send_buf.remaining() > 1 {
                let can_send = s.send_queue.peek_min().is_some_and(|first| {
                    if first.protocol() == ProtocolType::CloseSessionRequest {
                        s.send_buf.is_empty()
                    } else if opening && first.protocol().is_data() {
                        false
                    } else {
                        tx_count < s.send_window_size()
                    }
                });
                if !can_send {
                    break;
                }
                let mut seg = s.send_queue.pop_min().expect("peeked");
                if seg.protocol() == ProtocolType::CloseSessionRequest {
                    s.close_req_sent = true;
                }
                prepare_packet_tx(&mut seg, now_tx, rto, next_recv);
                let deadline = seg.tx_time_us + seg.tx_timeout.as_micros() as i64;
                if s.send_buf.is_empty() || s.next_retransmit_us > deadline {
                    s.next_retransmit_us = deadline;
                }
                let clone = seg.clone();
                if !s.send_buf.insert(seg) {
                    break;
                }
                out.push(clone);
                tx_count += 1;
            }
            if !out.is_empty()
                && let Some(w) = s.writer_waker.take()
            {
                w.wake();
            }
            out
        };

        for seg in new_segs {
            if let Err(err) = tx.write_segment(seg).await {
                self.abort_with_error(err, false);
                return false;
            }
            self.send.lock().last_tx_us = now_unix_micros();
        }

        // 3. Check close drain stall when queued segments are blocked from entering send_buf.
        let stalled_close = {
            let s = self.send.lock();
            let opening = self.is_client_packet_opening(TransportKind::Packet);
            let blocked = s.closing
                && !s.close_req_sent
                && s.send_buf.is_empty()
                && !s.send_queue.is_empty()
                && !s.send_queue.peek_min().is_some_and(|first| {
                    if first.protocol() == ProtocolType::CloseSessionRequest {
                        true
                    } else {
                        !(opening && first.protocol().is_data()) && s.send_window_size() > 0
                    }
                });
            blocked && s.is_close_drain_stalled(now_unix_micros())
        };
        if stalled_close {
            self.abort_with_error(MieruError::Timeout, true);
            return false;
        }

        // 4. Delayed ACK or jittered heartbeat.
        if !self.is_client_packet_opening(TransportKind::Packet) {
            let ack_seg = {
                let mut s = self.send.lock();
                let now_ack = now_unix_micros();
                let ack_due = s.ack_pending && now_ack >= s.ack_deadline_us;
                let hb_interval =
                    SESSION_HEARTBEAT_INTERVAL.as_micros() as i64 + s.heartbeat_jitter_us;
                let hb_due = now_ack.saturating_sub(s.last_tx_us) > hb_interval;
                if ack_due || hb_due {
                    s.ack_pending = false;
                    s.heartbeat_jitter_us = random_heartbeat_jitter_us();
                    let seq = s.next_send.saturating_sub(1);
                    Some(Segment {
                        metadata: Metadata::DataAck(DataAckMetadata {
                            protocol: ProtocolType::AckClientToServer,
                            low_entropy_mode: 0,
                            timestamp_min: 0,
                            session_id: self.id,
                            seq,
                            unack_seq: self.next_recv.load(Ordering::Acquire),
                            window_size: self.receive_window_size(),
                            fragment: 0,
                            prefix_len: 0,
                            payload_len: 0,
                            suffix_len: 0,
                            low_entropy_mask: 0,
                            extracted_payload_len: 0,
                            low_entropy_mask_rotation: 0,
                        }),
                        payload: Vec::new(),
                        transport: TransportKind::Packet,
                        ack_count: 0,
                        tx_count: 0,
                        tx_time_us: 0,
                        tx_timeout: Duration::ZERO,
                    })
                } else {
                    None
                }
            };
            if let Some(seg) = ack_seg {
                if let Err(err) = tx.write_segment(seg).await {
                    self.abort_with_error(err, false);
                    return false;
                }
                self.send.lock().last_tx_us = now_unix_micros();
            }
        }

        true
    }

    fn next_packet_output_delay(&self) -> Duration {
        let now = now_unix_micros();
        let recv_has_space = self.recv.lock().recv_queue.remaining() > 0;
        let opening = self.is_client_packet_opening(TransportKind::Packet);
        let remote_pending =
            self.remote_close_state.load(Ordering::Acquire) == REMOTE_CLOSE_PENDING;

        let s = self.send.lock();
        let mut next = i64::MAX;
        if !s.send_buf.is_empty() {
            next = next.min(s.next_retransmit_us);
        } else if s.closing && !s.close_req_sent && !s.send_queue.is_empty() {
            next = next.min(s.last_close_progress_us + CLOSE_DRAIN_STALL_TIMEOUT_US);
        }
        if remote_pending && recv_has_space {
            next = next.min(s.remote_close_deadline_us);
        }
        if !opening {
            if s.ack_pending {
                next = next.min(s.ack_deadline_us);
            }
            let hb_interval = SESSION_HEARTBEAT_INTERVAL.as_micros() as i64 + s.heartbeat_jitter_us;
            next = next.min(s.last_tx_us + hb_interval);
        }
        if next == i64::MAX {
            return SESSION_HEARTBEAT_INTERVAL;
        }
        let delta = next - now;
        if delta <= 0 {
            MIN_OUTPUT_INTERVAL
        } else {
            Duration::from_micros(delta as u64)
        }
    }
}

fn prepare_packet_tx(seg: &mut Segment, now: i64, rto: Duration, next_recv: u32) {
    seg.ack_count = 0;
    seg.tx_count = seg.tx_count.saturating_add(1);
    seg.tx_time_us = now;
    seg.tx_timeout = packet_tx_timeout(rto, seg.tx_count);
    if let Metadata::DataAck(das) = &mut seg.metadata {
        das.unack_seq = next_recv;
    }
}

fn packet_tx_timeout(rto: Duration, tx_count: u8) -> Duration {
    let exp = tx_count.saturating_sub(1) as i32;
    let backoff = rto.as_secs_f64() * TX_TIMEOUT_BACKOFF.powi(exp);
    if backoff >= MAX_BACKOFF_DURATION.as_secs_f64() {
        MAX_BACKOFF_DURATION
    } else {
        Duration::from_secs_f64(backoff.max(0.001))
    }
}

fn random_heartbeat_jitter_us() -> i64 {
    let jitter_ms =
        rand::rng().random_range(-SESSION_HEARTBEAT_JITTER_MS..=SESSION_HEARTBEAT_JITTER_MS);
    jitter_ms * 1000
}

pub(crate) fn now_unix_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as i64
}

fn clone_error(err: &MieruError) -> MieruError {
    match err {
        MieruError::InvalidConfig(s) => MieruError::InvalidConfig(s.clone()),
        MieruError::Connect(e) => MieruError::Connect(io::Error::new(e.kind(), e.to_string())),
        MieruError::Io(e) => MieruError::Io(io::Error::new(e.kind(), e.to_string())),
        MieruError::Crypto(s) => MieruError::Crypto(s.clone()),
        MieruError::Protocol(s) => MieruError::Protocol(s.clone()),
        MieruError::UnderlayClosed => MieruError::UnderlayClosed,
        MieruError::SessionClosed => MieruError::SessionClosed,
        MieruError::Timeout => MieruError::Timeout,
        MieruError::ClientClosed => MieruError::ClientClosed,
        MieruError::Socks5Reply(c) => MieruError::Socks5Reply(*c),
    }
}

/// Async stream handle backed by a Mieru `SessionCore`.
/// Dropping it initiates a graceful `closeSessionRequest`.
pub struct SessionStream {
    core: Arc<SessionCore>,
}

impl SessionStream {
    pub fn new(core: Arc<SessionCore>) -> Self {
        Self { core }
    }

    pub fn session_id(&self) -> u32 {
        self.core.id()
    }
}

impl Drop for SessionStream {
    fn drop(&mut self) {
        self.core.graceful_close();
    }
}

impl AsyncRead for SessionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut freed_space = false;
        let result = {
            let mut r = self.core.recv.lock();
            let mut copied = 0usize;

            loop {
                while !r.unread.is_empty() && buf.remaining() > 0 {
                    let (a, _) = r.unread.as_slices();
                    let take = a.len().min(buf.remaining());
                    buf.put_slice(&a[..take]);
                    r.unread.drain(..take);
                    copied += take;
                }
                if buf.remaining() == 0 {
                    break;
                }
                if let Some(seg) = r.recv_queue.pop_min() {
                    freed_space = true;
                    if !seg.payload.is_empty() {
                        let take = seg.payload.len().min(buf.remaining());
                        buf.put_slice(&seg.payload[..take]);
                        copied += take;
                        if take < seg.payload.len() {
                            r.unread.extend(&seg.payload[take..]);
                        }
                        if buf.remaining() == 0 {
                            break;
                        }
                    }
                    continue;
                }
                break;
            }

            if copied > 0 {
                Poll::Ready(Ok(()))
            } else if let Some(err) = r.input_err.as_ref() {
                Poll::Ready(Err(clone_error(err).into_io_error()))
            } else if r.closing || r.closed {
                Poll::Ready(Ok(()))
            } else {
                r.reader_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };

        if freed_space {
            self.core.recv_space_notify.notify_one();
        }
        result
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let transport = match self.core.transport.lock().as_ref().map(|(_, k)| *k) {
            Some(k) => k,
            None => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "session is not attached to an underlay",
                )));
            }
        };

        let le_cfg = self.core.low_entropy_send_config();
        let le_mode = le_cfg.map_or(LowEntropyMode::Off, |(m, _)| m);
        let frag_size = match max_fragment_size(self.core.mtu, transport, le_mode) {
            Ok(sz) if sz > 0 => sz,
            Ok(_) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "effective fragment size is 0",
                )));
            }
            Err(e) => return Poll::Ready(Err(e.into_io_error())),
        };

        let chunk_len = buf.len().min(MAX_PDU);
        let chunk = &buf[..chunk_len];
        let n_frags = chunk.len().div_ceil(frag_size);
        let recv_win = self.core.receive_window_size();
        let next_recv = self.core.next_recv.load(Ordering::Acquire);

        let poll = {
            let mut s = self.core.send.lock();
            if let Some(err) = s.output_err.as_ref() {
                return Poll::Ready(Err(clone_error(err).into_io_error()));
            }
            if s.closing || s.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mieru session closed",
                )));
            }

            // First client write opens the session; piggyback <= 1024 bytes when low-entropy is off.
            if !s.open_sent {
                if le_cfg.is_none() && buf.len() <= MAX_SESSION_OPEN_PAYLOAD {
                    if s.send_queue.remaining() <= 1 {
                        s.writer_waker = Some(cx.waker().clone());
                        Poll::Pending
                    } else {
                        let seq = s.next_send;
                        s.next_send = s.next_send.wrapping_add(1);
                        let seg = Segment {
                            metadata: Metadata::Session(SessionMetadata {
                                protocol: ProtocolType::OpenSessionRequest,
                                timestamp_min: 0,
                                session_id: self.core.id,
                                seq,
                                status_code: 0,
                                payload_len: buf.len() as u16,
                                suffix_len: 0,
                            }),
                            payload: buf.to_vec(),
                            transport,
                            ack_count: 0,
                            tx_count: 0,
                            tx_time_us: 0,
                            tx_timeout: Duration::ZERO,
                        };
                        let inserted = s.send_queue.insert(seg);
                        debug_assert!(inserted);
                        s.open_sent = true;
                        Poll::Ready(Ok(buf.len()))
                    }
                } else if s.send_queue.remaining() <= n_frags + 1 {
                    s.writer_waker = Some(cx.waker().clone());
                    Poll::Pending
                } else {
                    let seq = s.next_send;
                    s.next_send = s.next_send.wrapping_add(1);
                    let open_seg = Segment {
                        metadata: Metadata::Session(SessionMetadata {
                            protocol: ProtocolType::OpenSessionRequest,
                            timestamp_min: 0,
                            session_id: self.core.id,
                            seq,
                            status_code: 0,
                            payload_len: 0,
                            suffix_len: 0,
                        }),
                        payload: Vec::new(),
                        transport,
                        ack_count: 0,
                        tx_count: 0,
                        tx_time_us: 0,
                        tx_timeout: Duration::ZERO,
                    };
                    let inserted = s.send_queue.insert(open_seg);
                    debug_assert!(inserted);
                    s.open_sent = true;
                    enqueue_data_fragments(
                        &mut s,
                        self.core.id,
                        transport,
                        chunk,
                        frag_size,
                        n_frags,
                        le_cfg,
                        next_recv,
                        recv_win,
                    )?;
                    Poll::Ready(Ok(chunk.len()))
                }
            } else if s.send_queue.remaining() <= n_frags {
                s.writer_waker = Some(cx.waker().clone());
                Poll::Pending
            } else {
                enqueue_data_fragments(
                    &mut s,
                    self.core.id,
                    transport,
                    chunk,
                    frag_size,
                    n_frags,
                    le_cfg,
                    next_recv,
                    recv_win,
                )?;
                Poll::Ready(Ok(chunk.len()))
            }
        };

        self.core.output_notify.notify_one();
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.core.send.lock();
        if let Some(err) = s.output_err.as_ref() {
            return Poll::Ready(Err(clone_error(err).into_io_error()));
        }
        if s.send_queue.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if s.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru session closed before flush completed",
            )));
        }
        s.writer_waker = Some(cx.waker().clone());
        drop(s);
        self.core.output_notify.notify_one();
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.graceful_close();
        Poll::Ready(Ok(()))
    }
}

#[allow(clippy::too_many_arguments)]
fn enqueue_data_fragments(
    s: &mut SendState,
    session_id: u32,
    transport: TransportKind,
    chunk: &[u8],
    frag_size: usize,
    n_frags: usize,
    le_cfg: Option<(LowEntropyMode, LowEntropyMaskRotation)>,
    next_recv: u32,
    recv_win: u16,
) -> io::Result<()> {
    let mut offset = 0usize;
    for frag_idx in (0..n_frags).rev() {
        let part_len = frag_size.min(chunk.len() - offset);
        let part = &chunk[offset..offset + part_len];
        offset += part_len;

        let (proto, payload_len, le_mode, extracted_len, le_rot) = if let Some((mode, rot)) = le_cfg
        {
            let encoded_len = low_entropy_encoded_payload_len(part_len, mode)
                .map_err(MieruError::into_io_error)?;
            (
                ProtocolType::DataClientToServerLowEntropy,
                encoded_len,
                mode as u8,
                part_len as u16,
                rot.0,
            )
        } else {
            (ProtocolType::DataClientToServer, part_len as u16, 0, 0, 0)
        };

        let seq = s.next_send;
        s.next_send = s.next_send.wrapping_add(1);
        let seg = Segment {
            metadata: Metadata::DataAck(DataAckMetadata {
                protocol: proto,
                low_entropy_mode: le_mode,
                timestamp_min: 0,
                session_id,
                seq,
                unack_seq: next_recv,
                window_size: recv_win,
                fragment: frag_idx as u8,
                prefix_len: 0,
                payload_len,
                suffix_len: 0,
                low_entropy_mask: 0,
                extracted_payload_len: extracted_len,
                low_entropy_mask_rotation: le_rot,
            }),
            payload: part.to_vec(),
            transport,
            ack_count: 0,
            tx_count: 0,
            tx_time_us: 0,
            tx_timeout: Duration::ZERO,
        };
        let inserted = s.send_queue.insert(seg);
        debug_assert!(inserted);
    }
    Ok(())
}
