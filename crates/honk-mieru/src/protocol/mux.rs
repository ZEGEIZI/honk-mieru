//! Client session multiplexer mirroring `enfein/mieru/v3/pkg/protocol/mux.go`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex as SyncMutex;
use rand::RngExt;
use tokio::sync::Notify;
use tracing::debug;

use super::TransportKind;
use super::scheduler::ScheduleController;
use super::session::{SessionCore, SessionStream};
use super::underlay_packet::PacketUnderlay;
use super::underlay_stream::StreamUnderlay;
use crate::cipher::{BlockContext, block_cipher_from_password};
use crate::connector::{TaskSpawner, UnderlayConnector};
use crate::error::{MieruError, Result};
use crate::traffic_pattern::TrafficPatternConfig;

const UNDERLAY_CLEAN_INTERVAL: Duration = Duration::from_secs(5);
const MIN_UNDERLAY_CAPACITY_RECLAIM: usize = 16;

/// One expanded server endpoint (`host`, `port`, `transport`, `mtu`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnderlayEndpoint {
    pub host: String,
    pub port: u16,
    pub transport: TransportKind,
    pub mtu: usize,
}

#[derive(Clone)]
enum UnderlayHandle {
    Stream(Arc<StreamUnderlay>),
    Packet(Arc<PacketUnderlay>),
}

impl UnderlayHandle {
    fn is_done(&self) -> bool {
        match self {
            Self::Stream(u) => u.is_done(),
            Self::Packet(u) => u.is_done(),
        }
    }

    fn scheduler(&self) -> &ScheduleController {
        match self {
            Self::Stream(u) => u.scheduler(),
            Self::Packet(u) => u.scheduler(),
        }
    }

    fn session_count(&self) -> usize {
        match self {
            Self::Stream(u) => u.session_count(),
            Self::Packet(u) => u.session_count(),
        }
    }

    fn in_bytes(&self) -> u64 {
        match self {
            Self::Stream(u) => u.in_bytes(),
            Self::Packet(u) => u.in_bytes(),
        }
    }

    fn out_bytes(&self) -> u64 {
        match self {
            Self::Stream(u) => u.out_bytes(),
            Self::Packet(u) => u.out_bytes(),
        }
    }

    fn mtu(&self) -> usize {
        match self {
            Self::Stream(u) => u.mtu(),
            Self::Packet(u) => u.mtu(),
        }
    }

    fn attach_session(
        &self,
        session: Arc<SessionCore>,
        spawner: &Arc<dyn TaskSpawner>,
    ) -> Result<()> {
        match self {
            Self::Stream(u) => u.attach_session(session, spawner),
            Self::Packet(u) => u.attach_session(session, spawner),
        }
    }

    fn close(&self) {
        match self {
            Self::Stream(u) => u.close(),
            Self::Packet(u) => u.close(),
        }
    }
}

/// Client multiplexer managing underlays and multiplexed sessions.
pub struct ClientMux {
    username: String,
    hashed_password: [u8; 32],
    endpoints: Vec<UnderlayEndpoint>,
    multiplex_factor: usize,
    traffic_pattern: TrafficPatternConfig,
    connector: Arc<dyn UnderlayConnector>,
    spawner: Arc<dyn TaskSpawner>,
    underlays: SyncMutex<Vec<UnderlayHandle>>,
    closed: AtomicBool,
    retiring: AtomicBool,
    close_notify: Arc<Notify>,
}

impl ClientMux {
    pub fn start(
        username: String,
        hashed_password: [u8; 32],
        endpoints: Vec<UnderlayEndpoint>,
        multiplex_factor: usize,
        traffic_pattern: TrafficPatternConfig,
        connector: Arc<dyn UnderlayConnector>,
        spawner: Arc<dyn TaskSpawner>,
    ) -> Result<Arc<Self>> {
        if endpoints.is_empty() {
            return Err(MieruError::InvalidConfig(
                "at least one server endpoint is required".into(),
            ));
        }
        let mux = Arc::new(Self {
            username,
            hashed_password,
            endpoints,
            multiplex_factor,
            traffic_pattern,
            connector,
            spawner: Arc::clone(&spawner),
            underlays: SyncMutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            retiring: AtomicBool::new(false),
            close_notify: Arc::new(Notify::new()),
        });

        let cleaner_mux = Arc::clone(&mux);
        spawner.spawn(Box::pin(async move {
            let mut interval = tokio::time::interval(UNDERLAY_CLEAN_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = cleaner_mux.close_notify.notified() => return,
                    _ = interval.tick() => {
                        cleaner_mux.clean_underlays();
                        if cleaner_mux.retiring.load(Ordering::Acquire)
                            && cleaner_mux.live_underlay_count() == 0
                        {
                            return;
                        }
                    }
                }
            }
        }));

        Ok(mux)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.retiring.load(Ordering::Acquire)
    }

    pub fn active_underlay_count(&self) -> usize {
        self.underlays
            .lock()
            .iter()
            .filter(|u| !u.is_done() && !u.scheduler().is_disabled())
            .count()
    }

    pub fn live_underlay_count(&self) -> usize {
        self.underlays
            .lock()
            .iter()
            .filter(|u| !u.is_done())
            .count()
    }

    /// Ensure at least one schedulable underlay is connected and ready.
    pub async fn warm(&self, timeout: Duration) -> Result<()> {
        if self.is_closed() {
            return Err(MieruError::ClientClosed);
        }
        if self.active_underlay_count() > 0 {
            return Ok(());
        }
        let _ = self.open_new_underlay(timeout).await?;
        Ok(())
    }

    /// Open a new multiplexed client session, reusing an existing underlay
    /// probabilistically according to `multiplex_factor`.
    pub async fn open_session(&self, connect_timeout: Duration) -> Result<SessionStream> {
        if self.is_closed() {
            return Err(MieruError::ClientClosed);
        }

        let mut picked = self.maybe_pick_existing_underlay();
        let underlay = match picked.take() {
            Some(u) if u.scheduler().inc_pending() => u,
            _ => {
                let u = self.open_new_underlay(connect_timeout).await?;
                if !u.scheduler().inc_pending() {
                    return Err(MieruError::UnderlayClosed);
                }
                u
            }
        };

        let result = (|| {
            let session_id = loop {
                let candidate: u32 = rand::rng().random();
                if candidate != 0 {
                    break candidate;
                }
            };
            let core = SessionCore::new(
                session_id,
                underlay.mtu(),
                Some(self.traffic_pattern.effective().clone()),
            );
            underlay.attach_session(Arc::clone(&core), &self.spawner)?;
            Ok(SessionStream::new(core))
        })();

        underlay.scheduler().dec_pending();
        result
    }

    /// Stop accepting new sessions and close idle underlays without cutting active flows.
    pub fn retire(&self) {
        self.retiring.store(true, Ordering::Release);
        let mut to_close = Vec::new();
        let empty = {
            let mut list = self.underlays.lock();
            list.retain(|u| {
                u.scheduler().set_remaining_time(Duration::ZERO);
                if u.is_done() {
                    return false;
                }
                if u.session_count() == 0 {
                    to_close.push(u.clone());
                    return false;
                }
                true
            });
            list.is_empty()
        };
        for u in to_close {
            u.close();
        }
        if empty {
            self.close_notify.notify_waiters();
        }
    }

    /// Close all currently idle underlays (0 active sessions) and return how many closed.
    pub fn reap_idle(&self) -> usize {
        let mut to_close = Vec::new();
        {
            let mut list = self.underlays.lock();
            list.retain(|u| {
                if u.is_done() {
                    return false;
                }
                if u.session_count() == 0 {
                    to_close.push(u.clone());
                    return false;
                }
                true
            });
        }
        let count = to_close.len();
        for u in to_close {
            u.close();
        }
        count
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.retiring.store(true, Ordering::Release);
            self.close_notify.notify_waiters();
            let list: Vec<_> = self.underlays.lock().drain(..).collect();
            for u in list {
                u.close();
            }
        }
    }

    fn maybe_pick_existing_underlay(&self) -> Option<UnderlayHandle> {
        self.clean_underlays();
        let list = self.underlays.lock();
        let active: Vec<&UnderlayHandle> = list
            .iter()
            .filter(|u| !u.is_done() && !u.scheduler().is_disabled())
            .collect();
        if self.multiplex_factor == 0 || active.is_empty() {
            return None;
        }
        let reuse_weight = active.len() * self.multiplex_factor;
        let pick = rand::rng().random_range(0..=reuse_weight);
        if pick < reuse_weight {
            Some(active[pick / self.multiplex_factor].clone())
        } else {
            None
        }
    }

    async fn open_new_underlay(&self, connect_timeout: Duration) -> Result<UnderlayHandle> {
        let ep = {
            let idx = rand::rng().random_range(0..self.endpoints.len());
            self.endpoints[idx].clone()
        };
        let effective = self.traffic_pattern.effective().clone();

        let handle = match ep.transport {
            TransportKind::Stream => {
                let mut block = block_cipher_from_password(&self.hashed_password, false)?;
                block.set_block_context(BlockContext {
                    user_name: self.username.clone(),
                });
                block.set_nonce_pattern(effective.nonce.clone());
                let stream = self
                    .connector
                    .connect_tcp(&ep.host, ep.port, connect_timeout)
                    .await
                    .map_err(MieruError::Connect)?;
                let underlay =
                    StreamUnderlay::start(stream, ep.mtu, block, Some(effective), &self.spawner)?;
                UnderlayHandle::Stream(underlay)
            }
            TransportKind::Packet => {
                let mut block = block_cipher_from_password(&self.hashed_password, true)?;
                block.set_block_context(BlockContext {
                    user_name: self.username.clone(),
                });
                block.set_nonce_pattern(effective.nonce.clone());
                let sock = self
                    .connector
                    .connect_udp(&ep.host, ep.port, connect_timeout)
                    .await
                    .map_err(MieruError::Connect)?;
                let underlay =
                    PacketUnderlay::start(sock, ep.mtu, block, Some(effective), &self.spawner)?;
                UnderlayHandle::Packet(underlay)
            }
        };

        let mut list = self.underlays.lock();
        if self.is_closed() {
            drop(list);
            handle.close();
            return Err(MieruError::ClientClosed);
        }
        list.push(handle.clone());
        drop(list);
        debug!(host = %ep.host, port = ep.port, transport = ?ep.transport, "opened mieru underlay");
        Ok(handle)
    }

    fn clean_underlays(&self) {
        let mut to_close = Vec::new();
        let mut list = self.underlays.lock();
        let volume_limit: u64 = (512 * 1024 * 1024u64) << self.multiplex_factor.min(4);

        list.retain(|u| {
            if u.is_done() {
                return false;
            }
            let sessions = u.session_count();
            if sessions == 0 && u.scheduler().is_idle() {
                to_close.push(u.clone());
                return false;
            }
            if sessions == 0 {
                let _ = u.scheduler().try_disable_idle();
            }
            if !u.scheduler().has_disable_time()
                && (u.in_bytes() > volume_limit || u.out_bytes() > volume_limit)
            {
                u.scheduler().set_remaining_time(Duration::ZERO);
            }
            true
        });

        if list.capacity() > MIN_UNDERLAY_CAPACITY_RECLAIM && list.len() * 4 <= list.capacity() {
            list.shrink_to_fit();
        }
        drop(list);

        for u in to_close {
            u.close();
        }
    }
}
