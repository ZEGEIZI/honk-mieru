//! High-level Mieru v3 client facade mirroring `enfein/mieru/v3/apis/client`.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::cipher::{BlockContext, MAX_USER_NAME_LEN, block_cipher_from_password, hash_password};
use crate::connector::{
    TaskSpawner, TokioConnector, TokioTaskSpawner, UnderlayConnector, UnderlayStream,
};
use crate::error::{MieruError, Result};
use crate::protocol::mux::{ClientMux, UnderlayEndpoint};
use crate::protocol::session::{SessionCore, SessionStream};
use crate::protocol::underlay_stream::StreamUnderlay;
use crate::protocol::{DEFAULT_MTU, MAX_MTU, MIN_MTU, TransportKind};
use crate::socks5::{
    EarlyStream, SOCKS5_CMD_CONNECT, SOCKS5_CMD_UDP_ASSOCIATE, TargetAddr, encode_socks5_request,
    post_dial_handshake,
};
use crate::traffic_pattern::TrafficPatternConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MultiplexingLevel {
    Off,
    #[default]
    Low,
    Middle,
    High,
}

impl MultiplexingLevel {
    pub const fn factor(self) -> usize {
        match self {
            Self::Off => 0,
            Self::Low => 1,
            Self::Middle => 2,
            Self::High => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HandshakeMode {
    #[default]
    Standard,
    NoWait,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortBinding {
    pub start: u16,
    pub end: u16,
    pub transport: TransportKind,
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub username: String,
    pub password: String,
    pub host: String,
    pub port_bindings: Vec<PortBinding>,
    pub mtu: usize,
    pub multiplexing: MultiplexingLevel,
    pub handshake_mode: HandshakeMode,
    pub traffic_pattern: TrafficPatternConfig,
}

impl ClientConfig {
    pub fn validate(&self) -> Result<()> {
        if self.username.is_empty() || self.username.len() > MAX_USER_NAME_LEN {
            return Err(MieruError::InvalidConfig(format!(
                "username length must be 1..={MAX_USER_NAME_LEN}"
            )));
        }
        if self.password.is_empty() || self.password.len() > MAX_USER_NAME_LEN {
            return Err(MieruError::InvalidConfig(format!(
                "password length must be 1..={MAX_USER_NAME_LEN}"
            )));
        }
        if self.host.trim().is_empty() {
            return Err(MieruError::InvalidConfig(
                "server host must not be empty".into(),
            ));
        }
        if self.port_bindings.is_empty() {
            return Err(MieruError::InvalidConfig(
                "at least one port binding is required".into(),
            ));
        }
        for b in &self.port_bindings {
            if b.start == 0 || b.end == 0 || b.start > b.end {
                return Err(MieruError::InvalidConfig(format!(
                    "invalid port binding {}-{}",
                    b.start, b.end
                )));
            }
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(MieruError::InvalidConfig(format!(
                "MTU {} out of range {MIN_MTU}..={MAX_MTU}",
                self.mtu
            )));
        }
        Ok(())
    }

    fn expand_endpoints(&self) -> Vec<UnderlayEndpoint> {
        let mut out = Vec::new();
        for b in &self.port_bindings {
            for port in b.start..=b.end {
                out.push(UnderlayEndpoint {
                    host: self.host.clone(),
                    port,
                    transport: b.transport,
                    mtu: self.mtu,
                });
            }
        }
        out
    }
}

/// Active Mieru client stream for a dialed TCP or UDP-ASSOCIATE destination.
pub enum ClientStream {
    Standard(SessionStream),
    Early(EarlyStream<SessionStream>),
}

impl ClientStream {
    pub fn is_target_confirmed(&self) -> bool {
        match self {
            Self::Standard(_) => true,
            Self::Early(e) => e.response_confirmed(),
        }
    }

    pub fn is_request_sent(&self) -> bool {
        match self {
            Self::Standard(_) => true,
            Self::Early(e) => e.request_sent(),
        }
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(s) => Pin::new(s).poll_read(cx, buf),
            Self::Early(e) => Pin::new(e).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Standard(s) => Pin::new(s).poll_write(cx, buf),
            Self::Early(e) => Pin::new(e).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(s) => Pin::new(s).poll_flush(cx),
            Self::Early(e) => Pin::new(e).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(s) => Pin::new(s).poll_shutdown(cx),
            Self::Early(e) => Pin::new(e).poll_shutdown(cx),
        }
    }
}

/// Stateful Mieru client owning one `ClientMux`.
pub struct Client {
    config: ClientConfig,
    mux: Arc<ClientMux>,
}

impl Drop for Client {
    fn drop(&mut self) {
        if !self.mux.is_closed() {
            self.mux.retire();
        }
    }
}

impl Client {
    pub fn start(
        config: ClientConfig,
        connector: Arc<dyn UnderlayConnector>,
        spawner: Arc<dyn TaskSpawner>,
    ) -> Result<Arc<Self>> {
        config.validate()?;
        let hashed = hash_password(config.password.as_bytes(), config.username.as_bytes());
        let endpoints = config.expand_endpoints();
        let mux = ClientMux::start(
            config.username.clone(),
            hashed,
            endpoints,
            config.multiplexing.factor(),
            config.traffic_pattern.clone(),
            connector,
            spawner,
        )?;
        Ok(Arc::new(Self { config, mux }))
    }

    pub fn start_default(config: ClientConfig) -> Result<Arc<Self>> {
        Self::start(config, Arc::new(TokioConnector), Arc::new(TokioTaskSpawner))
    }

    pub fn is_closed(&self) -> bool {
        self.mux.is_closed()
    }

    pub fn live_underlay_count(&self) -> usize {
        self.mux.live_underlay_count()
    }

    pub fn has_usable_underlay(&self) -> bool {
        self.mux.active_underlay_count() > 0
    }

    pub async fn warm(&self, timeout: Duration) -> Result<()> {
        self.mux.warm(timeout).await
    }

    pub fn retire(&self) {
        self.mux.retire();
    }

    pub fn reap_idle(&self) -> usize {
        self.mux.reap_idle()
    }

    pub fn close(&self) {
        self.mux.close();
    }

    /// Dial a TCP target over the multiplexed Mieru client.
    pub async fn dial_tcp(&self, target: &TargetAddr, timeout: Duration) -> Result<ClientStream> {
        self.dial_cmd(
            SOCKS5_CMD_CONNECT,
            target,
            timeout,
            self.config.handshake_mode,
        )
        .await
    }

    /// Open a SOCKS5 UDP ASSOCIATE session over the multiplexed Mieru client.
    /// Always uses standard 1-RTT handshake so UDP readiness and server reply
    /// are verified before packet transport publication.
    pub async fn dial_udp_associate(
        &self,
        target: &TargetAddr,
        timeout: Duration,
    ) -> Result<SessionStream> {
        let stream = self
            .dial_cmd(
                SOCKS5_CMD_UDP_ASSOCIATE,
                target,
                timeout,
                HandshakeMode::Standard,
            )
            .await?;
        match stream {
            ClientStream::Standard(s) => Ok(s),
            ClientStream::Early(_) => unreachable!("standard handshake returns Standard"),
        }
    }

    async fn dial_cmd(
        &self,
        cmd: u8,
        target: &TargetAddr,
        timeout: Duration,
        mode: HandshakeMode,
    ) -> Result<ClientStream> {
        let mut session = self.mux.open_session(timeout).await?;
        match mode {
            HandshakeMode::Standard => {
                tokio::time::timeout(timeout, post_dial_handshake(&mut session, cmd, target))
                    .await
                    .map_err(|_| MieruError::Timeout)??;
                Ok(ClientStream::Standard(session))
            }
            HandshakeMode::NoWait => {
                let req = encode_socks5_request(cmd, target)?;
                Ok(ClientStream::Early(EarlyStream::new(session, req)))
            }
        }
    }
}

/// Run one single-session Mieru TCP client over an already-connected carrier
/// stream (used for Proxy Chain `dial_over` / `dial_udp_over`).
/// The returned `TunneledClientStream` owns its private `StreamUnderlay` and
/// closes it cleanly when dropped.
pub struct TunneledClientStream {
    stream: ClientStream,
    _underlay: PrivateUnderlay,
}

impl TunneledClientStream {
    pub fn is_request_sent(&self) -> bool {
        self.stream.is_request_sent()
    }

    pub fn is_target_confirmed(&self) -> bool {
        self.stream.is_target_confirmed()
    }
}

// Own the carrier even while the handshake is pending or cancelled.
struct PrivateUnderlay(Arc<StreamUnderlay>);

impl Drop for PrivateUnderlay {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl AsyncRead for TunneledClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunneledClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub async fn dial_over_stream(
    config: &ClientConfig,
    carrier: UnderlayStream,
    cmd: u8,
    target: &TargetAddr,
    timeout: Duration,
    force_standard_handshake: bool,
    spawner: Arc<dyn TaskSpawner>,
) -> Result<TunneledClientStream> {
    config.validate()?;
    let hashed = hash_password(config.password.as_bytes(), config.username.as_bytes());
    let effective = config.traffic_pattern.effective().clone();
    let mut block = block_cipher_from_password(&hashed, false)?;
    block.set_block_context(BlockContext {
        user_name: config.username.clone(),
    });
    block.set_nonce_pattern(effective.nonce.clone());

    let mtu = if config.mtu == 0 {
        DEFAULT_MTU
    } else {
        config.mtu
    };
    let underlay = PrivateUnderlay(StreamUnderlay::start(
        carrier,
        mtu,
        block,
        Some(effective.clone()),
        &spawner,
    )?);
    let session_id = loop {
        let candidate: u32 = rand::random();
        if candidate != 0 {
            break candidate;
        }
    };
    let core = SessionCore::new(session_id, mtu, Some(effective));
    underlay.0.attach_session(Arc::clone(&core), &spawner)?;
    let mut session = SessionStream::new(core);

    let mode = if force_standard_handshake {
        HandshakeMode::Standard
    } else {
        config.handshake_mode
    };
    let stream = match mode {
        HandshakeMode::Standard => {
            tokio::time::timeout(timeout, post_dial_handshake(&mut session, cmd, target))
                .await
                .map_err(|_| MieruError::Timeout)??;
            ClientStream::Standard(session)
        }
        HandshakeMode::NoWait => {
            let req = encode_socks5_request(cmd, target)?;
            ClientStream::Early(EarlyStream::new(session, req))
        }
    };

    Ok(TunneledClientStream {
        stream,
        _underlay: underlay,
    })
}
