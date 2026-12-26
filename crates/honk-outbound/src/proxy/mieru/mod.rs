//! Mieru v3 proxy handler bridging `honk-mieru` onto `honk-outbound`'s
//! TCP, UDP, SharedSource, Warmable, Probeable, and Proxy Chain contracts.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::{
    MieruHandshakeMode, MieruMultiplexing, MieruTransport, Node, unbracket_ipv6,
};
use honk_mieru::{
    Client, ClientConfig, HandshakeMode, MultiplexingLevel, PortBinding, SOCKS5_CMD_CONNECT,
    SOCKS5_CMD_UDP_ASSOCIATE, SessionStream, TargetAddr, TrafficPatternConfig, TransportKind,
    TunneledClientStream,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketRejection, PacketTransport,
    PreparedUdpTransport, ProbeableOutbound, ProxyStream, SharedSourceContext,
    SharedSourceOutbound, TcpOutbound, TunnelDialOptions, TunnelUnsupported, WarmRequirement,
    WarmableOutbound,
};
use crate::runtime::{CapturedDialAdmission, NodeRuntime, start_scoped_dial};

mod connector;
mod stream;
#[cfg(test)]
mod tests;
mod udp;

use connector::{HonkMieruConnector, HonkTaskSpawner};
use stream::{MieruProxyStream, classify_mieru_error, classify_stream_io_error};
use udp::MieruUdpTransport;

/// Stateless Mieru outbound handler. Generation-owned client/mux state lives
/// inside [`crate::runtime::MieruRuntime`].
#[derive(Debug, Default, Clone)]
pub struct MieruHandler;

impl MieruHandler {
    pub fn new() -> Self {
        Self
    }
}

/// Convert a canonical `honk_config::node::Node` into a `honk_mieru::ClientConfig`.
pub(crate) fn build_client_config(node: &Node) -> anyhow::Result<ClientConfig> {
    let cfg = node
        .mieru()
        .ok_or_else(|| anyhow::anyhow!("node '{}' is not a Mieru node", node.name))?;
    let username = cfg
        .username
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Mieru node '{}' missing username", node.name))?;
    let password = cfg
        .password
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Mieru node '{}' missing password", node.name))?;

    let mut port_bindings: Vec<PortBinding> = cfg
        .port_bindings
        .iter()
        .map(|b| PortBinding {
            start: b.start,
            end: b.end,
            transport: match b.transport {
                MieruTransport::Tcp => TransportKind::Stream,
                MieruTransport::Udp => TransportKind::Packet,
            },
        })
        .collect();
    if port_bindings.is_empty() && node.port != 0 {
        port_bindings.push(PortBinding {
            start: node.port,
            end: node.port,
            transport: TransportKind::Stream,
        });
    }

    let multiplexing = match cfg.multiplexing {
        MieruMultiplexing::Off => MultiplexingLevel::Off,
        MieruMultiplexing::Low => MultiplexingLevel::Low,
        MieruMultiplexing::Middle => MultiplexingLevel::Middle,
        MieruMultiplexing::High => MultiplexingLevel::High,
    };
    let handshake_mode = match cfg.handshake_mode {
        MieruHandshakeMode::Standard => HandshakeMode::Standard,
        MieruHandshakeMode::NoWait => HandshakeMode::NoWait,
    };
    let traffic_pattern = match cfg.traffic_pattern.as_deref() {
        Some(encoded) => TrafficPatternConfig::from_base64(encoded)
            .map_err(|e| anyhow::anyhow!("invalid Mieru traffic pattern: {e}"))?,
        None => TrafficPatternConfig::new(None)
            .map_err(|e| anyhow::anyhow!("invalid default Mieru traffic pattern: {e}"))?,
    };

    let client_cfg = ClientConfig {
        username,
        password,
        host: unbracket_ipv6(node.host()).to_owned(),
        port_bindings,
        mtu: cfg.mtu as usize,
        multiplexing,
        handshake_mode,
        traffic_pattern,
    };
    client_cfg
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid Mieru config: {e}"))?;
    Ok(client_cfg)
}

/// Build a fresh `honk_mieru::Client` bound to `runtime`'s transport quality and task scope.
pub(crate) fn build_client(
    runtime: &Arc<NodeRuntime>,
    dial_admission: Option<CapturedDialAdmission>,
) -> anyhow::Result<Arc<Client>> {
    let config = build_client_config(&runtime.node)?;
    let connector = Arc::new(HonkMieruConnector::new(
        runtime.transport_quality(),
        dial_admission,
    ));
    let spawner = Arc::new(HonkTaskSpawner::new(runtime.task_scope()));
    Client::start(config, connector, spawner).map_err(classify_mieru_error)
}

fn to_target_addr(target: SocketAddr, target_domain: Option<&str>) -> anyhow::Result<TargetAddr> {
    if let Some(domain) = target_domain {
        if domain.is_empty() || domain.len() > usize::from(u8::MAX) {
            anyhow::bail!("Mieru target domain must contain 1..=255 bytes");
        }
        return Ok(TargetAddr::Domain(domain.to_owned(), target.port()));
    }
    Ok(TargetAddr::Socket(target))
}

fn require_udp_enabled(node: &Node) -> anyhow::Result<()> {
    let cfg = node
        .mieru()
        .ok_or_else(|| anyhow::anyhow!("node '{}' is not a Mieru node", node.name))?;
    if !cfg.udp_enabled() {
        return Err(PacketRejection::Policy.into());
    }
    Ok(())
}

/// Closes a detached speculative Mieru client if the preparation is dropped
/// before commit (or when an incumbent client already owns the runtime slot).
struct DetachedClientGuard(Option<Arc<Client>>);

impl DetachedClientGuard {
    fn take(&mut self) -> Option<Arc<Client>> {
        self.0.take()
    }
}

impl Drop for DetachedClientGuard {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            client.close();
        }
    }
}

/// Error-mapping stream wrapper for UDP ASSOCIATE control streams (suppresses
/// TCP target milestones so the UDP driver owns per-datagram milestones).
struct UdpControlStream<S>(S);

impl<S> fmt::Debug for UdpControlStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MieruUdpControlStream").finish()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UdpControlStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_read(cx, buf)
            .map_err(classify_stream_io_error)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UdpControlStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0)
            .poll_write(cx, buf)
            .map_err(classify_stream_io_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_flush(cx)
            .map_err(classify_stream_io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll_shutdown(cx)
            .map_err(classify_stream_io_error)
    }
}

async fn open_udp_transport_authoritative(
    runtime: Arc<NodeRuntime>,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
    owner: Option<Box<dyn Send + Sync>>,
) -> anyhow::Result<Arc<MieruUdpTransport>> {
    require_udp_enabled(&runtime.node)?;
    start_scoped_dial();
    let client = runtime.mieru()?.client(&runtime).await?;
    let target_addr = to_target_addr(target, target_domain)?;
    let stream: SessionStream = client
        .dial_udp_associate(&target_addr, connect_timeout)
        .await
        .map_err(classify_mieru_error)?;
    Ok(Arc::new(MieruUdpTransport::new(
        Box::new(UdpControlStream(stream)),
        target,
        target_domain,
        owner,
    )))
}

async fn prepare_udp_speculative(
    runtime: Arc<NodeRuntime>,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
) -> anyhow::Result<impl Future<Output = anyhow::Result<Arc<MieruUdpTransport>>> + Send + 'static> {
    require_udp_enabled(&runtime.node)?;
    let mieru_rt = runtime.mieru()?;
    let client = build_client(&runtime, mieru_rt.dial_admission())?;
    let mut guard = DetachedClientGuard(Some(Arc::clone(&client)));
    let target_addr = to_target_addr(target, target_domain)?;
    let stream = client
        .dial_udp_associate(&target_addr, connect_timeout)
        .await
        .map_err(classify_mieru_error)?;
    let domain_owned = target_domain.map(str::to_owned);

    Ok(async move {
        let Some(client) = guard.take() else {
            anyhow::bail!("Mieru speculative client already consumed");
        };
        let published = runtime.mieru()?.publish_client(Arc::clone(&client))?;
        // If an incumbent client already occupies the runtime slot, attach the
        // detached client guard to the winning transport so it closes on drop.
        let owner: Option<Box<dyn Send + Sync>> = if published {
            None
        } else {
            Some(Box::new(DetachedClientGuard(Some(client))))
        };
        Ok(Arc::new(MieruUdpTransport::new(
            Box::new(UdpControlStream(stream)),
            target,
            domain_owned.as_deref(),
            owner,
        )))
    })
}

async fn open_udp_over(
    runtime: Arc<NodeRuntime>,
    carrier: Box<dyn AsyncReadWrite>,
    target: SocketAddr,
    target_domain: Option<&str>,
    options: TunnelDialOptions,
) -> anyhow::Result<Arc<MieruUdpTransport>> {
    require_udp_enabled(&runtime.node)?;
    let cfg = runtime
        .node
        .mieru()
        .ok_or_else(|| anyhow::anyhow!("node '{}' is not a Mieru node", runtime.node.name))?;
    if !cfg.is_single_tcp_port() {
        return Err(TunnelUnsupported("mieru").into());
    }
    let client_cfg = build_client_config(&runtime.node)?;
    let target_addr = to_target_addr(target, target_domain)?;
    let spawner = Arc::new(HonkTaskSpawner::new(runtime.task_scope()));
    let stream: TunneledClientStream = honk_mieru::dial_over_stream(
        &client_cfg,
        Box::new(carrier),
        SOCKS5_CMD_UDP_ASSOCIATE,
        &target_addr,
        options.connect_timeout,
        true,
        spawner,
    )
    .await
    .map_err(classify_mieru_error)?;
    Ok(Arc::new(MieruUdpTransport::new(
        Box::new(UdpControlStream(stream)),
        target,
        target_domain,
        None,
    )))
}

#[async_trait]
impl TcpOutbound for MieruHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let owner = NodeRuntime::try_ephemeral_guarded(node)?;
        let stream = self
            .dial_runtime(owner.runtime(), target, target_domain, connect_timeout)
            .await?;
        Ok(stream.with_owner(owner))
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        start_scoped_dial();
        let client = runtime.mieru()?.client(&runtime).await?;
        let target_addr = to_target_addr(target, target_domain)?;
        let stream = client
            .dial_tcp(&target_addr, connect_timeout)
            .await
            .map_err(classify_mieru_error)?;
        Ok(ProxyStream::new(
            Box::new(MieruProxyStream::from_direct(stream)),
            target,
            target_domain,
        ))
    }

    async fn dial_over(
        &self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let cfg = runtime
            .node
            .mieru()
            .ok_or_else(|| anyhow::anyhow!("node '{}' is not a Mieru node", runtime.node.name))?;
        if !cfg.is_single_tcp_port() {
            return Err(TunnelUnsupported("mieru").into());
        }
        let client_cfg = build_client_config(&runtime.node)?;
        let target_addr = to_target_addr(target, target_domain)?;
        let spawner = Arc::new(HonkTaskSpawner::new(runtime.task_scope()));
        let stream = honk_mieru::dial_over_stream(
            &client_cfg,
            Box::new(carrier),
            SOCKS5_CMD_CONNECT,
            &target_addr,
            options.connect_timeout,
            false,
            spawner,
        )
        .await
        .map_err(classify_mieru_error)?;
        Ok(ProxyStream::new(
            Box::new(MieruProxyStream::from_tunneled(stream)),
            target,
            target_domain,
        ))
    }
}

#[async_trait]
impl PacketOutbound for MieruHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        require_udp_enabled(node)?;
        let owner = NodeRuntime::try_ephemeral_guarded(node)?;
        let transport = open_udp_transport_authoritative(
            owner.runtime(),
            target,
            target_domain,
            connect_timeout,
            Some(Box::new(owner)),
        )
        .await?;
        Ok(transport as Arc<dyn PacketTransport>)
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let transport =
            open_udp_transport_authoritative(runtime, target, target_domain, connect_timeout, None)
                .await?;
        Ok(transport as Arc<dyn PacketTransport>)
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let commit =
            prepare_udp_speculative(runtime, target, target_domain, connect_timeout).await?;
        Ok(PreparedUdpTransport::new(async move {
            Ok(commit.await? as Arc<dyn PacketTransport>)
        }))
    }

    async fn dial_udp_over(
        &self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let transport = open_udp_over(runtime, carrier, target, target_domain, options).await?;
        Ok(transport as Arc<dyn PacketTransport>)
    }
}

#[async_trait]
impl SharedSourceOutbound for MieruHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
        _context: SharedSourceContext,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        if speculative {
            let commit =
                prepare_udp_speculative(runtime, target, target_domain, connect_timeout).await?;
            Ok(PreparedUdpTransport::new(async move {
                Ok(commit.await? as Arc<dyn MultiTargetTransport>)
            }))
        } else {
            let transport = open_udp_transport_authoritative(
                runtime,
                target,
                target_domain,
                connect_timeout,
                None,
            )
            .await?;
            Ok(PreparedUdpTransport::ready(
                transport as Arc<dyn MultiTargetTransport>,
            ))
        }
    }

    async fn prepare_shared_source_over(
        &self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn MultiTargetTransport>> {
        let transport = open_udp_over(runtime, carrier, target, target_domain, options).await?;
        Ok(transport as Arc<dyn MultiTargetTransport>)
    }
}

#[async_trait]
impl WarmableOutbound for MieruHandler {
    async fn warm(
        &self,
        runtime: Arc<NodeRuntime>,
        connect_timeout: Duration,
        requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        if requirement == WarmRequirement::Udp {
            require_udp_enabled(&runtime.node)?;
        }
        start_scoped_dial();
        let client = runtime.mieru()?.client(&runtime).await?;
        client
            .warm(connect_timeout)
            .await
            .map_err(classify_mieru_error)
    }
}

#[async_trait]
impl ProbeableOutbound for MieruHandler {
    async fn test_connectivity(&self, node: &Node) -> bool {
        let Ok(mut owner) = NodeRuntime::try_ephemeral_guarded(node) else {
            return false;
        };
        let ok = self
            .warm(
                owner.runtime(),
                Duration::from_secs(5),
                WarmRequirement::Session,
            )
            .await
            .is_ok();
        let _ = owner.close().await;
        ok
    }
}
