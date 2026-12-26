//! Injectable transport, socket, and task-spawning abstractions so `honk-outbound`
//! can supply marked/protected TCP/UDP sockets, `ObservedTcp`, tunneled streams,
//! and generation-owned `TaskScope` tracking without coupling `honk-mieru` to `honk`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

pub trait BoxedStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> BoxedStream for T {}

pub type UnderlayStream = Box<dyn BoxedStream>;

/// Async UDP socket used by `PacketUnderlay`.
#[async_trait]
pub trait PacketSocket: Send + Sync + 'static {
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

#[async_trait]
impl PacketSocket for UdpSocket {
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        UdpSocket::send_to(self, buf, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        UdpSocket::local_addr(self)
    }
}

/// Result of opening a UDP underlay socket to a resolved peer address.
pub struct ConnectedPacketSocket {
    pub socket: Arc<dyn PacketSocket>,
    pub remote_addr: SocketAddr,
}

/// Factory used by `Mux` to dial physical TCP or UDP underlays.
#[async_trait]
pub trait UnderlayConnector: Send + Sync + 'static {
    async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<UnderlayStream>;

    async fn connect_udp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<ConnectedPacketSocket>;
}

/// Default connector using standard Tokio TCP/UDP sockets (for standalone use & tests).
#[derive(Debug, Default)]
pub struct TokioConnector;

#[async_trait]
impl UnderlayConnector for TokioConnector {
    async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<UnderlayStream> {
        let target = format_host_port(host, port);
        let stream = tokio::time::timeout(timeout, TcpStream::connect(&target))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "TCP underlay connect timeout")
            })??;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn connect_udp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<ConnectedPacketSocket> {
        let target = format_host_port(host, port);
        let mut addrs = tokio::time::timeout(timeout, tokio::net::lookup_host(&target))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "UDP underlay resolve timeout")
            })??;
        let remote_addr = addrs.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved address")
        })?;
        let bind_addr: SocketAddr = if remote_addr.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(ConnectedPacketSocket {
            socket: Arc::new(socket),
            remote_addr,
        })
    }
}

/// Hook for spawning long-lived underlay/session background tasks.
/// Callers can override this to bind tasks to an explicit `TaskScope`.
pub trait TaskSpawner: Send + Sync + 'static {
    fn spawn(&self, fut: Pin<Box<dyn Future<Output = ()> + Send + 'static>>);
}

#[derive(Debug, Default)]
pub struct TokioTaskSpawner;

impl TaskSpawner for TokioTaskSpawner {
    fn spawn(&self, fut: Pin<Box<dyn Future<Output = ()> + Send + 'static>>) {
        tokio::spawn(fut);
    }
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
