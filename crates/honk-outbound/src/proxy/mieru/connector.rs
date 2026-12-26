//! Adapter connecting `honk-mieru` to `honk-outbound`'s physical dial admission,
//! bypass-marked / socket-protected TCP and UDP sockets, `ObservedTcp` carrier
//! pressure sampling, and generation-owned `TaskScope`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_mieru::{ConnectedPacketSocket, TaskSpawner, UnderlayConnector, UnderlayStream};

use crate::runtime::flow_observation::{Milestone, milestone};
use crate::runtime::{CapturedDialAdmission, TaskScope, admit_physical_dial};
use crate::transport_quality::TransportQuality;
use crate::transport_quality::tcp::ObservedTcp;
use crate::util;

pub(super) struct HonkMieruConnector {
    transport_quality: Arc<TransportQuality>,
    dial_admission: Option<CapturedDialAdmission>,
}

impl HonkMieruConnector {
    pub(super) fn new(
        transport_quality: Arc<TransportQuality>,
        dial_admission: Option<CapturedDialAdmission>,
    ) -> Self {
        Self {
            transport_quality,
            dial_admission,
        }
    }

    async fn dial_tcp_inner(
        transport_quality: Arc<TransportQuality>,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<UnderlayStream> {
        let addr = format_host_port(host, port);
        transport_quality
            .scope(async move {
                let tcp = admit_physical_dial(util::connect_proxy(&addr, timeout)).await?;
                let mut observed = ObservedTcp::new(tcp);
                observed.activate();
                milestone(Milestone::TransportReady);
                Ok(Box::new(observed) as UnderlayStream)
            })
            .await
    }

    async fn dial_udp_inner(
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<ConnectedPacketSocket> {
        admit_physical_dial(async move {
            let epoch = util::current_network_epoch();
            let ips = tokio::time::timeout(timeout, crate::bootstrap::resolve(host))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "Mieru UDP host resolve timed out")
                })??;
            let ip = ips.into_iter().next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "Mieru UDP host resolved to no addresses",
                )
            })?;
            let remote_addr = SocketAddr::new(ip, port);
            let socket = util::udp_bind_tokio_for_peer(remote_addr, epoch).await?;
            milestone(Milestone::TransportReady);
            Ok(ConnectedPacketSocket {
                socket: Arc::new(socket),
                remote_addr,
            })
        })
        .await
    }
}

#[async_trait]
impl UnderlayConnector for HonkMieruConnector {
    async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<UnderlayStream> {
        let quality = Arc::clone(&self.transport_quality);
        if crate::runtime::try_capture_dial_admission().is_none()
            && let Some(admission) = self.dial_admission.clone()
        {
            return admission
                .scope(Self::dial_tcp_inner(quality, host, port, timeout))
                .await;
        }
        Self::dial_tcp_inner(quality, host, port, timeout).await
    }

    async fn connect_udp(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> io::Result<ConnectedPacketSocket> {
        if crate::runtime::try_capture_dial_admission().is_none()
            && let Some(admission) = self.dial_admission.clone()
        {
            return admission
                .scope(Self::dial_udp_inner(host, port, timeout))
                .await;
        }
        Self::dial_udp_inner(host, port, timeout).await
    }
}

pub(super) struct HonkTaskSpawner {
    scope: TaskScope,
}

impl HonkTaskSpawner {
    pub(super) fn new(scope: TaskScope) -> Self {
        Self { scope }
    }
}

impl TaskSpawner for HonkTaskSpawner {
    fn spawn(&self, fut: Pin<Box<dyn Future<Output = ()> + Send + 'static>>) {
        let _ = self.scope.spawn(fut);
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
