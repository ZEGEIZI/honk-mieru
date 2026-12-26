//! Mieru stream wrappers bridging `honk-mieru` streams and error taxonomy onto
//! `honk-outbound`'s `ProxyStream`, `TargetFailure`, `NodeFailure`, `LocalRefusal`,
//! and flow observation milestones.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use honk_mieru::{ClientStream, MieruError, TunneledClientStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::proxy::{NodeFailure, TargetFailure};
use crate::runtime::flow_observation::{FlowObserver, Milestone, target_observer};

// RFC 1928 target-side refusal codes (same classification boundary as Socks5Handler).
const REP_CONNECTION_NOT_ALLOWED: u8 = 0x02;
const REP_TTL_EXPIRED: u8 = 0x06;

/// Classify a `MieruError` into `honk-outbound`'s typed error hierarchy.
pub(super) fn classify_mieru_error(err: MieruError) -> anyhow::Error {
    match err {
        MieruError::Socks5Reply(code) => {
            let base = anyhow::anyhow!("Mieru SOCKS5 reply error (0x{code:02x})");
            if (REP_CONNECTION_NOT_ALLOWED..=REP_TTL_EXPIRED).contains(&code) {
                TargetFailure(base).into()
            } else {
                NodeFailure(base).into()
            }
        }
        MieruError::Connect(io_err) | MieruError::Io(io_err) => classify_io_anyhow(io_err),
        other => NodeFailure(other.into()).into(),
    }
}

/// Classify a runtime `io::Error` surfaced on an established Mieru stream.
pub(super) fn classify_stream_io_error(err: io::Error) -> io::Error {
    if crate::fault::is_local_refusal(&err) {
        return err;
    }
    if crate::proxy::find_cause::<crate::util::ProtectionError>(&err).is_some() {
        return io::Error::new(err.kind(), crate::fault::LocalRefusal::SocketProtection);
    }
    if crate::proxy::io_target_failure(&err) || crate::proxy::node_failure_episode(&err).is_some() {
        return err;
    }
    if let Some(mieru_err) = crate::proxy::find_cause::<MieruError>(&err) {
        return match mieru_err {
            MieruError::Socks5Reply(code)
                if (REP_CONNECTION_NOT_ALLOWED..=REP_TTL_EXPIRED).contains(code) =>
            {
                io::Error::new(
                    err.kind(),
                    TargetFailure(anyhow::anyhow!("Mieru SOCKS5 reply error (0x{code:02x})")),
                )
            }
            _ => io::Error::new(err.kind(), NodeFailure(err.into())),
        };
    }
    err
}

fn classify_io_anyhow(err: io::Error) -> anyhow::Error {
    if crate::fault::is_local_refusal(&err) {
        return err.into();
    }
    if crate::proxy::find_cause::<crate::util::ProtectionError>(&err).is_some() {
        return crate::fault::LocalRefusal::SocketProtection.into();
    }
    if crate::proxy::io_target_failure(&err) || crate::proxy::node_failure_episode(&err).is_some() {
        return err.into();
    }
    if crate::proxy::find_cause::<crate::util::ProxyConnectFailure>(&err).is_some() {
        return err.into();
    }
    NodeFailure(err.into()).into()
}

pub(super) enum MieruInnerStream {
    Direct(ClientStream),
    Tunneled(TunneledClientStream),
}

impl MieruInnerStream {
    fn is_request_sent(&self) -> bool {
        match self {
            Self::Direct(s) => s.is_request_sent(),
            Self::Tunneled(s) => s.is_request_sent(),
        }
    }

    fn is_target_confirmed(&self) -> bool {
        match self {
            Self::Direct(s) => s.is_target_confirmed(),
            Self::Tunneled(s) => s.is_target_confirmed(),
        }
    }
}

/// Wrapper implementing `AsyncRead + AsyncWrite + Debug` for `ProxyStream`
/// with lazy 0-RTT milestone emission and typed error attribution.
pub(super) struct MieruProxyStream {
    inner: MieruInnerStream,
    observer: Option<FlowObserver>,
}

impl MieruProxyStream {
    pub(super) fn from_direct(stream: ClientStream) -> Self {
        Self::new(MieruInnerStream::Direct(stream))
    }

    pub(super) fn from_tunneled(stream: TunneledClientStream) -> Self {
        Self::new(MieruInnerStream::Tunneled(stream))
    }

    fn new(inner: MieruInnerStream) -> Self {
        let mut stream = Self {
            inner,
            // Deferred handshakes may be polled outside the original chain hop.
            observer: target_observer(),
        };
        stream.sync_milestones();
        stream
    }

    fn sync_milestones(&mut self) {
        let Some(observer) = &self.observer else {
            return;
        };
        if self.inner.is_request_sent() {
            observer.milestone_once(Milestone::TargetRequestSent);
        }
        if self.inner.is_target_confirmed() {
            observer.milestone_once(Milestone::TargetConfirmed);
            self.observer = None;
        }
    }
}

impl fmt::Debug for MieruProxyStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MieruProxyStream")
            .field("request_sent", &self.inner.is_request_sent())
            .field("confirmed", &self.inner.is_target_confirmed())
            .finish()
    }
}

impl AsyncRead for MieruProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = match &mut this.inner {
            MieruInnerStream::Direct(s) => Pin::new(s).poll_read(cx, buf),
            MieruInnerStream::Tunneled(s) => Pin::new(s).poll_read(cx, buf),
        };
        this.sync_milestones();
        poll.map_err(classify_stream_io_error)
    }
}

impl AsyncWrite for MieruProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = match &mut this.inner {
            MieruInnerStream::Direct(s) => Pin::new(s).poll_write(cx, buf),
            MieruInnerStream::Tunneled(s) => Pin::new(s).poll_write(cx, buf),
        };
        this.sync_milestones();
        poll.map_err(classify_stream_io_error)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = match &mut this.inner {
            MieruInnerStream::Direct(s) => Pin::new(s).poll_flush(cx),
            MieruInnerStream::Tunneled(s) => Pin::new(s).poll_flush(cx),
        };
        this.sync_milestones();
        poll.map_err(classify_stream_io_error)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = match &mut this.inner {
            MieruInnerStream::Direct(s) => Pin::new(s).poll_shutdown(cx),
            MieruInnerStream::Tunneled(s) => Pin::new(s).poll_shutdown(cx),
        };
        this.sync_milestones();
        poll.map_err(classify_stream_io_error)
    }
}

#[cfg(test)]
async fn silent_tunnel() -> (MieruProxyStream, tokio::io::DuplexStream) {
    use std::sync::Arc;
    use std::time::Duration;

    let node = honk_config::node::Node::from_share_link(
        "mierus://alice:secret@edge.example?port=8964&protocol=TCP&handshake-mode=HANDSHAKE_NO_WAIT",
    ).unwrap();
    let (carrier, peer) = tokio::io::duplex(4096);
    let stream = honk_mieru::dial_over_stream(
        &super::build_client_config(&node).unwrap(),
        Box::new(carrier),
        honk_mieru::SOCKS5_CMD_CONNECT,
        &honk_mieru::TargetAddr::Domain("example.org".into(), 443),
        Duration::from_secs(1),
        false,
        Arc::new(honk_mieru::TokioTaskSpawner),
    )
    .await
    .unwrap();
    (MieruProxyStream::from_tunneled(stream), peer)
}

#[tokio::test]
async fn tunneled_no_wait_distinguishes_request_from_confirmation() {
    use crate::proxy::request_observation_support::{milestones, observed};
    use tokio::io::AsyncWriteExt;

    let (observer, events) = observed();
    let (mut proxy, _peer) = observer.scope(silent_tunnel()).await;
    observer.scope(proxy.write_all(b"hello")).await.unwrap();
    assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 0);
    proxy.flush().await.unwrap();
    proxy.flush().await.unwrap();
    assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 1);
    assert_eq!(milestones(&events.lock(), Milestone::TargetConfirmed), 0);
}

#[tokio::test]
async fn intermediate_no_wait_hop_cannot_publish_final_target_events() {
    use crate::proxy::request_observation_support::observed;
    use crate::runtime::flow_observation::without_target_milestones;
    use tokio::io::AsyncWriteExt;

    let (observer, events) = observed();
    observer
        .scope(async {
            let (mut proxy, _peer) = without_target_milestones(silent_tunnel()).await;
            proxy.write_all(b"hello").await.unwrap();
            proxy.flush().await.unwrap();
        })
        .await;
    assert!(events.lock().is_empty());
}
