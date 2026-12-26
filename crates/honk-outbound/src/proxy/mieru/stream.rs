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
use crate::runtime::flow_observation::{Milestone, milestone};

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
            Self::Tunneled(s) => s.is_target_confirmed(),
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
    sent_emitted: bool,
    confirmed_emitted: bool,
}

impl MieruProxyStream {
    pub(super) fn from_direct(stream: ClientStream) -> Self {
        let sent = stream.is_request_sent();
        let confirmed = stream.is_target_confirmed();
        if sent {
            milestone(Milestone::TargetRequestSent);
        }
        if confirmed {
            milestone(Milestone::TargetConfirmed);
        }
        Self {
            inner: MieruInnerStream::Direct(stream),
            sent_emitted: sent,
            confirmed_emitted: confirmed,
        }
    }

    pub(super) fn from_tunneled(stream: TunneledClientStream) -> Self {
        let confirmed = stream.is_target_confirmed();
        if confirmed {
            milestone(Milestone::TargetRequestSent);
            milestone(Milestone::TargetConfirmed);
        }
        Self {
            inner: MieruInnerStream::Tunneled(stream),
            sent_emitted: confirmed,
            confirmed_emitted: confirmed,
        }
    }

    fn sync_milestones(&mut self) {
        if !self.sent_emitted && self.inner.is_request_sent() {
            self.sent_emitted = true;
            milestone(Milestone::TargetRequestSent);
        }
        if !self.confirmed_emitted && self.inner.is_target_confirmed() {
            self.confirmed_emitted = true;
            milestone(Milestone::TargetConfirmed);
        }
    }
}

impl fmt::Debug for MieruProxyStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MieruProxyStream")
            .field("sent_emitted", &self.sent_emitted)
            .field("confirmed_emitted", &self.confirmed_emitted)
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
        poll.map_err(classify_stream_io_error)
    }
}
